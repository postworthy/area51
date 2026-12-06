//! Director-priced inference cost estimates. These rates govern local admission.

use rusqlite::{Connection, OptionalExtension, params};

use super::Ledger;
use crate::{
    Result,
    responses::{OPENAI_RESPONSES_ENDPOINT, SubscriptionApproval, valid_model_slug},
};

pub(super) const SCHEMA: &str = "
CREATE TABLE program_inference_cost_limits (
    program TEXT PRIMARY KEY REFERENCES programs(name),
    ceiling_micro_usd INTEGER NOT NULL CHECK (ceiling_micro_usd >= 0)
) STRICT;
CREATE TABLE program_inference_cost_rates (
    id INTEGER PRIMARY KEY,
    program TEXT NOT NULL REFERENCES programs(name),
    account TEXT NOT NULL,
    model TEXT NOT NULL,
    endpoint TEXT NOT NULL,
    revision INTEGER NOT NULL CHECK (revision BETWEEN 1 AND 4294967295),
    input_micro_usd_per_million INTEGER NOT NULL CHECK (input_micro_usd_per_million >= 0),
    output_micro_usd_per_million INTEGER NOT NULL CHECK (output_micro_usd_per_million >= 0),
    UNIQUE (program, account, model, endpoint, revision)
) STRICT;
CREATE TABLE inference_cost_holds (
    request INTEGER PRIMARY KEY REFERENCES inference_requests(id),
    rate INTEGER NOT NULL REFERENCES program_inference_cost_rates(id),
    estimated_micro_usd INTEGER NOT NULL CHECK (estimated_micro_usd >= 0)
) STRICT;
CREATE TRIGGER inference_cost_rate_no_update BEFORE UPDATE ON program_inference_cost_rates
    BEGIN SELECT RAISE(ABORT, 'inference cost rate is immutable'); END;
CREATE TRIGGER inference_cost_rate_no_delete BEFORE DELETE ON program_inference_cost_rates
    BEGIN SELECT RAISE(ABORT, 'inference cost rate is immutable'); END;
CREATE TRIGGER inference_cost_hold_no_update BEFORE UPDATE ON inference_cost_holds
    BEGIN SELECT RAISE(ABORT, 'inference cost hold is immutable'); END;
CREATE TRIGGER inference_cost_hold_no_delete BEFORE DELETE ON inference_cost_holds
    BEGIN SELECT RAISE(ABORT, 'inference cost hold is immutable'); END;
";

const COST_EXHAUSTED: &str = "Program estimated inference cost admission limit exhausted";
const COST_EXCEEDED: &str = "Program estimated inference cost exceeded its admission limit";
const COST_UNPRICED: &str =
    "Program estimated inference cost includes requests without a recorded rate";
const RATE_MISSING: &str = "exact inference recipient has no Director-defined Program cost rate";
const TOKENS_PER_RATE_UNIT: u128 = 1_000_000;

pub(crate) struct InferenceCostRate<'a> {
    pub(crate) account: &'a str,
    pub(crate) model: &'a str,
    pub(crate) endpoint: &'a str,
    pub(crate) revision: u32,
    pub(crate) input: u64,
    pub(crate) output: u64,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct ProgramInferenceCostUsage {
    pub(crate) limit: Option<u64>,
    pub(crate) confirmed_estimate: u64,
    pub(crate) held_estimate: u64,
    pub(crate) unpriced_requests: u64,
}

impl ProgramInferenceCostUsage {
    fn accounted(&self) -> u64 {
        self.confirmed_estimate.saturating_add(self.held_estimate)
    }
}

impl Ledger {
    pub(crate) fn set_program_inference_cost_limit(&self, program: &str, limit: u64) -> Result<()> {
        let changed = self.0.execute(
            "INSERT INTO program_inference_cost_limits
             SELECT name, ?2 FROM programs WHERE name = ?1
             ON CONFLICT(program) DO UPDATE SET ceiling_micro_usd = excluded.ceiling_micro_usd",
            params![program, i64::try_from(limit)?],
        )?;
        if changed != 1 {
            return Err("synthetic Program does not exist".into());
        }
        Ok(())
    }

    pub(crate) fn add_program_inference_cost_rate(
        &self,
        program: &str,
        rate: InferenceCostRate<'_>,
    ) -> Result<()> {
        if rate.account.is_empty()
            || rate.account.len() > 256
            || !rate
                .account
                .bytes()
                .all(|byte| byte == b' ' || byte.is_ascii_graphic())
            || !valid_model_slug(rate.model)
            || !valid_endpoint(rate.endpoint)
            || rate.revision == 0
        {
            return Err("invalid exact inference cost rate identity or revision".into());
        }
        let changed = self.0.execute(
            "INSERT INTO program_inference_cost_rates (
                 program, account, model, endpoint, revision,
                 input_micro_usd_per_million, output_micro_usd_per_million
             ) SELECT name, ?2, ?3, ?4, ?5, ?6, ?7 FROM programs WHERE name = ?1
             AND NOT EXISTS (
                 SELECT 1 FROM program_inference_cost_rates
                 WHERE program = ?1 AND account = ?2 AND model = ?3 AND endpoint = ?4
                   AND revision >= ?5
             )",
            params![
                program,
                rate.account,
                rate.model,
                rate.endpoint,
                rate.revision,
                i64::try_from(rate.input)?,
                i64::try_from(rate.output)?
            ],
        )?;
        if changed != 1 {
            program_limit(&self.0, program)?;
            return Err(
                "inference cost rate revision must increase for the exact recipient".into(),
            );
        }
        Ok(())
    }

    pub(super) fn program_inference_cost_usage_in_snapshot(
        &self,
        program: &str,
    ) -> Result<ProgramInferenceCostUsage> {
        program_usage(&self.0, program, program_limit(&self.0, program)?)
    }

    pub(crate) fn program_inference_cost_usage(
        &self,
        program: &str,
    ) -> Result<ProgramInferenceCostUsage> {
        let tx =
            rusqlite::Transaction::new_unchecked(&self.0, rusqlite::TransactionBehavior::Deferred)?;
        let usage = self.program_inference_cost_usage_in_snapshot(program)?;
        tx.commit()?;
        Ok(usage)
    }
}

fn valid_endpoint(endpoint: &str) -> bool {
    if endpoint == OPENAI_RESPONSES_ENDPOINT {
        return true;
    }
    endpoint
        .strip_prefix("https://127.0.0.1:")
        .and_then(|rest| rest.strip_suffix("/v1/responses"))
        .and_then(|port| {
            port.parse::<u16>()
                .ok()
                .filter(|number| *number != 0 && port == number.to_string())
        })
        .is_some()
}

pub(super) struct CostHold {
    rate: i64,
    estimated_micro_usd: i64,
}

impl CostHold {
    pub(super) fn record(self, connection: &Connection, request: i64) -> Result<()> {
        connection.execute(
            "INSERT INTO inference_cost_holds (request, rate, estimated_micro_usd) VALUES (?1, ?2, ?3)",
            params![request, self.rate, self.estimated_micro_usd],
        )?;
        Ok(())
    }
}

/// The caller holds the same IMMEDIATE transaction used for the request.
pub(super) fn reserve(
    connection: &Connection,
    program: &str,
    approval: &SubscriptionApproval,
    remaining_tokens: u64,
) -> Result<Option<CostHold>> {
    let limit = program_limit(connection, program)?;
    let (account, model, endpoint) = approval.cost_rate_recipient();
    let latest: Option<(i64, i64, i64)> = connection
        .query_row(
            "SELECT id, input_micro_usd_per_million, output_micro_usd_per_million
         FROM program_inference_cost_rates
         WHERE program = ?1 AND account = ?2 AND model = ?3 AND endpoint = ?4
         ORDER BY revision DESC LIMIT 1",
            params![program, account, model, endpoint],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?;
    let Some((rate, input, output)) = latest else {
        return if limit.is_some() {
            Err(RATE_MISSING.into())
        } else {
            Ok(None)
        };
    };
    let high_rate = u64::try_from(input.max(output))?;
    let estimate = cost(remaining_tokens, high_rate, 0, 0);
    let hold = i64::try_from(estimate).ok();
    if let Some(limit) = limit {
        let usage = program_usage(connection, program, Some(limit))?;
        if usage.unpriced_requests != 0 {
            return Err(COST_UNPRICED.into());
        }
        if hold.is_none() || usage.accounted().saturating_add(estimate) > limit {
            return Err(COST_EXHAUSTED.into());
        }
    }
    Ok(hold.map(|estimated_micro_usd| CostHold {
        rate,
        estimated_micro_usd,
    }))
}

/// Run after writing authoritative usage and before committing its transaction.
pub(super) fn check_confirmed(connection: &Connection, program: &str) -> Result<()> {
    if let Some(limit) = program_limit(connection, program)? {
        let usage = program_usage(connection, program, Some(limit))?;
        if usage.unpriced_requests != 0 {
            return Err(COST_UNPRICED.into());
        }
        if usage.accounted() > limit {
            return Err(COST_EXCEEDED.into());
        }
    }
    Ok(())
}

fn program_limit(connection: &Connection, program: &str) -> Result<Option<u64>> {
    let limit = connection
        .query_row(
            "SELECT limits.ceiling_micro_usd FROM programs
         LEFT JOIN program_inference_cost_limits AS limits ON limits.program = programs.name
         WHERE programs.name = ?1",
            [program],
            |row| row.get::<_, Option<i64>>(0),
        )
        .optional()?
        .ok_or("synthetic Program does not exist")?;
    Ok(limit.map(u64::try_from).transpose()?)
}

fn program_usage(
    connection: &Connection,
    program: &str,
    limit: Option<u64>,
) -> Result<ProgramInferenceCostUsage> {
    let mut usage = ProgramInferenceCostUsage {
        limit,
        ..Default::default()
    };
    let mut query = connection.prepare(
        "SELECT completion.input_tokens, completion.output_tokens, hold.estimated_micro_usd,
                rate.input_micro_usd_per_million, rate.output_micro_usd_per_million
         FROM execution_cells AS placement
         JOIN inference_requests AS request ON request.execution = placement.execution
         LEFT JOIN inference_completions AS completion ON completion.request = request.id
         LEFT JOIN inference_cost_holds AS hold ON hold.request = request.id
         LEFT JOIN program_inference_cost_rates AS rate ON rate.id = hold.rate AND rate.program = placement.program
         WHERE placement.program = ?1",
    )?;
    let mut rows = query.query([program])?;
    while let Some(row) = rows.next()? {
        let input: Option<i64> = row.get(0)?;
        let output: Option<i64> = row.get(1)?;
        let estimate: Option<i64> = row.get(2)?;
        let input_rate: Option<i64> = row.get(3)?;
        let output_rate: Option<i64> = row.get(4)?;
        match (input, output, estimate, input_rate, output_rate) {
            (Some(input), Some(output), Some(_), Some(input_rate), Some(output_rate)) => {
                usage.confirmed_estimate = usage.confirmed_estimate.saturating_add(cost(
                    u64::try_from(input)?,
                    u64::try_from(input_rate)?,
                    u64::try_from(output)?,
                    u64::try_from(output_rate)?,
                ));
            }
            (None, None, Some(estimate), Some(_), Some(_)) => {
                usage.held_estimate = usage.held_estimate.saturating_add(u64::try_from(estimate)?);
            }
            (None, None, None, None, None) | (Some(_), Some(_), None, None, None) => {
                usage.unpriced_requests = usage.unpriced_requests.saturating_add(1);
            }
            _ => return Err("inference cost accounting row is inconsistent".into()),
        }
    }
    Ok(usage)
}

fn cost(input: u64, input_rate: u64, output: u64, output_rate: u64) -> u64 {
    let numerator = (u128::from(input) * u128::from(input_rate))
        .saturating_add(u128::from(output) * u128::from(output_rate));
    u64::try_from(numerator.div_ceil(TOKENS_PER_RATE_UNIT)).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::cost;

    #[test]
    fn estimated_cost_rounds_up_and_saturates_overflow() {
        assert_eq!(cost(1, 1, 0, 0), 1);
        assert_eq!(cost(1, 500_000, 1, 500_000), 1);
        assert_eq!(cost(0, u64::MAX, 0, u64::MAX), 0);
        assert_eq!(cost(u64::MAX, u64::MAX, u64::MAX, u64::MAX), u64::MAX);
    }
}
