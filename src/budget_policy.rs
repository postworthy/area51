//! Reviewed token extensions for an individual repository inference run.

use serde::Deserialize;
use std::{ffi::OsStr, io};

pub(crate) const MIN_MODEL_TOKEN_ALLOWANCE: u64 = 8_192;
pub(crate) const MAX_REPOSITORY_REQUEST_SECONDS: u32 = 120;
pub(crate) const MAX_REPOSITORY_WORKER_SECONDS: u32 = 600;
const DEFAULT_REPOSITORY_REQUEST_SECONDS: u32 = 55;
const DEFAULT_REPOSITORY_WORKER_SECONDS: u32 = 210;

#[derive(Clone, Copy, Debug, Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RepositoryTiming {
    pub(crate) request_seconds: u32,
    pub(crate) worker_seconds: u32,
    pub(crate) after_token_extension_seconds: Option<u32>,
}

impl Default for RepositoryTiming {
    fn default() -> Self {
        Self {
            request_seconds: DEFAULT_REPOSITORY_REQUEST_SECONDS,
            worker_seconds: DEFAULT_REPOSITORY_WORKER_SECONDS,
            after_token_extension_seconds: None,
        }
    }
}

impl RepositoryTiming {
    pub(crate) fn validate(self, has_budget_policy: bool) -> io::Result<Self> {
        if !(1..=MAX_REPOSITORY_REQUEST_SECONDS).contains(&self.request_seconds)
            || self.worker_seconds <= self.request_seconds
            || self.worker_seconds > MAX_REPOSITORY_WORKER_SECONDS
            || self.after_token_extension_seconds.is_some_and(|extended| {
                !has_budget_policy
                    || extended <= self.request_seconds
                    || extended > MAX_REPOSITORY_REQUEST_SECONDS
                    || extended >= self.worker_seconds
            })
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid repository timing: request limit 1–120 s, worker limit greater than requests and at most 600 s, extension requires a token policy and a larger bounded request limit",
            ));
        }
        Ok(self)
    }

    pub(crate) fn request_seconds(self, extended: bool) -> u32 {
        self.after_token_extension_seconds
            .filter(|_| extended)
            .unwrap_or(self.request_seconds)
    }
}

pub(crate) fn require_live_minimum(tokens: u64) -> io::Result<u64> {
    if tokens < MIN_MODEL_TOKEN_ALLOWANCE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "live inference requires an initial threshold of at least {MIN_MODEL_TOKEN_ALLOWANCE} confirmed tokens"
            ),
        ));
    }
    Ok(tokens)
}

pub(crate) fn parse_live_tokens(value: &OsStr) -> io::Result<u64> {
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid confirmed token threshold",
        )
    };
    require_live_minimum(
        value
            .to_str()
            .ok_or_else(invalid)?
            .parse()
            .map_err(|_| invalid())?,
    )
}

pub(crate) const MAX_EXTENSION_TOKENS: u64 = 1_000_000;
const MAX_EXTENSION_REQUESTS: u32 = 8;
pub(crate) const MAX_JUSTIFICATION_BYTES: usize = 512;
pub(crate) const MANUAL_WAIT_SECONDS: u64 = 30;

#[derive(Clone, Copy, Debug, Deserialize, serde::Serialize, Eq, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum BudgetMode {
    Manual,
    AutoDouble,
    AutoRange,
}

impl BudgetMode {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Manual => "manual",
            Self::AutoDouble => "auto-double",
            Self::AutoRange => "auto-range",
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BudgetPolicy {
    pub(crate) mode: BudgetMode,
    pub(crate) max_total_tokens: u64,
    pub(crate) max_requests: u32,
}

impl BudgetPolicy {
    pub(crate) fn validate(self, initial: u64) -> io::Result<Self> {
        if initial == 0
            || self.max_total_tokens <= initial
            || self.max_total_tokens > MAX_EXTENSION_TOKENS
            || !(1..=MAX_EXTENSION_REQUESTS).contains(&self.max_requests)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "budget policy needs a higher bounded token ceiling and one to eight extension requests",
            ));
        }
        Ok(self)
    }

    pub(crate) fn ceiling_for(self, current: u64) -> u64 {
        match self.mode {
            BudgetMode::AutoDouble => self.max_total_tokens.min(current.saturating_mul(2)),
            BudgetMode::Manual | BudgetMode::AutoRange => self.max_total_tokens,
        }
    }
}

pub(crate) fn valid_justification(text: &str) -> bool {
    !text.trim().is_empty()
        && text.len() <= MAX_JUSTIFICATION_BYTES
        && !text.chars().any(char::is_control)
}

#[cfg(test)]
#[test]
fn reviewed_repository_timeout_is_bounded_and_only_raises_after_approval() {
    let default = RepositoryTiming::default().validate(false).unwrap();
    assert_eq!(default.request_seconds(false), 55);
    assert_eq!(default.request_seconds(true), 55);
    let timed = RepositoryTiming {
        request_seconds: 20,
        worker_seconds: 160,
        after_token_extension_seconds: Some(100),
    };
    assert!(timed.validate(false).is_err());
    assert_eq!(timed.validate(true).unwrap().request_seconds(false), 20);
    assert_eq!(timed.validate(true).unwrap().request_seconds(true), 100);
    assert!(
        RepositoryTiming {
            worker_seconds: 601,
            ..timed
        }
        .validate(true)
        .is_err()
    );
    assert!(
        RepositoryTiming {
            worker_seconds: 100,
            ..timed
        }
        .validate(true)
        .is_err()
    );
    assert!(
        RepositoryTiming {
            after_token_extension_seconds: Some(121),
            ..timed
        }
        .validate(true)
        .is_err()
    );
}

#[cfg(test)]
#[test]
fn live_inference_floor_rejects_without_rounding_or_capping() {
    assert!(require_live_minimum(4_096).is_err());
    assert!(require_live_minimum(8_191).is_err());
    assert_eq!(require_live_minimum(8_192).unwrap(), 8_192);
    assert_eq!(require_live_minimum(32_768).unwrap(), 32_768);
}

#[cfg(test)]
#[test]
fn policies_bind_absolute_ceilings_and_doubling_never_exceeds_them() {
    let mut policy = BudgetPolicy {
        mode: BudgetMode::AutoDouble,
        max_total_tokens: 10_000,
        max_requests: 2,
    };
    assert!(policy.validate(4_096).is_ok());
    assert_eq!(policy.ceiling_for(4_096), 8_192);
    assert_eq!(policy.ceiling_for(8_192), 10_000);
    policy.mode = BudgetMode::AutoRange;
    assert_eq!(policy.ceiling_for(4_096), 10_000);
    assert!(policy.validate(10_000).is_err());
    policy.max_requests = 9;
    assert!(policy.validate(4_096).is_err());
    assert!(!valid_justification(" \t"));
    assert!(!valid_justification("heading\nforged record"));
    assert!(!valid_justification(&"é".repeat(257)));
    assert!(valid_justification(
        "One more turn to validate the requested output."
    ));
}
