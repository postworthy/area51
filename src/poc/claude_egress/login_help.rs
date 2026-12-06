//! Offline qualification of the actual CLI's login entry point.
//! The reviewed route is not a network grant. This command cannot sign in.

use std::{
    io::{Read, Write},
    time::{Duration, Instant},
};

use area51::protocol::{
    self as p, CLAUDE_LOGIN_HELP, CLAUDE_LOGIN_HELP_LIMIT, CLAUDE_LOGIN_OPENER,
    CLAUDE_LOGIN_PROMPT, CLAUDE_TERMINAL_ORG, CLAUDE_TERMINAL_POLICY, CONTRACTOR_FAILED, REPLY,
};
use sha2::{Digest, Sha256};

use super::{
    ManagedPayload, Result, destinations::ReviewedLoginDestinations, krun, managed_authority,
    organization::ReviewedOrganizationPolicy, relay::GuardedBroker, require_phase,
    run_reviewed_probe,
};

const WINDOW: Duration = Duration::from_secs(20);

#[derive(Clone, Copy)]
enum Rehearsal {
    Help,
    Prompt,
    Opener,
}

impl Rehearsal {
    fn opcode(self) -> u8 {
        match self {
            Self::Help => CLAUDE_LOGIN_HELP,
            Self::Prompt => CLAUDE_LOGIN_PROMPT,
            Self::Opener => CLAUDE_LOGIN_OPENER,
        }
    }
}

pub(crate) fn managed_login_help(files: krun::ClaudePreflightFiles<'_>) -> Result<()> {
    run(files, Rehearsal::Help)?;
    println!(
        "Offline Claude login rehearsal passed: missing organization policy was denied, and the pinned CLI returned login help while signed out."
    );
    Ok(())
}

pub(crate) fn managed_login_prompt(files: krun::ClaudePreflightFiles<'_>) -> Result<()> {
    run(files, Rehearsal::Prompt)?;
    println!(
        "Offline Claude login prompt passed: missing policy was denied, the CLI displayed its manual code prompt without forwarding terminal output, and the CLI was stopped while signed out."
    );
    Ok(())
}

pub(crate) fn managed_login_opener(files: krun::ClaudePreflightFiles<'_>) -> Result<()> {
    run(files, Rehearsal::Opener)?;
    println!(
        "Offline Claude opener passed: the inert guest opener validated the pinned CLI's browser request without returning any URL, opening a browser, or signing in."
    );
    Ok(())
}

fn run(files: krun::ClaudePreflightFiles<'_>, rehearsal: Rehearsal) -> Result<()> {
    let policy = ReviewedOrganizationPolicy::new(CLAUDE_TERMINAL_ORG)?;
    policy.verify_staged(CLAUDE_TERMINAL_POLICY)?;
    let route = ReviewedLoginDestinations::new(&policy)?;
    let mut review = Sha256::new();
    review.update(b"area51-offline-claude-auth-login-v1\0");
    review.update([rehearsal.opcode()]);
    review.update(policy.staged_bytes());
    review.update(route.manifest_bytes());
    run_reviewed_probe(
        match rehearsal {
            Rehearsal::Help | Rehearsal::Prompt => ManagedPayload::ClaudeLoginHelp(files),
            Rehearsal::Opener => ManagedPayload::ClaudeLoginOpener(files),
        },
        match rehearsal {
            Rehearsal::Help => "Managed offline Claude login help",
            Rehearsal::Prompt => "Managed offline Claude login prompt",
            Rehearsal::Opener => "Managed offline Claude login opener",
        },
        true,
        "Rehearse the pinned CLI login entry point without account or network access.",
        review.finalize().into(),
        |broker, ledger, execution| {
            let result = {
                let current = managed_authority(ledger, execution, Instant::now() + WINDOW);
                GuardedBroker::new(broker, &current)
                    .map_err(Into::into)
                    .and_then(|mut broker| exchange(&mut broker, &policy, rehearsal, &current))
            };
            ledger.request_director_stop(execution)?;
            result
        },
    )
}

fn exchange(
    broker: &mut (impl Read + Write),
    policy: &ReviewedOrganizationPolicy,
    rehearsal: Rehearsal,
    current: &impl Fn() -> Result<()>,
) -> Result<()> {
    current()?;
    // Exercise denial in the same guest before any CLI setup or invocation.
    broker.write_all(&[rehearsal.opcode()])?;
    p::write_bounded_bytes(broker, b"{}")?;
    if p::read::<2>(broker)? != [CONTRACTOR_FAILED, 2] {
        return Err("offline Claude login did not deny missing organization policy".into());
    }
    current()?;
    broker.write_all(&[rehearsal.opcode()])?;
    p::write_bounded_bytes(broker, policy.staged_bytes())?;
    require_phase(broker)?;
    policy.verify_staged(&p::read_bounded_bytes(broker)?)?;
    // This bit permits only the fixed offline rehearsal. There is no further
    // broker operation for forwarding browser data or entering a code.
    current()?;
    broker.write_all(&[REPLY])?;
    require_phase(broker)?;
    let completed = match rehearsal {
        Rehearsal::Help => {
            let help = p::read_bounded_bytes(broker)?;
            if !is_login_help(&help) || p::read::<2>(broker)? != [REPLY, 0] {
                return Err("offline Claude CLI returned invalid login-help evidence".into());
            }
            true
        }
        Rehearsal::Prompt | Rehearsal::Opener => p::read::<1>(broker)? == [0],
    };
    current()?;
    if !completed {
        return Err("offline Claude CLI returned an invalid prompt receipt".into());
    }
    Ok(())
}

fn is_login_help(bytes: &[u8]) -> bool {
    if bytes.len() > CLAUDE_LOGIN_HELP_LIMIT {
        return false;
    }
    std::str::from_utf8(bytes).is_ok_and(|text| {
        text.lines()
            .any(|line| line.trim() == "Usage: claude auth login [options]")
            && text
                .lines()
                .any(|line| line.trim_start().starts_with("-h, --help"))
            && !text.contains("\u{1b}")
    })
}

#[cfg(test)]
mod tests {
    use std::io::{self, Cursor};

    use super::*;

    const HELP: &[u8] = b"Usage: claude auth login [options]\n\n  -h, --help   display help\n";

    struct Mock {
        rx: Cursor<Vec<u8>>,
        tx: Vec<u8>,
    }

    impl Read for Mock {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            self.rx.read(out)
        }
    }

    impl Write for Mock {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            self.tx.write(data)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn reply(policy: &[u8]) -> Result<Mock> {
        let mut bytes = vec![CONTRACTOR_FAILED, 2, REPLY];
        p::write_bounded_bytes(&mut bytes, policy)?;
        bytes.push(REPLY);
        p::write_bounded_bytes(&mut bytes, HELP)?;
        bytes.extend([REPLY, 0]);
        Ok(Mock {
            rx: Cursor::new(bytes),
            tx: Vec::new(),
        })
    }

    #[test]
    fn help_only_follows_missing_policy_denial_and_exact_policy_ack() -> Result<()> {
        let policy = ReviewedOrganizationPolicy::new(CLAUDE_TERMINAL_ORG)?;
        let mut good = reply(policy.staged_bytes())?;
        exchange(&mut good, &policy, Rehearsal::Help, &|| Ok(()))?;
        assert_eq!(good.tx.last(), Some(&REPLY));

        let mut wrong = reply(b"{}")?;
        assert!(exchange(&mut wrong, &policy, Rehearsal::Help, &|| Ok(())).is_err());
        assert_eq!(wrong.tx, &good.tx[..good.tx.len() - 1]);
        Ok(())
    }

    #[test]
    fn prompt_and_opener_only_accept_a_fixed_completion_receipt() -> Result<()> {
        let policy = ReviewedOrganizationPolicy::new(CLAUDE_TERMINAL_ORG)?;
        let mut bytes = vec![CONTRACTOR_FAILED, 2, REPLY];
        p::write_bounded_bytes(&mut bytes, policy.staged_bytes())?;
        bytes.extend([REPLY, 0]);
        for (rehearsal, opcode) in [
            (Rehearsal::Prompt, CLAUDE_LOGIN_PROMPT),
            (Rehearsal::Opener, CLAUDE_LOGIN_OPENER),
        ] {
            let mut good = Mock {
                rx: Cursor::new(bytes.clone()),
                tx: Vec::new(),
            };
            exchange(&mut good, &policy, rehearsal, &|| Ok(()))?;
            let mut wrong = Mock {
                rx: Cursor::new(bytes.clone()),
                tx: Vec::new(),
            };
            *wrong.rx.get_mut().last_mut().unwrap() = 1;
            assert!(exchange(&mut wrong, &policy, rehearsal, &|| Ok(())).is_err());
            assert_eq!(good.tx[0], opcode);
            assert_eq!(good.tx.last(), Some(&REPLY));
        }
        Ok(())
    }

    #[test]
    fn rejects_help_for_the_wrong_command_or_unexpected_control_bytes() {
        assert!(is_login_help(HELP));
        assert!(!is_login_help(
            b"Usage: claude auth [options]\n  -h, --help\n"
        ));
        let mut control = HELP.to_vec();
        control.push(0x1b);
        assert!(!is_login_help(&control));
        assert!(!is_login_help(&vec![b' '; CLAUDE_LOGIN_HELP_LIMIT + 1]));
    }
}
