//! Signed-out, task-free rehearsal of the Director-to-guest terminal boundary.
//! The fixture accepts no user input or provider credentials.

use std::{
    fs::{File, OpenOptions},
    io::{self, IsTerminal, Read, Write},
    os::fd::AsRawFd,
    os::unix::fs::OpenOptionsExt,
    os::unix::net::UnixStream,
    thread,
    time::{Duration, Instant},
};

use area51::protocol::{
    self as p, CLAUDE_TERMINAL_FIXTURE, CLAUDE_TERMINAL_INPUT, CLAUDE_TERMINAL_ORG,
    CLAUDE_TERMINAL_OUTPUT, CLAUDE_TERMINAL_POLICY, CONTRACTOR_FAILED, REPLY,
};
use sha2::{Digest, Sha256};

use super::{
    Ledger, ManagedPayload, Result, managed_authority, organization::ReviewedOrganizationPolicy,
    relay::GuardedBroker, run_reviewed_probe,
};

const WINDOW: Duration = Duration::from_secs(8);
const SYNTHETIC_CHALLENGE: &[u8] =
    b"Type AREA51_SYNTHETIC_TERMINAL_INPUT on this terminal, then press Enter. No credentials.\n";

pub(crate) fn managed_terminal_probe(director_tty: bool) -> Result<()> {
    let mut terminal = director_tty.then(open_director_tty).transpose()?;
    let policy = ReviewedOrganizationPolicy::new(CLAUDE_TERMINAL_ORG)?;
    policy.verify_staged(CLAUDE_TERMINAL_POLICY)?;
    let mut review = Sha256::new();
    review.update(b"area51-synthetic-task-free-terminal-v1\0");
    review.update(policy.organization().as_bytes());
    review.update(policy.staged_bytes());
    review.update([u8::from(director_tty)]);
    run_reviewed_probe(
        ManagedPayload::ClaudeTerminal,
        "Managed task-free terminal",
        false,
        "Rehearse a private task-free terminal with fixed synthetic policy and no account.",
        review.finalize().into(),
        |broker: &mut UnixStream, ledger: &mut Ledger, execution| {
            let result = {
                let current = managed_authority(ledger, execution, Instant::now() + WINDOW);
                GuardedBroker::new(broker, &current)
                    .map_err(Into::into)
                    .and_then(|mut broker| {
                        exchange(&mut broker, &policy, &current, || {
                            if let Some(terminal) = terminal.as_mut() {
                                require_foreground(terminal)?;
                                terminal.write_all(SYNTHETIC_CHALLENGE)?;
                                read_challenge(terminal, &current)?;
                                require_foreground(terminal)?;
                            }
                            Ok(())
                        })
                    })
            };
            ledger.request_director_stop(execution)?;
            result
        },
    )?;
    println!(
        "Task-free terminal rehearsal passed: exact synthetic organization policy, private PTY input, bounded fixture response and confirmed teardown."
    );
    Ok(())
}

pub(super) fn open_director_tty() -> Result<File> {
    let terminal = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOCTTY | libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open("/dev/tty")
        .map_err(|_| "task-free terminal rehearsal needs a controlling Director terminal")?;
    require_foreground(&terminal)?;
    Ok(terminal)
}

pub(super) fn require_foreground(terminal: &File) -> Result<()> {
    if !terminal.is_terminal() {
        return Err("task-free terminal rehearsal requires an actual terminal".into());
    }
    // SAFETY: the descriptor belongs to an open TTY and is only queried.
    let foreground = unsafe { libc::tcgetpgrp(terminal.as_raw_fd()) };
    // SAFETY: getpgrp has no pointer arguments and does not modify terminal state.
    let own_group = unsafe { libc::getpgrp() };
    if foreground <= 0 || foreground != own_group {
        return Err("task-free terminal rehearsal requires the foreground Director process".into());
    }
    Ok(())
}

pub(super) fn read_challenge(
    input: &mut impl Read,
    current: &impl Fn() -> Result<()>,
) -> Result<()> {
    // The rehearsal cannot pass user input through. It accepts only the
    // fixed synthetic challenge and never stores the typed line.
    for expected in CLAUDE_TERMINAL_INPUT {
        let mut response = [0];
        loop {
            current()?;
            match input.read(&mut response) {
                Ok(1) if response[0] == *expected => break,
                Ok(_) => return Err("Director terminal challenge did not match".into()),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error.into()),
            }
        }
    }
    current()
}

fn exchange(
    broker: &mut (impl Read + Write),
    policy: &ReviewedOrganizationPolicy,
    current: &impl Fn() -> Result<()>,
    confirm: impl FnOnce() -> Result<()>,
) -> Result<()> {
    current()?;
    broker.write_all(&[CLAUDE_TERMINAL_FIXTURE])?;
    p::write_bounded_bytes(broker, policy.staged_bytes())?;
    require_phase(broker)?;
    let staged = p::read_bounded_bytes(broker)?;
    policy.verify_staged(&staged)?;
    // No bytes meant for the PTY leave the Director's side if approval was
    // revoked during staging, even when the guest reported the right policy.
    current()?;
    confirm()?;
    current()?;
    p::write_bounded_bytes(broker, CLAUDE_TERMINAL_INPUT)?;
    require_phase(broker)?;
    let terminal = p::read_bounded_bytes(broker)?;
    let receipt = p::read::<2>(broker)?;
    current()?;
    if terminal != CLAUDE_TERMINAL_OUTPUT || receipt != [REPLY, 0] {
        return Err("task-free terminal did not return its exact completion receipt".into());
    }
    Ok(())
}

fn require_phase(broker: &mut impl Read) -> Result<()> {
    match p::read::<1>(broker)? {
        [REPLY] => Ok(()),
        [CONTRACTOR_FAILED] => {
            let [stage] = p::read::<1>(broker)?;
            Err(format!("task-free terminal rejected fixture phase {stage}").into())
        }
        _ => Err("task-free terminal returned an invalid phase receipt".into()),
    }
}

#[cfg(test)]
mod tests {
    use std::{cell::Cell, io, io::Cursor};

    use super::*;

    struct BrokerFixture {
        response: Cursor<Vec<u8>>,
        sent: Vec<u8>,
    }

    impl Read for BrokerFixture {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            self.response.read(out)
        }
    }

    impl Write for BrokerFixture {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            self.sent.write(data)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn guest(policy: &[u8], output: &[u8]) -> io::Result<BrokerFixture> {
        let mut response = vec![REPLY];
        p::write_bounded_bytes(&mut response, policy)?;
        response.push(REPLY);
        p::write_bounded_bytes(&mut response, output)?;
        response.extend([REPLY, 0]);
        Ok(BrokerFixture {
            response: Cursor::new(response),
            sent: Vec::new(),
        })
    }

    #[test]
    fn grants_terminal_only_after_exact_policy_and_current_execution() -> Result<()> {
        let policy = ReviewedOrganizationPolicy::new(CLAUDE_TERMINAL_ORG)?;
        let mut permitted = guest(policy.staged_bytes(), CLAUDE_TERMINAL_OUTPUT)?;
        exchange(&mut permitted, &policy, &|| Ok(()), || Ok(()))?;
        let mut wire = Cursor::new(&permitted.sent);
        assert_eq!(p::read::<1>(&mut wire)?, [CLAUDE_TERMINAL_FIXTURE]);
        assert_eq!(p::read_bounded_bytes(&mut wire)?, policy.staged_bytes());
        assert_eq!(p::read_bounded_bytes(&mut wire)?, CLAUDE_TERMINAL_INPUT);
        assert_eq!(wire.position() as usize, permitted.sent.len());

        let mut tampered = guest(b"{}", CLAUDE_TERMINAL_OUTPUT)?;
        assert!(exchange(&mut tampered, &policy, &|| Ok(()), || Ok(())).is_err());
        assert!(!tampered.sent.ends_with(CLAUDE_TERMINAL_INPUT));

        let mut revoked = guest(policy.staged_bytes(), CLAUDE_TERMINAL_OUTPUT)?;
        let current = Cell::new(true);
        assert!(
            exchange(
                &mut revoked,
                &policy,
                &|| {
                    if current.replace(false) {
                        Ok(())
                    } else {
                        Err(io::Error::from(io::ErrorKind::PermissionDenied).into())
                    }
                },
                || Ok(())
            )
            .is_err()
        );
        assert_eq!(tampered.sent, revoked.sent);

        let mut echoed = guest(policy.staged_bytes(), CLAUDE_TERMINAL_INPUT)?;
        assert!(exchange(&mut echoed, &policy, &|| Ok(()), || Ok(())).is_err());
        Ok(())
    }

    #[test]
    fn terminal_publishes_only_after_fixed_synthetic_input() -> Result<()> {
        let policy = ReviewedOrganizationPolicy::new(CLAUDE_TERMINAL_ORG)?;
        let mut allowed = guest(policy.staged_bytes(), CLAUDE_TERMINAL_OUTPUT)?;
        exchange(&mut allowed, &policy, &|| Ok(()), || {
            read_challenge(&mut Cursor::new(CLAUDE_TERMINAL_INPUT), &|| Ok(()))
        })?;
        let mut denied = guest(policy.staged_bytes(), CLAUDE_TERMINAL_OUTPUT)?;
        assert!(
            exchange(&mut denied, &policy, &|| Ok(()), || {
                read_challenge(&mut Cursor::new(b"wrong test line\n"), &|| Ok(()))
            })
            .is_err()
        );
        assert_eq!(
            denied.sent,
            &allowed.sent[..allowed.sent.len() - CLAUDE_TERMINAL_INPUT.len() - 2]
        );
        Ok(())
    }
}
