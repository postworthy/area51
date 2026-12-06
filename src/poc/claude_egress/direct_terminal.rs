//! Exercise a VMM-owned terminal descriptor separate from the control broker.
//! Only a newly created synthetic PTY is used here. Real sign-in is not enabled.
use std::{
    fs::File,
    io::{self, Read, Write},
    mem::MaybeUninit,
    os::fd::{AsRawFd, FromRawFd},
    thread,
    time::{Duration, Instant},
};

use area51::protocol::{
    self as p, CLAUDE_DIRECT_TERMINAL_FIXTURE, CLAUDE_DIRECT_TERMINAL_INPUT,
    CLAUDE_DIRECT_TERMINAL_OUTPUT, CONTRACTOR_FAILED, REPLY,
};
use sha2::{Digest, Sha256};

use super::{ManagedPayload, Result, managed_authority, relay::GuardedBroker, run_reviewed_probe};

pub(crate) fn probe(source: &crate::contractor_import::ClaudeSource) -> Result<()> {
    let (mut operator, vmm_terminal) = synthetic_terminal()?;
    run_reviewed_probe(
        ManagedPayload::ImportedClaudeLoginFixture(source, Some(&vmm_terminal)),
        "Synthetic direct Claude operator terminal",
        true,
        "Fixed synthetic terminal exchange on a port separate from the control broker.",
        Sha256::digest(b"AREA51 dedicated operator terminal synthetic proof v1").into(),
        |broker, ledger, execution| {
            let result = (|| -> Result<()> {
                let deadline = Instant::now() + Duration::from_secs(6);
                let current = managed_authority(ledger, execution, deadline);
                let mut link = GuardedBroker::new(broker, &current)?;
                link.write_all(&[CLAUDE_DIRECT_TERMINAL_FIXTURE])?;
                match p::read::<2>(&mut link)? {
                    [REPLY, 1] => {}
                    [CONTRACTOR_FAILED, stage] => {
                        return Err(
                            format!("dedicated operator terminal failed at check {stage}").into(),
                        );
                    }
                    _ => return Err("guest did not open its dedicated operator terminal".into()),
                }
                operator.write_all(CLAUDE_DIRECT_TERMINAL_INPUT)?;
                expect_terminal(&mut operator, CLAUDE_DIRECT_TERMINAL_OUTPUT, &current)?;
                if p::read::<2>(&mut link)? != [REPLY, 0] {
                    return Err(
                        "direct operator terminal did not return its distinct fixed receipt".into(),
                    );
                }
                current()
            })();
            ledger.request_director_stop(execution)?;
            result
        },
    )?;
    println!(
        "Direct guest terminal rehearsal passed: isolated terminal descriptor, separate control receipt, and clean guest teardown. No login or account was used."
    );
    Ok(())
}

pub(super) fn expect_terminal(
    operator: &mut File,
    expected: &[u8],
    current: &impl Fn() -> Result<()>,
) -> Result<()> {
    let mut response = vec![0; expected.len()];
    let mut offset = 0;
    while offset < response.len() {
        current()?;
        match operator.read(&mut response[offset..]) {
            Ok(0) => return Err("operator terminal closed early".into()),
            Ok(count) => offset += count,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(5));
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error.into()),
        }
    }
    if response != expected {
        return Err("direct operator terminal returned an unexpected fixed receipt".into());
    }
    Ok(())
}

pub(super) fn synthetic_terminal() -> io::Result<(File, File)> {
    let (mut master, mut slave) = (-1, -1);
    // SAFETY: openpty writes two fresh descriptors, with no name or requested attributes.
    if unsafe {
        libc::openpty(
            &mut master,
            &mut slave,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the returned descriptors are owned exactly once by these files.
    let (master, slave) = unsafe { (File::from_raw_fd(master), File::from_raw_fd(slave)) };
    // SAFETY: all fcntl calls use the owned live descriptors.
    for fd in [master.as_raw_fd(), slave.as_raw_fd()] {
        if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    let mut term = MaybeUninit::<libc::termios>::uninit();
    // SAFETY: tcgetattr initializes term on success.
    if unsafe { libc::tcgetattr(slave.as_raw_fd(), term.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut term = unsafe { term.assume_init() };
    // SAFETY: term is live and initialized. Raw mode prevents echo and translation.
    unsafe { libc::cfmakeraw(&mut term) };
    if unsafe { libc::tcsetattr(slave.as_raw_fd(), libc::TCSANOW, &raw const term) } != 0
        || unsafe { libc::fcntl(master.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok((master, slave))
}
