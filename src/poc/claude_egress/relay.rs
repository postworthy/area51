//! Strictly bounded relay for an admitted synthetic connection.
//! No code here selects an address or accepts another CONNECT request.

use std::{
    io::{self, Read, Write},
    net::{Shutdown, TcpStream},
    os::unix::net::UnixStream,
    thread,
    time::Duration,
};

use super::{
    CLAUDE_RELAY_END, CLAUDE_RELAY_FRAME_LIMIT, CLAUDE_RELAY_STEP, CLAUDE_RELAY_STEP_LIMIT,
    CLAUDE_RELAY_TOTAL_LIMIT, Result, p,
};

const TICK: Duration = Duration::from_millis(5);
type ToolStep<'a, S> = &'a mut dyn FnMut(&mut S) -> Result<()>;

pub(super) struct GuardedBroker<'a, C: Fn() -> Result<()>> {
    stream: &'a mut UnixStream,
    current: &'a C,
}

impl<'a, C: Fn() -> Result<()>> GuardedBroker<'a, C> {
    pub(super) fn new(stream: &'a mut UnixStream, current: &'a C) -> io::Result<Self> {
        stream.set_nonblocking(true)?;
        Ok(Self { stream, current })
    }

    fn checked<T>(
        &mut self,
        mut operation: impl FnMut(&mut UnixStream) -> io::Result<T>,
    ) -> io::Result<T> {
        loop {
            (self.current)().map_err(|error| match error.downcast::<io::Error>() {
                Ok(error) => *error,
                Err(error) => io::Error::other(error.to_string()),
            })?;
            match operation(self.stream) {
                Err(error) if retryable(&error) => thread::sleep(TICK),
                result => return result,
            }
        }
    }
}

impl<C: Fn() -> Result<()>> Drop for GuardedBroker<'_, C> {
    fn drop(&mut self) {
        let _ = self.stream.set_nonblocking(false);
    }
}

impl<C: Fn() -> Result<()>> Read for GuardedBroker<'_, C> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.checked(|stream| stream.read(bytes))
    }
}

impl<C: Fn() -> Result<()>> Write for GuardedBroker<'_, C> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.checked(|stream| stream.write(bytes))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[derive(Default)]
pub(super) struct Budget {
    bytes: usize,
    steps: usize,
}

impl Budget {
    pub(super) fn account(&mut self, count: usize) -> Result<()> {
        if count > CLAUDE_RELAY_TOTAL_LIMIT - self.bytes {
            return Err("synthetic Claude relay byte ceiling exceeded".into());
        }
        self.bytes += count;
        Ok(())
    }

    fn step(&mut self) -> Result<()> {
        if self.steps == CLAUDE_RELAY_STEP_LIMIT {
            return Err("synthetic Claude relay step ceiling exceeded".into());
        }
        self.steps += 1;
        Ok(())
    }
}

fn retryable(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
    )
}

/// `current` incorporates the shared deadline and live execution authority.
/// Denial closes both sockets. A completed connection preserves the broker.
pub(super) fn run(
    broker: &mut GuardedBroker<'_, impl Fn() -> Result<()>>,
    destination: &TcpStream,
    budget: &mut Budget,
    current: &impl Fn() -> Result<()>,
) -> Result<(usize, usize)> {
    run_connection(broker, destination, budget, current, false, None)
}

pub(super) fn run_attended(
    broker: &mut GuardedBroker<'_, impl Fn() -> Result<()>>,
    destination: &TcpStream,
    budget: &mut Budget,
    current: &impl Fn() -> Result<()>,
) -> Result<(usize, usize)> {
    run_connection(broker, destination, budget, current, true, None)
}

/// The reviewed tool session can service a control frame while Claude keeps
/// a provider connection open. The tool frame never becomes provider bytes.
/// Legacy login and assignment callers deliberately provide no handler.
/// `spent` belongs to the whole reviewed session, not to one TLS connection.
pub(super) fn run_attended_with_tool<'b, C: Fn() -> Result<()>>(
    broker: &mut GuardedBroker<'b, C>,
    destination: &TcpStream,
    budget: &mut Budget,
    current: &C,
    spent: &mut bool,
    on_tool: ToolStep<'_, GuardedBroker<'b, C>>,
) -> Result<(usize, usize)> {
    let mut single_use = |broker: &mut GuardedBroker<'b, C>| {
        if std::mem::replace(spent, true) {
            return Err("reviewed Claude tool request already spent".into());
        }
        on_tool(broker)
    };
    run_connection(
        broker,
        destination,
        budget,
        current,
        true,
        Some(&mut single_use),
    )
}

fn run_connection<'b, C: Fn() -> Result<()>>(
    broker: &mut GuardedBroker<'b, C>,
    destination: &TcpStream,
    budget: &mut Budget,
    current: &impl Fn() -> Result<()>,
    allow_peer_close: bool,
    on_tool: Option<ToolStep<'_, GuardedBroker<'b, C>>>,
) -> Result<(usize, usize)> {
    let result = pump(
        broker,
        destination,
        budget,
        current,
        allow_peer_close,
        on_tool,
    );
    let _ = destination.shutdown(Shutdown::Both);
    if result.is_err() {
        let _ = broker.stream.shutdown(Shutdown::Both);
    }
    result
}

fn pump<S: Read + Write>(
    broker: &mut S,
    mut destination: &TcpStream,
    budget: &mut Budget,
    current: &impl Fn() -> Result<()>,
    allow_peer_close: bool,
    mut on_tool: Option<ToolStep<'_, S>>,
) -> Result<(usize, usize)> {
    destination.set_nonblocking(true)?;
    let (mut up, mut down) = (0, 0);
    let mut buffer = [0; CLAUDE_RELAY_FRAME_LIMIT];
    loop {
        current()?;
        budget.step()?;
        match p::read::<1>(broker)?[0] {
            CLAUDE_RELAY_STEP => {}
            p::CLAUDE_ATTENDED_CLOSE if allow_peer_close => return Ok((up, down)),
            p::CONTRACTOR_ENVIRONMENT_REQUEST if on_tool.is_some() => {
                let handle = on_tool.take().expect("checked scoped tool handler");
                handle(broker)?;
                current()?;
                continue;
            }
            _ => return Err("unexpected Claude relay frame".into()),
        }
        let input = p::read_claude_relay_step(broker)?;
        budget.account(input.len())?;
        write_current(&mut destination, &input, current)?;
        up += input.len();

        current()?;
        let count = match destination.read(&mut buffer) {
            Ok(0) => {
                current()?;
                broker.write_all(&[CLAUDE_RELAY_END])?;
                return Ok((up, down));
            }
            Ok(count) => count,
            Err(error) if retryable(&error) => 0,
            Err(error) => return Err(error.into()),
        };
        budget.account(count)?;
        current()?;
        p::write_claude_relay_step(broker, &buffer[..count])?;
        down += count;
    }
}

fn write_current(
    writer: &mut impl Write,
    mut bytes: &[u8],
    current: &impl Fn() -> Result<()>,
) -> Result<()> {
    while !bytes.is_empty() {
        current()?;
        match writer.write(bytes) {
            Ok(0) => return Err(io::Error::from(io::ErrorKind::WriteZero).into()),
            Ok(count) => bytes = &bytes[count..],
            Err(error) if retryable(&error) => thread::sleep(TICK),
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        cell::Cell,
        net::{Ipv4Addr, TcpListener},
        time::Instant,
    };

    fn deny() -> Result<()> {
        Err(io::Error::from(io::ErrorKind::PermissionDenied).into())
    }

    #[test]
    fn revoked_authority_does_not_send_pending_bytes() {
        let mut output = Vec::new();
        assert!(write_current(&mut output, b"synthetic TLS bytes", &deny).is_err());
        assert!(output.is_empty());
    }

    #[test]
    fn reviewed_tool_control_does_not_cross_the_provider_socket_and_is_single_use() -> Result<()> {
        for enabled in [false, true] {
            let (mut broker, mut guest) = UnixStream::pair()?;
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
            let destination = TcpStream::connect(listener.local_addr()?)?;
            let (mut provider, _) = listener.accept()?;
            guest.write_all(&[p::CONTRACTOR_ENVIRONMENT_REQUEST])?;
            p::write_bounded_bytes(&mut guest, b"synthetic tool request")?;
            guest.write_all(&[p::CONTRACTOR_ENVIRONMENT_REQUEST])?;
            let current = || Ok(());
            let mut guarded = GuardedBroker::new(&mut broker, &current)?;
            let mut budget = Budget::default();
            let mut calls = 0;
            let mut handle = |link: &mut GuardedBroker<'_, _>| -> Result<()> {
                calls += 1;
                assert_eq!(p::read_bounded_bytes(link)?, b"synthetic tool request");
                link.write_all(&[p::CONTRACTOR_ENVIRONMENT_CONFIRMED])?;
                Ok(())
            };
            let result = if enabled {
                run_attended_with_tool(
                    &mut guarded,
                    &destination,
                    &mut budget,
                    &current,
                    &mut false,
                    &mut handle,
                )
            } else {
                run_attended(&mut guarded, &destination, &mut budget, &current)
            };
            assert!(result.is_err());
            assert_eq!(calls, usize::from(enabled));
            provider.set_read_timeout(Some(Duration::from_secs(1)))?;
            assert_eq!(provider.read(&mut [0])?, 0);
            if enabled {
                p::expect(&mut guest, p::CONTRACTOR_ENVIRONMENT_CONFIRMED)?;
            }
        }
        Ok(())
    }

    #[test]
    fn reviewed_tool_cannot_replay_on_another_provider_connection() -> Result<()> {
        let mut spent = false;
        let mut budget = Budget::default();
        let mut handled = 0;
        for fresh in [true, false] {
            let (mut broker, mut guest) = UnixStream::pair()?;
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
            let destination = TcpStream::connect(listener.local_addr()?)?;
            let (mut provider, _) = listener.accept()?;
            provider.set_read_timeout(Some(Duration::from_secs(1)))?;
            guest.write_all(&[p::CONTRACTOR_ENVIRONMENT_REQUEST, p::CLAUDE_ATTENDED_CLOSE])?;
            let current = || Ok(());
            let mut guarded = GuardedBroker::new(&mut broker, &current)?;
            let result = run_attended_with_tool(
                &mut guarded,
                &destination,
                &mut budget,
                &current,
                &mut spent,
                &mut |_| {
                    handled += 1;
                    Ok(())
                },
            );
            assert_eq!(result.is_ok(), fresh);
            assert_eq!(provider.read(&mut [0])?, 0);
        }
        assert!(spent);
        assert_eq!(handled, 1);
        Ok(())
    }

    #[test]
    fn shared_budget_denies_bytes_and_control_steps_beyond_limits() {
        let mut budget = Budget {
            bytes: CLAUDE_RELAY_TOTAL_LIMIT - 1,
            steps: CLAUDE_RELAY_STEP_LIMIT,
        };
        assert!(budget.account(2).is_err());
        assert!(budget.account(1).is_ok());
        assert!(budget.step().is_err());
    }

    #[test]
    fn partial_frame_rechecks_authority_before_reading_more() -> Result<()> {
        let (mut broker, mut guest) = UnixStream::pair()?;
        guest.write_all(&[0, 2, 17])?;
        let checks = Cell::new(0);
        let current = || {
            checks.set(checks.get() + 1);
            if checks.get() <= 2 { Ok(()) } else { deny() }
        };
        let mut guarded = GuardedBroker::new(&mut broker, &current)?;
        let err = p::read_claude_relay_step(&mut guarded).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(checks.get(), 3);
        Ok(())
    }

    #[test]
    fn two_connections_share_the_broker_and_allowance() -> Result<()> {
        let (mut broker, mut guest) = UnixStream::pair()?;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let mut providers = Vec::new();
        let mut destinations = Vec::new();
        let timeout = Duration::from_secs(2);
        guest.set_read_timeout(Some(timeout))?;
        for _ in 0..2 {
            destinations.push(TcpStream::connect(listener.local_addr()?)?);
            let (provider, _) = listener.accept()?;
            provider.set_read_timeout(Some(timeout))?;
            providers.push(provider);
        }
        let deadline = Instant::now() + timeout;
        let current = || {
            if Instant::now() < deadline {
                Ok(())
            } else {
                deny()
            }
        };
        let mut guarded = GuardedBroker::new(&mut broker, &current)?;
        let mut budget = Budget::default();
        thread::scope(|scope| -> Result<()> {
            let driver = scope.spawn(move || -> io::Result<()> {
                for (index, mut provider) in providers.into_iter().enumerate() {
                    let request = [index as u8 + 1; 3];
                    let reply = [index as u8 + 3; 4];
                    p::write_claude_relay_step(&mut guest, &request)?;
                    assert_eq!(p::read::<3>(&mut provider)?, request);
                    provider.write_all(&reply)?;
                    provider.shutdown(Shutdown::Write)?;
                    let mut observed = Vec::new();
                    loop {
                        match p::read::<1>(&mut guest)?[0] {
                            CLAUDE_RELAY_STEP => {
                                observed.extend(p::read_claude_relay_step(&mut guest)?);
                                p::write_claude_relay_step(&mut guest, &[])?;
                            }
                            CLAUDE_RELAY_END => break,
                            _ => return Err(io::Error::other("unexpected relay frame")),
                        }
                    }
                    assert_eq!(observed, reply);
                }
                Ok(())
            });
            for destination in &destinations {
                assert_eq!(
                    run(&mut guarded, destination, &mut budget, &current)?,
                    (3, 4)
                );
            }
            driver.join().map_err(|_| "test relay driver panicked")??;
            assert_eq!(budget.bytes, 14);
            Ok(())
        })
    }
}
