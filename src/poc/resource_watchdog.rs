//! Sample the managed VMM child without racing another reaper or a recycled PID.

use super::ReapedWorker;
use crate::{conformance::lifecycle::ClockSample, host};
use std::{
    io,
    net::Shutdown,
    os::unix::net::UnixStream,
    process::{Child, Command, ExitStatus},
    sync::{Arc, Mutex, MutexGuard},
    thread::{self, JoinHandle},
    time::Duration,
};

const POLL_INTERVAL: Duration = Duration::from_millis(50);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Cutoff {
    CpuBudget { observed: Duration, limit: Duration },
    ResidentMemory { observed_kib: u64, limit_kib: u32 },
    HostClockDiscontinuity,
    AccountingUnavailable,
}

impl std::fmt::Display for Cutoff {
    fn fmt(&self, output: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::CpuBudget { observed, limit } => {
                write!(
                    output,
                    "sampled VMM CPU budget reached: {observed:?} / {limit:?}"
                )
            }
            Self::ResidentMemory {
                observed_kib,
                limit_kib,
            } => {
                write!(
                    output,
                    "sampled VMM RSS ceiling exceeded ({observed_kib} KiB / {limit_kib} KiB)"
                )
            }
            Self::HostClockDiscontinuity => {
                output.write_str("managed VMM host clock continuity lost")
            }
            Self::AccountingUnavailable => output.write_str("VMM resource accounting unavailable"),
        }
    }
}

pub(super) struct WatchedChild {
    pid: u32,
    state: Arc<Mutex<State>>,
    watcher: Option<JoinHandle<()>>,
}

struct State {
    child: Child,
    launch_clock: ClockSample,
    broker: Option<UnixStream>,
    cpu: Duration,
    limit: Option<Duration>,
    rss_limit_kib: Option<u32>,
    peak_sampled_rss_kib: Option<u64>,
    cutoff: Option<Cutoff>,
    signalled: bool,
    finishing: bool,
}

// The child must stay waitable until we reap it. Otherwise a signal by Child
// could race a PID recycled by automatic kernel reaping.
pub(super) fn require_waitable_children() -> io::Result<()> {
    let mut action = std::mem::MaybeUninit::<libc::sigaction>::uninit();
    // SAFETY: null means query only, and the output matches the system ABI.
    if unsafe { libc::sigaction(libc::SIGCHLD, std::ptr::null(), action.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the successful query wrote the configured action.
    let action = unsafe { action.assume_init() };
    if action.sa_sigaction != libc::SIG_DFL || action.sa_flags & libc::SA_NOCLDWAIT != 0 {
        return Err(io::Error::other(
            "managed resource watchdog requires waitable children",
        ));
    }
    Ok(())
}

fn lock(state: &Mutex<State>) -> MutexGuard<'_, State> {
    state.lock().unwrap_or_else(|error| error.into_inner())
}

impl WatchedChild {
    pub(super) fn start(command: &mut Command, limit: Option<Duration>) -> io::Result<Self> {
        let launch_clock =
            ClockSample::current().map_err(|error| io::Error::other(error.to_string()))?;
        let child = command.spawn()?;
        let pid = child.id();
        let mut watched = Self {
            pid,
            state: Arc::new(Mutex::new(State {
                child,
                launch_clock,
                broker: None,
                cpu: Duration::ZERO,
                limit,
                rss_limit_kib: None,
                peak_sampled_rss_kib: None,
                cutoff: None,
                signalled: false,
                finishing: false,
            })),
            watcher: None,
        };
        {
            let mut state = lock(&watched.state);
            if !state.check_live()? {
                return Err(io::Error::other(
                    "managed VMM exited before starting its resource watchdog",
                ));
            }
            if let Some(cutoff) = state.sample() {
                state.cut_off(cutoff);
                return Err(io::Error::other(cutoff.to_string()));
            }
        }
        let state = watched.state.clone();
        watched.watcher = Some(
            thread::Builder::new()
                .name("VMM resource watchdog".into())
                .spawn(move || {
                    if std::panic::catch_unwind(|| monitor(&state)).is_err() {
                        let mut state = lock(&state);
                        if !state.finishing {
                            state.cut_off(Cutoff::AccountingUnavailable);
                        }
                    }
                })?,
        );
        Ok(watched)
    }

    pub(super) fn id(&self) -> u32 {
        self.pid
    }

    pub(super) fn bind_broker(&self, stream: &UnixStream) -> io::Result<()> {
        let mut state = lock(&self.state);
        if let Some(cutoff) = state.cutoff {
            return Err(io::Error::other(cutoff.to_string()));
        }
        state.broker = Some(stream.try_clone()?);
        Ok(())
    }

    pub(super) fn try_wait(&self) -> io::Result<Option<ExitStatus>> {
        lock(&self.state).child.try_wait()
    }

    pub(super) fn usage(&self) -> io::Result<host::ProcessUsage> {
        let mut state = lock(&self.state);
        if !state.check_live()? {
            return Err(io::Error::from_raw_os_error(libc::ESRCH));
        }
        host::process_usage(self.pid)
    }

    pub(super) fn signalled_cutoff(&self) -> Option<Cutoff> {
        let state = lock(&self.state);
        if state.signalled { state.cutoff } else { None }
    }

    pub(super) fn admit_rss_limit(&self, limit_kib: u32) -> io::Result<u64> {
        let mut state = lock(&self.state);
        if state.cutoff.is_some() || state.rss_limit_kib.is_some() || !state.check_live()? {
            return Err(io::Error::other(
                "managed VMM is unavailable for RSS admission",
            ));
        }
        // Arm and sample under the same child ownership lock. Task bytes wait
        // for a successful sample of the ceiling the watchdog will enforce.
        state.rss_limit_kib = Some(limit_kib);
        if let Some(cutoff) = state.sample() {
            state.cut_off(cutoff);
            return Err(io::Error::other(cutoff.to_string()));
        }
        // Sampling can race natural exit. Require both a recorded sample and
        // a live child before admitting the broker for task traffic.
        if !state.check_live()? {
            return Err(io::Error::other("managed VMM exited during RSS admission"));
        }
        state.peak_sampled_rss_kib.ok_or_else(|| {
            state.cut_off(Cutoff::AccountingUnavailable);
            io::Error::other(Cutoff::AccountingUnavailable.to_string())
        })
    }

    pub(super) fn set_rss_limit(&self, limit_kib: u32) -> io::Result<()> {
        let mut state = lock(&self.state);
        if !state.check_live()? || state.cutoff.is_some() {
            return Err(io::Error::other(
                "managed VMM is unavailable for RSS monitoring",
            ));
        }
        if let Some(cutoff) = state.host_clock_cutoff() {
            state.cut_off(cutoff);
            return Err(io::Error::other(cutoff.to_string()));
        }
        state.rss_limit_kib = Some(
            state
                .rss_limit_kib
                .map_or(limit_kib, |old| old.min(limit_kib)),
        );
        Ok(())
    }

    #[cfg(any(target_os = "macos", test))]
    pub(super) fn require_probe_limit(&self, expected: Duration) -> io::Result<()> {
        if lock(&self.state).limit != Some(expected) {
            return Err(io::Error::other(
                "VMM CPU watchdog does not have the expected original limit",
            ));
        }
        Ok(())
    }

    #[cfg(any(target_os = "macos", test))]
    pub(super) fn tighten_for_probe(&self, additional_cpu: Duration) -> io::Result<()> {
        let mut state = lock(&self.state);
        if !state.check_live()? || state.cutoff.is_some() {
            return Err(io::Error::other(
                "VMM exited before tightening its CPU pressure fixture",
            ));
        }
        if let Some(cutoff) = state.sample() {
            state.cut_off(cutoff);
            return Err(io::Error::other(cutoff.to_string()));
        }
        let limit = state
            .limit
            .ok_or_else(|| io::Error::other("VMM has no sampled CPU limit"))?;
        state.limit = Some(limit.min(state.cpu.saturating_add(additional_cpu)));
        Ok(())
    }

    pub(super) fn reap(&mut self) -> io::Result<ReapedWorker> {
        let stopping = (|| {
            let mut state = lock(&self.state);
            state.finishing = true;
            let broker = state.broker.take();
            let mut ordinary_stop = false;
            if state.check_live()? {
                if state.cutoff.is_none() {
                    state.cutoff = state.sample();
                }
                // The final sample can discover a cutoff before the monitor
                // sees it. Discarding only our clone would leave other broker
                // handles usable after authority was lost.
                if state.cutoff.is_some()
                    && let Some(broker) = &broker
                {
                    let _ = broker.shutdown(Shutdown::Both);
                }
                // Recheck the cached child status after sampling. In
                // particular, an accounting call can race a natural exit.
                if state.check_live()? {
                    match state.child.kill() {
                        Ok(()) => ordinary_stop = state.cutoff.is_none(),
                        Err(error) if error.raw_os_error() == Some(libc::ESRCH) => {}
                        Err(error) => return Err(error),
                    }
                }
            }
            Ok((ordinary_stop, state.cutoff))
        })();
        if let Some(watcher) = self.watcher.take() {
            watcher.thread().unpark();
            if watcher.join().is_err() {
                return Err(io::Error::other(
                    "VMM resource watchdog could not be joined",
                ));
            }
        }
        let (ordinary_stop, cutoff) = stopping?;
        // No watcher or other Arc owner remains. Wait without a held mutex.
        let state = Arc::get_mut(&mut self.state)
            .ok_or_else(|| io::Error::other("VMM resource watchdog still owns the child"))?
            .get_mut()
            .unwrap_or_else(|error| error.into_inner());
        let pid = state.child.id();
        let status = state.child.wait()?;
        Ok(ReapedWorker {
            pid,
            status,
            cutoff,
            ordinary_stop,
            peak_sampled_rss_kib: state.peak_sampled_rss_kib,
            launch_clock: Some(state.launch_clock),
        })
    }
}

impl Drop for WatchedChild {
    fn drop(&mut self) {
        let _ = self.reap();
    }
}

impl State {
    fn check_live(&mut self) -> io::Result<bool> {
        Ok(self.child.try_wait()?.is_none())
    }

    fn host_clock_cutoff(&self) -> Option<Cutoff> {
        // Assignment deadlines and resource budgets enforce the worker's age.
        ClockSample::current()
            .and_then(|now| self.launch_clock.require_current(now, u64::MAX))
            .err()
            .map(|_| Cutoff::HostClockDiscontinuity)
    }

    fn sample(&mut self) -> Option<Cutoff> {
        if let Some(cutoff) = self.host_clock_cutoff() {
            return Some(cutoff);
        }
        if self.limit.is_none() && self.rss_limit_kib.is_none() {
            return None;
        }
        if let Ok(usage) = host::process_usage(self.child.id()) {
            if usage.cpu >= self.cpu {
                self.cpu = usage.cpu;
                if let Some(limit_kib) = self.rss_limit_kib {
                    if usage.resident_kib == 0 {
                        return Some(Cutoff::AccountingUnavailable);
                    }
                    self.peak_sampled_rss_kib = Some(
                        usage
                            .resident_kib
                            .max(self.peak_sampled_rss_kib.unwrap_or(0)),
                    );
                    if usage.resident_kib > u64::from(limit_kib) {
                        return Some(Cutoff::ResidentMemory {
                            observed_kib: usage.resident_kib,
                            limit_kib,
                        });
                    }
                }
                return self.limit.filter(|&limit| self.cpu >= limit).map(|limit| {
                    Cutoff::CpuBudget {
                        observed: self.cpu,
                        limit,
                    }
                });
            }
        } else if matches!(self.child.try_wait(), Ok(Some(_))) {
            // Natural exit can race the accounting call, including SIGALRM.
            return None;
        }
        Some(Cutoff::AccountingUnavailable)
    }

    fn cut_off(&mut self, reason: Cutoff) {
        self.cutoff.get_or_insert(reason);
        if matches!(self.check_live(), Ok(true)) {
            // Called only with a live, waitable child under the ownership lock.
            // The independent wall alarm remains armed if delivery fails.
            self.signalled = self.child.kill().is_ok();
        }
        if let Some(broker) = &self.broker {
            let _ = broker.shutdown(Shutdown::Both);
        }
    }
}

fn monitor(state: &Mutex<State>) {
    loop {
        thread::park_timeout(POLL_INTERVAL);
        let mut state = lock(state);
        if state.finishing || state.cutoff.is_some() {
            return;
        }
        match state.check_live() {
            Ok(false) => return,
            Ok(true) => {
                if let Some(cutoff) = state.sample() {
                    state.cut_off(cutoff);
                    return;
                }
            }
            Err(_) => {
                // The PID cannot be signalled safely without child ownership.
                state.cut_off(Cutoff::AccountingUnavailable);
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{Read, Write},
        os::unix::process::ExitStatusExt,
        process::Command,
        time::Instant,
    };

    #[test]
    fn watchdog_owns_reap_and_closes_its_broker_at_a_tightened_ceiling() -> io::Result<()> {
        require_waitable_children()?;
        let mut process = Command::new("/bin/sleep");
        process.arg("5");
        let mut child = WatchedChild::start(&mut process, Some(Duration::from_secs(30)))?;
        assert!(child.require_probe_limit(Duration::from_secs(5)).is_err());
        child.require_probe_limit(Duration::from_secs(30))?;
        let (broker, mut guest) = UnixStream::pair()?;
        guest.set_read_timeout(Some(Duration::from_secs(2)))?;
        child.bind_broker(&broker)?;
        (&broker).write_all(b"available")?;
        let mut control = [0; 9];
        guest.read_exact(&mut control)?;
        assert_eq!(&control, b"available");

        child.tighten_for_probe(Duration::ZERO)?;
        assert!(child.require_probe_limit(Duration::from_secs(30)).is_err());
        assert_eq!(guest.read(&mut [0])?, 0);
        let deadline = Instant::now() + Duration::from_secs(2);
        while child.try_wait()?.is_none() {
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(5));
        }
        let signalled = child.signalled_cutoff();
        let reaped = child.reap()?;
        assert_eq!(reaped.status.signal(), Some(libc::SIGKILL));
        assert_eq!(reaped.cutoff, signalled);
        assert!(
            matches!(reaped.cutoff, Some(Cutoff::CpuBudget { observed, limit }) if observed >= limit)
        );
        assert!(!reaped.allows_publication());
        assert!(
            reaped
                .require_expanded_sampled_teardown("Sampled fixture")
                .is_ok()
        );
        Ok(())
    }

    #[test]
    fn lost_host_clock_continuity_closes_broker_and_denies_publication() -> io::Result<()> {
        require_waitable_children()?;
        let mut child = WatchedChild::start(Command::new("/bin/sleep").arg("5"), None)?;
        let (broker, mut guest) = UnixStream::pair()?;
        guest.set_read_timeout(Some(Duration::from_secs(2)))?;
        child.bind_broker(&broker)?;
        (&broker).write_all(b"ok")?;
        let mut readback = [0; 2];
        guest.read_exact(&mut readback)?;
        assert_eq!(&readback, b"ok");

        {
            let mut state = lock(&child.state);
            state.launch_clock = state.launch_clock.simulate_suspend();
        }
        assert_eq!(guest.read(&mut [0])?, 0);
        let reaped = child.reap()?;
        assert_eq!(reaped.status.signal(), Some(libc::SIGKILL));
        assert_eq!(reaped.cutoff, Some(Cutoff::HostClockDiscontinuity));
        assert!(!reaped.allows_publication());
        Ok(())
    }

    #[test]
    fn host_clock_discontinuity_after_reap_denies_publication() -> io::Result<()> {
        require_waitable_children()?;
        let mut child = WatchedChild::start(Command::new("/bin/sleep").arg("5"), None)?;
        let mut reaped = child.reap()?;
        assert!(reaped.allows_publication());
        assert_eq!(reaped.cutoff, None);

        reaped.launch_clock = reaped.launch_clock.map(ClockSample::simulate_suspend);
        assert!(!reaped.allows_publication());
        assert!(
            reaped
                .require_ordinary_stop("Assembly fixture")
                .is_err_and(|error| error.to_string().contains("clock continuity lost"))
        );
        Ok(())
    }

    #[test]
    fn rss_admission_samples_its_armed_ceiling_before_returning() -> io::Result<()> {
        require_waitable_children()?;
        let start = || -> io::Result<WatchedChild> {
            let child = WatchedChild::start(Command::new("/bin/sleep").arg("5"), None)?;
            let deadline = Instant::now() + Duration::from_secs(2);
            while child.usage()?.resident_kib <= 1 {
                assert!(Instant::now() < deadline);
                thread::sleep(Duration::from_millis(5));
            }
            Ok(child)
        };
        let mut admitted = start()?;
        let sample = admitted.admit_rss_limit(u32::MAX)?;
        assert!(sample > 1);
        assert!(
            lock(&admitted.state)
                .peak_sampled_rss_kib
                .is_some_and(|peak| peak >= sample)
        );
        assert!(admitted.admit_rss_limit(u32::MAX).is_err());
        assert!(admitted.reap()?.allows_publication());

        let mut denied = start()?;
        let (broker, mut guest) = UnixStream::pair()?;
        guest.set_read_timeout(Some(Duration::from_secs(2)))?;
        denied.bind_broker(&broker)?;
        assert!(denied.admit_rss_limit(1).is_err());
        let cutoff = denied.signalled_cutoff();
        assert!(
            matches!(cutoff, Some(Cutoff::ResidentMemory { observed_kib, limit_kib: 1 }) if observed_kib > 1)
        );
        assert_eq!(guest.read(&mut [0])?, 0);
        let reaped = denied.reap()?;
        assert_eq!(reaped.cutoff, cutoff);
        assert_eq!(reaped.status.signal(), Some(libc::SIGKILL));
        assert!(!reaped.allows_publication());
        Ok(())
    }

    #[test]
    fn rss_cutoff_closes_the_broker_and_denies_publication() -> io::Result<()> {
        require_waitable_children()?;
        let mut process = Command::new("/bin/sleep");
        process.arg("5");
        let mut child = WatchedChild::start(&mut process, None)?;
        let (broker, mut guest) = UnixStream::pair()?;
        guest.set_read_timeout(Some(Duration::from_secs(2)))?;
        child.bind_broker(&broker)?;
        let deadline = Instant::now() + Duration::from_secs(2);
        while child.usage()?.resident_kib <= 1 {
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(5));
        }

        child.set_rss_limit(1)?;
        assert_eq!(guest.read(&mut [0])?, 0);
        let reaped = child.reap()?;
        assert_eq!(reaped.status.signal(), Some(libc::SIGKILL));
        assert!(matches!(
            reaped.cutoff,
            Some(Cutoff::ResidentMemory { observed_kib, limit_kib: 1 })
                if observed_kib > 1 && reaped.peak_sampled_rss_kib == Some(observed_kib)
        ));
        assert!(!reaped.allows_publication());
        Ok(())
    }

    #[test]
    fn an_accounting_regression_closes_its_broker_and_keeps_ordinary_teardown_valid()
    -> io::Result<()> {
        require_waitable_children()?;
        let mut healthy = Command::new("/bin/sleep");
        healthy.arg("5");
        let mut healthy = WatchedChild::start(&mut healthy, Some(Duration::from_secs(10)))?;
        let mut unhealthy = Command::new("/bin/sleep");
        unhealthy.arg("5");
        let mut unhealthy = WatchedChild::start(&mut unhealthy, Some(Duration::from_secs(10)))?;
        let (broker, mut guest) = UnixStream::pair()?;
        guest.set_read_timeout(Some(Duration::from_secs(2)))?;
        unhealthy.bind_broker(&broker)?;
        lock(&unhealthy.state).cpu = Duration::MAX;

        assert_eq!(guest.read(&mut [0])?, 0);
        let reaped = unhealthy.reap()?;
        assert_eq!(reaped.status.signal(), Some(libc::SIGKILL));
        assert_eq!(reaped.cutoff, Some(Cutoff::AccountingUnavailable));
        assert!(!reaped.allows_publication());
        assert!(healthy.try_wait()?.is_none());
        healthy.set_rss_limit(u32::MAX)?;
        let ordinary = healthy.reap()?;
        assert!(ordinary.allows_publication());
        assert!(ordinary.peak_sampled_rss_kib.is_some_and(|rss| rss > 0));
        assert!(
            ordinary
                .require_expanded_sampled_teardown("Ordinary fixture")
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn preexisting_sigkill_cannot_authorize_publication() -> io::Result<()> {
        require_waitable_children()?;
        let mut process = Command::new("/bin/sleep");
        process.arg("5");
        let mut child = WatchedChild::start(&mut process, Some(Duration::from_secs(10)))?;
        lock(&child.state).child.kill()?;
        let deadline = Instant::now() + Duration::from_secs(2);
        while child.try_wait()?.is_none() {
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(5));
        }
        let reaped = child.reap()?;
        assert_eq!(reaped.status.signal(), Some(libc::SIGKILL));
        assert_eq!(reaped.cutoff, None);
        assert!(!reaped.ordinary_stop);
        assert!(!reaped.allows_publication());
        Ok(())
    }

    #[test]
    fn final_sample_cutoff_closes_the_live_broker_before_returning_teardown() -> io::Result<()> {
        require_waitable_children()?;
        let mut child = WatchedChild::start(
            Command::new("/bin/sleep").arg("15"),
            Some(Duration::from_secs(10)),
        )?;
        // Freeze only the sampler thread so the last sample is deterministic.
        // The actual waitable process and broker endpoints remain live.
        lock(&child.state).finishing = true;
        let watcher = child.watcher.take().expect("watchdog thread is running");
        watcher.thread().unpark();
        watcher.join().expect("watchdog thread stopped");

        let (broker, mut guest) = UnixStream::pair()?;
        guest.set_read_timeout(Some(Duration::from_secs(2)))?;
        child.bind_broker(&broker)?;
        (&broker).write_all(b"ok")?;
        let mut received = [0; 2];
        guest.read_exact(&mut received)?;
        assert_eq!(&received, b"ok");
        lock(&child.state).cpu = Duration::MAX;

        let reaped = child.reap()?;
        assert_eq!(reaped.status.signal(), Some(libc::SIGKILL));
        assert_eq!(reaped.cutoff, Some(Cutoff::AccountingUnavailable));
        assert!(!reaped.allows_publication());
        assert_eq!(guest.read(&mut [0])?, 0);
        assert!((&broker).write_all(b"no authority").is_err());
        Ok(())
    }
}
