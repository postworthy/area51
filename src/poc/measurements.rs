//! Opt-in measurements on the installed synthetic Native profile.

use std::{
    io,
    path::Path,
    thread,
    time::{Duration, Instant},
};

use serde::Serialize;
use serde_json::json;

use super::{ManagedPayload, Runtime, Worker, launch_managed};
use crate::{Result, conformance, director, host, krun, package_release, scratch};

const SERIAL_REPEATS: usize = 3;
const OVERLAPPING_PAIRS: usize = 2;
const REPLIES_PER_WORKER: usize = 32;
const ECHO_BATCH_LIMIT: Duration = Duration::from_secs(1);
const WORKERS_PER_PAIR: usize = 2;
const TOTAL_WORKERS: usize = 1 + SERIAL_REPEATS + OVERLAPPING_PAIRS * WORKERS_PER_PAIR;

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "kebab-case")]
enum Cohort {
    FirstLaunchCacheUncontrolled,
    SerialSameInstallRepeat,
    SameInstallOverlap,
}

pub(crate) fn run() -> Result<()> {
    let installation = conformance::installed_native()?;
    host::probe()?;
    let (runtime, worker) = Runtime::managed(&installation)?;
    let fixture = tempfile::Builder::new()
        .prefix("a51-native-measurement-")
        .tempdir_in("/tmp")?;
    let state = fixture.path().join("state");
    director::report(Some(&state), true)?;
    let scratch = scratch::ScratchRoot::open(&state)?;

    emit(json!({
        "kind": "begin",
        "version": 1,
        "host_os": std::env::consts::OS,
        "host_arch": std::env::consts::ARCH,
        "package_manifest_sha256": package_release::digest_hex(&installation.manifest_digest),
        "profile": installation.profile,
        "configured_vcpus": krun::CPUS,
        "configured_guest_memory_mib": krun::MEMORY_MIB,
        "first_launch": "first fixture launch after package verification, filesystem cache uncontrolled",
        "repeat_launches": "fresh workers on the same verified installation",
        "echo_schedule": "serial round-robin across all active workers in a cohort",
        "reply_payload_bytes": 1,
        "total_worker_launches": TOTAL_WORKERS,
        "maximum_active_workers": WORKERS_PER_PAIR,
        "verified_replies_per_worker": REPLIES_PER_WORKER,
        "echo_batch_monitor_limit_ns": ECHO_BATCH_LIMIT.as_nanos(),
    }))?;

    let origin = Instant::now();
    let outcome = run_cohorts(&runtime, &worker, &scratch, origin);
    // All workers own their processes and leases, including failures and unwinds.
    // Inspect only this fixture's scratch after those owners have dropped.
    let cleanup = scratch.recover().and_then(|recovery| {
        if recovery != scratch::Recovery::default() {
            return Err(format!("unexpected scratch recovery result: {recovery:?}").into());
        }
        Ok(())
    });
    if let Err(error) = cleanup {
        let state = fixture.keep();
        return Err(format!(
            "native measurement cleanup could not be confirmed under {}: {error}; measurements: {outcome:?}",
            state.display()
        ).into());
    }
    outcome?;
    fixture.close()?;

    emit(json!({
        "kind": "complete",
        "worker_launches": TOTAL_WORKERS,
        "verified_replies": TOTAL_WORKERS * REPLIES_PER_WORKER,
        "tested_concurrent_capacity_at_least": WORKERS_PER_PAIR,
        "scratch_clean": true,
    }))
}

fn run_cohorts(
    runtime: &Runtime,
    worker: &Path,
    scratch: &scratch::ScratchRoot,
    origin: Instant,
) -> Result<()> {
    let launch = |slot| SampledWorker::launch(runtime, worker, scratch, origin, slot);
    measure(
        Cohort::FirstLaunchCacheUncontrolled,
        1,
        [launch(1)?],
        origin,
    )?;
    for trial in 1..=SERIAL_REPEATS {
        measure(Cohort::SerialSameInstallRepeat, trial, [launch(1)?], origin)?;
    }
    for trial in 1..=OVERLAPPING_PAIRS {
        // Start both helpers concurrently to leave time for probes and teardown
        // inside the existing launch and Native helper deadlines.
        thread::scope(|scope| -> Result<()> {
            let (ready, first_ready) = std::sync::mpsc::sync_channel(1);
            let (keep_parent_alive, release_parent) = std::sync::mpsc::channel::<()>();
            let first_parent = thread::Builder::new().spawn_scoped(scope, move || {
                let result = launch(1).map_err(|error| error.to_string());
                if ready.send(result).is_ok() {
                    // Linux sends the helper's parent-death signal when this thread exits.
                    // Wait until the Director has measured and reaped both workers.
                    let _ = release_parent.recv();
                }
            })?;
            let outcome = (|| {
                let second = launch(2)?;
                let first = first_ready.recv()??;
                measure(Cohort::SameInstallOverlap, trial, [first, second], origin)
            })();
            // On launch failure, dispose of any queued worker before releasing its parent.
            drop(first_ready);
            drop(keep_parent_alive);
            first_parent
                .join()
                .map_err(|_| "first measurement launch panicked")?;
            outcome
        })?;
    }
    Ok(())
}

struct SampledWorker {
    worker: Worker,
    slot: usize,
    launch_started_ns: u128,
    full_probe_ready_ns: u128,
    echoes: [EchoObservation; REPLIES_PER_WORKER],
}

impl SampledWorker {
    fn launch(
        runtime: &Runtime,
        worker: &Path,
        scratch: &scratch::ScratchRoot,
        origin: Instant,
        slot: usize,
    ) -> Result<Self> {
        let launch_started_ns = origin.elapsed().as_nanos();
        let worker = launch_managed(
            runtime,
            worker,
            ManagedPayload::Plain,
            "Native measurement worker",
            None,
            || scratch.create(),
        )?;
        let full_probe_ready_ns = origin.elapsed().as_nanos();
        Ok(Self {
            worker,
            slot,
            launch_started_ns,
            full_probe_ready_ns,
            echoes: [EchoObservation::default(); REPLIES_PER_WORKER],
        })
    }

    fn echo(&mut self, index: usize, origin: Instant) -> Result<()> {
        let broker = self
            .worker
            .broker
            .as_mut()
            .ok_or("measurement broker is missing")?;
        let challenge = u8::try_from((self.slot - 1) * REPLIES_PER_WORKER + index + 1)?;
        let sent_ns = origin.elapsed().as_nanos();
        area51::protocol::echo(broker, challenge)?;
        self.echoes[index] = EchoObservation {
            challenge,
            sent_ns,
            confirmed_ns: origin.elapsed().as_nanos(),
        };
        Ok(())
    }

    fn process_sample(&self, phase: &str) -> io::Result<ProcessSample> {
        ProcessSample::read(
            self.worker.process.id(),
            format_args!("Native VMM slot {} {phase}", self.slot),
        )
    }

    fn finish(
        mut self,
        cohort: Cohort,
        trial: usize,
        origin: Instant,
        before: ProcessSample,
        after: ProcessSample,
    ) -> Result<serde_json::Value> {
        let startup = self
            .worker
            .startup_observation
            .as_ref()
            .ok_or("measurement startup observation is missing")?;
        let hello_received_ns = startup.hello.duration_since(origin).as_nanos();
        let guest_vcpus = startup.guest_vcpus;
        let guest_memtotal_kib = startup.guest_memtotal_kib;
        let stop_started_ns = origin.elapsed().as_nanos();
        let reaped = self.worker.reap("Native measurement worker")?;
        let reap_finished_ns = origin.elapsed().as_nanos();
        self.worker.directory.close()?;
        let scratch_clean_ns = origin.elapsed().as_nanos();
        if !reaped.allows_publication() {
            return Err(format!(
                "measurement worker did not complete ordinary teardown ({})",
                reaped.status
            )
            .into());
        }

        Ok(json!({
            "kind": "worker",
            "cohort": cohort,
            "trial": trial,
            "slot": self.slot,
            "launch_started_ns": self.launch_started_ns,
            "authenticated_hello_ns": hello_received_ns,
            "full_startup_probe_ready_ns": self.full_probe_ready_ns,
            "guest_vcpus": guest_vcpus,
            "guest_memtotal_kib": guest_memtotal_kib,
            "vmm_before_echo": before,
            "vmm_after_echo": after,
            "echoes": self.echoes,
            "stop_started_ns": stop_started_ns,
            "forced_reap_and_canary_checks_finished_ns": reap_finished_ns,
            "scratch_clean_ns": scratch_clean_ns,
        }))
    }
}

#[derive(Clone, Copy, Default, Serialize)]
struct EchoObservation {
    challenge: u8,
    sent_ns: u128,
    confirmed_ns: u128,
}

#[derive(Serialize)]
struct ProcessSample {
    cpu_time_ns: u128,
    resident_kib: u64,
    resident_source: &'static str,
}

impl ProcessSample {
    fn read(pid: u32, context: std::fmt::Arguments<'_>) -> io::Result<Self> {
        let sample = (|| -> io::Result<Self> {
            let sample = host::process_usage(pid)?;
            #[cfg(target_os = "linux")]
            let (resident_kib, resident_source) =
                linux_resident_sample(sample.resident_kib, || linux_smaps_rollup(pid))?;
            #[cfg(target_os = "macos")]
            let (resident_kib, resident_source) = (
                positive_rss(sample.resident_kib, "proc_pid_rusage")?,
                "macos-proc-pid-rusage",
            );
            Ok(Self {
                cpu_time_ns: sample.cpu.as_nanos(),
                resident_kib,
                resident_source,
            })
        })();
        sample.map_err(|error| {
            io::Error::new(error.kind(), format!("{context} (PID {pid}): {error}"))
        })
    }
}

#[cfg(target_os = "linux")]
fn linux_resident_sample(
    stat_kib: u64,
    read_rollup: impl FnOnce() -> io::Result<u64>,
) -> io::Result<(u64, &'static str)> {
    if stat_kib != 0 {
        return Ok((stat_kib, "linux-proc-stat"));
    }
    // The kernel's scalable RSS counter is approximate. Only a zero reading
    // needs the more expensive per-mapping snapshot for this fixture.
    let rss = read_rollup().map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("smaps_rollup fallback failed: {error}"),
        )
    })?;
    Ok((
        positive_rss(rss, "smaps_rollup")?,
        "linux-proc-smaps-rollup",
    ))
}

fn positive_rss(rss: u64, source: &str) -> io::Result<u64> {
    if rss == 0 {
        return Err(io::Error::other(format!(
            "{source} reports zero resident memory for the live sample"
        )));
    }
    Ok(rss)
}

#[cfg(target_os = "linux")]
fn linux_smaps_rollup(pid: u32) -> io::Result<u64> {
    read_smaps_rollup(std::fs::File::open(format!("/proc/{pid}/smaps_rollup"))?)
}

#[cfg(target_os = "linux")]
fn read_smaps_rollup(mut rollup: impl io::Read) -> io::Result<u64> {
    use std::io::Read as _;

    const MAX_ROLLUP_BYTES: usize = 4096;
    let mut text = String::new();
    rollup
        .by_ref()
        .take((MAX_ROLLUP_BYTES + 1) as u64)
        .read_to_string(&mut text)?;
    if text.len() > MAX_ROLLUP_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "smaps_rollup exceeds the sample size bound",
        ));
    }
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "expected one Rss value in kB from smaps_rollup",
        )
    };
    let mut values = text.lines().filter_map(|line| line.strip_prefix("Rss:"));
    let mut fields = values.next().ok_or_else(invalid)?.split_ascii_whitespace();
    let kib = fields
        .next()
        .and_then(|field| field.parse().ok())
        .ok_or_else(invalid)?;
    if fields.next() != Some("kB") || fields.next().is_some() || values.next().is_some() {
        return Err(invalid());
    }
    Ok(kib)
}

fn measure<const WORKERS: usize>(
    cohort: Cohort,
    trial: usize,
    mut workers: [SampledWorker; WORKERS],
    origin: Instant,
) -> Result<()> {
    let director_before = ProcessSample::read(
        std::process::id(),
        format_args!("Director before echo batch"),
    )?;
    let before = workers
        .iter()
        .map(|worker| worker.process_sample("before echo batch"))
        .collect::<io::Result<Vec<_>>>()?;
    let batch_start = Instant::now();
    for index in 0..REPLIES_PER_WORKER {
        for worker in &mut workers {
            worker.echo(index, origin)?;
            if batch_start.elapsed() >= ECHO_BATCH_LIMIT {
                return Err("native measurement echo batch exceeded its time bound".into());
            }
        }
    }
    let echo_batch_finished_ns = origin.elapsed().as_nanos();
    let after = workers
        .iter()
        .map(|worker| worker.process_sample("after echo batch"))
        .collect::<io::Result<Vec<_>>>()?;
    let director_after = ProcessSample::read(
        std::process::id(),
        format_args!("Director after echo batch"),
    )?;
    let records = workers
        .into_iter()
        .zip(before)
        .zip(after)
        .map(|((worker, before), after)| worker.finish(cohort, trial, origin, before, after))
        .collect::<Result<Vec<_>>>()?;
    for record in records {
        emit(record)?;
    }
    emit(json!({
        "kind": "cohort",
        "cohort": cohort,
        "trial": trial,
        "active_workers": WORKERS,
        "verified_replies": WORKERS * REPLIES_PER_WORKER,
        "echo_batch_started_ns": batch_start.duration_since(origin).as_nanos(),
        "echo_batch_finished_ns": echo_batch_finished_ns,
        "director_before_echo": director_before,
        "director_after_echo": director_after,
    }))
}

fn emit(record: serde_json::Value) -> Result<()> {
    use std::io::Write;
    writeln!(io::stdout().lock(), "Native measurement JSON {record}")?;
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn positive_stat_rss_skips_rollup_and_zero_uses_one_precise_fallback() -> io::Result<()> {
        assert_eq!(
            linux_resident_sample(49_624, || panic!("positive stat RSS must skip rollup"))?,
            (49_624, "linux-proc-stat")
        );
        let rollup = b"00400000-7fffffff0000 ---p 00000000 00:00 0 [rollup]\nRss:\t 50664 kB\nPss: 50444 kB\n";
        assert_eq!(
            linux_resident_sample(0, || read_smaps_rollup(rollup.as_slice()))?,
            (50_664, "linux-proc-smaps-rollup")
        );
        Ok(())
    }

    #[test]
    #[ignore = "requires Linux procfs smaps_rollup support"]
    fn zero_stat_fallback_reads_a_live_linux_process() -> io::Result<()> {
        let (resident_kib, source) =
            linux_resident_sample(0, || linux_smaps_rollup(std::process::id()))?;
        assert!(resident_kib > 0);
        assert_eq!(source, "linux-proc-smaps-rollup");
        println!("Current test process RSS {resident_kib} KiB from {source}");
        Ok(())
    }

    #[test]
    fn unreadable_or_invalid_rollup_never_substitutes_a_zero_value() {
        let unreadable =
            linux_resident_sample(0, || Err(io::ErrorKind::PermissionDenied.into())).unwrap_err();
        assert_eq!(unreadable.kind(), io::ErrorKind::PermissionDenied);
        assert!(
            unreadable
                .to_string()
                .contains("smaps_rollup fallback failed")
        );
        let zero =
            linux_resident_sample(0, || read_smaps_rollup(b"Rss: 0 kB\n".as_slice())).unwrap_err();
        assert!(zero.to_string().contains("zero resident memory"));
        for invalid in [
            "",
            "Pss: 123 kB\n",
            "Rss: -1 kB\n",
            "Rss: 123 MB\n",
            "Rss: 123 kB trailing\n",
            "Rss: 123 kB\nRss: 456 kB\n",
        ] {
            assert_eq!(
                read_smaps_rollup(invalid.as_bytes()).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        }
        let oversized = format!("Rss: 123 kB\n{}", " ".repeat(4096));
        assert_eq!(
            read_smaps_rollup(oversized.as_bytes()).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
}
