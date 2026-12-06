use std::io;

use serde::{Deserialize, Serialize};

use crate::Result;

const NANOS_PER_SECOND: u64 = 1_000_000_000;
const MAX_SAMPLE_SPAN_NS: u64 = 1_000_000;
// Allow sub-microsecond rounding at the two kernel clock interfaces.
const OFFSET_TOLERANCE_NS: i128 = 1_000;
// Allow bounded differences in clock discipline over the evidence lifetime.
const MAX_WALL_DRIFT_NS: u64 = 5 * NANOS_PER_SECOND;

#[cfg(target_os = "linux")]
const AWAKE_CLOCK: libc::clockid_t = libc::CLOCK_MONOTONIC;
#[cfg(target_os = "linux")]
const CONTINUOUS_CLOCK: libc::clockid_t = libc::CLOCK_BOOTTIME;
#[cfg(target_os = "macos")]
const AWAKE_CLOCK: libc::clockid_t = libc::CLOCK_UPTIME_RAW;
#[cfg(target_os = "macos")]
const CONTINUOUS_CLOCK: libc::clockid_t = libc::CLOCK_MONOTONIC_RAW;

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ClockSample {
    awake_before_ns: u64,
    continuous_ns: u64,
    wall_epoch_ns: u64,
    awake_after_ns: u64,
}

impl ClockSample {
    pub(crate) fn current() -> Result<Self> {
        // Bound scheduling uncertainty without sleeping or requiring a host agent.
        for _ in 0..3 {
            let sample = Self {
                awake_before_ns: clock_ns(AWAKE_CLOCK)?,
                continuous_ns: clock_ns(CONTINUOUS_CLOCK)?,
                wall_epoch_ns: clock_ns(libc::CLOCK_REALTIME)?,
                awake_after_ns: clock_ns(AWAKE_CLOCK)?,
            };
            if sample.offset_bounds().is_ok() {
                return Ok(sample);
            }
        }
        Err("cannot obtain a bounded host conformance clock sample".into())
    }

    pub(super) fn epoch_seconds(self) -> u64 {
        self.wall_epoch_ns / NANOS_PER_SECOND
    }

    fn offset_bounds(self) -> Result<(i128, i128)> {
        if self
            .awake_after_ns
            .checked_sub(self.awake_before_ns)
            .is_none_or(|span| span > MAX_SAMPLE_SPAN_NS)
        {
            return Err("invalid host conformance clock sample".into());
        }

        // The readings are not atomic. The suspend-inclusive reading was taken
        // between the two awake readings, so its offset lies in this interval.
        let continuous = i128::from(self.continuous_ns);
        Ok((
            continuous - i128::from(self.awake_after_ns),
            continuous - i128::from(self.awake_before_ns),
        ))
    }

    pub(crate) fn require_current(self, current: Self, max_age_seconds: u64) -> Result<()> {
        let (recorded_min, recorded_max) = self.offset_bounds()?;
        let (current_min, current_max) = current.offset_bounds()?;
        if current_min > recorded_max + OFFSET_TOLERANCE_NS
            || recorded_min > current_max + OFFSET_TOLERANCE_NS
        {
            return Err("protected admission denied: host suspend clock offset changed".into());
        }
        let age_ns = current
            .continuous_ns
            .checked_sub(self.continuous_ns)
            .filter(|_| current.awake_after_ns >= self.awake_before_ns)
            .ok_or("protected admission denied: host conformance clocks moved backwards")?;
        if age_ns >= max_age_seconds.saturating_mul(NANOS_PER_SECOND) {
            return Err("protected admission denied: conformance clock sample is stale".into());
        }
        let wall_age_ns = current
            .wall_epoch_ns
            .checked_sub(self.wall_epoch_ns)
            .ok_or("protected admission denied: host wall clock moved backwards")?;
        if age_ns.abs_diff(wall_age_ns) > MAX_WALL_DRIFT_NS {
            return Err(
                "protected admission denied: host wall and monotonic elapsed time differ".into(),
            );
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn simulate_suspend(mut self) -> Self {
        self.continuous_ns += NANOS_PER_SECOND;
        self
    }
}

fn clock_ns(clock: libc::clockid_t) -> Result<u64> {
    let mut time = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: clock is a built-in clock ID and time points to a valid writable timespec.
    if unsafe { libc::clock_gettime(clock, &raw mut time) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    let seconds = u64::try_from(time.tv_sec)?;
    let nanos = u64::try_from(time.tv_nsec)?;
    if nanos >= NANOS_PER_SECOND {
        return Err("invalid host conformance clock reading".into());
    }
    seconds
        .checked_mul(NANOS_PER_SECOND)
        .and_then(|base| base.checked_add(nanos))
        .ok_or_else(|| "host conformance clock reading is too large".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn denies_changed_suspend_offset_with_same_boot_and_fresh_time() -> Result<()> {
        let recorded = ClockSample {
            awake_before_ns: 1_000_000,
            continuous_ns: 10_001_000_000,
            wall_epoch_ns: 1_700_000_000 * NANOS_PER_SECOND,
            awake_after_ns: 1_000_100,
        };
        let awake = ClockSample {
            awake_before_ns: 5_000_000,
            continuous_ns: 10_005_000_000,
            wall_epoch_ns: recorded.wall_epoch_ns + 4_000_000,
            awake_after_ns: 5_000_100,
        };
        recorded.require_current(awake, 60)?;
        let resumed = ClockSample {
            continuous_ns: awake.continuous_ns + NANOS_PER_SECOND,
            ..awake
        };
        assert!(
            recorded
                .require_current(resumed, 60)
                .unwrap_err()
                .to_string()
                .contains("suspend clock offset changed")
        );
        assert!(
            recorded
                .require_current(
                    ClockSample {
                        continuous_ns: awake.continuous_ns - 1_000_000,
                        ..awake
                    },
                    60
                )
                .unwrap_err()
                .to_string()
                .contains("suspend clock offset changed")
        );
        Ok(())
    }

    #[test]
    fn denies_backwards_stale_and_uncertain_samples() -> Result<()> {
        let recorded = ClockSample {
            awake_before_ns: NANOS_PER_SECOND,
            continuous_ns: NANOS_PER_SECOND,
            wall_epoch_ns: 1_700_000_000 * NANOS_PER_SECOND,
            awake_after_ns: NANOS_PER_SECOND,
        };
        let backwards = ClockSample {
            continuous_ns: NANOS_PER_SECOND - 1,
            ..recorded
        };
        assert!(
            recorded
                .require_current(backwards, 60)
                .unwrap_err()
                .to_string()
                .contains("moved backwards")
        );
        let expired = ClockSample {
            awake_before_ns: 61 * NANOS_PER_SECOND,
            continuous_ns: 61 * NANOS_PER_SECOND,
            wall_epoch_ns: recorded.wall_epoch_ns + 60 * NANOS_PER_SECOND,
            awake_after_ns: 61 * NANOS_PER_SECOND,
        };
        assert!(
            recorded
                .require_current(expired, 60)
                .unwrap_err()
                .to_string()
                .contains("clock sample is stale")
        );
        let uncertain = ClockSample {
            awake_after_ns: recorded.awake_before_ns + MAX_SAMPLE_SPAN_NS + 1,
            ..recorded
        };
        assert!(
            recorded
                .require_current(uncertain, 60)
                .unwrap_err()
                .to_string()
                .contains("invalid host conformance clock sample")
        );
        Ok(())
    }

    #[test]
    fn denies_wall_steps_during_fresh_monotonic_interval() -> Result<()> {
        let recorded = ClockSample {
            awake_before_ns: NANOS_PER_SECOND,
            continuous_ns: 2 * NANOS_PER_SECOND,
            wall_epoch_ns: 1_700_000_000 * NANOS_PER_SECOND,
            awake_after_ns: NANOS_PER_SECOND,
        };
        let current = ClockSample {
            awake_before_ns: 11 * NANOS_PER_SECOND,
            continuous_ns: 12 * NANOS_PER_SECOND,
            wall_epoch_ns: recorded.wall_epoch_ns + 10 * NANOS_PER_SECOND,
            awake_after_ns: 11 * NANOS_PER_SECOND,
        };
        recorded.require_current(current, 60)?;

        for wall_epoch_ns in [
            current.wall_epoch_ns + MAX_WALL_DRIFT_NS + 1,
            current.wall_epoch_ns - MAX_WALL_DRIFT_NS - 1,
        ] {
            let changed = ClockSample {
                wall_epoch_ns,
                ..current
            };
            assert_eq!(
                recorded
                    .require_current(changed, 60)
                    .unwrap_err()
                    .to_string(),
                "protected admission denied: host wall and monotonic elapsed time differ"
            );
        }
        let backwards = ClockSample {
            wall_epoch_ns: recorded.wall_epoch_ns - 1,
            ..current
        };
        assert_eq!(
            recorded
                .require_current(backwards, 60)
                .unwrap_err()
                .to_string(),
            "protected admission denied: host wall clock moved backwards"
        );
        Ok(())
    }

    #[test]
    fn nearby_kernel_clock_samples_agree() -> Result<()> {
        let recorded = ClockSample::current()?;
        recorded.require_current(ClockSample::current()?, 60)
    }
}
