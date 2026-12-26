//! Sleep-aware monotonic clock for security timers (idle vault lock and
//! clipboard auto-clear).
//!
//! `std::time::Instant` uses `mach_absolute_time()` on macOS and
//! `CLOCK_MONOTONIC` on Linux, both of which pause while the machine is asleep.
//! Closing a laptop with an unlocked vault would otherwise wake hours later
//! with the idle timer barely advanced. This module uses `CLOCK_MONOTONIC_RAW`
//! on macOS and `CLOCK_BOOTTIME` on Linux, both of which keep ticking across
//! system sleep/suspend.

use std::time::Duration;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct MonoTime(Duration);

impl MonoTime {
    pub fn now() -> Self {
        #[cfg(target_os = "macos")]
        {
            if let Some(d) = clock_gettime_dur(libc::CLOCK_MONOTONIC_RAW) {
                return MonoTime(d);
            }
        }
        #[cfg(target_os = "linux")]
        {
            if let Some(d) =
                clock_gettime_dur(libc::CLOCK_BOOTTIME).or_else(|| clock_gettime_dur(libc::CLOCK_MONOTONIC))
            {
                return MonoTime(d);
            }
        }
        #[cfg(all(unix, not(any(target_os = "macos", target_os = "linux"))))]
        {
            if let Some(d) = clock_gettime_dur(libc::CLOCK_MONOTONIC) {
                return MonoTime(d);
            }
        }
        // Fallback for non-Unix or unexpected clock_gettime failure.
        static EPOCH: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
        MonoTime(EPOCH.get_or_init(std::time::Instant::now).elapsed())
    }

    pub fn elapsed(&self) -> Duration {
        Self::now().0.saturating_sub(self.0)
    }

    #[must_use]
    pub fn saturating_add(&self, d: Duration) -> Self {
        MonoTime(self.0.saturating_add(d))
    }

    pub fn saturating_duration_since(&self, earlier: Self) -> Duration {
        self.0.saturating_sub(earlier.0)
    }
}

#[cfg(unix)]
fn clock_gettime_dur(clock_id: libc::clockid_t) -> Option<Duration> {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: `ts` is a valid writable `timespec` pointer.
    if unsafe { libc::clock_gettime(clock_id, &mut ts) } == 0 && ts.tv_sec >= 0 && ts.tv_nsec >= 0 {
        Some(Duration::new(ts.tv_sec as u64, ts.tv_nsec as u32))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mono_time_advances_monotonically() {
        let a = MonoTime::now();
        std::thread::sleep(Duration::from_millis(5));
        let b = MonoTime::now();
        assert!(b >= a);
        assert!(b.saturating_duration_since(a) >= Duration::from_millis(4));
        assert!(a.elapsed() >= Duration::from_millis(4));
        assert_eq!(a.saturating_duration_since(b), Duration::ZERO);
        let fut = b.saturating_add(Duration::from_secs(10));
        assert_eq!(fut.saturating_duration_since(b), Duration::from_secs(10));
    }
}
