//! Sleeps of a few milliseconds.

/// Whether `expect_short_sleep` may do something.
#[cfg_attr(
    not(windows),
    expect(unused_variables, reason = "only Windows needs it")
)]
pub fn allow_precise(allow: bool) {
    #[cfg(windows)]
    windows::ALLOWED.store(allow, std::sync::atomic::Ordering::Relaxed);
}

/// Call this before sleeping until a deadline that is only a few milliseconds away. By default
/// Windows wakes sleepers on a tick of 15.6 ms. This makes it 1 ms until no such sleep has been
/// announced for a while, because it costs battery. Other systems are precise anyway.
#[inline]
pub fn expect_short_sleep() {
    #[cfg(windows)]
    windows::raise();
}

#[cfg(windows)]
mod windows {
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
    use std::sync::{Mutex, Once, OnceLock};
    use std::time::{Duration, Instant};

    use windows_sys::Win32::Media::{timeBeginPeriod, timeEndPeriod};
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, PROCESS_POWER_THROTTLING_CURRENT_VERSION,
        PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION, PROCESS_POWER_THROTTLING_STATE,
        ProcessPowerThrottling, SetProcessInformation,
    };

    const LINGER: Duration = Duration::from_secs(1);

    pub(super) static ALLOWED: AtomicBool = AtomicBool::new(true);
    static RAISED: AtomicBool = AtomicBool::new(false);
    /// Milliseconds since the first call.
    static LAST: AtomicU64 = AtomicU64::new(0);
    static CHANGE: Mutex<()> = Mutex::new(());

    fn now() -> u64 {
        static START: OnceLock<Instant> = OnceLock::new();
        START.get_or_init(Instant::now).elapsed().as_millis() as u64
    }

    #[inline]
    pub(super) fn raise() {
        if ALLOWED.load(Relaxed) {
            LAST.store(now(), Relaxed);
            if !RAISED.load(Relaxed) {
                begin();
            }
        }
    }

    #[cold]
    fn begin() {
        let _guard = CHANGE.lock().unwrap();
        if RAISED.load(Relaxed) {
            return;
        }
        let lower = std::thread::Builder::new()
            .name("timer-resolution".into())
            .stack_size(64 * 1024)
            .spawn(lower_when_unused);
        if lower.is_ok() {
            keep_in_background();
            // SAFETY: undone by `timeEndPeriod` with the same value.
            unsafe { timeBeginPeriod(1) };
            RAISED.store(true, Relaxed);
        }
    }

    fn lower_when_unused() {
        loop {
            std::thread::sleep(LINGER);
            let _guard = CHANGE.lock().unwrap();
            if now().saturating_sub(LAST.load(Relaxed)) >= LINGER.as_millis() as u64 {
                RAISED.store(false, Relaxed);
                // SAFETY: `begin` raised it.
                unsafe { timeEndPeriod(1) };
                return;
            }
        }
    }

    /// Windows 11 ignores the resolution of a process without a visible window otherwise.
    fn keep_in_background() {
        static ONCE: Once = Once::new();
        ONCE.call_once(|| {
            let state = PROCESS_POWER_THROTTLING_STATE {
                Version: PROCESS_POWER_THROTTLING_CURRENT_VERSION,
                ControlMask: PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION,
                StateMask: 0,
            };
            // SAFETY: the structure and its size match. Older systems refuse it, and do not need it.
            unsafe {
                SetProcessInformation(
                    GetCurrentProcess(),
                    ProcessPowerThrottling,
                    std::ptr::from_ref(&state).cast(),
                    size_of_val(&state) as u32,
                );
            }
        });
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn resolution_is_raised_while_short_sleeps_are_expected() {
            raise();
            assert!(RAISED.load(Relaxed));
            std::thread::sleep(LINGER / 2);
            raise();
            std::thread::sleep(LINGER * 3 / 4);
            assert!(RAISED.load(Relaxed), "still in use");
            std::thread::sleep(LINGER * 2);
            assert!(!RAISED.load(Relaxed));
            raise();
            assert!(RAISED.load(Relaxed), "raised again");
        }
    }
}
