use std::sync::Once;
#[cfg(test)]
use std::sync::atomic::{AtomicUsize, Ordering};

static ALLOCATOR_INIT: Once = Once::new();
#[cfg(test)]
static ALLOCATOR_INIT_COUNT: AtomicUsize = AtomicUsize::new(0);

/// Configure glibc malloc arenas and mmap/trim thresholds before spawning worker threads.
/// Passing `arenas == 0` leaves `M_ARENA_MAX` at glibc's default.
/// Guarded by a process-global `Once` so `mallopt` can execute at most once per process.
pub fn configure_allocator_with(arenas: usize, aggressive_trim: bool) {
    ALLOCATOR_INIT.call_once(|| {
        #[cfg(test)]
        ALLOCATOR_INIT_COUNT.fetch_add(1, Ordering::Relaxed);
        #[cfg(all(target_os = "linux", target_env = "gnu"))]
        {
            // SAFETY: `mallopt` is invoked at most once at process startup before
            // spawning worker threads (guarded by `ALLOCATOR_INIT`).
            unsafe {
                if arenas > 0 {
                    libc::mallopt(libc::M_ARENA_MAX, arenas.clamp(1, 128) as libc::c_int);
                }
                if aggressive_trim {
                    libc::mallopt(libc::M_MMAP_THRESHOLD, 128 * 1024);
                    libc::mallopt(libc::M_TRIM_THRESHOLD, 128 * 1024);
                }
            }
        }
        #[cfg(not(all(target_os = "linux", target_env = "gnu")))]
        {
            let _ = (arenas, aggressive_trim);
        }
    });
}

#[cfg(test)]
pub(crate) fn allocator_init_count() -> usize {
    ALLOCATOR_INIT_COUNT.load(Ordering::Relaxed)
}

/// Tune glibc allocator arena and mmap/trim thresholds to curb RSS fragmentation.
/// Must be called at process startup before spawning worker threads.
pub fn configure_allocator() {
    configure_allocator_with(4, true);
}

/// Ask the system allocator (glibc) to release freed arena pages back to the OS.
/// Returns `true` if memory was returned, or `false` on unsupported platforms.
pub fn trim_heap() -> bool {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    {
        // SAFETY: `malloc_trim(0)` is safe to call from any thread on glibc.
        unsafe { libc::malloc_trim(0) != 0 }
    }
    #[cfg(not(all(target_os = "linux", target_env = "gnu")))]
    {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trim_heap_does_not_panic() {
        let buf = vec![0u8; 4096];
        drop(buf);
        let _ = trim_heap();
    }

    #[test]
    fn h9_configure_allocator_executes_at_most_once_and_apply_runtime_perf_does_not_call_it() {
        configure_allocator_with(4, true);
        let count_after_first = allocator_init_count();
        assert_eq!(count_after_first, 1);

        configure_allocator_with(8, false);
        configure_allocator();
        assert_eq!(allocator_init_count(), 1);

        let perf = calibox_config::PerfConfig::default().resolve();
        crate::apply_runtime_perf(&perf);
        assert_eq!(allocator_init_count(), 1);
    }
}
