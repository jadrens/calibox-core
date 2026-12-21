/// Configure glibc malloc arenas and mmap/trim thresholds before spawning worker threads.
/// Passing `arenas == 0` leaves `M_ARENA_MAX` at glibc's default.
pub fn configure_allocator_with(arenas: usize, aggressive_trim: bool) {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    {
        // SAFETY: `mallopt` is safe to call at process startup before spawning threads.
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
}
