//! Process hardening applied at startup, before any secret is read.
//! Failures are reported (not fatal) so the user can see what is missing.

pub fn apply() -> Vec<String> {
    let mut warn = Vec::new();
    unsafe {
        // No core dumps (secrets in memory would land on disk).
        let rl = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        if libc::setrlimit(libc::RLIMIT_CORE, &rl) != 0 {
            warn.push("could not disable core dumps".into());
        }
        #[cfg(target_os = "linux")]
        {
            // Not dumpable: blocks ptrace attach by same-uid non-root processes
            // (with yama ptrace_scope>=1 default anyway) and /proc/pid/mem reads.
            if libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) != 0 {
                warn.push("PR_SET_DUMPABLE failed".into());
            }
        }
        #[cfg(target_os = "macos")]
        {
            #[cfg(not(debug_assertions))]
            {
                const PT_DENY_ATTACH: libc::c_int = 31;
                if libc::ptrace(PT_DENY_ATTACH, 0, std::ptr::null_mut(), 0) != 0 {
                    warn.push("PT_DENY_ATTACH failed".into());
                }
            }
        }
    }
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    enable_dit();
    // Secrets never come from the environment; scrub a few well-known names in
    // case a wrapper exported them, so child processes (clipboard helpers)
    // cannot inherit them.
    for v in ["KPT_PASSWORD", "KEEPASSXC_PASSWORD", "KEEPASS_PASSWORD"] {
        if std::env::var_os(v).is_some() {
            std::env::remove_var(v);
            warn.push(format!("ignored and removed ${v}: passwords are never read from the environment"));
        }
    }
    warn
}

/// Enables ARMv8.4 Data Independent Timing (`PSTATE.DIT = 1`) when the CPU
/// reports `hw.optional.arm.FEAT_DIT`. On M3 and later this also disables the
/// Data Memory-Dependent Prefetcher (GoFetch); on M1/M2 the DMP stays active.
/// DIT does not make Argon2d/Argon2id's data-dependent memory addressing
/// constant-time. Returns `false` when `FEAT_DIT` is absent. Per-thread state.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub fn enable_dit() -> bool {
    static HAS_DIT: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    let supported = *HAS_DIT.get_or_init(|| {
        let mut val: i32 = 0;
        let mut len = std::mem::size_of::<i32>();
        let name = c"hw.optional.arm.FEAT_DIT";
        // SAFETY: sysctlbyname writes at most `len` bytes into `val`.
        let rc = unsafe {
            libc::sysctlbyname(
                name.as_ptr(),
                (&mut val as *mut i32).cast::<libc::c_void>(),
                &mut len,
                std::ptr::null_mut(),
                0,
            )
        };
        rc == 0 && val != 0
    });
    if supported {
        // SAFETY: `FEAT_DIT` was verified via sysctlbyname; `msr dit, #1`
        // only sets PSTATE.DIT and touches neither memory nor condition flags.
        unsafe {
            core::arch::asm!("msr dit, #1", options(nomem, nostack, preserves_flags));
        }
        return true;
    }
    false
}

#[cfg(all(test, target_os = "macos", target_arch = "aarch64"))]
mod tests {
    use super::*;

    #[test]
    fn dit_flag_is_set_when_hardware_supports_feat_dit() {
        if enable_dit() {
            let dit: u64;
            // SAFETY: FEAT_DIT is supported (enable_dit returned true).
            unsafe {
                core::arch::asm!("mrs {}, dit", out(reg) dit, options(nomem, nostack, preserves_flags));
            }
            assert_ne!(dit & (1 << 24), 0, "PSTATE.DIT bit 24 was not set: {dit:#x}");
        }
    }
}
