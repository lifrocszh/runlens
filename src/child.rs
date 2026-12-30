//! Reaps the wrapped program with `wait4`, which also returns the kernel's
//! resource totals for it and every descendant that was waited for.

use std::io;
use std::os::unix::process::ExitStatusExt;
use std::process::ExitStatus;

#[derive(Clone, Copy)]
pub(crate) struct ResourceUsage {
    pub(crate) user_cpu_nanos: u64,
    pub(crate) system_cpu_nanos: u64,
    /// Largest resident size reached by any single process.
    pub(crate) max_resident_memory_kib: u64,
    /// Bytes read from and written to storage. macOS counts operations instead.
    pub(crate) storage_bytes: Option<(u64, u64)>,
}

impl ResourceUsage {
    fn from_rusage(usage: &libc::rusage) -> Self {
        let max_resident = u64::try_from(usage.ru_maxrss).unwrap_or(0);
        Self {
            user_cpu_nanos: timeval_to_nanos(usage.ru_utime),
            system_cpu_nanos: timeval_to_nanos(usage.ru_stime),
            // macOS reports bytes, Linux reports KiB.
            max_resident_memory_kib: if cfg!(target_os = "macos") {
                max_resident / 1024
            } else {
                max_resident
            },
            storage_bytes: cfg!(target_os = "linux").then(|| {
                let bytes = |blocks| u64::try_from(blocks).unwrap_or(0).saturating_mul(512);
                (bytes(usage.ru_inblock), bytes(usage.ru_oublock))
            }),
        }
    }
}

/// Reaps the child if it has exited. The PID must not be used once this returns
/// `Some`, because the kernel may reuse it.
pub(crate) fn try_wait(pid: u32) -> io::Result<Option<(ExitStatus, ResourceUsage)>> {
    let pid = libc::pid_t::try_from(pid).map_err(io::Error::other)?;
    let mut status = 0;
    let mut usage = unsafe { std::mem::zeroed::<libc::rusage>() };
    loop {
        match unsafe { libc::wait4(pid, &mut status, libc::WNOHANG, &mut usage) } {
            0 => return Ok(None),
            -1 => {
                let error = io::Error::last_os_error();
                if error.kind() != io::ErrorKind::Interrupted {
                    return Err(error);
                }
            }
            _ => {
                return Ok(Some((
                    ExitStatus::from_raw(status),
                    ResourceUsage::from_rusage(&usage),
                )));
            }
        }
    }
}

/// RunLens's own peak resident size. Until the wrapped program calls `exec`, it
/// shares RunLens's memory and Linux carries that size into its `ru_maxrss`.
/// Call right after spawning, when `exec` has just happened.
pub(crate) fn own_peak_memory_kib() -> u64 {
    let mut usage = unsafe { std::mem::zeroed::<libc::rusage>() };
    if unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut usage) } != 0 {
        return 0;
    }
    ResourceUsage::from_rusage(&usage).max_resident_memory_kib
}

fn timeval_to_nanos(time: libc::timeval) -> u64 {
    let seconds = u64::try_from(time.tv_sec).unwrap_or(0);
    let micros = u64::try_from(time.tv_usec).unwrap_or(0);
    seconds
        .saturating_mul(1_000_000_000)
        .saturating_add(micros.saturating_mul(1_000))
}
