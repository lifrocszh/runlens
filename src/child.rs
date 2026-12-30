//! Reaps the wrapped program with `wait4`, which also returns the kernel's
//! resource totals for it and every descendant that was waited for.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::process::ExitStatusExt;
use std::process::ExitStatus;
use std::time::Duration;

#[derive(Clone, Copy, Default)]
pub(crate) struct ResourceUsage {
    pub(crate) user_cpu_nanos: u64,
    pub(crate) system_cpu_nanos: u64,
    /// Largest resident size reached by any single process.
    pub(crate) max_resident_memory_kib: u64,
    /// Bytes read from and written to storage. macOS counts operations instead.
    pub(crate) storage_bytes: Option<(u64, u64)>,
}

impl ResourceUsage {
    /// Combines the usage of two processes that were reaped separately.
    pub(crate) fn add(&mut self, other: &Self) {
        self.user_cpu_nanos = self.user_cpu_nanos.saturating_add(other.user_cpu_nanos);
        self.system_cpu_nanos = self.system_cpu_nanos.saturating_add(other.system_cpu_nanos);
        self.max_resident_memory_kib = self
            .max_resident_memory_kib
            .max(other.max_resident_memory_kib);
        if let (Some(own), Some(other)) = (&mut self.storage_bytes, other.storage_bytes) {
            own.0 = own.0.saturating_add(other.0);
            own.1 = own.1.saturating_add(other.1);
        }
    }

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

/// Wakes RunLens as soon as the wrapped program exits, so that the reported
/// duration is not rounded up to the next sample.
pub(crate) struct ExitWatch {
    /// A pidfd on Linux, a kqueue on macOS. `None` falls back to sleeping.
    descriptor: Option<OwnedFd>,
}

impl ExitWatch {
    #[cfg(target_os = "linux")]
    pub(crate) fn new(pid: u32) -> Self {
        // Close-on-exec is always set. Fails before Linux 5.3.
        let descriptor = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0) };
        Self {
            descriptor: (descriptor >= 0)
                .then(|| unsafe { OwnedFd::from_raw_fd(descriptor as libc::c_int) }),
        }
    }

    /// Waits for the exit, a signal or the timeout, whichever comes first.
    #[cfg(target_os = "linux")]
    pub(crate) fn wait(&self, timeout: Duration) {
        let Some(descriptor) = &self.descriptor else {
            return std::thread::sleep(timeout);
        };
        let mut poll = libc::pollfd {
            fd: descriptor.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        unsafe { libc::poll(&mut poll, 1, timeout.as_millis() as libc::c_int) };
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn new(pid: u32) -> Self {
        let descriptor = unsafe { libc::kqueue() };
        if descriptor < 0 {
            return Self { descriptor: None };
        }
        let descriptor = unsafe { OwnedFd::from_raw_fd(descriptor) };
        let exit = libc::kevent {
            ident: pid as libc::uintptr_t,
            filter: libc::EVFILT_PROC,
            flags: libc::EV_ADD,
            fflags: libc::NOTE_EXIT,
            data: 0,
            udata: std::ptr::null_mut(),
        };
        // Fails if the program has already exited; the caller then sleeps once.
        let added = unsafe {
            libc::kevent(
                descriptor.as_raw_fd(),
                &exit,
                1,
                std::ptr::null_mut(),
                0,
                std::ptr::null(),
            )
        };
        Self {
            descriptor: (added == 0).then_some(descriptor),
        }
    }

    /// Waits for the exit, a signal or the timeout, whichever comes first.
    #[cfg(target_os = "macos")]
    pub(crate) fn wait(&self, timeout: Duration) {
        let Some(descriptor) = &self.descriptor else {
            return std::thread::sleep(timeout);
        };
        let timeout = libc::timespec {
            tv_sec: timeout.as_secs() as libc::time_t,
            tv_nsec: timeout.subsec_nanos() as libc::c_long,
        };
        unsafe {
            let mut event = std::mem::zeroed::<libc::kevent>();
            libc::kevent(
                descriptor.as_raw_fd(),
                std::ptr::null(),
                0,
                &mut event,
                1,
                &timeout,
            );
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
