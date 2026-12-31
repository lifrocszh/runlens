#[cfg(target_os = "linux")]
use std::collections::{HashMap, HashSet};
#[cfg(target_os = "linux")]
use std::ffi::OsStr;
#[cfg(target_os = "linux")]
use std::fs;
#[cfg(target_os = "linux")]
use std::io;
#[cfg(target_os = "linux")]
use std::os::raw::{c_int, c_long};
#[cfg(target_os = "linux")]
use std::os::unix::{ffi::OsStrExt, fs::MetadataExt};
#[cfg(target_os = "linux")]
use std::path::{Path, PathBuf};

#[cfg(target_os = "linux")]
use crate::formatting::{format_process_command, sanitize_process_text};
#[cfg(target_os = "linux")]
use crate::network::{read_network_sockets, read_socket_inodes};
#[cfg(target_os = "linux")]
use crate::observation::{
    FileDescriptor, FileDescriptorSnapshot, NetworkSnapshot, ObservationBoundary, ProcessInfo,
    ProcessSnapshot,
};

#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
pub(crate) use macos::{MacOsObservationBoundary, holds_terminal_master};

#[cfg(target_os = "linux")]
pub(crate) struct LinuxObservationBoundary {
    /// Children RunLens already had, when a shell with background jobs `exec`s it.
    earlier_children: HashSet<u32>,
}

#[cfg(target_os = "linux")]
pub(crate) fn new_observation_boundary() -> LinuxObservationBoundary {
    // Descendants whose parent exits become children of RunLens instead of PID 1.
    // Without this, a daemon that starts between two samples is never found.
    unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1) };
    LinuxObservationBoundary {
        earlier_children: current_processes()
            .processes
            .into_values()
            .filter(|info| info.parent_pid == std::process::id())
            .map(|info| info.pid)
            .collect(),
    }
}
#[cfg(target_os = "macos")]
pub(crate) fn new_observation_boundary() -> MacOsObservationBoundary {
    MacOsObservationBoundary
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
compile_error!("RunLens currently supports Linux and macOS");

#[cfg(target_os = "linux")]
unsafe extern "C" {
    fn sysconf(name: c_int) -> c_long;
}

#[cfg(target_os = "linux")]
const SC_CLK_TCK: c_int = 2;

#[cfg(target_os = "linux")]
fn read_fd_access(fd_path: &Path) -> io::Result<(bool, bool)> {
    let invalid = || io::Error::from(io::ErrorKind::InvalidData);
    let fd = fd_path.file_name().ok_or_else(invalid)?;
    let process_directory = fd_path
        .parent()
        .and_then(Path::parent)
        .ok_or_else(invalid)?;
    let fdinfo = fs::read_to_string(process_directory.join("fdinfo").join(fd))?;
    let flags = fdinfo
        .lines()
        .find_map(|line| u32::from_str_radix(line.strip_prefix("flags:")?.trim(), 8).ok())
        .ok_or_else(invalid)?;

    if flags & libc::O_PATH as u32 != 0 {
        return Ok((false, false)); // Names the file without giving access to it.
    }
    match flags & 0o3 {
        0 => Ok((true, false)),
        1 => Ok((false, true)),
        2 => Ok((true, true)),
        _ => Err(invalid()),
    }
}

/// Reads one `/proc/PID/fd` entry, or `None` if it is not a file or directory.
#[cfg(target_os = "linux")]
fn read_file_descriptor(fd_path: &Path) -> io::Result<Option<FileDescriptor>> {
    let target = fs::read_link(fd_path)?;
    let metadata = fs::metadata(fd_path)?;
    let in_memory = target.as_os_str().as_bytes().starts_with(b"/memfd:");
    if in_memory || !metadata.is_file() && !metadata.is_dir() {
        return Ok(None);
    }
    let (read, write) = read_fd_access(fd_path)?;
    // The kernel marks deleted files, but a file can also have such a name.
    let path = match target.as_os_str().as_bytes().strip_suffix(b" (deleted)") {
        Some(path) if metadata.nlink() == 0 => PathBuf::from(OsStr::from_bytes(path)),
        _ => target,
    };
    let number = fd_path
        .file_name()
        .and_then(|name| name.to_str()?.parse().ok())
        .ok_or(io::ErrorKind::InvalidData)?;
    Ok(Some(FileDescriptor {
        number,
        path,
        directory: metadata.is_dir(),
        read,
        write,
    }))
}

#[cfg(target_os = "linux")]
impl ObservationBoundary for LinuxObservationBoundary {
    fn process_snapshot(&self, root_pid: u32, known_pids: &[u32]) -> ProcessSnapshot {
        let mut snapshot = current_processes();
        snapshot.adopted_pids = snapshot
            .processes
            .values()
            .filter(|info| info.parent_pid == std::process::id() && info.pid != root_pid)
            .map(|info| info.pid)
            .filter(|pid| !self.earlier_children.contains(pid))
            .collect();

        // Finding children takes one read per process on the machine. Read the
        // rest only for the processes that matter.
        let mut children = HashMap::<u32, Vec<u32>>::new();
        for info in snapshot.processes.values() {
            children.entry(info.parent_pid).or_default().push(info.pid);
        }
        let mut pending = vec![root_pid];
        pending.extend_from_slice(known_pids);
        pending.extend_from_slice(&snapshot.adopted_pids);
        let mut processes = HashMap::new();
        while let Some(pid) = pending.pop() {
            if let Some(mut info) = snapshot.processes.remove(&pid) {
                read_process_details(&mut info);
                processes.insert(pid, info);
                pending.extend(children.remove(&pid).unwrap_or_default());
            }
        }
        snapshot.processes = processes;
        snapshot
    }

    fn file_descriptors(&self, pid: u32) -> Option<FileDescriptorSnapshot> {
        let mut snapshot = FileDescriptorSnapshot {
            descriptors: Vec::new(),
            limited: false,
        };
        let entries = match fs::read_dir(format!("{}/fd", process_directory(pid))) {
            Ok(entries) => entries,
            Err(error) => return process_exited(&error).then_some(snapshot),
        };
        for entry in entries {
            match entry.and_then(|entry| read_file_descriptor(&entry.path())) {
                Ok(Some(descriptor)) => snapshot.descriptors.push(descriptor),
                Ok(None) => {}
                Err(error) => snapshot.limited |= !process_exited(&error),
            }
        }
        Some(snapshot)
    }

    fn network_snapshot(&self, pid: u32) -> Option<NetworkSnapshot> {
        let (inodes, inode_limited) = read_socket_inodes(pid)?;
        let (sockets, socket_limited) = read_network_sockets(pid)?;
        Some(NetworkSnapshot {
            socket_ids: inodes,
            sockets,
            limited: inode_limited || socket_limited,
        })
    }
}

#[cfg(target_os = "linux")]
fn current_processes() -> ProcessSnapshot {
    let Ok(entries) = fs::read_dir("/proc") else {
        return ProcessSnapshot {
            processes: HashMap::new(),
            available: false,
            unreadable_pids: HashSet::new(),
            adopted_pids: Vec::new(),
        };
    };

    let mut processes = HashMap::new();
    let mut unreadable_pids = HashSet::new();
    for entry in entries.filter_map(Result::ok) {
        let Some(pid) = entry.file_name().to_string_lossy().parse().ok() else {
            continue;
        };
        match read_process_info(pid) {
            Some(info) => {
                processes.insert(pid, info);
            }
            None if fs::exists(format!("/proc/{pid}/stat")).unwrap_or(true) => {
                unreadable_pids.insert(pid);
            }
            None => {} // Exited since the directory was listed.
        }
    }
    ProcessSnapshot {
        processes,
        available: true,
        unreadable_pids,
        adopted_pids: Vec::new(),
    }
}

/// `/proc/PID`, or the directory of another thread if the first one has exited.
/// The kernel then shows no memory, files or command under `/proc/PID` itself.
#[cfg(target_os = "linux")]
pub(crate) fn process_directory(pid: u32) -> String {
    let directory = format!("/proc/{pid}");
    let first_thread_exited = fs::read_link(format!("{directory}/exe"))
        .is_err_and(|error| error.kind() == io::ErrorKind::NotFound);
    if !first_thread_exited {
        return directory;
    }
    fs::read_dir(format!("{directory}/task"))
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .find(|thread| *thread.file_name() != *pid.to_string())
        .map_or(directory, |thread| thread.path().display().to_string())
}

/// Reads what `/proc/PID/stat` holds; `read_process_details` adds the rest.
#[cfg(target_os = "linux")]
fn read_process_info(pid: u32) -> Option<ProcessInfo> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let command_end = stat.rfind(") ")?;
    let command_start = stat.find('(')? + 1;
    let fields = stat[command_end + 2..]
        .split_whitespace()
        .collect::<Vec<_>>();
    let mut state = fields.first()?.chars().next()?;
    let threads = fields.get(17).and_then(|value| value.parse::<u32>().ok());
    if state == 'Z' && threads > Some(1) {
        state = 'S'; // Only the first thread has exited; the program still runs.
    }
    let parent_pid = fields.get(1)?.parse().ok()?;
    let read_ticks = |index: usize| cpu_ticks_to_nanos(fields.get(index)?.parse().ok()?);
    let user_cpu_nanos = read_ticks(11);
    let system_cpu_nanos = read_ticks(12);
    let reaped_cpu_nanos = read_ticks(13).zip(read_ticks(14));
    let start_time = fields.get(19).and_then(|value| value.parse().ok());
    let comm = &stat[command_start..command_end];
    Some(ProcessInfo {
        pid,
        parent_pid,
        start_time,
        state,
        command: format!("[{}]", sanitize_process_text(comm)),
        user_cpu_nanos,
        system_cpu_nanos,
        reaped_cpu_nanos,
        resident_memory_kib: None,
        read_storage_bytes: None,
        write_storage_bytes: None,
    })
}

#[cfg(target_os = "linux")]
fn read_process_details(info: &mut ProcessInfo) {
    let directory = process_directory(info.pid);
    if let Some(command) = read_command_line(&directory) {
        info.command = command;
    }
    info.resident_memory_kib = read_resident_memory_kib(&directory);
    (info.read_storage_bytes, info.write_storage_bytes) = read_process_io(info.pid);
}

#[cfg(target_os = "linux")]
fn read_process_io(pid: u32) -> (Option<u64>, Option<u64>) {
    let Ok(io) = fs::read_to_string(format!("/proc/{pid}/io")) else {
        return (None, None);
    };

    let mut read_storage_bytes = None;
    let mut write_storage_bytes = None;
    for line in io.lines() {
        let mut fields = line.split_whitespace();
        match fields.next() {
            Some("read_bytes:") => {
                read_storage_bytes = fields.next().and_then(|value| value.parse().ok())
            }
            Some("write_bytes:") => {
                write_storage_bytes = fields.next().and_then(|value| value.parse().ok())
            }
            _ => {}
        }
    }
    (read_storage_bytes, write_storage_bytes)
}

#[cfg(target_os = "linux")]
fn read_resident_memory_kib(directory: &str) -> Option<u64> {
    let status = match fs::read_to_string(format!("{directory}/status")) {
        Ok(status) => status,
        Err(error) => return process_exited(&error).then_some(0),
    };
    let Some(value) = status.lines().find_map(|line| line.strip_prefix("VmRSS:")) else {
        // Zombies and exiting processes have already released their memory.
        return Some(0);
    };
    value.trim().strip_suffix(" kB")?.parse().ok()
}

/// Whether reading a `/proc` entry failed because the process, or the descriptor,
/// is gone. That is normal activity, not a restriction on what RunLens can see.
#[cfg(target_os = "linux")]
pub(crate) fn process_exited(error: &io::Error) -> bool {
    matches!(error.raw_os_error(), Some(libc::ENOENT | libc::ESRCH))
}

#[cfg(target_os = "linux")]
fn read_command_line(directory: &str) -> Option<String> {
    let bytes = fs::read(format!("{directory}/cmdline")).ok()?;
    format_process_command(bytes.split(|byte| *byte == 0))
}

#[cfg(target_os = "linux")]
pub(crate) fn clock_ticks_per_second() -> Option<u64> {
    static TICKS: std::sync::OnceLock<Option<u64>> = std::sync::OnceLock::new();
    *TICKS.get_or_init(|| {
        let ticks = unsafe { sysconf(SC_CLK_TCK) };
        u64::try_from(ticks).ok().filter(|ticks| *ticks > 0)
    })
}

#[cfg(target_os = "linux")]
fn cpu_ticks_to_nanos(ticks: u64) -> Option<u64> {
    let ticks_per_second = clock_ticks_per_second()?;
    let nanos = u128::from(ticks)
        .checked_mul(1_000_000_000)?
        .checked_div(u128::from(ticks_per_second))?;
    u64::try_from(nanos).ok()
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn snapshot_holds_only_the_wrapped_process_tree() {
        let boundary = LinuxObservationBoundary {
            // Children of other tests are not this snapshot's concern.
            earlier_children: current_processes().processes.into_keys().collect(),
        };
        let own_pid = std::process::id();
        let snapshot = boundary.process_snapshot(own_pid, &[]);
        assert!(snapshot.processes[&own_pid].resident_memory_kib > Some(0));
        assert!(
            !snapshot
                .processes
                .contains_key(&std::os::unix::process::parent_id())
        );
    }
}
