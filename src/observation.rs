use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::PathBuf;
use std::time::Duration;

use crate::child::ResourceUsage;
use crate::filesystem::FilesystemObservation;
use crate::formatting::{
    MAX_DETAIL_ITEMS, format_duration, format_examples, format_path_examples, pluralize,
    sanitize_process_text, signal_name,
};
use crate::network::{NetworkObservation, SocketRecord};

const EXCESSIVE_SCAN_PATHS: usize = 25;

pub(crate) struct ProcessObservation {
    root_pid: u32,
    primary: Option<ObservedProcess>,
    descendants: BTreeMap<u32, ObservedProcess>,
    peak_resident_memory_kib: Option<u64>,
    kernel_usage: Option<ResourceUsage>,
    /// Highest peak of any single process, if known to be the program's own.
    kernel_peak_memory_kib: Option<u64>,
    filesystem: FilesystemObservation,
    network: NetworkObservation,
    limitations: ObservationLimitations,
}

#[derive(Default)]
struct ObservationLimitations {
    process: bool,
    resources: bool,
    filesystem: bool,
    network: bool,
    working_directory: bool,
}

pub(crate) struct ProcessSnapshot {
    pub(crate) processes: HashMap<u32, ProcessInfo>,
    pub(crate) available: bool,
    pub(crate) unreadable_pids: HashSet<u32>,
}

pub(crate) trait ObservationBoundary {
    fn process_snapshot(&self, root_pid: u32, known_pids: &[u32]) -> ProcessSnapshot;
    fn file_descriptors(&self, pid: u32) -> Option<FileDescriptorSnapshot>;
    fn network_snapshot(&self, pid: u32) -> Option<NetworkSnapshot>;
}

pub(crate) struct FileDescriptor {
    pub(crate) path: PathBuf,
    pub(crate) directory: bool,
    pub(crate) read: bool,
    pub(crate) write: bool,
}

pub(crate) struct FileDescriptorSnapshot {
    pub(crate) descriptors: Vec<FileDescriptor>,
    pub(crate) limited: bool,
}

pub(crate) struct NetworkSnapshot {
    pub(crate) socket_ids: HashSet<u64>,
    pub(crate) sockets: HashMap<u64, SocketRecord>,
    pub(crate) limited: bool,
}

struct ObservedProcess {
    info: ProcessInfo,
    depth: usize,
    /// Parent in the latest snapshot; `info` keeps the original one for display.
    current_parent_pid: u32,
    /// Whether the latest snapshot still contained this process.
    present: bool,
}

#[derive(Clone)]
pub(crate) struct ProcessInfo {
    pub(crate) pid: u32,
    pub(crate) parent_pid: u32,
    /// Distinguishes processes that reuse a PID; only comparable for equality.
    pub(crate) start_time: Option<u64>,
    pub(crate) state: char,
    pub(crate) command: String,
    pub(crate) user_cpu_nanos: Option<u64>,
    pub(crate) system_cpu_nanos: Option<u64>,
    /// User and system CPU of children this process has already waited for.
    pub(crate) reaped_cpu_nanos: Option<(u64, u64)>,
    pub(crate) resident_memory_kib: Option<u64>,
    /// On Linux these include children this process has already waited for.
    pub(crate) read_storage_bytes: Option<u64>,
    pub(crate) write_storage_bytes: Option<u64>,
}

impl ProcessObservation {
    pub(crate) fn new(root_pid: u32, working_directory: Option<PathBuf>) -> Self {
        Self {
            root_pid,
            primary: None,
            descendants: BTreeMap::new(),
            peak_resident_memory_kib: None,
            kernel_usage: None,
            kernel_peak_memory_kib: None,
            filesystem: FilesystemObservation::new(working_directory),
            network: NetworkObservation::new(),
            limitations: ObservationLimitations::default(),
        }
    }

    pub(crate) fn observe<B: ObservationBoundary>(
        &mut self,
        boundary: &B,
        root_expected_alive: bool,
    ) {
        let known_pids = self.descendants.keys().copied().collect::<Vec<_>>();
        let snapshot = boundary.process_snapshot(self.root_pid, &known_pids);
        let snapshot_available = snapshot.available;
        let processes = snapshot.processes;
        let root_available = processes.contains_key(&self.root_pid);
        let known_process_unreadable = snapshot.unreadable_pids.contains(&self.root_pid)
            || self
                .descendants
                .keys()
                .any(|pid| snapshot.unreadable_pids.contains(pid));
        if !snapshot_available
            || !snapshot.unreadable_pids.is_empty()
            || known_process_unreadable
            || (root_expected_alive && !root_available)
        {
            self.limitations.process = true;
        }
        let mut current_tree = HashSet::new();

        if let Some(info) = processes.get(&self.root_pid) {
            current_tree.insert(self.root_pid);
            match &mut self.primary {
                Some(primary) => primary.update(info),
                None => {
                    self.primary = Some(ObservedProcess::new(info, 0));
                }
            }
        }

        let mut children = HashMap::<u32, Vec<u32>>::new();
        for info in processes.values() {
            children.entry(info.parent_pid).or_default().push(info.pid);
        }

        let mut pending = Vec::new();
        let mut seen = HashSet::new();
        for (pid, descendant) in &mut self.descendants {
            let current = processes
                .get(pid)
                .filter(|info| info.start_time == descendant.info.start_time);
            descendant.present = current.is_some() || snapshot.unreadable_pids.contains(pid);
            if let Some(info) = current {
                descendant.update(info);
                descendant.current_parent_pid = info.parent_pid;
                // Its parent may have exited, which breaks the path from the root.
                pending.push((*pid, descendant.depth));
                seen.insert(*pid);
                if root_available {
                    current_tree.insert(*pid);
                }
            }
        }
        pending.push((self.root_pid, 0));
        seen.insert(self.root_pid);

        while let Some((parent_pid, parent_depth)) = pending.pop() {
            let Some(child_pids) = children.get(&parent_pid) else {
                continue;
            };

            for child_pid in child_pids {
                if !seen.insert(*child_pid) {
                    continue;
                }

                let Some(info) = processes.get(child_pid) else {
                    continue;
                };
                if root_available {
                    current_tree.insert(*child_pid);
                }
                let depth = parent_depth + 1;
                match self.descendants.get_mut(child_pid) {
                    Some(descendant) => descendant.update(info),
                    None => {
                        self.descendants
                            .insert(*child_pid, ObservedProcess::new(info, depth));
                    }
                }
                pending.push((*child_pid, depth));
            }
        }

        if current_tree.iter().any(|pid| {
            processes.get(pid).is_some_and(|info| {
                info.is_alive()
                    && (info.user_cpu_nanos.is_none()
                        || info.system_cpu_nanos.is_none()
                        || info.resident_memory_kib.is_none())
            })
        }) {
            self.limitations.resources = true;
        }
        self.update_peak_memory(&processes, &current_tree);
        self.filesystem.observe(boundary, &processes, &current_tree);
        self.network.observe(boundary, &processes, &current_tree);
        self.limitations.filesystem |= self.filesystem.is_limited();
        self.limitations.network |= self.network.is_limited();
    }

    /// Adds the totals the kernel returned when the wrapped program was reaped.
    /// Call after the final `observe`.
    pub(crate) fn record_kernel_usage(&mut self, usage: ResourceUsage, own_peak_memory_kib: u64) {
        // A maximum within RunLens's own size may be RunLens's, inherited before `exec`.
        self.kernel_peak_memory_kib =
            Some(usage.max_resident_memory_kib).filter(|maximum| *maximum > own_peak_memory_kib);
        self.kernel_usage = Some(usage);
    }

    pub(crate) fn print_report<B: ObservationBoundary>(
        &mut self,
        boundary: &B,
        command: &str,
        duration: Duration,
        exit_code: Option<i32>,
        termination_signal: Option<i32>,
    ) {
        let known_pids = self.descendants.keys().copied().collect::<Vec<_>>();
        let snapshot = boundary.process_snapshot(self.root_pid, &known_pids);
        let known_process_unreadable = snapshot.unreadable_pids.contains(&self.root_pid)
            || self
                .descendants
                .keys()
                .any(|pid| snapshot.unreadable_pids.contains(pid));
        let process_snapshot_available =
            snapshot.available && !known_process_unreadable && self.primary.is_some();
        let processes = snapshot.processes;
        if !process_snapshot_available {
            self.limitations.process = true;
            self.limitations.resources = true;
        }
        self.network
            .observe_pids(boundary, &processes, self.descendants.keys().copied());
        self.limitations.network |= self.network.is_limited();
        let read_bytes = self.aggregate_storage_bytes(true);
        let write_bytes = self.aggregate_storage_bytes(false);
        self.limitations.filesystem |= read_bytes.is_none() || write_bytes.is_none();
        self.limitations.working_directory |= !self.filesystem.has_working_directory();

        print_line!("\nRunLens report");
        print_line!("Command: {command}");
        print_line!("Duration and resources:");
        print_line!("  Duration: {}", format_duration(duration));
        match (exit_code, termination_signal) {
            (Some(code), _) => print_line!("  Exit status: {code}"),
            (None, Some(signal)) => print_line!(
                "  Exit status: terminated by signal {} ({signal})",
                signal_name(signal)
            ),
            (None, None) => print_line!("  Exit status: terminated by signal"),
        }
        self.print_resource_report();

        print_line!("Processes:");
        self.print_process_report(&processes, process_snapshot_available);

        print_line!("Filesystem:");
        self.filesystem.print_report(read_bytes, write_bytes);

        print_line!("Network:");
        self.network
            .print_report(&processes, process_snapshot_available);

        self.print_observation_limitations();
        self.print_findings(&processes, exit_code);
    }

    fn print_process_report(
        &self,
        processes: &HashMap<u32, ProcessInfo>,
        process_snapshot_available: bool,
    ) {
        let descendant_label = pluralize(self.descendants.len(), "descendant", "descendants");
        if process_snapshot_available {
            print_line!(
                "  Process count: {} {descendant_label}",
                self.descendants.len()
            );
        } else {
            print_line!("  Process count: unavailable");
        }
        print_line!("  Process tree:");
        if let Some(primary) = &self.primary {
            primary.print(1);
        } else {
            print_line!("    - primary process unavailable");
        }
        for descendant in self.descendants.values() {
            descendant.print(descendant.depth + 1);
        }

        if process_snapshot_available {
            let survivors = self
                .descendants
                .values()
                .filter(|descendant| {
                    processes
                        .get(&descendant.info.pid)
                        .is_some_and(ProcessInfo::is_alive)
                })
                .collect::<Vec<_>>();
            print_line!("  Surviving descendants: {}", survivors.len());
            for survivor in survivors {
                survivor.print(2);
            }
        } else {
            print_line!("  Surviving descendants: unavailable");
        }
    }

    fn print_resource_report(&self) {
        print_line!("  Resource usage:");
        match self.aggregate_cpu_millis(true) {
            Some(milliseconds) => print_line!("    Aggregate user CPU: {milliseconds} ms"),
            None => print_line!("    Aggregate user CPU: unavailable"),
        }
        match self.aggregate_cpu_millis(false) {
            Some(milliseconds) => print_line!("    Aggregate system CPU: {milliseconds} ms"),
            None => print_line!("    Aggregate system CPU: unavailable"),
        }
        // The kernel's peak holds even when a process could not be sampled.
        let sampled_peak = self
            .peak_resident_memory_kib
            .filter(|_| !self.limitations.resources);
        match sampled_peak.max(self.kernel_peak_memory_kib) {
            Some(kib) => print_line!("    Peak aggregate resident memory: {kib} KiB"),
            None => print_line!("    Peak aggregate resident memory: unavailable"),
        }
    }

    fn print_observation_limitations(&self) {
        let mut limitations = Vec::new();
        if self.limitations.process {
            limitations.push(
                "process metadata was unavailable or incomplete; process counts and survivor checks may miss activity",
            );
        }
        if self.limitations.resources {
            limitations.push(
                "CPU or memory counters were unavailable for part of the observed process tree",
            );
        }
        if self.limitations.filesystem {
            limitations.push(
                "filesystem descriptors or I/O counters were unavailable; path and byte totals may be incomplete",
            );
        }
        if self.limitations.network {
            limitations.push(
                "network metadata was unavailable or restricted; connection activity may be incomplete",
            );
        }
        if self.limitations.working_directory {
            limitations.push(
                "working-directory boundary was unavailable; inside/outside path classification may be incomplete",
            );
        }

        if limitations.is_empty() {
            print_line!("Observation limitations: none");
        } else {
            print_line!("Observation limitations:");
            for limitation in limitations {
                print_line!("  - {limitation}");
            }
        }
    }

    fn print_findings(&self, processes: &HashMap<u32, ProcessInfo>, exit_code: Option<i32>) {
        let mut findings = Vec::new();

        let survivors = self
            .descendants
            .values()
            .filter(|descendant| {
                processes
                    .get(&descendant.info.pid)
                    .is_some_and(ProcessInfo::is_alive)
            })
            .collect::<Vec<_>>();
        for survivor in survivors {
            findings.push(format!(
                "surviving descendant PID {} ({}) remains alive; inspect or stop it after confirming it is not needed",
                survivor.info.pid,
                sanitize_process_text(&survivor.info.command),
            ));
        }

        let scanned_paths = self.filesystem.scanned_path_count();
        if scanned_paths >= EXCESSIVE_SCAN_PATHS {
            findings.push(format!(
                "excessive file/directory scanning: {scanned_paths} distinct paths observed; inspect the command's scan scope"
            ));
        }

        let outside_paths = self.filesystem.outside_paths();
        if !outside_paths.is_empty() {
            findings.push(format!(
                "activity outside working directory: {} path(s) observed; verify each path is expected ({})",
                outside_paths.len(),
                format_path_examples(&outside_paths),
            ));
        }

        let sensitive_paths = self.filesystem.sensitive_paths();
        if !sensitive_paths.is_empty() {
            findings.push(format!(
                "sensitive path access: {} path(s) observed; review permissions and data exposure ({})",
                sensitive_paths.len(),
                format_path_examples(&sensitive_paths),
            ));
        }

        let remote_connections = self.network.remote_connections();
        if !remote_connections.is_empty() {
            let endpoints = remote_connections
                .iter()
                .take(MAX_DETAIL_ITEMS)
                .map(|connection| {
                    format!(
                        "{} {}",
                        connection.protocol_label(),
                        connection.remote_endpoint()
                    )
                })
                .collect::<Vec<_>>();
            findings.push(format!(
                "remote/unexpected network activity: {} connection(s) observed; verify destination and port ({})",
                remote_connections.len(),
                format_examples(&endpoints, remote_connections.len()),
            ));
        }

        if let Some(code) = exit_code.filter(|code| *code != 0) {
            findings.push(format!(
                "command exited with status {code}; inspect command output and the findings above"
            ));
        }

        if findings.is_empty() {
            print_line!("Notable findings: none");
        } else {
            print_line!("Notable findings:");
            for finding in findings {
                print_line!("  - {finding}");
            }
        }
    }

    /// CPU used by the wrapped program and its descendants.
    ///
    /// The kernel total covers everything that was waited for, however short-lived.
    /// Descendants that survived or were orphaned are missing from it, so their
    /// last sampled counters are added.
    fn aggregate_cpu_millis(&self, user: bool) -> Option<u64> {
        let usage = self.kernel_usage?;
        let mut total = if user {
            usage.user_cpu_nanos
        } else {
            usage.system_cpu_nanos
        };
        for descendant in self.descendants.values() {
            if self.was_waited_for(descendant) {
                continue;
            }
            let (reaped_user, reaped_system) = descendant.info.reaped_cpu_nanos.unwrap_or((0, 0));
            total = total
                .checked_add(descendant.cpu_nanos(user)?)?
                .checked_add(if user { reaped_user } else { reaped_system })?;
        }

        // A parent that ignores SIGCHLD leaves its children out of the kernel total,
        // so never report less than the samples show.
        let sampled = self
            .primary
            .iter()
            .chain(self.descendants.values())
            .filter_map(|process| process.cpu_nanos(user))
            .fold(0_u64, u64::saturating_add);
        Some(total.max(sampled) / 1_000_000)
    }

    /// Storage I/O of the wrapped program and its descendants, combined as for CPU.
    fn aggregate_storage_bytes(&self, read: bool) -> Option<u64> {
        let sampled = |process: &ObservedProcess| {
            if read {
                process.info.read_storage_bytes
            } else {
                process.info.write_storage_bytes
            }
        };
        let add = |total: u64, process| total.checked_add(sampled(process)?);
        match self.kernel_usage?.storage_bytes {
            Some((read_bytes, write_bytes)) => self
                .descendants
                .values()
                .filter(|descendant| !self.was_waited_for(descendant))
                .try_fold(if read { read_bytes } else { write_bytes }, add),
            None => self
                .primary
                .iter()
                .chain(self.descendants.values())
                .try_fold(0, add),
        }
    }

    /// Whether the descendant exited under a parent in the observed tree, which
    /// puts its usage in that parent's total.
    fn was_waited_for(&self, descendant: &ObservedProcess) -> bool {
        !descendant.present
            && (descendant.current_parent_pid == self.root_pid
                || self
                    .descendants
                    .contains_key(&descendant.current_parent_pid))
    }

    fn update_peak_memory(
        &mut self,
        processes: &HashMap<u32, ProcessInfo>,
        current_tree: &HashSet<u32>,
    ) {
        if current_tree.is_empty() {
            return;
        }
        let Some(total) = current_tree.iter().try_fold(0_u64, |total, pid| {
            total.checked_add(processes.get(pid)?.resident_memory_kib?)
        }) else {
            return;
        };

        self.peak_resident_memory_kib = Some(
            self.peak_resident_memory_kib
                .map_or(total, |peak| peak.max(total)),
        );
    }
}

impl ObservedProcess {
    fn new(info: &ProcessInfo, depth: usize) -> Self {
        Self {
            info: info.clone(),
            depth,
            current_parent_pid: info.parent_pid,
            present: true,
        }
    }

    fn cpu_nanos(&self, user: bool) -> Option<u64> {
        if user {
            self.info.user_cpu_nanos
        } else {
            self.info.system_cpu_nanos
        }
    }

    fn update(&mut self, info: &ProcessInfo) {
        self.info.state = info.state;
        self.info.start_time = info.start_time;
        self.info.command.clone_from(&info.command);
        if info.user_cpu_nanos.is_some() {
            self.info.user_cpu_nanos = info.user_cpu_nanos;
        }
        if info.system_cpu_nanos.is_some() {
            self.info.system_cpu_nanos = info.system_cpu_nanos;
        }
        // macOS starts these again from zero on `exec`.
        self.info.reaped_cpu_nanos = self.info.reaped_cpu_nanos.max(info.reaped_cpu_nanos);
        if info.resident_memory_kib.is_some() {
            self.info.resident_memory_kib = info.resident_memory_kib;
        }
        if info.read_storage_bytes.is_some() {
            self.info.read_storage_bytes = info.read_storage_bytes;
        }
        if info.write_storage_bytes.is_some() {
            self.info.write_storage_bytes = info.write_storage_bytes;
        }
    }

    fn print(&self, depth: usize) {
        let indent = "  ".repeat(depth);
        print_line!(
            "{indent}- PID {} (parent PID {}): {}",
            self.info.pid,
            self.info.parent_pid,
            self.info.command
        );
    }
}

impl ProcessInfo {
    pub(crate) fn is_alive(&self) -> bool {
        !matches!(self.state, 'Z' | 'X')
    }
}
