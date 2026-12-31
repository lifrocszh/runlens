use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::OsString;
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;
use std::time::Duration;

use crate::child::ResourceUsage;
use crate::filesystem::FilesystemObservation;
use crate::formatting::{
    MAX_DETAIL_ITEMS, format_duration, format_examples, format_path_examples,
    format_process_command, format_signal, pluralize, truncate,
};
use crate::network::{NetworkObservation, SocketRecord};

const EXCESSIVE_SCAN_PATHS: usize = 25;
const MAX_LISTED_PROCESSES: usize = 50;
const MAX_TREE_INDENT: usize = 20;

pub(crate) struct ProcessObservation {
    root_pid: u32,
    root_command: Option<String>,
    primary: Option<ObservedProcess>,
    descendants: BTreeMap<u32, ObservedProcess>,
    peak_resident_memory_kib: Option<u64>,
    kernel_usage: Option<ResourceUsage>,
    /// Usage of orphans that RunLens reaped before the wrapped program exited.
    orphan_usage: Vec<ResourceUsage>,
    /// Highest peak of any single process, if known to be the program's own.
    kernel_peak_memory_kib: Option<u64>,
    filesystem: FilesystemObservation,
    network: NetworkObservation,
    limitations: ObservationLimitations,
    /// Whether the latest snapshot covered every known process.
    snapshot_complete: bool,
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
    /// Descendants of the wrapped program that are now children of RunLens.
    pub(crate) adopted_pids: Vec<u32>,
}

pub(crate) trait ObservationBoundary {
    fn process_snapshot(&self, root_pid: u32, known_pids: &[u32]) -> ProcessSnapshot;
    fn file_descriptors(&self, pid: u32) -> Option<FileDescriptorSnapshot>;
    fn network_snapshot(&self, pid: u32) -> Option<NetworkSnapshot>;
}

pub(crate) struct FileDescriptor {
    pub(crate) number: u32,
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
    /// Whether RunLens reaped this process itself, as an orphan.
    reaped: bool,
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
    /// `arguments` are those the wrapped program was started with.
    pub(crate) fn new(
        root_pid: u32,
        arguments: &[OsString],
        working_directory: Option<PathBuf>,
        own_descriptors: Vec<FileDescriptor>,
    ) -> Self {
        Self {
            root_pid,
            root_command: format_process_command(
                arguments.iter().map(|argument| argument.as_bytes()),
            ),
            primary: None,
            descendants: BTreeMap::new(),
            peak_resident_memory_kib: None,
            kernel_usage: None,
            orphan_usage: Vec::new(),
            kernel_peak_memory_kib: None,
            filesystem: FilesystemObservation::new(working_directory, own_descriptors),
            network: NetworkObservation::new(),
            limitations: ObservationLimitations::default(),
            snapshot_complete: false,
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
                    let mut primary = ObservedProcess::new(info, 0);
                    // It may already have exited and lost its arguments.
                    if let Some(command) = self.root_command.take_if(|_| !info.is_alive()) {
                        primary.info.command = command;
                    }
                    self.primary = Some(primary);
                }
            }
        }

        self.snapshot_complete =
            snapshot_available && !known_process_unreadable && self.primary.is_some();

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
                current_tree.insert(*pid);
            }
        }
        for pid in &snapshot.adopted_pids {
            if let Some(info) = processes.get(pid).filter(|_| seen.insert(*pid)) {
                self.descendants.insert(*pid, ObservedProcess::new(info, 1));
                pending.push((*pid, 1));
                current_tree.insert(*pid);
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
                current_tree.insert(*child_pid);
                let depth = parent_depth + 1;
                match self.descendants.get_mut(child_pid) {
                    Some(descendant) => {
                        descendant.update(info);
                        descendant.reaped = false;
                    }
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

    /// Orphans that have exited and wait for RunLens to reap them.
    pub(crate) fn exited_orphans(&self) -> Vec<u32> {
        self.descendants
            .iter()
            .filter(|(_, descendant)| {
                descendant.present
                    && descendant.info.state == 'Z'
                    && descendant.current_parent_pid == std::process::id()
            })
            .map(|(pid, _)| *pid)
            .collect()
    }

    /// Adds the totals the kernel returned when RunLens reaped an orphan.
    pub(crate) fn record_orphan_usage(&mut self, pid: u32, usage: ResourceUsage) {
        if let Some(descendant) = self.descendants.get_mut(&pid) {
            descendant.present = false;
            descendant.reaped = true;
        }
        self.orphan_usage.push(usage);
    }

    /// Adds the totals the kernel returned when the wrapped program was reaped.
    /// Call after the final `observe`.
    pub(crate) fn record_kernel_usage(
        &mut self,
        mut usage: ResourceUsage,
        own_peak_memory_kib: u64,
    ) {
        for orphan in &self.orphan_usage {
            usage.add(orphan);
        }
        // A maximum within RunLens's own size may be RunLens's, inherited before `exec`.
        self.kernel_peak_memory_kib =
            Some(usage.max_resident_memory_kib).filter(|maximum| *maximum > own_peak_memory_kib);
        self.kernel_usage = Some(usage);
    }

    pub(crate) fn print_report(
        &mut self,
        command: &str,
        duration: Duration,
        exit_code: Option<i32>,
        termination_signal: Option<i32>,
    ) {
        if !self.snapshot_complete {
            self.limitations.process = true;
            self.limitations.resources = true;
        }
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
                "  Exit status: terminated by signal {}",
                format_signal(signal)
            ),
            (None, None) => print_line!("  Exit status: terminated by signal"),
        }
        self.print_resource_report();

        print_line!("Processes:");
        self.print_process_report();

        print_line!("Filesystem:");
        self.filesystem.print_report(read_bytes, write_bytes);

        print_line!("Network:");
        self.network
            .print_report(self.snapshot_complete.then(|| self.survivors()).as_deref());

        self.print_observation_limitations();
        self.print_findings(exit_code);
    }

    /// Descendants that were still running in the latest snapshot.
    fn survivors(&self) -> Vec<&ProcessInfo> {
        self.descendants
            .values()
            .filter(|descendant| descendant.present && descendant.info.is_alive())
            .map(|descendant| &descendant.info)
            .collect()
    }

    /// The process tree with each process listed under its parent.
    fn process_tree(&self) -> Vec<String> {
        let mut children = BTreeMap::<u32, Vec<&ProcessInfo>>::new();
        let mut roots = self
            .primary
            .iter()
            .map(|primary| &primary.info)
            .collect::<Vec<_>>();
        for descendant in self.descendants.values() {
            let info = &descendant.info;
            if info.parent_pid == self.root_pid || self.descendants.contains_key(&info.parent_pid) {
                children.entry(info.parent_pid).or_default().push(info);
            } else {
                roots.push(info); // An orphan whose parent was never seen.
            }
        }

        let mut lines = Vec::new();
        let mut pending = roots
            .into_iter()
            .rev()
            .map(|info| (info, 1))
            .collect::<Vec<_>>();
        while let Some((info, depth)) = pending.pop() {
            lines.push(info.describe(depth));
            // Removing them also ends any cycle that reused PIDs could form.
            for child in children.remove(&info.pid).into_iter().flatten().rev() {
                pending.push((child, depth + 1));
            }
        }
        limit_lines(lines)
    }

    fn print_process_report(&self) {
        let descendant_label = pluralize(self.descendants.len(), "descendant", "descendants");
        if self.snapshot_complete {
            print_line!(
                "  Process count: {} {descendant_label}",
                self.descendants.len()
            );
        } else {
            print_line!("  Process count: unavailable");
        }
        print_line!("  Process tree:");
        if self.primary.is_none() {
            print_line!("    - primary process unavailable");
        }
        for line in self.process_tree() {
            print_line!("{line}");
        }

        if self.snapshot_complete {
            let survivors = self.survivors();
            print_line!("  Surviving descendants: {}", survivors.len());
            for line in limit_lines(survivors.iter().map(|info| info.describe(2)).collect()) {
                print_line!("{line}");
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
        match self
            .peak_resident_memory_kib
            .max(self.kernel_peak_memory_kib)
        {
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

    fn print_findings(&self, exit_code: Option<i32>) {
        let mut findings = Vec::new();

        let survivors = self.survivors();
        for survivor in survivors.iter().take(MAX_DETAIL_ITEMS) {
            findings.push(format!(
                "surviving descendant PID {} ({}) remains alive; inspect or stop it after confirming it is not needed",
                survivor.pid,
                truncate(&survivor.command),
            ));
        }

        if survivors.len() > MAX_DETAIL_ITEMS {
            findings.push(format!(
                "... {} more surviving descendants",
                survivors.len() - MAX_DETAIL_ITEMS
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

    /// Whether the descendant exited and was reaped by RunLens or by a parent in
    /// the observed tree, which puts its usage in a kernel total.
    fn was_waited_for(&self, descendant: &ObservedProcess) -> bool {
        let parent = descendant.current_parent_pid;
        descendant.reaped
            || (!descendant.present
                && (parent == self.root_pid || self.descendants.contains_key(&parent)))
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

fn limit_lines(mut lines: Vec<String>) -> Vec<String> {
    if lines.len() > MAX_LISTED_PROCESSES {
        let hidden = lines.len() - MAX_LISTED_PROCESSES;
        lines.truncate(MAX_LISTED_PROCESSES);
        lines.push(format!("    - ... {hidden} more"));
    }
    lines
}

impl ObservedProcess {
    fn new(info: &ProcessInfo, depth: usize) -> Self {
        Self {
            info: info.clone(),
            depth,
            current_parent_pid: info.parent_pid,
            present: true,
            reaped: false,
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
        // An exiting process loses its arguments, which leaves only `[name]`.
        if info.is_alive() && (!info.command.starts_with('[') || self.info.command.starts_with('['))
        {
            self.info.command.clone_from(&info.command);
        }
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
}

impl ProcessInfo {
    fn describe(&self, depth: usize) -> String {
        let indent = "  ".repeat(depth.min(MAX_TREE_INDENT));
        format!(
            "{indent}- PID {} (parent PID {}): {}",
            self.pid,
            self.parent_pid,
            truncate(&self.command)
        )
    }

    pub(crate) fn is_alive(&self) -> bool {
        !matches!(self.state, 'Z' | 'X')
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use super::*;

    const ROOT: u32 = 100;

    /// Returns the given snapshots one after another.
    struct Snapshots(RefCell<Vec<Vec<ProcessInfo>>>);

    impl ObservationBoundary for Snapshots {
        fn process_snapshot(&self, _root_pid: u32, _known_pids: &[u32]) -> ProcessSnapshot {
            ProcessSnapshot {
                processes: self
                    .0
                    .borrow_mut()
                    .remove(0)
                    .into_iter()
                    .map(|info| (info.pid, info))
                    .collect(),
                available: true,
                unreadable_pids: HashSet::new(),
                adopted_pids: Vec::new(),
            }
        }

        fn file_descriptors(&self, _pid: u32) -> Option<FileDescriptorSnapshot> {
            None
        }

        fn network_snapshot(&self, _pid: u32) -> Option<NetworkSnapshot> {
            None
        }
    }

    fn process(pid: u32, parent_pid: u32, start_time: u64) -> ProcessInfo {
        ProcessInfo {
            pid,
            parent_pid,
            start_time: Some(start_time),
            state: 'S',
            command: format!("process {pid}"),
            user_cpu_nanos: Some(0),
            system_cpu_nanos: Some(0),
            reaped_cpu_nanos: Some((0, 0)),
            resident_memory_kib: Some(1),
            read_storage_bytes: Some(0),
            write_storage_bytes: Some(0),
        }
    }

    /// Observes the snapshots; the wrapped program has exited in the last one.
    fn observe(snapshots: Vec<Vec<ProcessInfo>>) -> ProcessObservation {
        let count = snapshots.len();
        let boundary = Snapshots(RefCell::new(snapshots));
        let mut observation =
            ProcessObservation::new(ROOT, &["root command".into()], None, Vec::new());
        for index in 1..=count {
            observation.observe(&boundary, index < count);
        }
        observation
    }

    #[test]
    fn keeps_the_command_of_a_process_that_exited() {
        let mut zombie = process(101, ROOT, 11);
        zombie.state = 'Z';
        zombie.command = "[name]".to_owned();
        let mut zombie_root = process(ROOT, 1, 10);
        zombie_root.state = 'Z';
        zombie_root.command = "[root]".to_owned();

        let observation = observe(vec![
            vec![zombie_root.clone(), process(101, ROOT, 11)],
            vec![zombie_root, zombie],
        ]);
        assert_eq!(observation.descendants[&101].info.command, "process 101");
        let primary = observation.primary.expect("root should be observed");
        assert_eq!(primary.info.command, "root command");
    }

    #[test]
    fn lists_each_process_under_its_parent() {
        let observation = observe(vec![
            vec![
                process(ROOT, 1, 10),
                process(101, ROOT, 11),
                process(102, ROOT, 12),
                process(103, 101, 13),
            ],
            vec![],
        ]);
        let pids = observation
            .process_tree()
            .iter()
            .map(|line| line.split(" (").next().unwrap_or_default().to_owned())
            .collect::<Vec<_>>();
        assert_eq!(
            pids,
            [
                "  - PID 100",
                "    - PID 101",
                "      - PID 103",
                "    - PID 102"
            ]
        );
    }

    #[test]
    fn limits_the_size_of_the_process_tree() {
        let mut processes = vec![process(ROOT, 1, 10)];
        for pid in 101..400 {
            let mut info = process(pid, pid - 1, 11);
            info.command = "x".repeat(100_000);
            processes.push(info);
        }
        let tree = observe(vec![processes, vec![]]).process_tree();
        assert_eq!(tree.len(), MAX_LISTED_PROCESSES + 1);
        assert_eq!(tree.last().map(String::as_str), Some("    - ... 250 more"));
        assert!(tree.iter().all(|line| line.len() < 400));
    }

    #[test]
    fn unrelated_process_with_a_reused_pid_is_not_a_survivor() {
        let observation = observe(vec![
            vec![process(ROOT, 1, 10), process(101, ROOT, 11)],
            vec![process(101, 1, 99)],
        ]);
        assert!(observation.survivors().is_empty());

        let observation = observe(vec![
            vec![process(ROOT, 1, 10), process(101, ROOT, 11)],
            vec![process(101, 1, 11)],
        ]);
        assert_eq!(observation.survivors().len(), 1);
    }
}
