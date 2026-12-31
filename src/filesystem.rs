use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};

use crate::formatting::{is_sensitive_path, print_path_samples};
use crate::observation::{FileDescriptor, ObservationBoundary, ProcessInfo};

pub(crate) struct FilesystemObservation {
    working_directory: Option<PathBuf>,
    /// What RunLens itself was started with, such as redirected output. The
    /// wrapped program inherits these without opening them.
    inherited: HashMap<u32, PathBuf>,
    paths: BTreeMap<PathBuf, FileAccess>,
    directories: BTreeMap<PathBuf, FileAccess>,
    observed: bool,
    paths_limited: bool,
}

#[derive(Default)]
struct FileAccess {
    read: bool,
    write: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PathArea {
    Inside,
    Outside,
    Unknown,
}

impl FilesystemObservation {
    pub(crate) fn new(
        working_directory: Option<PathBuf>,
        own_descriptors: Vec<FileDescriptor>,
    ) -> Self {
        Self {
            working_directory,
            inherited: own_descriptors
                .into_iter()
                .map(|descriptor| (descriptor.number, descriptor.path))
                .collect(),
            paths: BTreeMap::new(),
            directories: BTreeMap::new(),
            observed: false,
            paths_limited: false,
        }
    }

    pub(crate) fn observe<B: ObservationBoundary>(
        &mut self,
        boundary: &B,
        processes: &HashMap<u32, ProcessInfo>,
        current_tree: &HashSet<u32>,
    ) {
        for pid in current_tree {
            let Some(info) = processes.get(pid) else {
                continue;
            };
            self.observed = true;
            if info.is_alive() {
                self.observe_paths(boundary, *pid);
            }
        }
    }

    fn observe_paths<B: ObservationBoundary>(&mut self, boundary: &B, pid: u32) {
        let Some(snapshot) = boundary.file_descriptors(pid) else {
            self.paths_limited = true;
            return;
        };
        self.paths_limited |= snapshot.limited;

        for descriptor in snapshot.descriptors {
            if self.inherited.get(&descriptor.number) == Some(&descriptor.path) {
                continue;
            }
            let paths = if descriptor.directory {
                &mut self.directories
            } else {
                &mut self.paths
            };
            if !descriptor.read && !descriptor.write {
                continue;
            }

            let access = paths.entry(descriptor.path).or_default();
            access.read |= descriptor.read;
            access.write |= descriptor.write;
        }
    }

    /// The byte totals are `None` when some of the counters could not be read.
    pub(crate) fn print_report(&self, read_bytes: Option<u64>, write_bytes: Option<u64>) {
        let counters_missing = read_bytes.is_none() || write_bytes.is_none();
        if !self.observed {
            print_line!("  Filesystem activity: unavailable");
            self.print_limits(counters_missing);
            return;
        }

        let has_activity = !self.paths.is_empty()
            || !self.directories.is_empty()
            || read_bytes.is_some_and(|bytes| bytes > 0)
            || write_bytes.is_some_and(|bytes| bytes > 0);
        if !has_activity {
            print_line!("  Filesystem activity: none observed");
            self.print_limits(counters_missing);
            return;
        }

        print_line!("  Filesystem activity:");
        match read_bytes {
            Some(bytes) => print_line!("    Read bytes: {bytes} bytes"),
            None => print_line!("    Read bytes: unavailable"),
        }
        match write_bytes {
            Some(bytes) => print_line!("    Write bytes: {bytes} bytes"),
            None => print_line!("    Write bytes: unavailable"),
        }

        if self.working_directory.is_some() {
            self.print_area("Inside working directory", PathArea::Inside);
            self.print_area("Outside working directory", PathArea::Outside);
        } else {
            print_line!("    Working directory boundary: unavailable");
            self.print_area("Unclassified paths", PathArea::Unknown);
        }

        self.print_limits(counters_missing);
    }

    fn print_limits(&self, counters_missing: bool) {
        let mut limits = vec![
            "paths and counts are sampled from open descriptors; read/write-capable does not prove a completed operation and short-lived activity may be missed"
                .to_owned(),
        ];
        if self.paths_limited {
            limits.push("some process file descriptors were not readable".to_owned());
        }
        if counters_missing {
            limits.push("one or more I/O counters were unavailable".to_owned());
        }
        limits.push(
            "byte totals are kernel-reported storage I/O bytes, may exclude cached activity, and are not path-specific totals"
                .to_owned(),
        );
        print_line!("  Filesystem observation limits: {}.", limits.join("; "));
    }

    pub(crate) fn scanned_path_count(&self) -> usize {
        // Files that are also written are more likely output than scanned input.
        self.all_accesses().filter(|access| !access.write).count()
    }

    pub(crate) fn outside_paths(&self) -> Vec<PathBuf> {
        self.all_paths()
            .filter(|path| self.path_area(path) == PathArea::Outside)
            .cloned()
            .collect()
    }

    pub(crate) fn sensitive_paths(&self) -> Vec<PathBuf> {
        self.all_paths()
            .filter(|path| is_sensitive_path(path, self.working_directory.as_deref()))
            .cloned()
            .collect()
    }

    fn all_accesses(&self) -> impl Iterator<Item = &FileAccess> {
        self.paths.values().chain(self.directories.values())
    }

    fn all_paths(&self) -> impl Iterator<Item = &PathBuf> {
        self.paths.keys().chain(self.directories.keys())
    }

    pub(crate) fn is_limited(&self) -> bool {
        !self.observed || self.paths_limited
    }

    pub(crate) fn has_working_directory(&self) -> bool {
        self.working_directory.is_some()
    }

    fn print_area(&self, title: &str, area: PathArea) {
        let read_paths = self
            .paths
            .iter()
            .filter(|(path, access)| access.read && self.path_area(path) == area)
            .map(|(path, _)| path)
            .collect::<Vec<_>>();
        let write_paths = self
            .paths
            .iter()
            .filter(|(path, access)| access.write && self.path_area(path) == area)
            .map(|(path, _)| path)
            .collect::<Vec<_>>();

        let read_directories = self
            .directories
            .iter()
            .filter(|(path, access)| access.read && self.path_area(path) == area)
            .map(|(path, _)| path)
            .collect::<Vec<_>>();
        let write_directories = self
            .directories
            .iter()
            .filter(|(path, access)| access.write && self.path_area(path) == area)
            .map(|(path, _)| path)
            .collect::<Vec<_>>();

        if read_paths.is_empty()
            && read_directories.is_empty()
            && write_paths.is_empty()
            && write_directories.is_empty()
        {
            return;
        }

        print_line!("  {title}:");
        print_line!("    Read-capable files: {}", read_paths.len());
        print_line!("    Read-capable directories: {}", read_directories.len());
        if !read_paths.is_empty() {
            print_path_samples("    Read paths", &read_paths);
        }
        if !read_directories.is_empty() {
            print_path_samples("    Read directories", &read_directories);
        }
        print_line!("    Write-capable files: {}", write_paths.len());
        print_line!("    Write-capable directories: {}", write_directories.len());
        if !write_paths.is_empty() {
            print_path_samples("    Write paths", &write_paths);
        }
        if !write_directories.is_empty() {
            print_path_samples("    Write directories", &write_directories);
        }
    }

    fn path_area(&self, path: &Path) -> PathArea {
        let Some(working_directory) = &self.working_directory else {
            return PathArea::Unknown;
        };
        if path.starts_with(working_directory) {
            PathArea::Inside
        } else {
            PathArea::Outside
        }
    }
}
