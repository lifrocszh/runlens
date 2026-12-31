use std::collections::{BTreeMap, HashMap, HashSet};
#[cfg(target_os = "linux")]
use std::fs;
use std::net::IpAddr;
#[cfg(target_os = "macos")]
use std::net::SocketAddr;
#[cfg(target_os = "linux")]
use std::net::{Ipv4Addr, Ipv6Addr};

use crate::formatting::{MAX_DETAIL_ITEMS, truncate};
use crate::observation::{ObservationBoundary, ProcessInfo};
#[cfg(target_os = "linux")]
use crate::platform::{process_directory, process_exited};

pub(crate) struct NetworkObservation {
    connections: BTreeMap<NetworkConnectionKey, NetworkConnection>,
    backend_available: bool,
    observation_limited: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum SocketProtocol {
    Tcp,
    Tcp6,
    Udp,
    Udp6,
}

impl SocketProtocol {
    #[cfg(target_os = "linux")]
    fn table(self) -> (&'static str, bool) {
        match self {
            Self::Tcp => ("tcp", false),
            Self::Tcp6 => ("tcp6", true),
            Self::Udp => ("udp", false),
            Self::Udp6 => ("udp6", true),
        }
    }

    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Tcp | Self::Tcp6 => "TCP",
            Self::Udp | Self::Udp6 => "UDP",
        }
    }
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct NetworkEndpoint {
    address: String,
    port: u16,
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct NetworkConnectionKey {
    protocol: SocketProtocol,
    local: NetworkEndpoint,
    remote: NetworkEndpoint,
}

/// In the order in which sockets are listed.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum SocketKind {
    Remote,
    Local,
    /// Listening, or a UDP socket that names a destination for each message.
    Unconnected,
}

pub(crate) struct NetworkConnection {
    key: NetworkConnectionKey,
    pub(crate) state: String,
    pub(crate) processes: BTreeMap<u32, String>,
}

pub(crate) struct SocketRecord {
    key: NetworkConnectionKey,
    state: String,
}

impl NetworkObservation {
    pub(crate) fn new() -> Self {
        Self {
            connections: BTreeMap::new(),
            backend_available: false,
            observation_limited: false,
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
            if info.is_alive() {
                self.observe_process(boundary, *pid, info);
            }
        }
    }

    fn observe_process<B: ObservationBoundary>(
        &mut self,
        boundary: &B,
        pid: u32,
        info: &ProcessInfo,
    ) {
        let Some(snapshot) = boundary.network_snapshot(pid) else {
            self.observation_limited = true;
            return;
        };
        self.backend_available = true;
        self.observation_limited |= snapshot.limited;

        for socket_id in snapshot.socket_ids {
            let Some(socket) = snapshot.sockets.get(&socket_id) else {
                continue;
            };
            let connection = self
                .connections
                .entry(socket.key.clone())
                .or_insert_with(|| NetworkConnection {
                    key: socket.key.clone(),
                    state: socket.state.clone(),
                    processes: BTreeMap::new(),
                });
            connection.state.clone_from(&socket.state);
            connection.processes.insert(pid, info.command.clone());
        }
    }

    /// `survivors` is `None` when RunLens could not tell which processes survived.
    pub(crate) fn print_report(&self, survivors: Option<&[&ProcessInfo]>) {
        if !self.backend_available {
            print_line!("  Network connections: unavailable");
            print_line!(
                "  Network observation limits: native process socket metadata was unavailable; payloads are not captured."
            );
            return;
        }

        if self.connections.is_empty() {
            print_line!("  Network connections: none observed");
        } else {
            let mut sockets = self.connections.values().collect::<Vec<_>>();
            sockets.sort_by_key(|socket| socket.key.kind());
            let count = |kind| {
                sockets
                    .iter()
                    .filter(|socket| socket.key.kind() == kind)
                    .count()
            };
            let remote_count = count(SocketKind::Remote);
            let local_count = count(SocketKind::Local);
            print_line!("  Network connections:");
            print_line!("    Connection count: {}", remote_count + local_count);
            print_line!("    Local connections: {local_count}");
            print_line!("    Remote connections: {remote_count}");
            print_line!(
                "    Listening or unconnected sockets: {}",
                count(SocketKind::Unconnected)
            );
            for connection in sockets.iter().take(MAX_DETAIL_ITEMS) {
                let local = format_network_endpoint(&connection.key.local);
                let endpoints = match connection.key.kind() {
                    SocketKind::Unconnected => format!("{local} ({})", connection.state),
                    kind => format!(
                        "{local} -> remote {} ({}; {} connection)",
                        format_network_endpoint(&connection.key.remote),
                        connection.state,
                        if kind == SocketKind::Remote {
                            "remote"
                        } else {
                            "local"
                        },
                    ),
                };
                print_line!(
                    "    - {} local {endpoints}",
                    connection.key.protocol.label()
                );
                let associated_processes = connection
                    .processes
                    .iter()
                    .map(|(pid, command)| {
                        let status = match survivors {
                            None => " (survivor status unavailable)",
                            Some(survivors) if survivors.iter().any(|info| info.pid == *pid) => {
                                " (surviving)"
                            }
                            Some(_) => "",
                        };
                        format!("PID {pid}{status}: {}", truncate(command))
                    })
                    .collect::<Vec<_>>();
                if !associated_processes.is_empty() {
                    print_line!(
                        "      Associated processes: {}",
                        associated_processes.join(", ")
                    );
                }
            }
            if sockets.len() > MAX_DETAIL_ITEMS {
                print_line!("    - ... {} more", sockets.len() - MAX_DETAIL_ITEMS);
            }
        }

        let limits = if self.observation_limited {
            "endpoints are sampled from process socket descriptors; short-lived sockets or restricted processes may be missed; destinations of unconnected UDP sockets are not visible; payloads are not captured."
        } else {
            "endpoints are sampled from process socket descriptors; short-lived sockets may be missed; destinations of unconnected UDP sockets are not visible; payloads are not captured."
        };
        print_line!("  Network observation limits: {limits}");
    }

    pub(crate) fn remote_connections(&self) -> Vec<&NetworkConnection> {
        self.connections
            .values()
            .filter(|connection| connection.key.kind() == SocketKind::Remote)
            .collect()
    }

    pub(crate) fn is_limited(&self) -> bool {
        !self.backend_available || self.observation_limited
    }
}

impl NetworkConnection {
    pub(crate) fn protocol_label(&self) -> &'static str {
        self.key.protocol.label()
    }

    pub(crate) fn remote_endpoint(&self) -> String {
        format_network_endpoint(&self.key.remote)
    }
}

impl NetworkConnectionKey {
    fn kind(&self) -> SocketKind {
        if self.remote.port == 0 {
            SocketKind::Unconnected
        } else if is_remote_address(&self.remote.address) {
            SocketKind::Remote
        } else {
            SocketKind::Local
        }
    }
}

impl SocketRecord {
    #[cfg(target_os = "macos")]
    pub(crate) fn from_socket_addrs(
        protocol: &str,
        local: SocketAddr,
        remote: SocketAddr,
        state: String,
    ) -> Option<Self> {
        let protocol = match (protocol, local.is_ipv6(), remote.is_ipv6()) {
            ("TCP", false, false) => SocketProtocol::Tcp,
            ("TCP", true, true) => SocketProtocol::Tcp6,
            ("UDP", false, false) => SocketProtocol::Udp,
            ("UDP", true, true) => SocketProtocol::Udp6,
            _ => return None,
        };
        Some(Self {
            key: NetworkConnectionKey {
                protocol,
                local: NetworkEndpoint {
                    address: local.ip().to_string(),
                    port: local.port(),
                },
                remote: NetworkEndpoint {
                    address: remote.ip().to_string(),
                    port: remote.port(),
                },
            },
            state,
        })
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn read_socket_inodes(pid: u32) -> Option<(HashSet<u64>, bool)> {
    let entries = match fs::read_dir(format!("{}/fd", process_directory(pid))) {
        Ok(entries) => entries,
        Err(error) => return process_exited(&error).then(|| (HashSet::new(), false)),
    };
    let mut inodes = HashSet::new();
    let mut limited = false;
    for entry in entries {
        let target = match entry.and_then(|entry| fs::read_link(entry.path())) {
            Ok(target) => target,
            Err(error) => {
                limited |= !process_exited(&error);
                continue;
            }
        };
        let Some(inode) = target
            .to_str()
            .and_then(|target| target.strip_prefix("socket:["))
            .and_then(|target| target.strip_suffix(']'))
            .and_then(|inode| inode.parse().ok())
        else {
            continue;
        };
        inodes.insert(inode);
    }
    Some((inodes, limited))
}

#[cfg(target_os = "linux")]
pub(crate) fn read_network_sockets(pid: u32) -> Option<(HashMap<u64, SocketRecord>, bool)> {
    let protocols = [
        SocketProtocol::Tcp,
        SocketProtocol::Tcp6,
        SocketProtocol::Udp,
        SocketProtocol::Udp6,
    ];
    let mut sockets = HashMap::new();
    let mut read_any = false;
    let mut limited = false;

    let directory = process_directory(pid);
    for protocol in protocols {
        let (table, ipv6) = protocol.table();
        let contents = match fs::read_to_string(format!("{directory}/net/{table}")) {
            Ok(contents) => contents,
            Err(error) => {
                // The IPv6 tables do not exist where IPv6 is disabled.
                let missing = process_exited(&error);
                read_any |= missing;
                limited |= !missing;
                continue;
            }
        };
        read_any = true;
        for line in contents.lines().skip(1) {
            let Some((inode, socket)) = parse_network_socket(line, protocol, ipv6) else {
                limited = true;
                continue;
            };
            sockets.insert(inode, socket);
        }
    }

    read_any.then_some((sockets, limited))
}

#[cfg(target_os = "linux")]
fn parse_network_socket(
    line: &str,
    protocol: SocketProtocol,
    ipv6: bool,
) -> Option<(u64, SocketRecord)> {
    let fields = line.split_whitespace().collect::<Vec<_>>();
    let local = parse_network_endpoint(fields.get(1)?, ipv6)?;
    let remote = parse_network_endpoint(fields.get(2)?, ipv6)?;
    let state = network_socket_state(protocol, fields.get(3)?)?;
    let inode = fields.get(9)?.parse().ok()?;
    let key = NetworkConnectionKey {
        protocol,
        local,
        remote,
    };
    Some((inode, SocketRecord { key, state }))
}

#[cfg(target_os = "linux")]
fn parse_network_endpoint(value: &str, ipv6: bool) -> Option<NetworkEndpoint> {
    let (address, port) = value.rsplit_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    let address = if ipv6 {
        decode_ipv6_address(address)?
    } else {
        decode_ipv4_address(address)?
    };
    Some(NetworkEndpoint { address, port })
}

#[cfg(target_os = "linux")]
fn decode_ipv4_address(value: &str) -> Option<String> {
    if value.len() != 8 {
        return None;
    }
    let address = u32::from_str_radix(value, 16).ok()?.to_le_bytes();
    Some(Ipv4Addr::from(address).to_string())
}

#[cfg(target_os = "linux")]
fn decode_ipv6_address(value: &str) -> Option<String> {
    if value.len() != 32 {
        return None;
    }
    let mut address = [0_u8; 16];
    for (index, byte) in address.iter_mut().enumerate() {
        let offset = index * 2;
        *byte = u8::from_str_radix(&value[offset..offset + 2], 16).ok()?;
    }
    address[0..4].reverse();
    address[4..8].reverse();
    address[8..12].reverse();
    address[12..16].reverse();
    Some(Ipv6Addr::from(address).to_string())
}

#[cfg(target_os = "linux")]
fn network_socket_state(protocol: SocketProtocol, value: &str) -> Option<String> {
    let state = u8::from_str_radix(value, 16).ok()?;
    let name = match protocol {
        SocketProtocol::Tcp | SocketProtocol::Tcp6 => match state {
            0x01 => "ESTABLISHED",
            0x02 => "SYN_SENT",
            0x03 => "SYN_RECV",
            0x04 => "FIN_WAIT1",
            0x05 => "FIN_WAIT2",
            0x06 => "TIME_WAIT",
            0x07 => "CLOSE",
            0x08 => "CLOSE_WAIT",
            0x09 => "LAST_ACK",
            0x0A => "LISTEN",
            0x0B => "CLOSING",
            0x0C => "NEW_SYN_RECV",
            _ => return Some(format!("0x{state:02X}")),
        },
        SocketProtocol::Udp | SocketProtocol::Udp6 => match state {
            0x01 => "ESTABLISHED",
            0x07 => "UNCONNECTED",
            _ => return Some(format!("0x{state:02X}")),
        },
    };
    Some(name.to_owned())
}

fn format_network_endpoint(endpoint: &NetworkEndpoint) -> String {
    if endpoint.address.contains(':') {
        format!("[{}]:{}", endpoint.address, endpoint.port)
    } else {
        format!("{}:{}", endpoint.address, endpoint.port)
    }
}

fn is_remote_address(address: &str) -> bool {
    // Canonical form turns IPv4-mapped IPv6 (::ffff:127.0.0.1) into plain IPv4.
    match address
        .parse::<IpAddr>()
        .map(|address| address.to_canonical())
    {
        Ok(address) => !address.is_loopback() && !address.is_unspecified(),
        Err(_) => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_ipv4_mapped_addresses_like_ipv4() {
        for local in [
            "127.0.0.1",
            "::1",
            "::",
            "::ffff:127.0.0.1",
            "::ffff:0.0.0.0",
        ] {
            assert!(!is_remote_address(local), "{local} should be local");
        }
        for remote in ["192.0.2.1", "2001:db8::1", "::ffff:192.0.2.1"] {
            assert!(is_remote_address(remote), "{remote} should be remote");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn classifies_mapped_loopback_from_kernel_socket_table_as_local() {
        let line = "0: 0000000000000000FFFF00000100007F:D2F0 \
                    0000000000000000FFFF00000100007F:1F90 01 00000000:00000000 \
                    00:00000000 00000000 0 0 4242 1";
        let (inode, socket) =
            parse_network_socket(line, SocketProtocol::Tcp6, true).expect("line should parse");
        assert_eq!(inode, 4242);
        assert_eq!(socket.key.remote.address, "::ffff:127.0.0.1");
        assert!(socket.key.kind() == SocketKind::Local);
    }
}
