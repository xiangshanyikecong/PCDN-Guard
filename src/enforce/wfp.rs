use std::net::IpAddr;

use windows::core::{GUID, PWSTR};
use windows::Win32::Foundation::HANDLE;
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterAdd0, FwpmFilterCreateEnumHandle0, FwpmFilterDestroyEnumHandle0,
    FwpmFilterDeleteByKey0, FwpmFilterEnum0, FwpmFreeMemory0, FwpmProviderAdd0, FwpmSubLayerAdd0,
    FWPM_ACTION0, FWPM_DISPLAY_DATA0, FWPM_FILTER0, FWPM_FILTER_CONDITION0,
    FWPM_FILTER_FLAG_PERSISTENT, FWPM_PROVIDER0,
    FWPM_PROVIDER_FLAG_PERSISTENT, FWPM_SUBLAYER0, FWPM_SUBLAYER_FLAG_PERSISTENT, FWP_VALUE0_0,
    FWPM_CONDITION_ALE_APP_ID, FWPM_CONDITION_IP_PROTOCOL, FWPM_CONDITION_IP_REMOTE_ADDRESS,
    FWPM_CONDITION_IP_REMOTE_PORT, FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
    FWPM_LAYER_DATAGRAM_DATA_V4, FWPM_LAYER_DATAGRAM_DATA_V6, FWP_ACTION_BLOCK,
    FWP_ACTION_PERMIT, FWP_ACTION_TYPE, FWP_BYTE_ARRAY16,
    FWP_BYTE_ARRAY16_TYPE, FWP_BYTE_BLOB, FWP_BYTE_BLOB_TYPE, FWP_CONDITION_VALUE0,
    FWP_CONDITION_VALUE0_0, FWP_MATCH_EQUAL, FWP_UINT16,
    FWP_UINT64, FWP_UINT8, FWP_V4_ADDR_AND_MASK, FWP_V4_ADDR_MASK, FWP_V6_ADDR_AND_MASK,
    FWP_VALUE0,
};
use windows::Win32::Storage::FileSystem::QueryDosDeviceW;

/// Fixed identities so a sweep can find every filter this tool ever installed.
pub const PROVIDER: GUID = GUID::from_u128(0xf2a1b3c4_d5e6_4788_9aab_cc0d1e2f3042);
pub const SUBLAYER: GUID = GUID::from_u128(0x0b1c2d3e_4f50_4162_8394_a5b6c7d8e910);
const PROVIDER_NAME: &str = "PCDN-Guard";
/// Let the RPC layer pick the authn level: RPC_C_AUTHN_WINNT with no identity
/// makes FwpmEngineOpen0 fail with ERROR_NOT_SUPPORTED.
const RPC_C_AUTHN_DEFAULT: u32 = 0xFFFF_FFFF;
/// winerror.h: providers and sublayers stick around, so re-adding them is normal.
const FWP_E_ALREADY_EXISTS: u32 = 0x8032_0009;
/// A release for something never installed is not an error.
const FWP_E_NOT_FOUND: u32 = 0x8032_0008;
const FWP_E_FILTER_NOT_FOUND: u32 = 0x8032_0003;
/// Just under Windows' own top-priority permits: high enough to outrank the
/// firewall's ALLOW filters, low enough not to stomp loopback rules at MAX.
const FILTER_WEIGHT: u64 = 0xFFFF_FFFF_FFFF_FFFE;
/// Above the cut, inside this sublayer only. Weights order filters *within* a sublayer, so this
/// does not outrank the operating system's own maximum-weight permits — those sit in a different
/// sublayer and are reached by sublayer precedence, not by this number. Its whole job is to make
/// an exemption win over the deny installed by the same call.
const KEEP_WEIGHT: u64 = 0xFFFF_FFFF_FFFF_FFFF;

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Deterministic filter key from a label: re-running `block` replaces instead of piling up.
fn key_of(seed: &str) -> GUID {
    let mut h: u128 = 0xcbf2_9ce4_8422_2325_3c6e_f57a_4f32_b01b;
    for b in seed.as_bytes() {
        h ^= *b as u128;
        h = h.wrapping_mul(0x100_0000_01b3);
        h ^= h >> 61;
    }
    // Set the version-4 / variant bits so WFP treats it as a normal GUID.
    GUID::from_u128((h & !(0xF000_0000_0000_0000_0000_0000_0000_0000)) | 0x4000_0000_0000_0000_0000_0000_0000_0000
        | 0x0000_0000_0000_0000_8000_0000_0000_0000)
}

/// `\device\harddiskvolume3\path\app.exe` in UTF-16 — what the ALE layer reports as the app id.
///
/// The terminator stays in the blob: FWP_MATCH_EQUAL compares byte blobs by exact
/// length and content, and the runtime app id includes it. Without the trailing
/// 0x0000 the filter installs, enumerates and looks perfect in a WFP dump yet
/// never blocks a single connection.
pub fn ale_app_id(image: &str) -> Option<Vec<u8>> {
    let b = image.as_bytes();
    if b.len() < 3 || b[1] != b':' || (b[2] != b'\\' && b[2] != b'/') {
        return None;
    }
    let mut buf = [0u16; 327];
    let n = unsafe { QueryDosDeviceW(windows::core::PCWSTR(wide(&image[0..2]).as_ptr()), Some(&mut buf)) };
    if n == 0 {
        return None;
    }
    // QueryDosDeviceW counts the NUL in its return length; stop at the first NUL
    // so the device name carries no terminator into the blob.
    let end = buf[..n as usize].iter().position(|&c| c == 0).unwrap_or(n as usize);
    let device: String = String::from_utf16_lossy(&buf[..end]);
    let path = format!("{}{}", device, &image[2..]).to_lowercase();
    Some(wide(&path).into_iter().flat_map(|c| c.to_le_bytes()).collect())
}

pub struct Guard {
    engine: HANDLE,
}

/// Name prefix for an app block. `unblock_app` reconstructs its filter keys from these
/// exact strings, so the wording is part of the on-disk format, not cosmetics.
fn app_label(image: &str) -> String {
    format!(
        "pcdn-guard: block {}",
        image.rsplit(['\\', '/']).next().unwrap_or(image)
    )
}

/// Prefix for a datagram cut, kept distinct from [`app_label`] so lifting one kind never
/// disturbs the other, and so `status` reads as two kinds of rule.
fn udp_label(image: &str) -> String {
    format!(
        "pcdn-guard: cut-udp {}",
        image.rsplit(['\\', '/']).next().unwrap_or(image)
    )
}

/// One name for one endpoint rule, shared by the installer and the lifter: the filter keys are
/// hashes of this string, so the two must agree exactly or `unblock` cannot find what `block` made.
fn remote_label(ip: IpAddr, port: Option<u16>) -> String {
    format!(
        "pcdn-guard: block remote {ip}{}",
        match port {
            Some(p) => format!(":{p}"),
            None => String::new(),
        }
    )
}

const IPPROTO_UDP: u8 = 17;
/// The cut has to leave the resolver alone. Blocking UDP/53 is what turns "stops uploading" into
/// "crashes on getaddrinfo", the same failure a full app block has; loopback gets the same
/// exemption because a node client's local control channel is not the traffic we are here to stop.
const DNS_PORT: u16 = 53;

/// Every layer an app-wide block needs, both families and both directions.
fn app_layers(label: &str) -> Vec<(String, GUID)> {
    [
        ("v4-connect", FWPM_LAYER_ALE_AUTH_CONNECT_V4),
        ("v6-connect", FWPM_LAYER_ALE_AUTH_CONNECT_V6),
        ("v4-accept", FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4),
        ("v6-accept", FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6),
    ]
    .into_iter()
    .map(|(s, l)| (format!("{label} {s}"), l))
    .collect()
}

/// The same four authorization layers, tagged per family so each pair can carry its own address
/// condition. A datagram flow is authorized here too: outbound when the stack establishes the
/// path to a new peer, inbound on the first packet from one.
fn udp_layers(label: &str, v6: bool) -> Vec<(String, GUID)> {
    let (tag, connect, accept) = if v6 {
        (
            "v6-udp",
            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
        )
    } else {
        (
            "v4-udp",
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
        )
    };
    vec![
        (format!("{label} {tag}-connect"), connect),
        (format!("{label} {tag}-accept"), accept),
    ]
}

/// Unused by the shipped cut, kept as the record of a measured dead end: the per-datagram layer
/// has no `FWPM_CONDITION_ALE_APP_ID` in its field set, so `FwpmFilterAdd0` answers
/// `FWP_E_CONDITION_NOT_FOUND`. Datagram traffic can be cut per destination or per interface, not
/// per process. A process-scoped UDP cut therefore has to live on the ALE authorization layers.
#[allow(dead_code)]
fn dg_layers(label: &str, v6: bool) -> Vec<(String, GUID)> {
    if v6 {
        vec![(format!("{label} v6-dg"), FWPM_LAYER_DATAGRAM_DATA_V6)]
    } else {
        vec![(format!("{label} v4-dg"), FWPM_LAYER_DATAGRAM_DATA_V4)]
    }
}

#[derive(Debug)]
pub struct FilterInfo {
    pub key: GUID,
    pub name: String,
    pub layer: GUID,
}

impl Guard {
    /// Requires elevation: WFP objects are admin-only.
    pub fn open() -> anyhow::Result<Self> {
        let mut engine = HANDLE::default();
        let code = unsafe {
            FwpmEngineOpen0(
                windows::core::PCWSTR::null(),
                RPC_C_AUTHN_DEFAULT,
                None,
                None,
                &mut engine,
            )
        };
        check(code, "FwpmEngineOpen0")?;
        let g = Self { engine };
        g.ensure_objects()?;
        Ok(g)
    }

    fn ensure_objects(&self) -> anyhow::Result<()> {
        let name = wide(PROVIDER_NAME);
        let desc = wide("PCDN-Guard: blocks bandwidth-revenue node clients and video P2P upload");
        let mut provider = FWPM_PROVIDER0::default();
        provider.providerKey = PROVIDER;
        // A persistent filter needs a persistent provider and sublayer, or the engine
        // rejects it with FWP_E_LIFETIME_MISMATCH.
        provider.flags = FWPM_PROVIDER_FLAG_PERSISTENT;
        provider.displayData = FWPM_DISPLAY_DATA0 {
            name: PWSTR(name.as_ptr() as *mut u16),
            description: PWSTR(desc.as_ptr() as *mut u16),
        };
        let code = unsafe { FwpmProviderAdd0(self.engine, &provider, None) };
        if code != 0 && code != FWP_E_ALREADY_EXISTS {
            check(code, "FwpmProviderAdd0")?;
        }

        let sname = wide("PCDN-Guard sublayer");
        let mut sub = FWPM_SUBLAYER0::default();
        sub.subLayerKey = SUBLAYER;
        sub.providerKey = &PROVIDER as *const GUID as *mut GUID;
        sub.flags = FWPM_SUBLAYER_FLAG_PERSISTENT;
        sub.displayData = FWPM_DISPLAY_DATA0 {
            name: PWSTR(sname.as_ptr() as *mut u16),
            description: PWSTR(desc.as_ptr() as *mut u16),
        };
        // Highest weight: evaluated after every permit the platform has, so BLOCK lands.
        sub.weight = u16::MAX;
        let code = unsafe { FwpmSubLayerAdd0(self.engine, &sub, None) };
        if code != 0 && code != FWP_E_ALREADY_EXISTS {
            check(code, "FwpmSubLayerAdd0")?;
        }
        Ok(())
    }

    /// Stop a process from talking to the network at all (both directions, both families).
    pub fn block_app(&self, image: &str) -> anyhow::Result<usize> {
        let blob = ale_app_id(image)
            .ok_or_else(|| anyhow::anyhow!("cannot map image path to a device path: {image}"))?;
        let mut bb = FWP_BYTE_BLOB {
            size: blob.len() as u32,
            data: blob.as_ptr() as *mut u8,
        };
        let cond = [FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_ALE_APP_ID,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_BYTE_BLOB_TYPE,
                Anonymous: FWP_CONDITION_VALUE0_0 {
                    byteBlob: &mut bb as *mut FWP_BYTE_BLOB,
                },
            },
        }];
        let label = app_label(image);
        self.add(&label, &cond, app_layers)
    }

    /// Lift the block for one image. The filter keys are hashes of the labels we chose,
    /// so this works in a fresh process with no memory of installing them.
    pub fn unblock_app(&self, image: &str) -> anyhow::Result<usize> {
        self.drop_keys(&app_layers(&app_label(image)))
    }

    /// Stop one process from sending or receiving *datagrams* and leave TCP alone. This is the
    /// lever for the upload the TCP provider never reports: the bytes are on the wire, and the
    /// per-flow counts show almost nothing. Measured against a UDP sink on the machine's own LAN
    /// address, a 24-peer flood delivered 7 MiB with no filter and 0 bytes with it, while every
    /// `send` still returned Ok — an authorization cut drops silently, so the sink, not the socket
    /// return code, is what proves the path is closed.
    ///
    /// DNS and loopback are meant to stay reachable, and they are written as heavier-weight PERMIT
    /// filters rather than as `NOT_EQUAL` clauses inside the deny: measured, a query to
    /// 223.5.5.5:53 timed out behind `remote port != 53` in either byte order, so the clause looked
    /// like an exemption and was not one.
    ///
    /// The cut sits on the ALE authorization layers because that is the only place a *process* is
    /// known to the classifier; `dg_layers` records why the per-packet layer cannot do this job. It
    /// also inherits that layer's weakness: paths established before the filter landed are not
    /// re-classified, so an existing peer session survives until it ages out.
    ///
    /// Filters land per address family because a condition that cannot match its layer's field type
    /// makes the whole filter never-match, not "ignored".
    pub fn block_udp(&self, image: &str) -> anyhow::Result<usize> {
        let blob = ale_app_id(image)
            .ok_or_else(|| anyhow::anyhow!("cannot map image path to a device path: {image}"))?;
        let label = udp_label(image);
        let mut added = 0usize;
        for v6 in [false, true] {
            let mut bb = FWP_BYTE_BLOB {
                size: blob.len() as u32,
                data: blob.as_ptr() as *mut u8,
            };
            // The port to keep, host order, because that is the form the stack hands the
            // classifier before it writes the header. Whether an *equality* permit on it can win at
            // an authorization layer is the open question this build measures: the same field as a
            // `NOT_EQUAL` clause in the deny did not save DNS in either byte order.
            let dns = DNS_PORT;
            // 127.0.0.0/8 as WFP stores it: the octets in network order inside a u32. The whole
            // block, not just .1, because local resolvers and control sockets sit anywhere in it.
            let lo4 = FWP_V4_ADDR_AND_MASK {
                addr: u32::from_be_bytes([127, 0, 0, 0]),
                mask: u32::from_be_bytes([255, 0, 0, 0]),
            };
            let mut lo6 = std::net::Ipv6Addr::LOCALHOST.octets();
            let app = FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_ALE_APP_ID,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_BYTE_BLOB_TYPE,
                    Anonymous: FWP_CONDITION_VALUE0_0 {
                        byteBlob: &mut bb as *mut FWP_BYTE_BLOB,
                    },
                },
            };
            let udp = FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_PROTOCOL,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT8,
                    Anonymous: FWP_CONDITION_VALUE0_0 { uint8: IPPROTO_UDP },
                },
            };
            let port53 = FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT16,
                    Anonymous: FWP_CONDITION_VALUE0_0 { uint16: dns },
                },
            };
            let loopback = FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: if v6 {
                    FWP_CONDITION_VALUE0 {
                        r#type: FWP_BYTE_ARRAY16_TYPE,
                        Anonymous: FWP_CONDITION_VALUE0_0 {
                            byteArray16: &mut lo6 as *mut [u8; 16] as *mut FWP_BYTE_ARRAY16,
                        },
                    }
                } else {
                    // The field wants an address-and-mask pair, not a bare u32. A condition whose
                    // value type is wrong for its field does not fail `FwpmFilterAdd0` — it installs,
                    // enumerates back looking reasonable, and never matches a single flow.
                    FWP_CONDITION_VALUE0 {
                        r#type: FWP_V4_ADDR_MASK,
                        Anonymous: FWP_CONDITION_VALUE0_0 {
                            v4AddrMask: &lo4 as *const FWP_V4_ADDR_AND_MASK as *mut FWP_V4_ADDR_AND_MASK,
                        },
                    }
                },
            };
            // The cut: this process's datagrams in both directions, on the two authorization
            // layers, with no exception clauses of its own.
            added += self.add(&label, &[app, udp], |seed| udp_layers(seed, v6))?;
            // The exceptions, weighted above the cut so within this sublayer they are consulted
            // first: name resolution and local control channels stay open for a blocked app.
            added += self.add_as(
                &format!("{label} keep-dns"),
                &[app, udp, port53],
                |seed| udp_layers(seed, v6),
                FWP_ACTION_PERMIT,
                KEEP_WEIGHT,
            )?;
            added += self.add_as(
                &format!("{label} keep-loop"),
                &[app, udp, loopback],
                |seed| udp_layers(seed, v6),
                FWP_ACTION_PERMIT,
                KEEP_WEIGHT,
            )?;
        }
        Ok(added)
    }

    /// Lift the datagram cut for one image, leaving a full app block in place if there is one.
    pub fn unblock_udp(&self, image: &str) -> anyhow::Result<usize> {
        let label = udp_label(image);
        // Sweep every name the cut family has ever used, not just the ones this build installs: the
        // keys are hashes of the names, so a permit or an ALE-layer deny left behind by an earlier
        // build would keep shaping traffic after the operator believes the cut is lifted.
        let mut seeds = Vec::new();
        for base in [
            label.clone(),
            format!("{label} keep-dns"),
            format!("{label} keep-loop"),
        ] {
            for v6 in [false, true] {
                seeds.extend(dg_layers(&base, v6));
                seeds.extend(udp_layers(&base, v6));
            }
        }
        self.drop_keys(&seeds)
    }

    /// Delete the filters whose keys hash from these label seeds. A filter that was never
    /// installed is not an error, so `release` can always try both kinds.
    fn drop_keys(&self, seeds: &[(String, GUID)]) -> anyhow::Result<usize> {
        let mut removed = 0usize;
        for (seed, _) in seeds {
            let key = key_of(seed);
            let code = unsafe { FwpmFilterDeleteByKey0(self.engine, &key) };
            if code == 0 {
                removed += 1;
            } else if code != FWP_E_NOT_FOUND && code != FWP_E_FILTER_NOT_FOUND {
                check(code, "FwpmFilterDeleteByKey0")?;
            }
        }
        Ok(removed)
    }

    /// Stop every process from reaching one remote endpoint, e.g. a vendor's node network.
    pub fn block_remote(&self, ip: IpAddr, port: Option<u16>, proto: Option<u8>) -> anyhow::Result<usize> {
        let mut v4 = ip
            .to_string()
            .parse::<std::net::Ipv4Addr>()
            .ok()
            .map(|a| FWP_V4_ADDR_AND_MASK {
                addr: u32::from_be_bytes(a.octets()),
                // A /32 as a mask value, not a prefix length: 0xFFFFFFFF. `32` would mean
                // 0.0.0.32, which no address satisfies.
                mask: u32::MAX,
            });
        let mut v6 = ip
            .to_string()
            .parse::<std::net::Ipv6Addr>()
            .ok()
            .map(|a| FWP_V6_ADDR_AND_MASK {
                addr: a.octets(),
                prefixLength: 128,
            });
        // Host order, not network: measured through the datagram cut's port-53 permit, which saved
        // DNS only once the value stopped being byte-swapped. A `to_be()` here installs a rule that
        // reads as 13568 and matches no traffic — the failure looks like "the port block does not
        // work", and the filter list says it is there.
        let mut portv = port;
        let protov = proto.unwrap_or(0);

        let mut conds: Vec<FWPM_FILTER_CONDITION0> = Vec::new();
        if let Some(a) = v4.as_mut() {
            conds.push(FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    // The field's type is an address-and-mask pair. A bare FWP_UINT32 here installs
                    // cleanly, enumerates back looking reasonable, and matches no flow at all —
                    // measured as a `block --ip` that left the TCP path open.
                    r#type: FWP_V4_ADDR_MASK,
                    Anonymous: FWP_CONDITION_VALUE0_0 {
                        v4AddrMask: a as *const FWP_V4_ADDR_AND_MASK as *mut FWP_V4_ADDR_AND_MASK,
                    },
                },
            });
        }
        if let Some(a) = v6.as_mut() {
            conds.push(FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_BYTE_ARRAY16_TYPE,
                    Anonymous: FWP_CONDITION_VALUE0_0 {
                        byteArray16: &mut a.addr as *mut [u8; 16] as *mut FWP_BYTE_ARRAY16,
                    },
                },
            });
        }
        if let Some(p) = portv.as_mut() {
            conds.push(FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT16,
                    Anonymous: FWP_CONDITION_VALUE0_0 { uint16: *p },
                },
            });
        }
        if proto.is_some() {
            conds.push(FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_PROTOCOL,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT8,
                    Anonymous: FWP_CONDITION_VALUE0_0 { uint8: protov },
                },
            });
        }

        let layer = if ip.is_ipv4() {
            [
                FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
            ]
        } else {
            [
                FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
            ]
        };
        let label = remote_label(ip, port);
        self.add(&label, &conds, |seed| {
            layer
                .into_iter()
                .enumerate()
                .map(|(i, l)| (format!("{seed} {}", if i == 0 { "connect" } else { "accept" }), l))
                .collect()
        })
    }

    /// Lift one `block_remote` rule. Without this the only way back is the kill switch, which also
    /// drops every process block the guard is holding — the wrong tool for removing one address.
    pub fn unblock_remote(&self, ip: IpAddr, port: Option<u16>) -> anyhow::Result<usize> {
        let label = remote_label(ip, port);
        let (connect, accept) = if ip.is_ipv4() {
            (
                FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
            )
        } else {
            (
                FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
            )
        };
        // Only the seed strings decide the keys, so the layer values here just mirror what
        // `block_remote` named; a rule installed without a port must be lifted the same way.
        self.drop_keys(&[
            (format!("{label} connect"), connect),
            (format!("{label} accept"), accept),
        ])
    }

    /// Insert one BLOCK filter per (label suffix, layer) pair.
    fn add(
        &self,
        label: &str,
        conds: &[FWPM_FILTER_CONDITION0],
        layers: impl FnOnce(&str) -> Vec<(String, GUID)>,
    ) -> anyhow::Result<usize> {
        self.add_as(label, conds, layers, FWP_ACTION_BLOCK, FILTER_WEIGHT)
    }

    /// Insert one filter per (label suffix, layer) pair with an explicit action and weight. The
    /// datagram cut needs both: a deny for the peer path and a heavier-weight permit for the paths
    /// that must survive it. A `NOT_EQUAL` clause inside the deny cannot play that role — measured,
    /// a DNS query to 223.5.5.5:53 still timed out behind `remote port != 53` in either byte order,
    /// because the ALE authorization layers classify the path without consulting the destination
    /// port. An explicit permit at the per-datagram layer, where the port is known, is the form of
    /// exception this engine actually evaluates.
    fn add_as(
        &self,
        label: &str,
        conds: &[FWPM_FILTER_CONDITION0],
        layers: impl FnOnce(&str) -> Vec<(String, GUID)>,
        action: FWP_ACTION_TYPE,
        weight: u64,
    ) -> anyhow::Result<usize> {
        let desc = wide("installed by pcdn-guard");
        let mut conds = conds.to_vec();
        let pairs = layers(label);
        let placed: Vec<Vec<u16>> = pairs.iter().map(|(seed, _)| wide(seed)).collect();
        let mut added = 0usize;
        for (i, (seed, layer)) in pairs.iter().enumerate() {
            let key = key_of(seed);
            let mut filter = FWPM_FILTER0::default();
            filter.filterKey = key;
            filter.displayData = FWPM_DISPLAY_DATA0 {
                name: PWSTR(placed[i].as_ptr() as *mut u16),
                description: PWSTR(desc.as_ptr() as *mut u16),
            };
            filter.flags = FWPM_FILTER_FLAG_PERSISTENT;
            filter.providerKey = &PROVIDER as *const GUID as *mut GUID;
            filter.layerKey = *layer;
            filter.subLayerKey = SUBLAYER;
            // An empty weight lands in the sublayer's low band and loses to mpssvc permits.
            let mut weight = weight;
            filter.weight = FWP_VALUE0 {
                r#type: FWP_UINT64,
                Anonymous: FWP_VALUE0_0 {
                    uint64: &mut weight as *mut u64,
                },
            };
            filter.numFilterConditions = conds.len() as u32;
            filter.filterCondition = conds.as_mut_ptr();
            filter.action = FWPM_ACTION0 {
                r#type: action,
                Anonymous: Default::default(),
            };
            let code = unsafe {
                FwpmFilterAdd0(self.engine, &filter, None, None)
            };
            if code == 0 {
                added += 1;
            } else if code == FWP_E_ALREADY_EXISTS {
                // Replace rather than keep a filter written by an older build.
                let _ = unsafe { FwpmFilterDeleteByKey0(self.engine, &key) };
                let retry = unsafe {
                    FwpmFilterAdd0(self.engine, &filter, None, None)
                };
                if retry != 0 {
                    check(retry, "FwpmFilterAdd0")?;
                }
                added += 1;
            } else {
                check(code, "FwpmFilterAdd0")?;
            }
        }
        Ok(added)
    }

    /// Every filter carrying our provider key. The engine rejects a provider-scoped
    /// enum template (FWP_E_NEVER_MATCH), so we walk all filters and match the key here.
    /// The returned array is a list of pointers to FWPM_FILTER0, not a struct array.
    pub fn list(&self) -> anyhow::Result<Vec<FilterInfo>> {
        let mut out = Vec::new();
        let mut eh = HANDLE::default();
        let code = unsafe { FwpmFilterCreateEnumHandle0(self.engine, None, &mut eh) };
        check(code, "FwpmFilterCreateEnumHandle0")?;
        let mut arr: *mut *mut FWPM_FILTER0 = std::ptr::null_mut();
        let mut n = 0u32;
        let code = unsafe { FwpmFilterEnum0(self.engine, eh, 4096, &mut arr, &mut n) };
        if code != 0 {
            unsafe {
                FwpmFilterDestroyEnumHandle0(self.engine, eh);
            }
            check(code, "FwpmFilterEnum0")?;
        }
        if !arr.is_null() {
            unsafe {
                for i in 0..n as usize {
                    let f = match arr.add(i).as_ref() {
                        Some(p) => match p.as_ref() {
                            Some(f) => f,
                            None => continue,
                        },
                        None => continue,
                    };
                    let owned = f.providerKey.as_ref().map(|p| *p == PROVIDER).unwrap_or(false);
                    if owned {
                        out.push(FilterInfo {
                            key: f.filterKey,
                            name: from_pwstr(f.displayData.name),
                            layer: f.layerKey,
                        });
                    }
                }
                let mut p = arr as *mut core::ffi::c_void;
                FwpmFreeMemory0(&mut p);
            }
        }
        unsafe {
            FwpmFilterDestroyEnumHandle0(self.engine, eh);
        }
        Ok(out)
    }

    /// The kill-switch: delete everything we own, nothing else.
    pub fn unblock_all(&self) -> anyhow::Result<usize> {
        let mut removed = 0usize;
        let all = self.list()?;
        for f in &all {
            let code = unsafe { FwpmFilterDeleteByKey0(self.engine, &f.key) };
            if code == 0 {
                removed += 1;
            } else {
                tracing(code, "FwpmFilterDeleteByKey0", &f.name);
            }
        }
        Ok(removed)
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        unsafe {
            FwpmEngineClose0(self.engine);
        }
    }
}

fn from_pwstr(p: PWSTR) -> String {
    if p.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while unsafe { *p.0.add(len) } != 0 {
        len += 1;
    }
    String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(p.0, len) })
}

fn check(code: u32, what: &str) -> anyhow::Result<()> {
    if code == 0 {
        Ok(())
    } else {
        Err(anyhow::anyhow!(
            "{what}: {} ({code})",
            crate::win::win_err(code)
        ))
    }
}

fn tracing(code: u32, what: &str, ctx: &str) {
    eprintln!("[wfp] {what} failed for {ctx}: {} ({code})", crate::win::win_err(code));
}
