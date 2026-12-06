use std::net::IpAddr;

use windows::core::{GUID, PCWSTR, PWSTR};
use windows::Win32::Foundation::HANDLE;
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterAdd0, FwpmFilterCreateEnumHandle0,
    FwpmFilterDeleteByKey0, FwpmFilterDestroyEnumHandle0, FwpmFilterEnum0, FwpmFreeMemory0,
    FwpmProviderAdd0, FwpmSubLayerAdd0, FwpmTransactionAbort0, FwpmTransactionBegin0,
    FwpmTransactionCommit0, FWPM_ACTION0, FWPM_CONDITION_ALE_APP_ID, FWPM_CONDITION_IP_PROTOCOL,
    FWPM_CONDITION_IP_REMOTE_ADDRESS, FWPM_CONDITION_IP_REMOTE_PORT, FWPM_DISPLAY_DATA0,
    FWPM_FILTER0, FWPM_FILTER_CONDITION0, FWPM_FILTER_FLAG_PERSISTENT,
    FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
    FWPM_LAYER_DATAGRAM_DATA_V4, FWPM_LAYER_DATAGRAM_DATA_V6, FWPM_PROVIDER0,
    FWPM_PROVIDER_FLAG_PERSISTENT, FWPM_SUBLAYER0, FWPM_SUBLAYER_FLAG_PERSISTENT, FWP_ACTION_BLOCK,
    FWP_ACTION_PERMIT, FWP_ACTION_TYPE, FWP_BYTE_ARRAY16, FWP_BYTE_ARRAY16_TYPE, FWP_BYTE_BLOB,
    FWP_BYTE_BLOB_TYPE, FWP_CONDITION_VALUE0, FWP_CONDITION_VALUE0_0, FWP_MATCH_EQUAL, FWP_UINT16,
    FWP_UINT64, FWP_UINT8, FWP_V4_ADDR_AND_MASK, FWP_V4_ADDR_MASK, FWP_V6_ADDR_AND_MASK,
    FWP_VALUE0, FWP_VALUE0_0,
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
const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;
/// The cut has to leave the resolver alone. Blocking UDP/53 is what turns "stops uploading" into
/// "crashes on getaddrinfo", the same failure a full app block has; loopback gets the same
/// exemption because a node client's local control channel is not the traffic we are here to stop.
const DNS_PORT: u16 = 53;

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
    GUID::from_u128(
        (h & !(0xF000_0000_0000_0000_0000_0000_0000_0000))
            | 0x4000_0000_0000_0000_0000_0000_0000_0000
            | 0x0000_0000_0000_0000_8000_0000_0000_0000,
    )
}

/// `\device\harddiskvolume3` + `\path\app.exe`, lowercased, with forward slashes folded to
/// backslashes.
///
/// The drive letter is replaced, not carried over: the ALE layer reports the image's NT object
/// path, which has no `C:` term in it.
///
/// The separator rule is the whole point of splitting this out: `/` is accepted by the Win32 path
/// APIs, so `block --image C:/Apps/node.exe` resolves and reports a filter as applied, but the
/// classifier only ever reports backslashes and `FWP_MATCH_EQUAL` compares the blobs byte for
/// byte. A single `/` therefore installs a filter that enumerates back looking perfect and blocks
/// nothing at all.
fn device_path(device: &str, image: &str) -> String {
    format!("{device}{}", image[2..].replace('/', "\\")).to_lowercase()
}

/// `\device\harddiskvolume3\apps\node.exe`: the identity the ALE layer reports for a process.
fn ale_app_path(image: &str) -> Option<String> {
    let b = image.as_bytes();
    if b.len() < 3 || b[1] != b':' || (b[2] != b'\\' && b[2] != b'/') {
        return None;
    }
    let mut buf = [0u16; 327];
    let n = unsafe { QueryDosDeviceW(PCWSTR(wide(&image[0..2]).as_ptr()), Some(&mut buf)) };
    if n == 0 {
        return None;
    }
    // QueryDosDeviceW counts the NUL in its return length; stop at the first NUL
    // so the device name carries no terminator into the blob.
    let end = buf[..n as usize]
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(n as usize);
    let device: String = String::from_utf16_lossy(&buf[..end]);
    Some(device_path(&device, image))
}

/// The identity as the byte blob the classifier compares against.
///
/// The terminator stays in the blob: FWP_MATCH_EQUAL compares byte blobs by exact length and
/// content, and the runtime app id includes it. Without the trailing 0x0000 the filter installs,
/// enumerates and looks perfect in a WFP dump yet never blocks a single connection.
fn blob_of(path: &str) -> Vec<u8> {
    wide(path)
        .into_iter()
        .flat_map(|c| c.to_le_bytes())
        .collect()
}

/// The identity text a release has to name its own keys with, falling back to the path as given.
///
/// `QueryDosDeviceW` can fail for a mapped drive that is currently disconnected. A release must
/// still be able to derive the keys it wrote, and a lowered, backslashed path is what the install
/// would have produced on any run where the mapping worked.
fn identity_of(image: &str) -> String {
    ale_app_path(image).unwrap_or_else(|| image.replace('/', "\\").to_lowercase())
}

pub struct Guard {
    engine: HANDLE,
}

/// Name prefix for an app block: the full canonical identity, not the basename.
///
/// `C:\A\node.exe` and `C:\B\node.exe` are two different ALE app ids, but the filter keys are
/// hashes of this label — so a basename-only key makes blocking the second path overwrite the
/// block on the first, and lifting either one drops both. The basename is display shorthand that
/// costs nothing to lose here: the path *is* the useful part of the name in `wf.msc` and `status`.
fn app_label(path: &str) -> String {
    format!("pcdn-guard: block {path}")
}

/// Prefix for a datagram cut, kept distinct from [`app_label`] so lifting one kind never
/// disturbs the other, and so `status` reads as two kinds of rule.
fn udp_label(path: &str) -> String {
    format!("pcdn-guard: cut-udp {path}")
}

/// One name for one endpoint rule, shared by the installer and the lifter: the filter keys are
/// hashes of this string, so the two must agree exactly or `unblock` cannot find what `block` made.
///
/// The address is bracketed, the port is optional and the protocol is an explicit field:
/// `2001:db8::1` port 443 and `2001:db8::1:443` with no port would otherwise read as one endpoint
/// and the second `block` would silently replace the first, re-opening the port the operator had
/// just closed. Same for TCP-then-UDP on one pair, which is finding #16.
fn remote_label(ip: IpAddr, port: Option<u16>, proto: Option<u8>) -> String {
    let port = match port {
        Some(p) => format!(":{p}"),
        None => String::new(),
    };
    let proto = match proto {
        Some(IPPROTO_TCP) => "tcp".to_string(),
        Some(IPPROTO_UDP) => "udp".to_string(),
        Some(p) => format!("proto-{p}"),
        None => "any-proto".to_string(),
    };
    format!("pcdn-guard: block remote [{ip}]{port} {proto}")
}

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
/// per process. A process-scoped UDP cut therefore has to live on the ALE authorization layers, and
/// its name is swept on release because an earlier build did write filters there.
fn dg_layers(label: &str, v6: bool) -> Vec<(String, GUID)> {
    if v6 {
        vec![(format!("{label} v6-dg"), FWPM_LAYER_DATAGRAM_DATA_V6)]
    } else {
        vec![(format!("{label} v4-dg"), FWPM_LAYER_DATAGRAM_DATA_V4)]
    }
}

/// The two authorization layers of one endpoint rule. Only the seed strings decide the keys, so
/// installation and release must produce them from the same function or `unblock` cannot find
/// what `block` wrote.
fn remote_layers(ip: IpAddr, label: &str) -> Vec<(String, GUID)> {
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
    vec![
        (format!("{label} connect"), connect),
        (format!("{label} accept"), accept),
    ]
}

/// Every seed the datagram cut family can carry for one identity — the deny, both permits, both
/// address families, plus the per-datagram layer an earlier build wrote to.
///
/// The cut's permits are the heavier-weight filters in this sublayer, so a copy left behind after
/// escalation keeps traffic through while `status` reports a block. Releasing by name-hash means
/// a rule we stop installing still gets deleted.
fn udp_seeds(path: &str) -> Vec<(String, GUID)> {
    let label = udp_label(path);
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
    seeds
}

/// Seeds from before keys carried the full identity (basename only, in both cases the old code
/// could have written). Keys are hashes of the labels, so anything not swept here keeps shaping
/// traffic after the operator believes the rule is gone.
fn legacy_seeds(image: &str, prefix: &str) -> Vec<(String, GUID)> {
    let base = image.rsplit(['\\', '/']).next().unwrap_or(image);
    let mut out = Vec::new();
    for name in [base.to_string(), base.to_lowercase()] {
        let label = format!("pcdn-guard: {prefix} {name}");
        for v6 in [false, true] {
            out.extend(dg_layers(&label, v6));
            out.extend(udp_layers(&label, v6));
        }
        out.extend(app_layers(&label));
    }
    out
}

/// Seeds that could name one endpoint rule: the requested protocol, every protocol when none was
/// asked for, and the spelling an older build wrote (bare address, no protocol field). Keys are
/// hashes of the labels, so anything not swept here keeps shaping traffic after the operator
/// believes the rule is gone.
fn remote_seeds(ip: IpAddr, port: Option<u16>, proto: Option<u8>) -> Vec<(String, GUID)> {
    let protos: Vec<Option<u8>> = match proto {
        Some(p) => vec![Some(p)],
        None => vec![None, Some(IPPROTO_TCP), Some(IPPROTO_UDP)],
    };
    let mut seeds = Vec::new();
    for p in protos {
        seeds.extend(remote_layers(ip, &remote_label(ip, port, p)));
    }
    let tail = match port {
        Some(p) => format!(":{p}"),
        None => String::new(),
    };
    seeds.extend(remote_layers(
        ip,
        &format!("pcdn-guard: block remote {ip}{tail}"),
    ));
    seeds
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

    /// Apply a whole logical rule as one WFP transaction.
    ///
    /// A rule can be several filters — a deny plus two exemptions, or a release plus an
    /// escalation — and a half-applied one is the worst of both policies: `block_udp` that added
    /// the deny and failed on the exemption cuts DNS with no record of it, and an escalation that
    /// deleted the cut before failing to write the block leaves the process wide open. Either way
    /// the engine holds something no `status` output describes. Anything that fails inside aborts,
    /// so the prior policy is what survives.
    fn transact<T>(&self, f: impl FnOnce() -> anyhow::Result<T>) -> anyhow::Result<T> {
        check(
            unsafe { FwpmTransactionBegin0(self.engine, 0) },
            "FwpmTransactionBegin0",
        )?;
        let out = match f() {
            Ok(v) => v,
            Err(e) => {
                unsafe {
                    FwpmTransactionAbort0(self.engine);
                }
                return Err(e);
            }
        };
        let code = unsafe { FwpmTransactionCommit0(self.engine) };
        if code != 0 {
            unsafe {
                FwpmTransactionAbort0(self.engine);
            }
            return Err(err(code, "FwpmTransactionCommit0"));
        }
        Ok(out)
    }

    /// Stop a process from talking to the network at all (both directions, both families).
    ///
    /// Escalating over a datagram cut is one transition. The cut's DNS and loopback permits carry
    /// `KEEP_WEIGHT`, above this block and in the same sublayer, so leaving them installed would
    /// keep exactly the flows they name permitted while the guard reports `Block`.
    pub fn block_app(&self, image: &str) -> anyhow::Result<usize> {
        let path = ale_app_path(image)
            .ok_or_else(|| anyhow::anyhow!("cannot map image path to a device path: {image}"))?;
        let blob = blob_of(&path);
        let mut bb = blob_ref(&blob);
        let conds = [app_cond(&mut bb)];
        let label = app_label(&path);
        let cut = udp_seeds(&path);
        let legacy = legacy_seeds(image, "cut-udp");
        self.transact(|| {
            // Drop the softer policy's exemptions first, in the same transaction: if the block
            // cannot be written, the abort puts the cut back.
            self.drop_keys(&cut)?;
            self.drop_keys(&legacy)?;
            self.add(&label, &conds, app_layers)
        })
    }

    /// Lift the block for one image. The filter keys are hashes of the labels we chose,
    /// so this works in a fresh process with no memory of installing them.
    pub fn unblock_app(&self, image: &str) -> anyhow::Result<usize> {
        let path = identity_of(image);
        let mut seeds = app_layers(&app_label(&path));
        seeds.extend(legacy_seeds(image, "block"));
        self.transact(|| self.drop_keys(&seeds))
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
    /// Those permits are part of this cut and exist nowhere else: they are heavier than every deny
    /// in the sublayer, so a rule that survived on its own would outrank an independent
    /// `block --ip` on the same port. [`Guard::block_app`] removes them when it escalates, and
    /// [`Guard::unblock_udp`] sweeps all of their names, so the exemptions live and die with the
    /// datagram policy they belong to.
    ///
    /// The cut sits on the ALE authorization layers because that is the only place a *process* is
    /// known to the classifier; `dg_layers` records why the per-packet layer cannot do this job. It
    /// also inherits that layer's weakness: paths established before the filter landed are not
    /// re-classified, so an existing peer session survives until it ages out.
    ///
    /// Filters land per address family because a condition that cannot match its layer's field type
    /// makes the whole filter never-match, not "ignored".
    pub fn block_udp(&self, image: &str) -> anyhow::Result<usize> {
        let path = ale_app_path(image)
            .ok_or_else(|| anyhow::anyhow!("cannot map image path to a device path: {image}"))?;
        let blob = blob_of(&path);
        let label = udp_label(&path);
        // 127.0.0.0/8 as WFP stores it: the octets in network order inside a u32. The whole
        // block, not just .1, because local resolvers and control sockets sit anywhere in it.
        let lo4 = FWP_V4_ADDR_AND_MASK {
            addr: u32::from_be_bytes([127, 0, 0, 0]),
            mask: u32::from_be_bytes([255, 0, 0, 0]),
        };
        let mut lo6 = std::net::Ipv6Addr::LOCALHOST.octets();
        let mut bb = blob_ref(&blob);
        self.transact(|| {
            let mut added = 0usize;
            for v6 in [false, true] {
                let app = app_cond(&mut bb);
                let udp = FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_PROTOCOL,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_UINT8,
                        Anonymous: FWP_CONDITION_VALUE0_0 { uint8: IPPROTO_UDP },
                    },
                };
                // The port to keep, host order, because that is the form the stack hands the
                // classifier before it writes the header. Whether an *equality* permit on it can win
                // at an authorization layer is the open question this build measures: the same field
                // as a `NOT_EQUAL` clause in the deny did not save DNS in either byte order.
                let port53 = FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_UINT16,
                        Anonymous: FWP_CONDITION_VALUE0_0 { uint16: DNS_PORT },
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
                                v4AddrMask: &lo4 as *const FWP_V4_ADDR_AND_MASK
                                    as *mut FWP_V4_ADDR_AND_MASK,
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
        })
    }

    /// Lift the datagram cut for one image, leaving a full app block in place if there is one.
    pub fn unblock_udp(&self, image: &str) -> anyhow::Result<usize> {
        let path = identity_of(image);
        // Sweep every name the cut family has ever used, not just the ones this build installs: the
        // keys are hashes of the names, so a permit or an ALE-layer deny left behind by an earlier
        // build would keep shaping traffic after the operator believes the cut is lifted.
        let mut seeds = udp_seeds(&path);
        seeds.extend(legacy_seeds(image, "cut-udp"));
        self.transact(|| self.drop_keys(&seeds))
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
                return Err(err(code, "FwpmFilterDeleteByKey0"));
            }
        }
        Ok(removed)
    }

    /// Stop every process from reaching one remote endpoint, e.g. a vendor's node network.
    ///
    /// Protocol is part of the rule's identity, so a TCP pin and a UDP pin on one address and port
    /// are two filters instead of the second overwriting the first.
    pub fn block_remote(
        &self,
        ip: IpAddr,
        port: Option<u16>,
        proto: Option<u8>,
    ) -> anyhow::Result<usize> {
        let mut v4 =
            ip.to_string()
                .parse::<std::net::Ipv4Addr>()
                .ok()
                .map(|a| FWP_V4_ADDR_AND_MASK {
                    addr: u32::from_be_bytes(a.octets()),
                    // A /32 as a mask value, not a prefix length: 0xFFFFFFFF. `32` would mean
                    // 0.0.0.32, which no address satisfies.
                    mask: u32::MAX,
                });
        let mut v6 =
            ip.to_string()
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

        let label = remote_label(ip, port, proto);
        self.transact(|| self.add(&label, &conds, |seed| remote_layers(ip, seed)))
    }

    /// Lift one `block_remote` rule. Without this the only way back is the kill switch, which also
    /// drops every process block the guard is holding — the wrong tool for removing one address.
    ///
    /// A protocol lifts exactly that rule; no protocol lifts every rule written for the endpoint,
    /// because an operator who says "stop blocking 1.2.3.4" should not have to know which
    /// spellings were used.
    pub fn unblock_remote(
        &self,
        ip: IpAddr,
        port: Option<u16>,
        proto: Option<u8>,
    ) -> anyhow::Result<usize> {
        let seeds = remote_seeds(ip, port, proto);
        self.transact(|| self.drop_keys(&seeds))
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
    ///
    /// Callers own the transaction: this function is one filter write, and a logical rule is
    /// several of them.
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
            let code = unsafe { FwpmFilterAdd0(self.engine, &filter, None, None) };
            if code == 0 {
                added += 1;
            } else if code == FWP_E_ALREADY_EXISTS {
                // Replace rather than keep a filter written by an older build. Inside the caller's
                // transaction, so a replacement that cannot be written aborts with the old filter
                // still in place instead of leaving the slot empty.
                check(
                    unsafe { FwpmFilterDeleteByKey0(self.engine, &key) },
                    "FwpmFilterDeleteByKey0",
                )?;
                let retry = unsafe { FwpmFilterAdd0(self.engine, &filter, None, None) };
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

    /// How many filters one enum call asks for. WFP caps the reply at the request and expects the
    /// same handle to be called again for the rest, so this is a page size, not a limit.
    const ENUM_PAGE: u32 = 512;

    /// Every filter carrying our provider key. The engine rejects a provider-scoped
    /// enum template (FWP_E_NEVER_MATCH), so we walk all filters and match the key here.
    /// The returned array is a list of pointers to FWPM_FILTER0, not a struct array.
    ///
    /// Paged: reading one page and stopping means every owned filter past entry `ENUM_PAGE` is
    /// invisible to the kill switch, which then reports a clean sweep while a persistent deny
    /// keeps dropping traffic.
    pub fn list(&self) -> anyhow::Result<Vec<FilterInfo>> {
        let mut out = Vec::new();
        let mut eh = HANDLE::default();
        check(
            unsafe { FwpmFilterCreateEnumHandle0(self.engine, None, &mut eh) },
            "FwpmFilterCreateEnumHandle0",
        )?;
        let mut failure = None;
        loop {
            let mut arr: *mut *mut FWPM_FILTER0 = std::ptr::null_mut();
            let mut n = 0u32;
            let code =
                unsafe { FwpmFilterEnum0(self.engine, eh, Self::ENUM_PAGE, &mut arr, &mut n) };
            if code != 0 {
                failure = Some(err(code, "FwpmFilterEnum0"));
                break;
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
                        let owned = f
                            .providerKey
                            .as_ref()
                            .map(|p| *p == PROVIDER)
                            .unwrap_or(false);
                        if owned {
                            out.push(FilterInfo {
                                key: f.filterKey,
                                name: from_pwstr(f.displayData.name),
                                layer: f.layerKey,
                            });
                        }
                    }
                    // Each page is its own allocation and has to be returned before the next call.
                    let mut p = arr as *mut core::ffi::c_void;
                    FwpmFreeMemory0(&mut p);
                }
            }
            if n < Self::ENUM_PAGE {
                break;
            }
        }
        unsafe {
            FwpmFilterDestroyEnumHandle0(self.engine, eh);
        }
        match failure {
            None => Ok(out),
            Some(e) => Err(e),
        }
    }

    /// The kill-switch: delete everything we own, nothing else.
    ///
    /// Deliberately *not* one transaction. A filter the engine refuses to remove — held by a live
    /// classification, say — must not strand every other one behind it, and the caller has to be
    /// able to say "N removed, these did not" rather than drop its tracked state on a count that
    /// quietly assumed success.
    pub fn unblock_all(&self) -> anyhow::Result<(usize, Vec<String>)> {
        let mut removed = 0usize;
        let mut failed = Vec::new();
        let all = self.list()?;
        for f in &all {
            let code = unsafe { FwpmFilterDeleteByKey0(self.engine, &f.key) };
            if code == 0 {
                removed += 1;
            } else {
                tracing(code, "FwpmFilterDeleteByKey0", &f.name);
                failed.push(format!("{}: {}", f.name, crate::win::win_err(code)));
            }
        }
        Ok((removed, failed))
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        unsafe {
            FwpmEngineClose0(self.engine);
        }
    }
}

/// The app-id condition for a blob the caller owns.
///
/// `FwpmFilterAdd0` reads through the pointer while the filter is being added, and `add_as` copies
/// the condition once per layer, so the `FWP_BYTE_BLOB` has to outlive every value that points at
/// it — which is why [`blob_ref`] is built next to the bytes it describes rather than here.
fn app_cond(bb: &mut FWP_BYTE_BLOB) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: FWPM_CONDITION_ALE_APP_ID,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: FWP_BYTE_BLOB_TYPE,
            Anonymous: FWP_CONDITION_VALUE0_0 {
                byteBlob: bb as *mut FWP_BYTE_BLOB,
            },
        },
    }
}

fn blob_ref(blob: &[u8]) -> FWP_BYTE_BLOB {
    FWP_BYTE_BLOB {
        size: blob.len() as u32,
        data: blob.as_ptr() as *mut u8,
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

fn err(code: u32, what: &str) -> anyhow::Error {
    anyhow::anyhow!("{what}: {} ({code})", crate::win::win_err(code))
}

fn check(code: u32, what: &str) -> anyhow::Result<()> {
    if code == 0 {
        Ok(())
    } else {
        Err(err(code, what))
    }
}

fn tracing(code: u32, what: &str, ctx: &str) {
    eprintln!(
        "[wfp] {what} failed for {ctx}: {} ({code})",
        crate::win::win_err(code)
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Two installs that used to collide: the same exe under different roots must not share a
    /// single filter key, or blocking one replaces the block on the other.
    #[test]
    fn app_keys_are_per_full_identity() {
        let a = app_label("\\device\\hdv3\\c:\\a\\node.exe");
        let b = app_label("\\device\\hdv3\\c:\\b\\node.exe");
        assert_ne!(a, b);
        for (x, y) in [(app_layers(&a), app_layers(&b))] {
            assert_eq!(x.len(), 4);
            for ((sa, _), (sb, _)) in x.iter().zip(y.iter()) {
                assert_ne!(key_of(sa), key_of(sb), "{sa} / {sb} hashed together");
            }
        }
    }

    /// `2001:db8::1` port 443 and `2001:db8::1:443` with no port are different endpoints and have
    /// to hash differently, as must TCP and UDP on the same pair.
    #[test]
    fn remote_keys_are_per_endpoint_and_protocol() {
        let v6: IpAddr = "2001:db8::1".parse().unwrap();
        let v4: IpAddr = "203.0.113.7".parse().unwrap();
        let with_port = remote_label(v6, Some(443), None);
        let no_port = remote_label("2001:db8::1:443".parse::<IpAddr>().unwrap(), None, None);
        assert_ne!(with_port, no_port);
        assert_ne!(key_of(&with_port), key_of(&no_port));
        let tcp = remote_label(v4, Some(443), Some(IPPROTO_TCP));
        let udp = remote_label(v4, Some(443), Some(IPPROTO_UDP));
        let any = remote_label(v4, Some(443), None);
        assert_eq!(
            (key_of(&tcp) == key_of(&udp), key_of(&tcp) == key_of(&any)),
            (false, false)
        );
        // Bracketed, so the IPv6 colons cannot bleed into the port field.
        assert!(tcp.contains("[203.0.113.7]:443 tcp"), "{tcp}");
        assert!(no_port.contains("[2001:db8::1:443] any-proto"), "{no_port}");
    }

    /// Release has to name every spelling the installer could have written, including the
    /// pre-protocol ones, or a rule survives its own `unblock`.
    #[test]
    fn release_sweeps_every_spelling_of_a_rule() {
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        let all = remote_seeds(ip, Some(5678), None);
        let names: Vec<&str> = all.iter().map(|(s, _)| s.as_str()).collect();
        for p in ["tcp", "udp", "any-proto"] {
            assert!(
                names.iter().any(|n| n.contains(&format!(":5678 {p} "))),
                "no {p} seed in {names:?}"
            );
        }
        assert!(
            names.contains(&"pcdn-guard: block remote 203.0.113.7:5678 connect"),
            "the legacy spelling was dropped: {names:?}"
        );
        // A named protocol lifts that rule plus the older spelling that had no protocol field, and
        // nothing else: the other protocols were written under their own keys.
        let one = remote_seeds(ip, Some(5678), Some(IPPROTO_UDP));
        assert_eq!(one.len(), 4, "{one:?}");
        assert!(
            one.iter().any(|(s, _)| s.contains(" udp connect")),
            "{one:?}"
        );
        assert!(
            !one.iter()
                .any(|(s, _)| s.contains(" tcp ") || s.contains(" any-proto ")),
            "a named release swept another protocol: {one:?}"
        );
    }

    /// A release must be able to derive the keys it wrote even when the device mapping fails, and
    /// both paths have to agree when it does not.
    #[test]
    fn identity_is_stable_across_separators_and_case() {
        // The drive letter is *replaced*, not kept: an ALE app id is the NT object path of the
        // image, which has no `C:` term in it at all.
        assert_eq!(
            device_path("\\device\\harddiskvolume3", "C:/Apps/Node.exe"),
            "\\device\\harddiskvolume3\\apps\\node.exe"
        );
        assert_eq!(
            device_path("\\device\\harddiskvolume3", "C:\\Apps\\Node.exe"),
            device_path("\\device\\harddiskvolume3", "C:/Apps/Node.exe"),
            "a slash and a backslash cannot name two different filters"
        );
        assert_eq!(
            identity_of("not-a-path"),
            "not-a-path",
            "an unmappable path still has one identity"
        );
        let real = identity_of(&std::env::current_exe().unwrap().to_string_lossy());
        assert!(real.starts_with("\\device\\"), "{real}");
        assert_eq!(real, real.to_lowercase());
        assert!(!real.contains('/'), "{real} kept a forward slash");
    }

    /// The blob has to carry its UTF-16 terminator: `FWP_MATCH_EQUAL` compares exact bytes, and a
    /// blob without it installs, enumerates, and matches nothing.
    #[test]
    fn blob_keeps_the_terminator() {
        let b = blob_of("\\device\\x\\a.exe");
        assert_eq!(
            b.len(),
            ("\\device\\x\\a.exe".encode_utf16().count() + 1) * 2
        );
        assert_eq!(&b[b.len() - 2..], &[0, 0]);
        // Non-discriminating cases: `C:x.exe` (no separator) is not a path we can map.
        assert!(ale_app_path("C:x.exe").is_none());
        assert!(ale_app_path("relative/x.exe").is_none());
    }

    /// The cut's permits are heavier than everything else in the sublayer, so they have to be
    /// swept by name whenever the cut itself is lifted or escalated.
    #[test]
    fn udp_release_names_the_permits_it_installed() {
        let seeds = udp_seeds("\\device\\x\\c:\\n\\node.exe");
        let names: Vec<&str> = seeds.iter().map(|(s, _)| s.as_str()).collect();
        assert_eq!(seeds.len(), 3 * 2 * 3, "{names:?}");
        for want in ["keep-dns", "keep-loop"] {
            assert_eq!(
                names.iter().filter(|n| n.contains(want)).count(),
                6,
                "{want} not swept in both families: {names:?}"
            );
        }
        // Escalation drops the same set it releases, so no permit can outlive the cut it served.
        let legacy = legacy_seeds("C:\\n\\node.exe", "cut-udp");
        assert!(!legacy.is_empty());
        assert!(legacy.iter().all(|(s, _)| s.contains("cut-udp")));
    }

    #[test]
    fn keys_are_deterministic_and_guid_shaped() {
        let a = key_of("pcdn-guard: block x");
        let b = key_of("pcdn-guard: block x");
        assert_eq!(a, b, "a re-run would add a filter instead of replacing it");
        assert_ne!(a, key_of("pcdn-guard: block y"));
        // Version-4 and variant bits, so WFP treats it as an ordinary GUID.
        assert_eq!(a.data4[0] & 0xC0, 0x80);
    }
}
