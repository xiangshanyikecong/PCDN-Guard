use std::collections::HashSet;
use std::net::IpAddr;

use windows::core::{GUID, PCWSTR, PWSTR};
use windows::Win32::Foundation::HANDLE;
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterAdd0, FwpmFilterCreateEnumHandle0,
    FwpmFilterDeleteByKey0, FwpmFilterDestroyEnumHandle0, FwpmFilterEnum0, FwpmFreeMemory0,
    FwpmProviderAdd0, FwpmSubLayerAdd0, FwpmTransactionAbort0, FwpmTransactionBegin0,
    FwpmTransactionCommit0, FWPM_ACTION0, FWPM_CONDITION_ALE_APP_ID, FWPM_CONDITION_IP_PROTOCOL,
    FWPM_CONDITION_IP_REMOTE_ADDRESS, FWPM_CONDITION_IP_REMOTE_PORT, FWPM_DISPLAY_DATA0,
    FWPM_FILTER0, FWPM_FILTER_CONDITION0, FWPM_FILTER_FLAGS, FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT,
    FWPM_FILTER_FLAG_DISABLED, FWPM_FILTER_FLAG_PERSISTENT, FWPM_LAYER_ALE_AUTH_CONNECT_V4,
    FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, FWPM_LAYER_DATAGRAM_DATA_V4, FWPM_LAYER_DATAGRAM_DATA_V6,
    FWPM_PROVIDER0, FWPM_PROVIDER_FLAG_PERSISTENT, FWPM_SUBLAYER0, FWPM_SUBLAYER_FLAG_PERSISTENT,
    FWP_ACTION_BLOCK, FWP_ACTION_PERMIT, FWP_ACTION_TYPE, FWP_BYTE_ARRAY16, FWP_BYTE_ARRAY16_TYPE,
    FWP_BYTE_BLOB, FWP_BYTE_BLOB_TYPE, FWP_CONDITION_VALUE0, FWP_CONDITION_VALUE0_0,
    FWP_MATCH_EQUAL, FWP_MATCH_RANGE, FWP_RANGE_TYPE, FWP_UINT16, FWP_UINT64, FWP_UINT8,
    FWP_V4_ADDR_AND_MASK, FWP_V4_ADDR_MASK, FWP_V6_ADDR_AND_MASK, FWP_VALUE0, FWP_VALUE0_0,
};
use windows::Win32::Storage::FileSystem::QueryDosDeviceW;

/// Fixed identities so a sweep can find every filter this tool ever installed.
pub const PROVIDER: GUID = GUID::from_u128(0xf2a1b3c4_d5e6_4788_9aab_cc0d1e2f3042);
/// The top sublayer: independent blocks (`block_app`, `block_remote`) only. Sublayer weight orders
/// whole sublayers for the classifier, so sitting here is what makes a block win over the
/// exemptions and the datagram cut below it, whatever filter weights those carry.
pub const SUBLAYER: GUID = GUID::from_u128(0x0b1c2d3e_4f50_4162_8394_a5b6c7d8e910);
/// Where the datagram cut's keep-DNS/keep-loopback permits live: below the independent blocks, so
/// a permit installed for image A can never open a flow a `block --ip` was meant to stop, but
/// above the cut, so it still outranks the deny the same call wrote.
pub const SUBLAYER_EXEMPT: GUID = GUID::from_u128(0x9e3a5c71_2b4d_4f60_a1c3_5d7e9f0b2c41);
/// The bottom sublayer: the per-image datagram cut. Its denies have to lose to the exemptions
/// above them — that is the only reason the exemptions are effective at all.
pub const SUBLAYER_CUT: GUID = GUID::from_u128(0x2f4b6d80_1a3c_4e5f_9b0d_6e8f0a2c4d53);
// Sublayer weights, higher evaluated first. The three groups of rules we install are separated by
// sublayer, not by filter weight, because filter weight orders filters *within* one sublayer only:
// measured reasoning from the round where `KEEP_WEIGHT` failed to beat platform permits that live
// in another sublayer. Blocks top, exemptions middle, cut bottom.
const BLOCK_SUB_WEIGHT: u16 = u16::MAX;
const EXEMPT_SUB_WEIGHT: u16 = u16::MAX - 1;
const CUT_SUB_WEIGHT: u16 = u16::MAX - 2;
/// The precedence the whole design rests on, checked where the constants are written rather than in
/// a test: an exemption that outranked a block would reopen flows the operator closed, and a cut
/// above its own exemptions would starve the blocked app of DNS.
const _: () = assert!(BLOCK_SUB_WEIGHT > EXEMPT_SUB_WEIGHT);
const _: () = assert!(EXEMPT_SUB_WEIGHT > CUT_SUB_WEIGHT);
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
/// The maximum inside the exemption sublayer. Filter weights order filters *within* one sublayer,
/// so this number is not what protects an independent remote block from the cut's permits — the
/// sublayer ordering above is. Its whole job is to make the exemption win over anything else
/// installed in its own sublayer, including a permit re-added by an older build.
const KEEP_WEIGHT: u64 = 0xFFFF_FFFF_FFFF_FFFF;
const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;
/// The flags one of our filters carries, by action.
///
/// A PERMIT needs `FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT` to be worth anything across sublayers.
/// Every sublayer of a layer is evaluated even after a higher one has decided, and "Block overrides
/// Permit" is the default arbitration rule — so the keep-DNS/keep-loopback permits in the middle
/// sublayer lose to the cut's deny in the sublayer below them, and the exemption mechanism this
/// build exists for reduces to nothing. The flag takes the action-write right away from everything
/// evaluated after the permit, which is the documented way an exception survives a firewall that
/// blocks further down (reproduced independently: a permit carrying it overrode a block whose
/// sublayer weight was lower, and only a block raised *above* it beat the permit).
///
/// Denies are left without it: a block this tool writes must stay reopenable by nothing, including
/// a permit some other provider installs underneath it.
fn flags_of(action: FWP_ACTION_TYPE) -> FWPM_FILTER_FLAGS {
    if action == FWP_ACTION_PERMIT {
        FWPM_FILTER_FLAG_PERSISTENT | FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT
    } else {
        FWPM_FILTER_FLAG_PERSISTENT
    }
}
/// The cut has to leave the resolver alone. Blocking UDP/53 is what turns "stops uploading" into
/// "crashes on getaddrinfo", the same failure a full app block has; loopback gets the same
/// exemption because a node client's local control channel is not the traffic we are here to stop.
const DNS_PORT: u16 = 53;

/// One of the two flows the cut's exemptions exist to keep open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Flow {
    /// This image's datagrams to port 53, so name resolution survives the cut.
    Dns,
    /// This image's datagrams to the machine itself, so a local control channel survives it.
    Loop,
}

/// Which of the two authorization layers a permit lands on. The connect layer answers the flow this
/// machine starts, the accept layer the first packet of one somebody else starts, and a rule about
/// inbound traffic says nothing about an outbound query — so an exemption is held back per layer
/// rather than for the whole flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Plane {
    Connect,
    Accept,
}

/// One collision between somebody else's deny and one slot of our exemptions.
struct Hit {
    v6: bool,
    plane: Plane,
    flow: Flow,
    /// The display name of the rule that got there first: what the operator types into `wf.msc`.
    name: String,
}

/// What a scan of the filter store said about the cut's exemptions.
#[derive(Default)]
struct Contested {
    hits: Vec<Hit>,
    /// The store could not be read. Nothing may then be *assumed* safe to override, so both
    /// exemptions are withheld and the reason is reported — a failed enumeration is not a licence
    /// to install a hard permit nobody checked.
    failed: Option<String>,
}

impl Contested {
    /// Whether the permit for one family, layer and flow may be written.
    fn allows(&self, v6: bool, plane: Plane, flow: Flow) -> bool {
        self.failed.is_none()
            && !self
                .hits
                .iter()
                .any(|h| h.v6 == v6 && h.plane == plane && h.flow == flow)
    }

    /// Whether the operator has anything to learn from this scan.
    fn any(&self) -> bool {
        self.failed.is_some() || !self.hits.is_empty()
    }

    /// The rules that stopped one exemption, across families and layers: the name is the actionable
    /// part, and which of the four slots tripped is not something `wf.msc` asks the operator about.
    fn listed(&self, flow: Flow) -> Vec<String> {
        let mut out: Vec<String> = self
            .hits
            .iter()
            .filter(|h| h.flow == flow)
            .map(|h| h.name.clone())
            // A rule with no display name gives the operator nothing to type into `wf.msc`, and a
            // blank entry in the list reads like a formatting bug rather than an anonymous deny.
            .filter(|name| !name.trim().is_empty())
            .collect();
        out.sort();
        out.dedup();
        out
    }
}

/// Loud and non-fatal, in the shape a hosts write that landed without its read-only bit is reported:
/// the cut is real, one half of it is narrower than documented, and the consequence — a treated
/// process that cannot resolve names or reach a local port — has to be readable next to a success
/// line rather than discovered by an application team.
fn warn_exemptions(c: &Contested) {
    if !c.any() {
        return;
    }
    let why = match &c.failed {
        // The engine's own words beside the reason: an access-denied enumeration calls for an
        // elevated run, no other failure does, and the operator is the one who can tell them apart.
        Some(e) => format!(
            "{}: {e}",
            t!(
                "系统现有的过滤规则无法枚举，本工具不会安装未经核对的硬例外",
                "the machine's existing filter rules could not be enumerated, and an unchecked hard exception is not written"
            )
        ),
        None => t!(
            "其它提供者的阻断规则覆盖了同一流量",
            "another provider's deny covers the same flow"
        ),
    };
    for (flow, what) in [
        (
            Flow::Dns,
            t!("DNS 例外（UDP/53）", "the DNS exemption (UDP/53)"),
        ),
        (
            Flow::Loop,
            t!("回环例外（本机 UDP）", "the loopback exemption (local UDP)"),
        ),
    ] {
        if c.listed(flow).is_empty() && c.failed.is_none() {
            continue;
        }
        let names = c.listed(flow);
        let detail = if names.is_empty() {
            String::new()
        } else {
            format!("：{names}", names = names.join(", "))
        };
        eprintln!(
            "[wfp] {}",
            t!(
                "未安装 {what}：{why}{detail}。被处置的进程可能因此无法解析域名或访问本机端口；确认这些规则后，可用 block --ip 逐端点处置，或让该进程继续只降速",
                "{what} was not installed: {why}{detail}. The treated process may fail to resolve names or reach local ports because of it; after checking those rules, cut per endpoint with block --ip, or leave this image on the soft tier"
            )
        );
    }
}

/// The one authorization layer of one family, for a permit that may only land on half of them.
fn plane_layers(label: &str, v6: bool, plane: Plane) -> Vec<(String, GUID)> {
    let want = if plane == Plane::Connect {
        "-connect"
    } else {
        "-accept"
    };
    udp_layers(label, v6)
        .into_iter()
        .filter(|(seed, _)| seed.ends_with(want))
        .collect()
}

/// One condition of somebody else's filter, reduced to the fields an app-scoped UDP exemption can
/// collide with. Anything the analysis does not model becomes [`Cond::Opaque`] and reads as "this
/// rule may cover the flow": the cost of guessing the other way is silently reversing an
/// administrator's deny, which is not this tool's decision to make.
#[derive(Debug, Clone, PartialEq)]
enum Cond {
    /// The rule is pinned to one process image.
    App(Vec<u8>),
    /// The rule is pinned to one protocol.
    Proto(u8),
    /// The rule is pinned to an inclusive remote-port range (an equality is a range of one).
    Port(u16, u16),
    /// The rule is pinned to a v4 remote subnet.
    V4(FWP_V4_ADDR_AND_MASK),
    /// The rule is pinned to one exact v6 remote address.
    V6([u8; 16]),
    /// Another field, an unusual match type, or a value whose shape does not fit its field.
    Opaque,
}

impl Flow {
    /// Whether a remote-port clause can still describe this flow.
    fn port_inside(self, lo: u16, hi: u16) -> bool {
        match self {
            Flow::Dns => (lo..=hi).contains(&DNS_PORT),
            // The loopback permit covers every port, so a port clause narrows the other rule
            // without ever excluding this flow.
            Flow::Loop => true,
        }
    }

    /// Whether a v4 remote-address clause can still describe this flow.
    fn v4_inside(self, am: &FWP_V4_ADDR_AND_MASK) -> bool {
        match self {
            // A resolver can be anywhere, so no address clause keeps a DNS query out of a deny.
            Flow::Dns => true,
            Flow::Loop => {
                let lo = u32::from_be_bytes([127, 0, 0, 0]);
                let mask8 = u32::from_be_bytes([255, 0, 0, 0]);
                // Two subnets share an address exactly where the bits both pin down agree.
                (am.addr ^ lo) & am.mask & mask8 == 0
            }
        }
    }

    /// Whether a v6 remote-address clause can still describe this flow.
    fn v6_inside(self, addr: &[u8; 16]) -> bool {
        match self {
            Flow::Dns => true,
            Flow::Loop => addr == &std::net::Ipv6Addr::LOCALHOST.octets(),
        }
    }
}

/// Whether a foreign block on one of our layers stops a flow that the exemption's hard permit would
/// then reopen.
///
/// Conditions are ANDed, so the rule can reach the flow only while every one of its clauses can. An
/// app-id clause is the one that matters most: our permit is scoped to a single image, so a rule
/// aimed at a different process was never going to touch this flow, and treating it as a collision
/// would deny the exemption to every machine that runs any firewall block for anything else.
fn contests(conds: &[Cond], flow: Flow, blob: &[u8]) -> bool {
    conds.iter().all(|c| match c {
        Cond::App(v) => same_app(v, blob),
        Cond::Proto(p) => *p == IPPROTO_UDP,
        Cond::Port(lo, hi) => flow.port_inside(*lo, *hi),
        Cond::V4(am) => flow.v4_inside(am),
        Cond::V6(a) => flow.v6_inside(a),
        Cond::Opaque => true,
    })
}

/// Whether an app-id clause names the image this cut is about.
///
/// Byte equality is not enough. An app-id blob is a UTF-16 device path and Windows compares such
/// paths case-insensitively, so a deny written for `\device\harddiskvolume3\apps\node.exe` reaches
/// the very process this build resolved as `\device\harddiskvolume3\APPS\NODE.EXE`. Read the other
/// way, the scan gives its hard permit straight to an administrator's rule — the one outcome this
/// check exists to prevent, and the cost of guessing wrong is paid by whoever owns the machine.
fn same_app(cond: &[u8], blob: &[u8]) -> bool {
    fold_path(cond) == fold_path(blob)
}

/// A UTF-16LE path folded the way the path layer folds it. Text that does not decode is folded to
/// its raw units instead, so an unreadable clause may only ever widen a collision, never narrow one
/// — the same bias [`Cond::Opaque`] applies to a clause this analysis cannot read at all.
fn fold_path(blob: &[u8]) -> Vec<u16> {
    let units: Vec<u16> = blob
        .as_chunks::<2>()
        .0
        .iter()
        .copied()
        .map(u16::from_le_bytes)
        .collect();
    match String::from_utf16(&units) {
        Ok(s) => s.to_lowercase().encode_utf16().collect(),
        Err(_) => units,
    }
}

/// Which slot of the exemption table one enumerated ALE layer belongs to: address family and
/// authorization plane. `None` for every other layer, where this tool writes nothing and a foreign
/// deny therefore cannot collide with one of its permits.
fn layer_slot(layer: GUID) -> Option<(bool, Plane)> {
    [
        (FWPM_LAYER_ALE_AUTH_CONNECT_V4, false, Plane::Connect),
        (FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, false, Plane::Accept),
        (FWPM_LAYER_ALE_AUTH_CONNECT_V6, true, Plane::Connect),
        (FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, true, Plane::Accept),
    ]
    .into_iter()
    .find(|(l, _, _)| *l == layer)
    .map(|(_, v6, plane)| (v6, plane))
}

/// One foreign block, turned into the exemption slots it actually stops.
///
/// Split out of [`Guard::contested`] because every part of it is pure: which layer a deny was read
/// from and which flows its conditions can reach need no engine handle, no elevated token and no live
/// filter store to pin down — and the layer term is exactly what the attribution used to discard,
/// charging an inbound-only rule against the outbound exemption.
fn hits_of(layer: GUID, name: String, conds: &[Cond], blob: &[u8]) -> Vec<Hit> {
    let Some((v6, plane)) = layer_slot(layer) else {
        return Vec::new();
    };
    [Flow::Dns, Flow::Loop]
        .into_iter()
        .filter(|f| contests(conds, *f, blob))
        .map(|flow| Hit {
            v6,
            plane,
            flow,
            name: name.clone(),
        })
        .collect()
}

/// Whether an enumerated row is somebody else's *live* block: not one of ours, an action that stops
/// the flow, and not a rule the operator merely parked in the store.
///
/// The disabled bit matters. `wf.msc` leaves a disabled rule in its list, with its name, and such a
/// filter matches nothing — so no permit of ours could reverse it. Reading those rows as collisions
/// would withhold DNS and loopback for every treated process on any machine whose owner has ever
/// experimented with the firewall, which is a cost paid for no safety at all.
fn foreign_deny(f: &FWPM_FILTER0) -> bool {
    !Guard::owned(f)
        && f.action.r#type == FWP_ACTION_BLOCK
        && f.flags.0 & FWPM_FILTER_FLAG_DISABLED.0 == 0
}

/// The filter keys one exemption slot holds, hashed from the label a build wrote it under. The
/// installer, [`Guard::retract`] and the release sweep all name their filters through here: a slot
/// the retraction cannot reach is a permit that survives the refusal, and a slot it reaches too wide
/// is an exemption the operator was told was installed.
fn slot_keys(label: &str, v6: bool, plane: Plane) -> Vec<GUID> {
    plane_layers(label, v6, plane)
        .iter()
        .map(|(seed, _)| key_of(seed))
        .collect()
}

/// The same slot in the name the first build hashed it from: `pcdn-guard: cut-udp <basename>` plus
/// the keep tag, in both casings that build wrote, for one address family and one plane.
fn legacy_keep_keys(image: &str, keep: &str, v6: bool, plane: Plane) -> Vec<GUID> {
    legacy_names(image)
        .iter()
        .flat_map(|base| slot_keys(&format!("{UDP_PREFIX}{base}{keep}"), v6, plane))
        .collect()
}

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

/// The identity tail a release looks for when the device mapping is gone: the drive-relative part
/// of the path, lowercased and backslashed — exactly what `device_path` appends to the volume term.
/// A release on any machine can compute this without `QueryDosDeviceW`.
fn image_tail(image: &str) -> String {
    let b = image.as_bytes();
    let rest = if b.len() >= 3 && b[1] == b':' && (b[2] == b'\\' || b[2] == b'/') {
        &image[2..]
    } else {
        image
    };
    rest.replace('/', "\\").to_lowercase()
}

/// Name prefixes shared by the installers and the release-side matcher: if the label and the
/// prefix ever disagree, an enumerated release silently matches nothing.
const APP_PREFIX: &str = "pcdn-guard: block ";
const UDP_PREFIX: &str = "pcdn-guard: cut-udp ";
/// The endpoint-rule prefix. The label sweep hashes from it and the condition sweep matches
/// enumerated names against it, so an app-block name can never answer to an endpoint release.
const REMOTE_PREFIX: &str = "pcdn-guard: block remote ";

/// The tag strings the layer functions append after the identity, longest families first so a
/// suffix cannot be peeled into a fragment that then matches the wrong tag.
const LAYER_TAGS: &[&str] = &[
    " v4-udp-connect",
    " v4-udp-accept",
    " v6-udp-connect",
    " v6-udp-accept",
    " v4-connect",
    " v6-connect",
    " v4-accept",
    " v6-accept",
    " v4-dg",
    " v6-dg",
];
/// The exemption middle tags, present only on the cut's permits.
const KEEP_TAGS: &[&str] = &[" keep-dns", " keep-loop"];

/// The identity a filter name carried: prefix stripped, then the layer tag and (for a permit) the
/// keep tag taken off the back. A path may contain spaces (`Program Files`), which is why the tags
/// are peeled from a known finite set instead of the name being split on whitespace.
fn name_identity<'a>(name: &'a str, prefix: &str) -> Option<&'a str> {
    let mut s = name.strip_prefix(prefix)?;
    if let Some(t) = LAYER_TAGS.iter().find(|t| s.ends_with(**t)) {
        s = &s[..s.len() - t.len()];
    }
    if let Some(k) = KEEP_TAGS.iter().find(|k| s.ends_with(**k)) {
        s = &s[..s.len() - k.len()];
    }
    Some(s)
}

/// How a stored filter identity relates to the image a release is trying to lift.
///
/// The question a release has to answer is not "does this name end like mine" but "may this filter
/// be deleted because of it": a drive-relative tail is shared by every volume that holds the same
/// relative path, so the volume term a rule was stored under is the only evidence about which copy
/// the operator meant.
///
/// `path` is what `ale_app_path` resolves to right now, or `None` when the drive no longer maps.
/// With a mapping the stored path has to *be* it: `C:\Apps\Node.exe` and `D:\Apps\Node.exe` share
/// the tail `\apps\node.exe`, and lifting one image must never unblock the other — the seeded keys
/// already cover the resolved path, so the name sweep adds nothing that the mapping cannot confirm.
#[derive(Debug, PartialEq, Eq)]
enum Match {
    /// The basename-only spelling an older build hashed (case-insensitive — Windows paths are).
    /// Ours by construction, and it carries no volume term at all.
    Legacy,
    /// Byte-for-byte the device path the drive resolves to right now.
    Resolved,
    /// `\device\<one volume>` + this image's tail, while the drive does not resolve: the tail is all
    /// the evidence there is, and the volume term is what it says about which disk the rule is on.
    Tail(String),
    /// A `\device\...` name that ends the same way but hides more than one segment ahead of the
    /// tail: an image installed through a mapped network device the release cannot confirm, or a
    /// foreign path that merely ends alike. Not safe to delete, only safe to report.
    Vague,
    /// Some other image's rule.
    Foreign,
}

fn match_of(stored: &str, tail: &str, base: &str, path: Option<&str>) -> Match {
    if stored.eq_ignore_ascii_case(base) {
        return Match::Legacy;
    }
    let s = stored.to_lowercase();
    if let Some(want) = path {
        return if s == want.to_lowercase() {
            Match::Resolved
        } else if identity_vague(&s, tail) {
            Match::Vague
        } else {
            Match::Foreign
        };
    }
    match s
        .strip_suffix(tail)
        .and_then(|d| d.strip_prefix("\\device\\"))
    {
        // The tail may only start at a volume-term edge: `\device\harddiskvolume3\tools\node.exe`
        // read through the tail `\node.exe` names a different file, not our image seen from a
        // machine where the drive is gone.
        Some(volume) if !volume.is_empty() && !volume.contains('\\') => {
            Match::Tail(volume.to_string())
        }
        _ if identity_vague(&s, tail) => Match::Vague,
        _ => Match::Foreign,
    }
}

/// Everything a name sweep learned about one image's candidates.
#[derive(Default)]
struct Sweep {
    /// Identities the live mapping confirms, or the legacy basename spelling names outright.
    ours: Vec<GUID>,
    /// Tail-only matches, each paired with the volume term it was stored under.
    tails: Vec<(String, GUID)>,
    /// Names that end like this image's but cannot be pinned to one volume segment.
    vague: usize,
}

/// What a release is allowed to do with a sweep.
enum Plan {
    Delete {
        keys: Vec<GUID>,
        vague: usize,
    },
    /// The candidates name more than one volume: the release has to stop and say so.
    Volumes(Vec<String>),
}

impl Sweep {
    /// The keys one release may delete, or the volumes that make the answer unknowable.
    ///
    /// A tail-only match is accepted while every candidate names the same volume. Two disks holding
    /// the same relative path mean the dead mapping cannot say which copy was meant, and nothing is
    /// deleted then — not even the seeded keys: a half-sweep of an ambiguous image leaves the
    /// operator reading "released" over a rule set that changed in ways they cannot see. A legacy
    /// basename row is not a tail candidate and stays deletable — it names no volume at all, and a
    /// release that balked at it could never lift the rules an older build wrote.
    fn plan(&self) -> Plan {
        let mut vols: Vec<&str> = self.tails.iter().map(|(v, _)| v.as_str()).collect();
        vols.sort_unstable();
        vols.dedup();
        if vols.len() > 1 {
            return Plan::Volumes(vols.into_iter().map(str::to_string).collect());
        }
        let mut keys = self.ours.clone();
        keys.extend(self.tails.iter().map(|(_, k)| *k));
        Plan::Delete {
            keys,
            vague: self.vague,
        }
    }
}

/// Which of the two image policies a stored filter name belongs to, or `None` for a rule an image
/// release is not about. An endpoint block names a peer rather than an image, and neither of these
/// prefixes is a literal prefix of the other spelling.
fn own_family(name: &str) -> Option<&'static str> {
    if name.starts_with(REMOTE_PREFIX) {
        // An endpoint rule opens with the block prefix as its first two words — `pcdn-guard: block
        // remote 203.0.113.9` — and names a peer, never an image. Left in the sweep it would add a
        // foreign string to one image's candidates, which is at best noise and at worst a tail that
        // happens to end the same way.
        return None;
    }
    [APP_PREFIX, UDP_PREFIX]
        .into_iter()
        .find(|p| name.starts_with(p))
}

/// Every image identity an enumerated filter list carries, with the family it was filed under. The
/// families are kept apart because a release lifts one policy and leaves the other in place; they are
/// read together because which volume the image was meant on is one question that both answer to.
fn image_ids(listed: &[FilterInfo]) -> Vec<(&str, GUID, &'static str)> {
    listed
        .iter()
        .filter_map(|f| {
            let fam = own_family(&f.name)?;
            name_identity(&f.name, fam).map(|id| (id, f.key, fam))
        })
        .collect()
}

/// The release refuses rather than guessing which disk the operator meant. Raised before anything is
/// deleted, so a refusal leaves both volumes' rules exactly where they were.
fn volume_ambiguity(image: &str, vols: &[String]) -> anyhow::Error {
    anyhow::anyhow!(
        "{}",
        t!(
            "未能释放 {image} 的过滤器：该盘符当前无法解析为设备路径，而同一相对路径同时装在 {vols:?} 上。无法判断哪一份是你指的镜像，本次未删除任何规则；请接回该磁盘后重试，或用 unblock-all",
            "could not release the filters for {image}: its drive does not resolve to a device path, and the same relative path is installed on {vols:?}. Nothing says which copy was meant, so no rule was removed; reconnect the drive and release again, or use unblock-all"
        )
    )
}

/// Classify the identities one release enumerated. Pure over the names so the volume rule — the
/// part that decides between lifting the operator's block and lifting another disk's — can be
/// tested without an engine handle, an elevated process, or a drive that has to be unplugged on cue.
fn sweep_ids<'a>(
    ids: impl IntoIterator<Item = (&'a str, GUID)>,
    tail: &str,
    base: &str,
    path: Option<&str>,
) -> Sweep {
    let mut out = Sweep::default();
    for (id, key) in ids {
        match match_of(id, tail, base, path) {
            Match::Legacy | Match::Resolved => out.ours.push(key),
            Match::Tail(volume) => out.tails.push((volume, key)),
            Match::Vague => out.vague += 1,
            Match::Foreign => {}
        }
    }
    out
}

/// A name whose tail matches but whose device term is not confirmable as a single volume: an
/// image installed through a multi-segment network device with the drive now disconnected, or a
/// foreign path that merely ends the same way. Not safe to delete; only safe to warn about.
fn identity_vague(stored: &str, tail: &str) -> bool {
    let s = stored.to_lowercase();
    s.starts_with("\\device\\") && s.len() > tail.len() + "\\device\\".len() && s.ends_with(tail)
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
    format!("{APP_PREFIX}{path}")
}

/// Prefix for a datagram cut, kept distinct from [`app_label`] so lifting one kind never
/// disturbs the other, and so `status` reads as two kinds of rule.
fn udp_label(path: &str) -> String {
    format!("{UDP_PREFIX}{path}")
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
    format!("{REMOTE_PREFIX}[{ip}]{port} {proto}")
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
/// The permits are the heaviest filters of their own (middle) sublayer, so nothing inside the cut
/// can outvote them; a copy the first build left in the top sublayer would outrank even an app
/// block written there, keeping traffic through while `status` reports a block. Releasing by
/// name-hash means a rule we stop installing still gets deleted.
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
/// could have written), plus the exemption names the first build hung off that basename. Keys are
/// hashes of the labels, so anything not swept here keeps shaping traffic after the operator
/// believes the rule is gone — and the escalation path in `block_app` deletes by these keys alone,
/// with no name enumeration to catch what they miss.
/// The two basename spellings the first build hashed its per-app names from. It wrote both the
/// caller's casing and the lowered one, so anything that has to reach those rows has to name both.
fn legacy_names(image: &str) -> [String; 2] {
    let base = image.rsplit(['\\', '/']).next().unwrap_or(image);
    [base.to_string(), base.to_lowercase()]
}

fn legacy_seeds(image: &str, prefix: &str) -> Vec<(String, GUID)> {
    let mut names: Vec<String> = legacy_names(image).into_iter().collect();
    if prefix == "cut-udp" {
        // The first build's DNS/loopback permits were named off the basename and landed in the
        // top sublayer at KEEP_WEIGHT — above what a full app block writes there. A copy that
        // survives the escalation keeps punching holes in the block `status` reports as total.
        for name in legacy_names(image) {
            for tag in KEEP_TAGS {
                names.push(format!("{name}{tag}"));
            }
        }
    }
    let mut out = Vec::new();
    for name in names {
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
/// asked for, and — v4 only — the spelling an older build wrote (bare address, no protocol
/// field). Keys are hashes of the labels, so anything not swept here keeps shaping traffic after
/// the operator believes the rule is gone; what a label hash cannot name, `drop_remote_by_sight`
/// reaches through the conditions the engine actually holds.
fn remote_seeds(ip: IpAddr, port: Option<u16>, proto: Option<u8>) -> Vec<(String, GUID)> {
    let protos: Vec<Option<u8>> = match proto {
        Some(p) => vec![Some(p)],
        None => vec![None, Some(IPPROTO_TCP), Some(IPPROTO_UDP)],
    };
    let mut seeds = Vec::new();
    for p in protos {
        seeds.extend(remote_layers(ip, &remote_label(ip, port, p)));
    }
    // The bare legacy spelling may only be hashed blind for v4, where `1.2.3.4:80` can never be
    // some other address's Display. Rust compresses IPv6 zero runs, so `2001:db8::1` with port 443
    // and the distinct address `2001:db8::1:443` with no port both print `2001:db8::1:443`: one
    // legacy string, one key, and a blind delete would lift whichever endpoint the operator did
    // not name. v6 rules written under that spelling are released by reading their stored
    // conditions back instead.
    if ip.is_ipv4() {
        let tail = match port {
            Some(p) => format!(":{p}"),
            None => String::new(),
        };
        seeds.extend(remote_layers(ip, &format!("{REMOTE_PREFIX}{ip}{tail}")));
    }
    seeds
}

/// What one stored endpoint rule actually pins, read back from its filter conditions instead of
/// reconstructed from a label. `proto: None` is the any-protocol shape both installers write when
/// no protocol was asked for — and the only shape the first build ever wrote.
#[derive(Debug, Clone, PartialEq)]
struct RemoteFields {
    addr: IpAddr,
    port: Option<u16>,
    proto: Option<u8>,
}

/// Re-derive an endpoint rule's identity from what the engine holds. `None` means "not a plain
/// endpoint block we may delete on sight": not ours by name, not a BLOCK, or a condition shape
/// (`NOT_EQUAL`, a range, a subnet mask, an extra field) whose intent cannot be read back — that
/// one stays with the key sweep, which only ever deletes a key this build can prove it wrote.
fn remote_fields(
    name: &str,
    blocked: bool,
    conds: &[FWPM_FILTER_CONDITION0],
) -> Option<RemoteFields> {
    if !blocked || !name.starts_with(REMOTE_PREFIX) {
        return None;
    }
    let (mut addr, mut port, mut proto) = (None, None, None);
    for c in conds {
        let v = &c.conditionValue;
        if c.matchType != FWP_MATCH_EQUAL {
            return None;
        }
        if c.fieldKey == FWPM_CONDITION_IP_REMOTE_ADDRESS {
            if addr.is_some() {
                return None;
            }
            // Both builds store the address as an address-and-mask pair (v4) or the bare 16
            // bytes (v6). A mask short of /32 is a subnet rule — wider than one endpoint and
            // not ours to lift because an unblock names one address.
            if v.r#type == FWP_V4_ADDR_MASK {
                let m = unsafe { v.Anonymous.v4AddrMask.as_ref() }?;
                if m.mask != u32::MAX {
                    return None;
                }
                // The stored u32 is the octets in network order, and `Ipv4Addr::from(u32)` reads
                // exactly that back — roundtripped against the installer, not assumed.
                addr = Some(IpAddr::V4(std::net::Ipv4Addr::from(m.addr)));
            } else if v.r#type == FWP_BYTE_ARRAY16_TYPE {
                let b = unsafe { v.Anonymous.byteArray16.as_ref() }?;
                addr = Some(IpAddr::V6(std::net::Ipv6Addr::from(b.byteArray16)));
            } else {
                return None;
            }
        } else if c.fieldKey == FWPM_CONDITION_IP_REMOTE_PORT {
            if port.is_some() || v.r#type != FWP_UINT16 {
                return None;
            }
            port = Some(unsafe { v.Anonymous.uint16 });
        } else if c.fieldKey == FWPM_CONDITION_IP_PROTOCOL {
            if proto.is_some() || v.r#type != FWP_UINT8 {
                return None;
            }
            proto = Some(unsafe { v.Anonymous.uint8 });
        } else {
            // An app-id condition or anything else means this is not the endpoint rule
            // `block_remote` writes, whatever its name says.
            return None;
        }
    }
    Some(RemoteFields {
        addr: addr?,
        port,
        proto,
    })
}

/// Whether an endpoint filter's *label* says which protocol it pins. Every build since protocol
/// became part of a rule's identity brackets the address — `pcdn-guard: block remote
/// [203.0.113.7]:443 tcp connect` — while the build before it wrote `pcdn-guard: block remote
/// 203.0.113.7:443 connect` and no protocol condition at all. The bracket is the marker: an
/// address in a current label is always enclosed, and a bare one is the legacy spelling.
fn label_declares_protocol(name: &str) -> bool {
    name.contains('[')
}

/// Whether a stored endpoint rule answers a release request. The address must be the exact one the
/// operator named — that is the whole point of reading conditions instead of hashing names: an
/// ambiguous legacy label can belong to a different endpoint. An absent port in the request stands
/// for every rule on that address ("stop blocking this peer" should not require knowing which
/// spellings were used). An absent protocol also stands for the rules that pinned one *only when
/// the filter carries the pre-protocol label*: `legacy_label` is what separates that build's
/// protocol-less rule from this one's deliberate any-protocol rule, which is a rule of its own,
/// with its own key, and outlives a release that named a single protocol. A whole-address rule
/// never falls to a port-scoped request: lifting it would silently open every other port.
fn endpoint_release_matches(req: &RemoteFields, stored: &RemoteFields, legacy_label: bool) -> bool {
    stored.addr == req.addr
        && req.port.is_none_or(|p| stored.port == Some(p))
        && req
            .proto
            .is_none_or(|q| stored.proto == Some(q) || (legacy_label && stored.proto.is_none()))
}

/// The ledger's stricter question: does this stored rule *be* the one row that was recorded? Every
/// field has to agree, `None` included, because the record is the only thing tying a filter to a
/// domain and a wider answer would unblock a rule the ledger still owes to somebody else.
fn endpoint_pin_matches(req: &RemoteFields, stored: &RemoteFields) -> bool {
    stored == req
}

#[derive(Debug)]
pub struct FilterInfo {
    pub key: GUID,
    pub name: String,
    pub layer: GUID,
}

/// Which endpoint rules the engine holds at the moment it is asked.
///
/// Keyed the way a ledger row is — the address, the port, the protocol — so a release can compare
/// its records against the store instead of against a list it read before the sweep.
#[derive(Debug, Default)]
pub struct LivePins {
    /// `(canonical address, port, protocol)` for every endpoint block this program owns.
    pub installed: HashSet<(String, Option<u16>, Option<u8>)>,
    /// Our endpoint rules whose conditions cannot be read back: a subnet, a `NOT_EQUAL`, a filter
    /// with no remote address in it at all. A row cannot be matched to one of these, so a release
    /// that sees a non-zero list has proven nothing about which records it orphaned.
    pub opaque: Vec<String>,
}

/// One endpoint rule as the store holds it: the triple a pin row names, or the display name of a
/// rule this build cannot reduce to one.
enum EndpointRule {
    Pinned(IpAddr, Option<u16>, Option<u8>),
    Opaque(String),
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
        // A persistent filter needs a persistent provider and sublayer, or the engine
        // rejects it with FWP_E_LIFETIME_MISMATCH.
        let provider = FWPM_PROVIDER0 {
            providerKey: PROVIDER,
            flags: FWPM_PROVIDER_FLAG_PERSISTENT,
            displayData: FWPM_DISPLAY_DATA0 {
                name: PWSTR(name.as_ptr() as *mut u16),
                description: PWSTR(desc.as_ptr() as *mut u16),
            },
            ..Default::default()
        };
        let code = unsafe { FwpmProviderAdd0(self.engine, &provider, None) };
        if code != 0 && code != FWP_E_ALREADY_EXISTS {
            check(code, "FwpmProviderAdd0")?;
        }

        // One sublayer per precedence tier, weights apart by a hair so nothing else that could be
        // squeezed in ever reorders them. The blocks sublayer keeps its original GUID and weight:
        // every filter already installed sits there, and changing its identity would orphan them.
        for (key, sname, weight) in [
            (SUBLAYER, "PCDN-Guard sublayer", BLOCK_SUB_WEIGHT),
            (SUBLAYER_EXEMPT, "PCDN-Guard exemptions", EXEMPT_SUB_WEIGHT),
            (SUBLAYER_CUT, "PCDN-Guard datagram cut", CUT_SUB_WEIGHT),
        ] {
            let sname = wide(sname);
            let mut sub = FWPM_SUBLAYER0 {
                subLayerKey: key,
                providerKey: &PROVIDER as *const GUID as *mut GUID,
                flags: FWPM_SUBLAYER_FLAG_PERSISTENT,
                displayData: FWPM_DISPLAY_DATA0 {
                    name: PWSTR(sname.as_ptr() as *mut u16),
                    description: PWSTR(desc.as_ptr() as *mut u16),
                },
                ..Default::default()
            };
            // Highest weight: reached before every permit the platform has, so BLOCK lands.
            sub.weight = weight;
            let code = unsafe { FwpmSubLayerAdd0(self.engine, &sub, None) };
            if code != 0 && code != FWP_E_ALREADY_EXISTS {
                check(code, "FwpmSubLayerAdd0")?;
            }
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
    /// Escalating over a datagram cut is one transition. The cut's permits sit in a lower-weight
    /// sublayer than this block, so they can no longer outvote it — but leaving them installed
    /// would keep `status` reporting a datagram policy the machine no longer obeys, so they are
    /// dropped here in the same transaction as the cut's denies.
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
    /// so this works in a fresh process with no memory of installing them — and when the device
    /// mapping that fed those labels is gone, [`Guard::release`] finds the filters by what the
    /// engine actually holds instead of by a path it cannot rebuild.
    pub fn unblock_app(&self, image: &str) -> anyhow::Result<usize> {
        let path = ale_app_path(image);
        let mut seeds = Vec::new();
        if let Some(path) = &path {
            seeds.extend(app_layers(&app_label(path)));
        }
        seeds.extend(legacy_seeds(image, "block"));
        self.release(image, APP_PREFIX, seeds, path.as_deref())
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
    /// Those permits are part of this cut and exist nowhere else. They live in their own sublayer:
    /// below the independent blocks, so a permit installed for image A can never open a flow that
    /// a separately installed `block --ip` was meant to stop — on one shared sublayer it would:
    /// filter weight orders filters *within* a sublayer, so the heavier keep permit is consulted
    /// before an endpoint block on the same layer, and a flow to a blocked peer on port 53 from a
    /// cut app matched both. Sublayer precedence is the lever that separates them, and this build
    /// therefore splits them. Above the cut's own sublayer, DNS and loopback still survive it.
    /// [`Guard::block_app`] removes the permits when it escalates, and [`Guard::unblock_udp`]
    /// sweeps all of their names, so the exemptions live and die with the datagram policy they
    /// belong to.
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
        // Decided before the transaction opens: an unreadable store withholds the permits, and the
        // cut itself must not be held hostage to a scan that failed.
        let contested = self.contested(&blob);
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
                // layers, with no exception clauses of its own — and in the bottom sublayer, so
                // the exemptions below (middle sublayer) and every independent block (top
                // sublayer) are consulted before it.
                added += self.add_as(
                    &label,
                    &[app, udp],
                    |seed| udp_layers(seed, v6),
                    SUBLAYER_CUT,
                    FWP_ACTION_BLOCK,
                    FILTER_WEIGHT,
                )?;
                // The exceptions, in their own sublayer under the independent blocks and above the
                // cut: name resolution and local control channels stay open for a blocked app. A
                // permit written there carries the action-clearing flag, which silences *every*
                // lower-precedence deny on the flow it matches, so each slot is skipped wherever this
                // machine already holds a rule of somebody else's covering that flow — per family and
                // per layer — and the copy an earlier run left there is taken back with it.
                let dns = format!("{label} keep-dns");
                let kept = format!("{label} keep-loop");
                for plane in [Plane::Connect, Plane::Accept] {
                    if contested.allows(v6, plane, Flow::Dns) {
                        added += self.add_as(
                            &dns,
                            &[app, udp, port53],
                            |seed| plane_layers(seed, v6, plane),
                            SUBLAYER_EXEMPT,
                            FWP_ACTION_PERMIT,
                            KEEP_WEIGHT,
                        )?;
                    } else {
                        self.retract(&dns, v6, plane)?;
                        self.retract_legacy(image, " keep-dns", v6, plane)?;
                    }
                    if contested.allows(v6, plane, Flow::Loop) {
                        added += self.add_as(
                            &kept,
                            &[app, udp, loopback],
                            |seed| plane_layers(seed, v6, plane),
                            SUBLAYER_EXEMPT,
                            FWP_ACTION_PERMIT,
                            KEEP_WEIGHT,
                        )?;
                    } else {
                        self.retract(&kept, v6, plane)?;
                        self.retract_legacy(image, " keep-loop", v6, plane)?;
                    }
                }
            }
            Ok(added)
        })
        .inspect(|_| warn_exemptions(&contested))
    }

    /// Lift the datagram cut for one image, leaving a full app block in place if there is one.
    /// Sweep every name the cut family has ever used, not just the ones this build installs: the
    /// keys are hashes of the names, so a permit or an ALE-layer deny left behind by an earlier
    /// build would keep shaping traffic after the operator believes the cut is lifted.
    pub fn unblock_udp(&self, image: &str) -> anyhow::Result<usize> {
        let path = ale_app_path(image);
        let mut seeds = Vec::new();
        if let Some(path) = &path {
            seeds.extend(udp_seeds(path));
        }
        seeds.extend(legacy_seeds(image, "cut-udp"));
        self.release(image, UDP_PREFIX, seeds, path.as_deref())
    }

    /// Delete one image's filters: the seeded keys when the mapping still derives them, plus every
    /// installed filter whose *stored name* carries this image's identity.
    ///
    /// The seeds alone are not enough. A release on a machine where `QueryDosDeviceW` now fails
    /// (disconnected mapped drive — the exact state that strands a block) cannot rebuild the device
    /// path the keys were hashed from, and the old fallback of guessing the path made the release
    /// delete nothing and report success. The filters carry their own identity, so match on that —
    /// against the resolved device path when `path` names one, because a drive-relative tail is
    /// shared by every volume that holds the same relative path. When the mapping is dead the tail
    /// sweep is bounded by [`Sweep::plan`], run over both image families together so a full block on
    /// one drive cannot be lifted by a release aimed at a datagram cut on another: candidates on two
    /// volumes stop the release instead of letting one image's release unblock another disk, and the
    /// seeds are held back with them, because a legacy basename key says nothing about a volume
    /// either. Only *ambiguous* candidates
    /// that survive — a tail under a multi-segment device — get the separate "could not be located"
    /// report instead of a silent zero. With no candidates at all, 0 is the truth:
    /// `block_app`/`block_udp` only ever install when the mapping works, so a filter we own for this
    /// image can only be named `\device\<volume>` + tail or the basename, and both forms are matched
    /// above.
    fn release(
        &self,
        image: &str,
        prefix: &str,
        seeds: Vec<(String, GUID)>,
        path: Option<&str>,
    ) -> anyhow::Result<usize> {
        let tail = image_tail(image);
        let base = image.rsplit(['\\', '/']).next().unwrap_or(image);
        self.transact(|| {
            // Both image families at once, because "which volume did this image mean?" is one
            // question. Asked per family, a full block on one drive and a datagram cut for the same
            // relative path on another are two sweeps that each see one candidate on one volume, and
            // an operator lifting one image unblocks the other disk. The refusal therefore reads every
            // name this program owns for the image; the deletion stays with the family asked for.
            let listed = self.list()?;
            let seen = image_ids(&listed);
            let all: Vec<(&str, GUID)> = seen.iter().map(|(id, k, _)| (*id, *k)).collect();
            let mine: Vec<(&str, GUID)> = seen
                .iter()
                .filter(|(_, _, f)| *f == prefix)
                .map(|(id, k, _)| (*id, *k))
                .collect();
            let removed = match (
                sweep_ids(all.iter().copied(), &tail, base, path).plan(),
                sweep_ids(mine.iter().copied(), &tail, base, path).plan(),
            ) {
                (Plan::Delete { .. }, Plan::Delete { keys: ours, vague }) => {
                    let mut keys: Vec<GUID> = seeds.iter().map(|(s, _)| key_of(s)).collect();
                    keys.extend(ours);
                    let removed = self.delete_keys(&keys)?;
                    if removed == 0 && vague > 0 && path.is_none() {
                        anyhow::bail!(
                            "{}",
                            t!(
                                "未能定位 {image} 的过滤器：该盘符当前无法解析为设备路径，存储的规则无法安全确认；请接回该磁盘后重试，或用 unblock-all",
                                "could not locate the filters for {image}: its drive does not resolve to a device path right now, so the stored rules cannot be confirmed safely. Reconnect the drive and release again, or use unblock-all"
                            )
                        );
                    }
                    removed
                }
                // Either sweep refusing stops the release. The union one is what sees another disk's
                // copy through the family this call was not asked about; the per-family one still
                // covers a tail only this family carries.
                (Plan::Volumes(vols), _) | (_, Plan::Volumes(vols)) => {
                    return Err(volume_ambiguity(image, &vols))
                }
            };
            Ok(removed)
        })
    }

    /// Delete the filters whose keys hash from these label seeds. A filter that was never
    /// installed is not an error, so `release` can always try both kinds.
    fn drop_keys(&self, seeds: &[(String, GUID)]) -> anyhow::Result<usize> {
        let keys: Vec<GUID> = seeds.iter().map(|(s, _)| key_of(s)).collect();
        self.delete_keys(&keys)
    }

    /// Delete by key. Duplicate keys (a seed and the enumerated filter it wrote) cost one
    /// `FWP_E_NOT_FOUND` each and no count: only real removals are reported, which is what makes
    /// the number callers print mean *filters deleted* rather than *names tried*.
    fn delete_keys(&self, keys: &[GUID]) -> anyhow::Result<usize> {
        let mut removed = 0usize;
        for key in keys {
            let code = unsafe { FwpmFilterDeleteByKey0(self.engine, key) };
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
    /// spellings were used. That includes protocols this build can no longer name: the seed sweep
    /// hashes TCP, UDP, any-proto and the legacy bare form, so a rule written for proto 47 — and
    /// any v6 rule whose legacy label this build refuses to hash blind — is found by reading the
    /// conditions back off the engine instead.
    pub fn unblock_remote(
        &self,
        ip: IpAddr,
        port: Option<u16>,
        proto: Option<u8>,
    ) -> anyhow::Result<usize> {
        let seeds = remote_seeds(ip, port, proto);
        self.transact(|| {
            let removed = self.drop_keys(&seeds)?;
            // After the seeded keys, in the same transaction: the enumeration sees them gone, so
            // a rule can never be counted twice, and a delete that lost that race costs one
            // tolerated `FWP_E_NOT_FOUND`.
            Ok(removed + self.drop_remote_by_sight(ip, port, proto, false)?)
        })
    }

    /// Lift exactly the one rule a ledger row names, and nothing beside it.
    ///
    /// The address-only release is written for an operator standing at a command line saying "stop
    /// blocking this peer", and widening is right there. A ledger row is different: it records one
    /// rule installed for one domain, and the same address can be pinned a second time for a second
    /// domain with a narrower protocol. `unblock --domain a` must remove a's rule only — lifting the
    /// any-protocol row would take b's TCP rule with it and leave b's record claiming a block that
    /// is gone. So an omitted protocol here means *the rule that pinned no protocol*, which is what
    /// every build of this tool wrote when no protocol was given.
    pub fn release_pin(
        &self,
        ip: IpAddr,
        port: Option<u16>,
        proto: Option<u8>,
    ) -> anyhow::Result<usize> {
        let seeds = remote_layers(ip, &remote_label(ip, port, proto));
        self.transact(|| {
            Ok(self.drop_keys(&seeds)? + self.drop_remote_by_sight(ip, port, proto, true)?)
        })
    }

    /// Delete our endpoint rules by sight. A label this build stopped generating has no key this
    /// build can rehash, but the engine still knows every rule it holds and each one carries the
    /// conditions it was written with — the only ground truth left for a legacy IPv6 name whose
    /// compressed spelling belongs to two different endpoints.
    ///
    /// `exact` is the ledger's question rather than an operator's: match the rule that was recorded,
    /// protocol for protocol, so releasing one domain cannot lift another domain's narrower rule.
    fn drop_remote_by_sight(
        &self,
        ip: IpAddr,
        port: Option<u16>,
        proto: Option<u8>,
        exact: bool,
    ) -> anyhow::Result<usize> {
        let req = RemoteFields {
            addr: ip,
            port,
            proto,
        };
        let keys = self.enum_owned(|f| {
            let name = from_pwstr(f.displayData.name);
            // `remote_fields` re-checks both gates, on terms the tests can reach without an
            // engine; this only keeps the string copy off every foreign filter.
            if !name.starts_with(REMOTE_PREFIX) || f.action.r#type != FWP_ACTION_BLOCK {
                return None;
            }
            if f.filterCondition.is_null() {
                return None;
            }
            // Engine-owned memory that outlives this callback; `remote_fields` copies every
            // value out of the slice before returning.
            let conds = unsafe {
                std::slice::from_raw_parts(f.filterCondition, f.numFilterConditions as usize)
            };
            // Read from the label, not from the conditions: two rules that both carry no protocol
            // condition are very different things — the first build's pin, and this build's
            // deliberate any-protocol pin.
            let legacy_label = !label_declares_protocol(&name);
            remote_fields(&name, true, conds)
                .filter(|stored| {
                    if exact {
                        endpoint_pin_matches(&req, stored)
                    } else {
                        endpoint_release_matches(&req, stored, legacy_label)
                    }
                })
                .map(|_| f.filterKey)
        })?;
        self.delete_keys(&keys)
    }

    /// Insert one BLOCK filter per (label suffix, layer) pair, in the blocks sublayer.
    fn add(
        &self,
        label: &str,
        conds: &[FWPM_FILTER_CONDITION0],
        layers: impl FnOnce(&str) -> Vec<(String, GUID)>,
    ) -> anyhow::Result<usize> {
        self.add_as(
            label,
            conds,
            layers,
            SUBLAYER,
            FWP_ACTION_BLOCK,
            FILTER_WEIGHT,
        )
    }

    /// Insert one filter per (label suffix, layer) pair, in a chosen sublayer, with an explicit
    /// action and weight. The datagram cut needs all three: a deny for the peer path in the bottom
    /// sublayer and a permit for the paths that must survive it in the middle one — sublayer
    /// precedence, not filter weight, is what keeps those permits from ever outranking an
    /// independent block. A `NOT_EQUAL` clause inside the deny cannot play that role — measured,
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
        sublayer: GUID,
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
            let mut filter = FWPM_FILTER0 {
                filterKey: key,
                displayData: FWPM_DISPLAY_DATA0 {
                    name: PWSTR(placed[i].as_ptr() as *mut u16),
                    description: PWSTR(desc.as_ptr() as *mut u16),
                },
                ..Default::default()
            };
            filter.flags = flags_of(action);
            filter.providerKey = &PROVIDER as *const GUID as *mut GUID;
            filter.layerKey = *layer;
            filter.subLayerKey = sublayer;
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

    /// Walk every filter `keep` accepts and collect what `parse` returns. The engine rejects a
    /// provider-scoped enum template (FWP_E_NEVER_MATCH), so ownership is matched here. The returned
    /// array is a list of pointers to FWPM_FILTER0, not a struct array.
    ///
    /// Paged: reading one page and stopping means every filter past entry `ENUM_PAGE` is invisible to
    /// the sweep, which then reports a clean result while a persistent deny keeps dropping traffic.
    /// Each page is its own allocation and has to be returned before the next call, so `parse` has to
    /// hand back owned data.
    fn enum_rows<T>(
        &self,
        mut keep: impl FnMut(&FWPM_FILTER0) -> bool,
        mut parse: impl FnMut(&FWPM_FILTER0) -> Option<T>,
    ) -> anyhow::Result<Vec<T>> {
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
                        if keep(f) {
                            if let Some(v) = parse(f) {
                                out.push(v);
                            }
                        }
                    }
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

    /// Whether the engine row is one of this tool's filters.
    fn owned(f: &FWPM_FILTER0) -> bool {
        unsafe { f.providerKey.as_ref() }
            .map(|p| *p == PROVIDER)
            .unwrap_or(false)
    }

    /// Every filter carrying our provider key, as far as `parse` accepts them.
    fn enum_owned<T>(
        &self,
        parse: impl FnMut(&FWPM_FILTER0) -> Option<T>,
    ) -> anyhow::Result<Vec<T>> {
        self.enum_rows(Self::owned, parse)
    }

    /// Take back the exemption one slot of the cut would otherwise carry.
    ///
    /// Declining to write an override only protects a machine that never had one, so refusing a slot
    /// also deletes the copy an earlier run left there — otherwise the refusal would apply to fresh
    /// installs while the stale permit went on silencing the very deny the scan found.
    fn retract(&self, label: &str, v6: bool, plane: Plane) -> anyhow::Result<()> {
        self.delete_keys(&slot_keys(label, v6, plane)).map(|_| ())
    }

    /// The same slot in the name the first build used, for the same reason [`Self::retract`] exists.
    ///
    /// Those permits were hashed off the basename and written into the *top* sublayer at
    /// `KEEP_WEIGHT`, above where a full app block puts its own copies. Taking back only this
    /// build's middle-sublayer filter would leave the harder permit standing — and the warning would
    /// tell the operator an exemption was withheld while the old one keeps silencing every deny below
    /// it. Only the authorization layers are named: the first build never wrote a keep permit to a
    /// datagram layer, because that layer has no app-id field to scope one with.
    fn retract_legacy(
        &self,
        image: &str,
        keep: &str,
        v6: bool,
        plane: Plane,
    ) -> anyhow::Result<()> {
        self.delete_keys(&legacy_keep_keys(image, keep, v6, plane))
            .map(|_| ())
    }

    /// The exemptions this machine's own rules make unsafe, before a single one of them is written.
    ///
    /// A permit carrying `FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT` does not merely outrank the deny this
    /// tool wrote below it — it takes the action-write from *every* lower-precedence filter that
    /// matches the same flow, including one an administrator or another product installed for that
    /// traffic. Our sublayers sit near the top of the u16 weight range, so "lower precedence" means
    /// in practice: anything that is not ours. The exemption is therefore ours to write only while
    /// no foreign block reaches the flow it names, which is what this reads the store for.
    ///
    /// Judged per address family and per authorization layer: an inbound firewall rule cannot make
    /// an outbound name lookup unsafe to permit, and a v4 rule has nothing to say about v6. What
    /// cannot be read is treated as unreachable-by-assumption — the scan failing withholds both
    /// exemptions rather than installing the hard permits nobody checked.
    ///
    /// Read at the moment the cut is written. A deny that somebody installs *after* one of our
    /// permits is already in the store is not re-audited until this image's policy is written again
    /// (`block`, `unblock` + `block`, or a `--force` re-apply), and lifting the cut wholesale removes
    /// the override with it. Nothing here watches the store between writes: a periodic re-scan would
    /// enumerate every filter on the machine on a timer, which is a cost this tool refuses to pay.
    fn contested(&self, blob: &[u8]) -> Contested {
        let mut out = Contested::default();
        let rows = match self.enum_rows(
            foreign_deny,
            // Everything handed back has to be owned by then: `enum_rows` returns its page to the
            // engine before it reads the next one, so a `PWSTR` kept out of a row points into freed
            // memory by the time the caller looks at it. The conditions are copied for that reason;
            // the name is no different, and a normal named block used to make this read recycled
            // heap inside an elevated write path.
            |f| Some((f.layerKey, from_pwstr(f.displayData.name), conds_of(f))),
        ) {
            Ok(rows) => rows,
            Err(e) => {
                out.failed = Some(e.to_string());
                return out;
            }
        };
        for (layer, name, conds) in rows {
            out.hits.extend(hits_of(layer, name, &conds, blob));
        }
        out
    }

    /// Every filter we own, as far as `status`, the enumerated release and the kill switch need
    /// them.
    pub fn list(&self) -> anyhow::Result<Vec<FilterInfo>> {
        self.enum_owned(|f| {
            Some(FilterInfo {
                key: f.filterKey,
                name: from_pwstr(f.displayData.name),
                layer: f.layerKey,
            })
        })
    }

    /// Which endpoint rules the engine holds right now, read from their conditions.
    ///
    /// A release that clears its pin records has to ask the store which addresses are still cut
    /// rather than trust a list read before the sweep: in between, another shell can install one
    /// again, and a row retired for a filter that is living leaves `unblock --domain` with no address
    /// for a rule still dropping traffic. The conditions are the authority, not the display name —
    /// the first build wrote `pcdn-guard: block remote 1.2.3.4:80` for a rule that could be any
    /// protocol, and this build writes the same address with a protocol named, so a label cannot say
    /// which endpoint the other one cut. What it can say, read back as a triple, is matched against
    /// the rows here; what it cannot, it reports as `opaque`.
    pub fn live_pins(&self) -> anyhow::Result<LivePins> {
        let rules = self.enum_owned(|f| {
            let name = from_pwstr(f.displayData.name);
            // Foreign rules and this program's own app blocks, datagram cuts and exemptions are all
            // out of scope: a pin row only ever describes an independent endpoint block.
            if !name.starts_with(REMOTE_PREFIX) || f.action.r#type != FWP_ACTION_BLOCK {
                return None;
            }
            if f.filterCondition.is_null() {
                return Some(EndpointRule::Opaque(name));
            }
            // Engine-owned memory, read inside the page callback like every other field this file
            // copies out; `remote_fields` clones what it keeps.
            let conds = unsafe {
                std::slice::from_raw_parts(f.filterCondition, f.numFilterConditions as usize)
            };
            Some(match remote_fields(&name, true, conds) {
                Some(r) => EndpointRule::Pinned(r.addr, r.port, r.proto),
                None => EndpointRule::Opaque(name),
            })
        })?;
        let mut out = LivePins::default();
        for r in rules {
            match r {
                // `IpAddr::to_string` is the canonical spelling, which is what a row recorded from a
                // resolved answer already carries; a row written any other way simply fails to match
                // and keeps its undo, the safe direction for a release.
                EndpointRule::Pinned(ip, port, proto) => {
                    out.installed.insert((ip.to_string(), port, proto));
                }
                EndpointRule::Opaque(name) => out.opaque.push(name),
            }
        }
        out.opaque.sort();
        out.opaque.dedup();
        Ok(out)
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

/// The modelled clauses of a filter the engine handed back, copied out while its buffer is alive. A
/// filter with no conditions is the widest rule there is, and an empty list is what says so.
fn conds_of(f: &FWPM_FILTER0) -> Vec<Cond> {
    let n = f.numFilterConditions as usize;
    if n == 0 || f.filterCondition.is_null() {
        return Vec::new();
    }
    unsafe { std::slice::from_raw_parts(f.filterCondition, n) }
        .iter()
        .map(cond_of)
        .collect()
}

/// One condition as far as this analysis can read it. Everything surprising is `Cond::Opaque`, which
/// counts against the permit: a clause the tool cannot interpret must not be quietly skipped, because
/// skipping it is how an exemption ends up reversing a deny it was never meant to touch.
fn cond_of(c: &FWPM_FILTER_CONDITION0) -> Cond {
    let v = c.conditionValue;
    let app = c.fieldKey == FWPM_CONDITION_ALE_APP_ID;
    let proto = c.fieldKey == FWPM_CONDITION_IP_PROTOCOL;
    let port = c.fieldKey == FWPM_CONDITION_IP_REMOTE_PORT;
    let addr = c.fieldKey == FWPM_CONDITION_IP_REMOTE_ADDRESS;
    if !app && !proto && !port && !addr {
        return Cond::Opaque;
    }
    // Every clause below is modelled only in its positive form. A negated or ranged *address* clause,
    // a set, a flags match: all of them describe a flow this tool cannot place, so none of them may
    // be used to argue that a permit is safe.
    let equal = c.matchType == FWP_MATCH_EQUAL;
    if app {
        return match (equal, v.r#type) {
            (true, FWP_BYTE_BLOB_TYPE) => match unsafe { v.Anonymous.byteBlob.as_ref() } {
                // A UTF-16 path is a whole number of two-byte units. A blob that is not cannot be
                // read as a path at all — folding it would drop its last byte in silence and let a
                // clause this tool cannot see argue that a permit is safe.
                Some(b) if !b.data.is_null() && b.size > 0 && b.size % 2 == 0 => Cond::App(
                    unsafe { std::slice::from_raw_parts(b.data, b.size as usize) }.to_vec(),
                ),
                _ => Cond::Opaque,
            },
            _ => Cond::Opaque,
        };
    }
    if proto {
        return match (equal, v.r#type) {
            (true, FWP_UINT8) => Cond::Proto(unsafe { v.Anonymous.uint8 }),
            _ => Cond::Opaque,
        };
    }
    if port {
        return match (c.matchType, v.r#type) {
            (FWP_MATCH_EQUAL, FWP_UINT16) => {
                let p = unsafe { v.Anonymous.uint16 };
                Cond::Port(p, p)
            }
            (FWP_MATCH_RANGE, FWP_RANGE_TYPE) => match unsafe { v.Anonymous.rangeValue.as_ref() } {
                Some(r) if r.valueLow.r#type == FWP_UINT16 && r.valueHigh.r#type == FWP_UINT16 => {
                    let lo = unsafe { r.valueLow.Anonymous.uint16 };
                    let hi = unsafe { r.valueHigh.Anonymous.uint16 };
                    Cond::Port(lo.min(hi), lo.max(hi))
                }
                _ => Cond::Opaque,
            },
            _ => Cond::Opaque,
        };
    }
    match (equal, v.r#type) {
        (true, FWP_V4_ADDR_MASK) => match unsafe { v.Anonymous.v4AddrMask.as_ref() } {
            Some(am) => Cond::V4(*am),
            None => Cond::Opaque,
        },
        (true, FWP_BYTE_ARRAY16_TYPE) => match unsafe { v.Anonymous.byteArray16.as_ref() } {
            Some(a) => Cond::V6(a.byteArray16),
            None => Cond::Opaque,
        },
        _ => Cond::Opaque,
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
    use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
        FWP_DATA_TYPE, FWP_MATCH_NOT_EQUAL, FWP_MATCH_TYPE, FWP_RANGE0,
    };

    /// A condition in the shape the engine hands one back, for the clause reader's tests.
    fn cond(
        field: GUID,
        m: FWP_MATCH_TYPE,
        r#type: FWP_DATA_TYPE,
        v: FWP_CONDITION_VALUE0_0,
    ) -> FWPM_FILTER_CONDITION0 {
        FWPM_FILTER_CONDITION0 {
            fieldKey: field,
            matchType: m,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type,
                Anonymous: v,
            },
        }
    }

    /// An enumerated row with only the fields the exemption scan reads.
    fn row(action: FWP_ACTION_TYPE, flags: FWPM_FILTER_FLAGS, layer: GUID) -> FWPM_FILTER0 {
        FWPM_FILTER0 {
            action: FWPM_ACTION0 {
                r#type: action,
                Anonymous: Default::default(),
            },
            flags,
            layerKey: layer,
            ..Default::default()
        }
    }

    /// Whether a release with these inputs would delete a filter carrying this stored identity.
    fn hits(stored: &str, tail: &str, base: &str, path: Option<&str>) -> bool {
        matches!(
            match_of(stored, tail, base, path),
            Match::Legacy | Match::Resolved | Match::Tail(_)
        )
    }

    /// Whether the same release saw the name but refused to act on it: a device term it cannot tie
    /// to one volume is worth reporting, never worth deleting.
    fn vague(stored: &str, tail: &str) -> bool {
        matches!(match_of(stored, tail, "unrelated.exe", None), Match::Vague)
    }

    /// A stored identity and the key its label would hash to, for the sweep tests.
    fn candidate(prefix: &str, id: &str) -> (String, GUID) {
        (id.to_string(), key_of(&format!("{prefix}{id}")))
    }

    /// One enumerated filter, as the sweep sees it: a display name and the key the engine would
    /// delete. `seed` only has to make the keys distinct from each other.
    fn named(name: impl Into<String>, seed: &str) -> FilterInfo {
        FilterInfo {
            key: key_of(seed),
            name: name.into(),
            layer: GUID::zeroed(),
        }
    }

    /// I7: a disconnected drive turns the tail sweep into the only evidence there is, and one tail
    /// fits every volume that holds the same relative path. Two volumes means the release cannot say
    /// which copy the operator named, so it deletes nothing at all — including the seeded keys,
    /// which carry no volume either.
    #[test]
    fn a_tail_sweep_across_two_volumes_releases_nothing() {
        let tail = "\\apps\\node.exe";
        let c = "\\device\\harddiskvolume3\\apps\\node.exe";
        let d = "\\device\\harddiskvolume7\\apps\\node.exe";

        // One volume, however many of its filters match: still one image.
        let one = sweep_ids(
            [candidate(UDP_PREFIX, d), candidate(APP_PREFIX, d)]
                .iter()
                .map(|(id, k)| (id.as_str(), *k)),
            tail,
            "node.exe",
            None,
        );
        assert!(
            matches!(one.plan(), Plan::Delete { keys, vague: 0 } if keys.len() == 2),
            "the same volume's two rules are not an ambiguity"
        );

        // Two volumes: nothing is deleted, and the report names both disks it found.
        let two = sweep_ids(
            [candidate(UDP_PREFIX, c), candidate(APP_PREFIX, d)]
                .iter()
                .map(|(id, k)| (id.as_str(), *k)),
            tail,
            "node.exe",
            None,
        );
        match two.plan() {
            Plan::Volumes(vols) => assert_eq!(vols, vec!["harddiskvolume3", "harddiskvolume7"]),
            Plan::Delete { keys, .. } => {
                panic!("a two-volume tail sweep deleted {} filters", keys.len())
            }
        }

        // A legacy basename alongside one volume's tail does not create a second volume: it names no
        // disk at all, and refusing it would strand the rules an older build left installed.
        let mixed = sweep_ids(
            [candidate(UDP_PREFIX, "Node.exe"), candidate(APP_PREFIX, d)]
                .iter()
                .map(|(id, k)| (id.as_str(), *k)),
            tail,
            "node.exe",
            None,
        );
        assert!(
            matches!(mixed.plan(), Plan::Delete { keys, vague: 0 } if keys.len() == 2),
            "the basename sweep is the only way an old cut ever gets lifted"
        );

        // While the drive resolves, the exact path decides and no ambiguity can arise.
        let live = sweep_ids(
            [candidate(UDP_PREFIX, c), candidate(APP_PREFIX, d)]
                .iter()
                .map(|(id, k)| (id.as_str(), *k)),
            tail,
            "node.exe",
            Some(c),
        );
        assert!(
            matches!(live.plan(), Plan::Delete { keys, vague: 1 } if keys.len() == 1),
            "a live mapping must not sweep by suffix"
        );
    }

    /// A stored name answers to two different questions at once: which policy it is (so a release of
    /// the datagram cut leaves a full block standing) and whose disk it names (so one image's release
    /// cannot lift another volume). `image_ids` keeps both answers attached to the identity.
    #[test]
    fn an_endpoint_rule_never_joins_an_image_release() {
        let id = "\\device\\harddiskvolume1\\apps\\node.exe";
        let listed = vec![
            named(format!("{APP_PREFIX}{id} v4-connect"), "block"),
            named(format!("{UDP_PREFIX}{id} v4-udp-connect"), "cut"),
            named(format!("{REMOTE_PREFIX}203.0.113.9"), "remote"),
            named("Somebody else\\node.exe", "foreign"),
        ];
        let seen = image_ids(&listed);
        assert_eq!(
            seen.len(),
            2,
            "a rule that is not this image's joined the sweep"
        );
        assert!(
            seen.iter().all(|(i, _, _)| *i == id),
            "a layer tag or a keep tag was left inside the identity"
        );
        assert_eq!(seen.iter().filter(|(_, _, f)| *f == APP_PREFIX).count(), 1);
        assert_eq!(seen.iter().filter(|(_, _, f)| *f == UDP_PREFIX).count(), 1);
    }

    /// The two families used to answer the volume question separately, and each answer was true on
    /// its own: one block on one drive, one cut on another. Deleted that way, a release aimed at the
    /// cut also lifted the block — on a disk the operator never named.
    #[test]
    fn a_block_on_one_drive_is_not_lifted_by_a_cut_meant_for_another() {
        let tail = "\\apps\\node.exe";
        let listed = vec![
            named(
                format!("{APP_PREFIX}\\device\\harddiskvolume1{tail} v4-connect"),
                "block",
            ),
            named(
                format!("{UDP_PREFIX}\\device\\harddiskvolume7{tail} v4-udp-connect"),
                "cut",
            ),
        ];
        let seen = image_ids(&listed);
        let all: Vec<(&str, GUID)> = seen.iter().map(|(i, k, _)| (*i, *k)).collect();
        let cuts: Vec<(&str, GUID)> = seen
            .iter()
            .filter(|(_, _, f)| *f == UDP_PREFIX)
            .map(|(i, k, _)| (*i, *k))
            .collect();
        assert!(
            matches!(sweep_ids(cuts.iter().copied(), tail, "node.exe", None).plan(),
                     Plan::Delete { keys, vague: 0 } if keys.len() == 1),
            "one family alone should still be releasable"
        );
        match sweep_ids(all.iter().copied(), tail, "node.exe", None).plan() {
            Plan::Volumes(vols) => assert_eq!(vols, vec!["harddiskvolume1", "harddiskvolume7"]),
            Plan::Delete { keys, .. } => {
                panic!("a two-family sweep deleted {} filters", keys.len())
            }
        }
    }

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

    /// A release must find its filters without re-deriving the device path. The install path and
    /// the tail it appends have to agree, and separators or case must not split one image across
    /// two identities.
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
        // The tail is exactly what `device_path` appends, so an enumerated identity ends with it.
        assert_eq!(
            image_tail("C:/Apps/Node.exe"),
            "\\apps\\node.exe",
            "{}",
            device_path("\\device\\harddiskvolume3", "C:/Apps/Node.exe")
        );
        assert_eq!(
            image_tail("not-a-path"),
            "not-a-path",
            "an unmappable path still has one identity"
        );
        let real = ale_app_path(&std::env::current_exe().unwrap().to_string_lossy()).unwrap();
        assert!(real.starts_with("\\device\\"), "{real}");
        assert!(real.ends_with(&image_tail(
            &std::env::current_exe().unwrap().to_string_lossy()
        )));
    }

    /// The release-side matcher reads names the installers wrote, so the peel must round-trip for
    /// every name shape: plain block, both exemptions, the datagram layer, and the legacy
    /// basename spelling.
    #[test]
    fn names_peel_back_to_the_identity_they_carry() {
        let path = "\\device\\harddiskvolume3\\program files\\node.exe";
        let tail = "\\program files\\node.exe";
        let base = "node.exe";
        for (name, prefix) in [
            (format!("{} v4-connect", app_label(path)), APP_PREFIX),
            (format!("{} v6-accept", app_label(path)), APP_PREFIX),
            (
                format!("{} keep-dns v4-udp-connect", udp_label(path)),
                UDP_PREFIX,
            ),
            (
                format!("{} keep-loop v6-udp-accept", udp_label(path)),
                UDP_PREFIX,
            ),
            (format!("{} v4-dg", udp_label(path)), UDP_PREFIX),
            (
                format!("pcdn-guard: block {base} v4-udp-connect"),
                APP_PREFIX,
            ),
            ("pcdn-guard: cut-udp Node.exe v6-dg".to_string(), UDP_PREFIX),
        ] {
            let id = name_identity(&name, prefix).unwrap_or_else(|| panic!("no peel: {name}"));
            assert!(
                hits(id, tail, base, Some(path)),
                "{name} -> {id} did not name the image"
            );
        }
        // An endpoint rule must never answer to an app release, and vice versa.
        let remote = "pcdn-guard: block remote [203.0.113.7]:443 tcp connect";
        assert!(!hits(
            name_identity(remote, APP_PREFIX).unwrap(),
            tail,
            base,
            Some(path)
        ));
    }

    /// The boundary rules that keep a release from deleting the wrong filter: a tail may only
    /// start at a volume-term edge, and an unconfirmable device never justifies a silent claim.
    #[test]
    fn release_matching_cannot_eat_a_different_image() {
        let tail = "\\node.exe";
        // Two volumes' distinct paths that end the same way: only the exact one is ours.
        assert!(hits(
            "\\device\\harddiskvolume3\\node.exe",
            tail,
            "node.exe",
            None
        ));
        assert!(
            !hits(
                "\\device\\harddiskvolume3\\tools\\node.exe",
                tail,
                "node.exe",
                None
            ),
            "a one-segment tail would also match a deeper path"
        );
        // A deeper tail matches its own image anywhere under a volume, and only vague under a
        // multi-segment (network) device the release cannot confirm.
        let deep = "\\apps\\node.exe";
        assert!(hits(
            "\\device\\harddiskvolume3\\apps\\node.exe",
            deep,
            "node.exe",
            None
        ));
        assert!(!hits(
            "\\device\\mup\\server\\share\\apps\\node.exe",
            deep,
            "x.exe",
            None
        ));
        assert!(vague("\\device\\mup\\server\\share\\apps\\node.exe", deep));
        assert!(!vague("\\device\\harddiskvolume3\\xnode.exe", tail));
        // Legacy basename names, either case.
        assert!(hits("Node.exe", deep, "node.exe", None));
    }

    /// The drive-relative tail is a fallback for a dead mapping, not a second identity.
    /// `C:\Apps\Node.exe` and `D:\Apps\Node.exe` end the same way, so while the drive resolves the
    /// release has to match the whole device path it just rebuilt.
    #[test]
    fn two_volumes_holding_the_same_tail_release_apart() {
        let c = "\\device\\harddiskvolume3\\apps\\node.exe";
        let d = "\\device\\harddiskvolume7\\apps\\node.exe";
        let deep = "\\apps\\node.exe";
        assert!(hits(c, deep, "node.exe", Some(c)));
        assert!(
            !hits(d, deep, "node.exe", Some(c)),
            "unblocking the C: image also deleted the D: filters"
        );
        assert!(hits(d, deep, "node.exe", Some(d)));
        // Case and separator survive the comparison, because both sides come out of
        // `ale_app_path` normalized and the stored name came out of it earlier.
        assert!(hits(
            d,
            deep,
            "node.exe",
            Some("\\Device\\HarddiskVolume7\\Apps\\Node.exe")
        ));
        // Only an unmappable drive falls back to the tail sweep.
        assert!(hits(d, deep, "node.exe", None));
    }

    /// A UDP exemption must not outrank an independent remote block: the ordering lever between
    /// sublayers is the sublayer weight, so the tiers must stay blocks > exemptions > cut.
    #[test]
    fn exemption_sublayers_cannot_outrank_the_block_sublayer() {
        // Distinct GUIDs, or two tiers would collapse into one sublayer and weight-order again.
        assert_ne!(SUBLAYER, SUBLAYER_EXEMPT);
        assert_ne!(SUBLAYER, SUBLAYER_CUT);
        assert_ne!(SUBLAYER_EXEMPT, SUBLAYER_CUT);
    }

    /// The cut's keeps win over the cut's own deny through the action-write right, not
    /// through rank — so a permit carries `CLEAR_ACTION_RIGHT` and a deny never does, while the
    /// sublayer order that keeps them under an independent block stays untouched.
    #[test]
    fn only_a_permit_is_given_the_right_to_clear_a_deny_below_it() {
        assert!(flags_of(FWP_ACTION_PERMIT).contains(FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT));
        assert!(
            !flags_of(FWP_ACTION_BLOCK).contains(FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT),
            "a deny that hands its action over to any permit installed below it enforces nothing"
        );
        // Both tiers stay persistent, or a reboot drops the policy while state.json still claims it.
        for action in [FWP_ACTION_PERMIT, FWP_ACTION_BLOCK] {
            assert!(
                flags_of(action).contains(FWPM_FILTER_FLAG_PERSISTENT),
                "{action:?}"
            );
        }
        // The flag values themselves, pinned to the ABI. `contains` on a bitflags value cannot tell
        // `CLEAR_ACTION_RIGHT` from any other bit, and `flags_of` ORs two of them, so a constant that
        // bound to the wrong bit would pass every assertion above while silently changing what the
        // filter means to the engine.
        assert_eq!(FWPM_FILTER_FLAG_PERSISTENT.0, 1);
        assert_eq!(FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT.0, 8);
        assert_eq!(
            flags_of(FWP_ACTION_PERMIT).0,
            FWPM_FILTER_FLAG_PERSISTENT.0 | FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT.0,
            "an exemption is persistent plus hard, and nothing else"
        );
        assert_eq!(
            flags_of(FWP_ACTION_BLOCK).0,
            FWPM_FILTER_FLAG_PERSISTENT.0,
            "a cut must not be handed the right to clear a deny written under it"
        );
        // Clearing the right reaches only what is evaluated *after* the permit, so the exemption
        // tier still sits under the blocks tier and above the cut. Checked in a const block: these
        // weights are consts, so an inversion should stop the build, not wait for a test run.
        const _: () = {
            assert!(BLOCK_SUB_WEIGHT > EXEMPT_SUB_WEIGHT);
            assert!(EXEMPT_SUB_WEIGHT > CUT_SUB_WEIGHT);
        };
    }

    /// The three flags the filter code touches are three different bits. Read the wrong one as
    /// "disabled" and inert rules stay in the exemption scan (or live ones leave it), and no
    /// assertion about which flags a filter carries can notice that.
    #[test]
    fn the_three_filter_flags_are_three_different_bits() {
        assert_ne!(FWPM_FILTER_FLAG_DISABLED.0, 0);
        assert_eq!(FWPM_FILTER_FLAG_DISABLED.0, 32);
        for other in [
            FWPM_FILTER_FLAG_PERSISTENT,
            FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT,
        ] {
            assert_eq!(FWPM_FILTER_FLAG_DISABLED.0 & other.0, 0, "{other:?}");
        }
    }

    /// A hard permit silences every lower-precedence deny on its flow, not only the cut's own, so an
    /// exemption may be written only where nothing of somebody else's already denies that flow. This
    /// is the judgement the tool must not guess at: a rule it cannot place counts as covering the flow.
    #[test]
    fn another_provider_s_denies_decide_where_an_exemption_may_land() {
        let ours = blob_of(r"\device\harddiskvolume3\apps\node.exe");
        let not_ours = blob_of(r"\device\harddiskvolume3\apps\other.exe");
        let udp = Cond::Proto(IPPROTO_UDP);
        let dns = Cond::Port(DNS_PORT, DNS_PORT);
        let v4 = |o: [u8; 4], m: [u8; 4]| {
            Cond::V4(FWP_V4_ADDR_AND_MASK {
                addr: u32::from_be_bytes(o),
                mask: u32::from_be_bytes(m),
            })
        };
        // No conditions at all is the widest rule there is: it stops both exempted flows.
        assert!(contests(&[], Flow::Dns, &ours));
        assert!(contests(&[], Flow::Loop, &ours));
        // A rule aimed at a different image never described this flow, and our permit is app-scoped
        // too. Treating every foreign block as a collision would deny the exemption to most machines.
        let other = [Cond::App(not_ours), udp.clone()];
        assert!(!contests(&other, Flow::Dns, &ours));
        assert!(!contests(&other, Flow::Loop, &ours));
        // Same image, wrong protocol: a TCP deny is not about a UDP exception either way.
        let tcp = [Cond::App(ours.clone()), Cond::Proto(IPPROTO_TCP)];
        assert!(!contests(&tcp, Flow::Dns, &ours));
        assert!(!contests(&tcp, Flow::Loop, &ours));
        // A port clause excludes the DNS flow when 53 is outside it, and says nothing about loopback,
        // whose exemption permits every port.
        let off = [Cond::App(ours.clone()), udp.clone(), Cond::Port(80, 80)];
        assert!(!contests(&off, Flow::Dns, &ours));
        assert!(contests(&off, Flow::Loop, &ours));
        for range in [Cond::Port(0, 52), Cond::Port(54, u16::MAX)] {
            let split = [Cond::App(ours.clone()), udp.clone(), range];
            assert!(
                !contests(&split, Flow::Dns, &ours),
                "a deny that cannot reach port 53 cannot need the DNS exemption"
            );
        }
        assert!(contests(
            &[dns.clone(), Cond::App(ours.clone())],
            Flow::Dns,
            &ours
        ));
        // An address clause excludes the loopback flow when it holds no 127/8 address, and never
        // excludes a DNS query, whose resolver is anywhere.
        let lan = [
            Cond::App(ours.clone()),
            udp.clone(),
            v4([10, 0, 0, 0], [255, 0, 0, 0]),
        ];
        assert!(!contests(&lan, Flow::Loop, &ours));
        assert!(contests(&lan, Flow::Dns, &ours));
        let wide = [
            Cond::App(ours.clone()),
            udp.clone(),
            v4([0, 0, 0, 0], [0, 0, 0, 0]),
        ];
        assert!(contests(&wide, Flow::Loop, &ours));
        let host = [
            Cond::App(ours.clone()),
            udp.clone(),
            v4([127, 0, 0, 1], [255, 255, 255, 255]),
        ];
        assert!(contests(&host, Flow::Loop, &ours));
        let lo6 = [
            Cond::App(ours.clone()),
            udp.clone(),
            Cond::V6(std::net::Ipv6Addr::LOCALHOST.octets()),
        ];
        assert!(contests(&lo6, Flow::Loop, &ours));
        let other6 = [
            Cond::App(ours.clone()),
            udp.clone(),
            Cond::V6(std::net::Ipv6Addr::new(2001, 0xdb8, 0, 0, 0, 0, 0, 1).octets()),
        ];
        assert!(!contests(&other6, Flow::Loop, &ours));
        // A field this analysis does not model constrains something the exemption does not name, so
        // it cannot be used to argue the permit is safe.
        let opaque = [Cond::App(ours.clone()), Cond::Opaque];
        assert!(contests(&opaque, Flow::Dns, &ours));
        assert!(contests(&opaque, Flow::Loop, &ours));
    }

    /// The scan's reason for existing is not reversing a rule about *this* process, and one deny
    /// reaches it whatever case its author typed: an app-id blob is a UTF-16 device path, and Windows
    /// compares such paths case-insensitively. Byte equality let `\DEVICE\...\NODE.EXE` slip past a cut
    /// resolved to the same file, so the hard permit went straight over the administrator's block.
    #[test]
    fn an_app_clause_names_the_file_not_the_spelling_of_it() {
        let ours = blob_of(r"\device\harddiskvolume3\apps\node.exe");
        let shouted = blob_of(r"\DEVICE\HARDDISKVOLUME3\APPS\NODE.EXE");
        let udp = Cond::Proto(IPPROTO_UDP);
        let same = [Cond::App(shouted.clone()), udp.clone()];
        assert!(
            contests(&same, Flow::Dns, &ours),
            "a deny for this very image collides whatever case it was written in"
        );
        assert!(contests(&same, Flow::Loop, &ours));
        assert!(same_app(&ours, &shouted));
        // Folding must not turn into prefix matching: another file in the same directory is another
        // process, and its rule was never about this flow.
        let sibling = blob_of(r"\device\harddiskvolume3\apps\nodex.exe");
        let other = [Cond::App(sibling.clone()), udp];
        assert!(!contests(&other, Flow::Dns, &ours));
        assert!(!contests(&other, Flow::Loop, &ours));
        assert!(!same_app(&ours, &sibling));
    }

    /// Which of the four permit slots a foreign block costs is decided by the layer it was read from,
    /// and an enumerated row is nothing but a layer plus conditions. Exercised through the real
    /// conversion rather than a hand-built `Hit`: the layer term is exactly what the attribution used
    /// to throw away, which made an inbound-only rule withhold the outbound DNS exemption.
    #[test]
    fn an_enumerated_layer_costs_only_the_plane_it_guarded() {
        let ours = blob_of(r"\device\harddiskvolume3\apps\node.exe");
        let dns_only = [Cond::App(ours.clone()), Cond::Port(DNS_PORT, DNS_PORT)];
        let named = "Block outbound UDP/53".to_string();
        for (layer, v6, plane) in [
            (FWPM_LAYER_ALE_AUTH_CONNECT_V4, false, Plane::Connect),
            (FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, false, Plane::Accept),
            (FWPM_LAYER_ALE_AUTH_CONNECT_V6, true, Plane::Connect),
            (FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, true, Plane::Accept),
        ] {
            let hits = hits_of(layer, named.clone(), &dns_only, &ours);
            // A port clause narrows the resolver flow only: the loopback permit spans every port,
            // so the same deny reaches it whatever port it names. Two flows of this one plane, and of
            // no other plane, is the narrowest true answer.
            let mut flows: Vec<Flow> = hits.iter().map(|h| h.flow).collect();
            flows.sort_by_key(|f| format!("{f:?}"));
            assert_eq!(flows, vec![Flow::Dns, Flow::Loop]);
            assert!(
                hits.iter().all(|h| h.v6 == v6 && h.plane == plane),
                "{layer:?}"
            );
            assert!(
                hits.iter().all(|h| h.name == named),
                "the operator needs the rule's own name"
            );
            let c = Contested {
                hits,
                ..Default::default()
            };
            assert!(!c.allows(v6, plane, Flow::Dns));
            assert!(!c.allows(v6, plane, Flow::Loop));
            let other = if plane == Plane::Connect {
                Plane::Accept
            } else {
                Plane::Connect
            };
            assert!(
                c.allows(v6, other, Flow::Dns),
                "a rule on one authorization layer says nothing about the other"
            );
            assert!(
                c.allows(!v6, plane, Flow::Dns),
                "a rule that is not in this address family cannot stop it"
            );
            // A clause that cannot describe a loopback address narrows the collision to one of the
            // two flows, so the refusal is about the traffic a rule really reaches.
            let off_loop = [
                Cond::App(ours.clone()),
                Cond::V4(FWP_V4_ADDR_AND_MASK {
                    addr: u32::from_be_bytes([10, 0, 0, 0]),
                    mask: u32::from_be_bytes([255, 0, 0, 0]),
                }),
            ];
            let one = hits_of(layer, named.clone(), &off_loop, &ours);
            assert_eq!(
                one.iter().map(|h| h.flow).collect::<Vec<_>>(),
                vec![Flow::Dns],
                "10/8 holds no loopback address, so only the resolver flow collides"
            );
        }
        // Layers this tool never writes a permit to have no slot to collide with, whatever they block.
        for layer in [FWPM_LAYER_DATAGRAM_DATA_V4, FWPM_LAYER_DATAGRAM_DATA_V6] {
            assert!(
                hits_of(layer, named.clone(), &dns_only, &ours).is_empty(),
                "{layer:?}"
            );
        }
    }

    /// The row filter of the scan: somebody else's, blocking, and live. The first two terms decide
    /// whether a collision is possible; the third decides whether it is real.
    #[test]
    fn a_parked_rule_costs_nothing() {
        let layer = FWPM_LAYER_ALE_AUTH_CONNECT_V4;
        assert!(foreign_deny(&row(
            FWP_ACTION_BLOCK,
            FWPM_FILTER_FLAG_PERSISTENT,
            layer
        )));
        assert!(
            !foreign_deny(&row(
                FWP_ACTION_BLOCK,
                FWPM_FILTER_FLAG_PERSISTENT | FWPM_FILTER_FLAG_DISABLED,
                layer
            )),
            "a disabled rule matches nothing, so no permit of ours can reverse it"
        );
        assert!(!foreign_deny(&row(
            FWP_ACTION_PERMIT,
            FWPM_FILTER_FLAG_PERSISTENT,
            layer
        )));
        // Our own deny is the one the exemption exists to sit above.
        let mut mine = row(FWP_ACTION_BLOCK, FWPM_FILTER_FLAG_PERSISTENT, layer);
        mine.providerKey = &PROVIDER as *const GUID as *mut GUID;
        assert!(!foreign_deny(&mine));
    }

    /// The clauses of somebody else's rule are the only evidence the scan has about where a hard
    /// permit may land, and each one arrives as an untyped union the engine hands back. Every modelled
    /// field is read in its positive equality form only; a negation, a wrong value type, a blob that
    /// is not a path, a field this analysis does not know — all of them have to read as
    /// [`Cond::Opaque`], because an unreadable clause used as an argument for "safe" is how a permit
    /// ends up reversing a deny it was never meant to touch.
    #[test]
    fn a_condition_reads_as_far_as_the_analysis_can_see() {
        let ours = blob_of(r"\device\harddiskvolume3\apps\node.exe");
        let mut bb = blob_ref(&ours);
        let app = FWP_CONDITION_VALUE0_0 {
            byteBlob: &mut bb as *mut FWP_BYTE_BLOB,
        };
        // Read straight: the clause this scan most depends on.
        assert_eq!(
            cond_of(&cond(
                FWPM_CONDITION_ALE_APP_ID,
                FWP_MATCH_EQUAL,
                FWP_BYTE_BLOB_TYPE,
                app
            )),
            Cond::App(ours.clone())
        );
        // "Not this app" describes a flow the tool cannot place, so it may not vouch for a permit.
        assert_eq!(
            cond_of(&cond(
                FWPM_CONDITION_ALE_APP_ID,
                FWP_MATCH_NOT_EQUAL,
                FWP_BYTE_BLOB_TYPE,
                app
            )),
            Cond::Opaque
        );
        // A blob with an odd byte count is not UTF-16 text: folding it would drop its last unit and
        // reason from a path that does not exist.
        let ragged = [b'\\', 0u8, b'n', 0, b'e'];
        let odd = FWP_BYTE_BLOB {
            size: ragged.len() as u32,
            data: ragged.as_ptr() as *mut u8,
        };
        assert_eq!(
            cond_of(&cond(
                FWPM_CONDITION_ALE_APP_ID,
                FWP_MATCH_EQUAL,
                FWP_BYTE_BLOB_TYPE,
                FWP_CONDITION_VALUE0_0 {
                    byteBlob: &odd as *const FWP_BYTE_BLOB as *mut FWP_BYTE_BLOB
                }
            )),
            Cond::Opaque
        );
        // Protocol: only a byte that says UDP can exclude the datagram cut.
        assert_eq!(
            cond_of(&cond(
                FWPM_CONDITION_IP_PROTOCOL,
                FWP_MATCH_EQUAL,
                FWP_UINT8,
                FWP_CONDITION_VALUE0_0 { uint8: IPPROTO_UDP }
            )),
            Cond::Proto(IPPROTO_UDP)
        );
        assert_eq!(
            cond_of(&cond(
                FWPM_CONDITION_IP_PROTOCOL,
                FWP_MATCH_EQUAL,
                FWP_UINT16,
                FWP_CONDITION_VALUE0_0 {
                    uint16: IPPROTO_UDP as u16
                }
            )),
            Cond::Opaque,
            "a value of the wrong type for its field matches nothing at all"
        );
        assert_eq!(
            cond_of(&cond(
                FWPM_CONDITION_IP_PROTOCOL,
                FWP_MATCH_NOT_EQUAL,
                FWP_UINT8,
                FWP_CONDITION_VALUE0_0 { uint8: IPPROTO_UDP }
            )),
            Cond::Opaque
        );
        // Remote port: an equality is a range of one, and a range is stored inclusive.
        assert_eq!(
            cond_of(&cond(
                FWPM_CONDITION_IP_REMOTE_PORT,
                FWP_MATCH_EQUAL,
                FWP_UINT16,
                FWP_CONDITION_VALUE0_0 { uint16: DNS_PORT }
            )),
            Cond::Port(DNS_PORT, DNS_PORT)
        );
        let span = FWP_RANGE0 {
            valueLow: FWP_VALUE0 {
                r#type: FWP_UINT16,
                Anonymous: FWP_VALUE0_0 { uint16: 80 },
            },
            valueHigh: FWP_VALUE0 {
                r#type: FWP_UINT16,
                Anonymous: FWP_VALUE0_0 { uint16: 53 },
            },
        };
        assert_eq!(
            cond_of(&cond(
                FWPM_CONDITION_IP_REMOTE_PORT,
                FWP_MATCH_RANGE,
                FWP_RANGE_TYPE,
                FWP_CONDITION_VALUE0_0 {
                    rangeValue: &span as *const FWP_RANGE0 as *mut FWP_RANGE0
                }
            )),
            Cond::Port(53, 80),
            "the bounds are ordered here so no range test downstream has to remember to"
        );
        assert_eq!(
            cond_of(&cond(
                FWPM_CONDITION_IP_REMOTE_PORT,
                FWP_MATCH_NOT_EQUAL,
                FWP_UINT16,
                FWP_CONDITION_VALUE0_0 { uint16: DNS_PORT }
            )),
            Cond::Opaque
        );
        // Remote address: the two forms the layer can carry, and the endpoint form it cannot.
        let am = FWP_V4_ADDR_AND_MASK {
            addr: 0x7f00_0001,
            mask: u32::MAX,
        };
        assert_eq!(
            cond_of(&cond(
                FWPM_CONDITION_IP_REMOTE_ADDRESS,
                FWP_MATCH_EQUAL,
                FWP_V4_ADDR_MASK,
                FWP_CONDITION_VALUE0_0 {
                    v4AddrMask: &am as *const FWP_V4_ADDR_AND_MASK as *mut FWP_V4_ADDR_AND_MASK
                }
            )),
            Cond::V4(am)
        );
        let a6 = std::net::Ipv6Addr::LOCALHOST.octets();
        let mut a6m = a6;
        assert_eq!(
            cond_of(&cond(
                FWPM_CONDITION_IP_REMOTE_ADDRESS,
                FWP_MATCH_EQUAL,
                FWP_BYTE_ARRAY16_TYPE,
                FWP_CONDITION_VALUE0_0 {
                    byteArray16: &mut a6m as *mut [u8; 16] as *mut FWP_BYTE_ARRAY16
                }
            )),
            Cond::V6(a6)
        );
        // A value whose type the field cannot carry at all. The binding exports no data-type constant
        // for the v6 subnet form, which is the honest reason this case is read as "unknown clause"
        // rather than as a subnet the tool could have narrowed: `cond_of` models the two types it can
        // actually compare, and everything else — a subnet mask included — argues nothing.
        let q = 0u64;
        assert_eq!(
            cond_of(&cond(
                FWPM_CONDITION_IP_REMOTE_ADDRESS,
                FWP_MATCH_EQUAL,
                FWP_UINT64,
                FWP_CONDITION_VALUE0_0 {
                    uint64: &q as *const u64 as *mut u64
                }
            )),
            Cond::Opaque
        );
        // A field the analysis has never heard of constrains something the exemption does not name.
        assert_eq!(
            cond_of(&cond(
                GUID::default(),
                FWP_MATCH_EQUAL,
                FWP_UINT8,
                FWP_CONDITION_VALUE0_0 { uint8: 1 }
            )),
            Cond::Opaque
        );
        // The row-level reader: no conditions is the widest rule there is, and a count with no array
        // behind it is a row this program must survive rather than walk off the end of.
        assert!(conds_of(&FWPM_FILTER0::default()).is_empty());
        let pair = [
            cond(
                FWPM_CONDITION_ALE_APP_ID,
                FWP_MATCH_EQUAL,
                FWP_BYTE_BLOB_TYPE,
                app,
            ),
            cond(
                FWPM_CONDITION_IP_PROTOCOL,
                FWP_MATCH_EQUAL,
                FWP_UINT8,
                FWP_CONDITION_VALUE0_0 { uint8: IPPROTO_UDP },
            ),
        ];
        let f = FWPM_FILTER0 {
            numFilterConditions: pair.len() as u32,
            filterCondition: pair.as_ptr() as *mut FWPM_FILTER_CONDITION0,
            ..Default::default()
        };
        assert_eq!(
            conds_of(&f),
            vec![Cond::App(ours.clone()), Cond::Proto(IPPROTO_UDP)]
        );
        let dangling = FWPM_FILTER0 {
            numFilterConditions: 3,
            filterCondition: std::ptr::null_mut(),
            ..Default::default()
        };
        assert!(conds_of(&dangling).is_empty());
    }

    /// A scan that could not run proves nothing safe: every permit slot is withheld, with or without
    /// a name to show for it. An unnamed deny is the mirror case — it still stops its own slot, and
    /// contributes nothing to the list the operator reads.
    #[test]
    fn a_store_that_cannot_be_read_withholds_every_permit() {
        let c = Contested {
            failed: Some("FwpmFilterEnum0: denied".into()),
            ..Default::default()
        };
        assert!(c.any());
        assert!(c.listed(Flow::Dns).is_empty());
        for v6 in [false, true] {
            for plane in [Plane::Connect, Plane::Accept] {
                for flow in [Flow::Dns, Flow::Loop] {
                    assert!(!c.allows(v6, plane, flow), "{v6} {plane:?} {flow:?}");
                }
            }
        }
        let mut quiet = Contested::default();
        quiet.hits.push(Hit {
            v6: false,
            plane: Plane::Connect,
            flow: Flow::Dns,
            name: "   ".into(),
        });
        quiet.hits.push(Hit {
            v6: false,
            plane: Plane::Accept,
            flow: Flow::Dns,
            name: "Block".into(),
        });
        assert!(quiet.any());
        assert!(!quiet.allows(false, Plane::Connect, Flow::Dns));
        assert!(
            quiet.allows(false, Plane::Connect, Flow::Loop),
            "an unnamed hit is still a hit, and still only for its own slot"
        );
        assert_eq!(
            quiet.listed(Flow::Dns),
            vec!["Block".to_string()],
            "a rule with no display name has nothing the operator can look up"
        );
    }

    /// The installer, the retraction and the release sweep all hash their names through the same
    /// functions. A key the retraction cannot reach is a permit that survives the refusal while the
    /// warning says it was withheld; a key the sweep cannot reach is a filter nothing ever deletes.
    #[test]
    fn a_retraction_names_the_keys_both_builds_wrote() {
        let path = r"\device\harddiskvolume3\apps\node.exe";
        let image = r"C:\Apps\Node.exe";
        let label = udp_label(path);
        for v6 in [false, true] {
            for keep in KEEP_TAGS {
                let slot = format!("{label}{keep}");
                for plane in [Plane::Connect, Plane::Accept] {
                    let now = slot_keys(&slot, v6, plane);
                    let old = legacy_keep_keys(image, keep, v6, plane);
                    assert_eq!(now.len(), 1, "one filter per slot");
                    assert_eq!(
                        old.len(),
                        2,
                        "both basename spellings the first build wrote"
                    );
                    let other = if plane == Plane::Connect {
                        Plane::Accept
                    } else {
                        Plane::Connect
                    };
                    let apart: Vec<GUID> = slot_keys(&slot, v6, other);
                    assert!(
                        now.iter().all(|k| !apart.contains(k)),
                        "the two planes of one family are different filters"
                    );
                    let swept: Vec<GUID> = legacy_seeds(image, "cut-udp")
                        .into_iter()
                        .map(|(seed, _)| key_of(&seed))
                        .collect();
                    for k in &old {
                        assert!(swept.contains(k), "retracted, but never releasable: {k:?}");
                    }
                }
            }
        }
    }

    /// The refusal is per address family and per authorization layer, and an unreadable store
    /// withholds every permit rather than assuming the ones nobody checked are fine.
    #[test]
    fn a_held_back_exemption_is_held_back_for_one_slot_only() {
        let mut c = Contested::default();
        assert!(!c.any());
        assert!(c.allows(false, Plane::Connect, Flow::Dns));
        // Built the way the scan builds it: from the layer the enumerated row carried, not by hand.
        // This clause pair contests the resolver flow and not the loopback one, so the assertions
        // below are about how wide a refusal is, not about whether one happened.
        let ours = blob_of(r"\device\harddiskvolume3\apps\node.exe");
        c.hits.extend(hits_of(
            FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
            "Block inbound UDP from the Internet".into(),
            &[
                Cond::App(ours.clone()),
                Cond::V4(FWP_V4_ADDR_AND_MASK {
                    addr: u32::from_be_bytes([10, 0, 0, 0]),
                    mask: u32::from_be_bytes([255, 0, 0, 0]),
                }),
            ],
            &ours,
        ));
        assert_eq!(
            c.hits.len(),
            1,
            "one row, one plane, one flow — the attribution has to be that narrow"
        );
        assert!(c.any());
        assert!(!c.allows(false, Plane::Accept, Flow::Dns));
        assert!(
            c.allows(false, Plane::Connect, Flow::Dns),
            "an inbound rule cannot make an outbound name lookup unsafe to permit"
        );
        assert!(c.allows(true, Plane::Accept, Flow::Dns));
        assert!(c.allows(false, Plane::Accept, Flow::Loop));
        assert_eq!(
            c.listed(Flow::Dns),
            vec!["Block inbound UDP from the Internet".to_string()]
        );
        assert!(c.listed(Flow::Loop).is_empty());
        c.failed = Some("FwpmFilterEnum0: denied".into());
        assert!(
            !c.allows(true, Plane::Connect, Flow::Loop),
            "a scan that could not run proves nothing safe"
        );
    }

    /// Each permit slot is exactly one filter, and its name says which layer it belongs to: the tag
    /// and the layer must agree, or a retraction would delete the other plane's permit and leave the
    /// contested one installed. The seeds must also hash the same keys the installer writes.
    #[test]
    fn an_exemption_name_names_the_layer_it_was_written_for() {
        let label = r"pcdn-guard: cut-udp \device\harddiskvolume3\node.exe keep-dns";
        for (v6, connect, accept) in [
            (
                false,
                FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
            ),
            (
                true,
                FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
            ),
        ] {
            let full = udp_layers(label, v6);
            for (plane, want) in [(Plane::Connect, connect), (Plane::Accept, accept)] {
                let got = plane_layers(label, v6, plane);
                assert_eq!(got.len(), 1, "{v6} {plane:?}");
                assert_eq!(got[0].1, want);
                // The same slot read out of the full pair hashes to the same key, so a permit written
                // before this split still gets found and taken back.
                let tag = if plane == Plane::Connect {
                    "-connect"
                } else {
                    "-accept"
                };
                let seed = &full.iter().find(|(s, _)| s.ends_with(tag)).unwrap().0;
                assert_eq!(key_of(seed), key_of(&got[0].0));
            }
        }
    }

    /// `--proto` values outside 6/17 are rules of their own: a named release must name the
    /// spelling the installer wrote, or an ICMP pin survives its own `unblock`.
    #[test]
    fn a_non_tcp_udp_proto_is_its_own_rule_and_its_own_release() {
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        let one = remote_label(ip, Some(5678), Some(1));
        let tcp = remote_label(ip, Some(5678), Some(IPPROTO_TCP));
        assert!(one.contains(" proto-1"), "{one}");
        assert_ne!(key_of(&one), key_of(&tcp));
        let seeds = remote_seeds(ip, Some(5678), Some(1));
        assert!(
            seeds
                .iter()
                .any(|(s, _)| s.contains(" proto-1 ") || s.contains(" proto-1 connect")),
            "the release sweep never names proto 1: {seeds:?}"
        );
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

    /// The first build hung the exemption permits off the *basename* and wrote them into the top
    /// sublayer at KEEP_WEIGHT — where a full app block also lands. `block_app` escalates by
    /// deleting hashed keys alone, with no enumeration to catch what a seed misses, so those
    /// exact strings must be in the sweep or the escalated block keeps leaking UDP.
    #[test]
    fn legacy_sweep_reaches_the_first_builds_permits() {
        let seeds = legacy_seeds("C:\\Tools\\Node.exe", "cut-udp");
        let names: Vec<String> = seeds.iter().map(|(s, _)| s.clone()).collect();
        for base in ["Node.exe", "node.exe"] {
            for keep in KEEP_TAGS {
                for tag in ["v4-udp-connect", "v6-udp-accept", "v4-dg", "v6-dg"] {
                    let want = format!("pcdn-guard: cut-udp {base}{keep} {tag}");
                    assert!(names.contains(&want), "missing {want} in {names:?}");
                }
            }
        }
        assert_eq!(seeds.len(), 60, "6 legacy names x the layers a cut touched");
        // An app release must not invent exemption names it never installed: guessing spellings
        // is how one release eats a different policy's filters.
        let app = legacy_seeds("C:\\Tools\\Node.exe", "block");
        assert_eq!(app.len(), 20);
        assert!(app.iter().all(|(s, _)| !s.contains("keep-")));
    }

    /// The premise of the v4-only legacy gate: Rust's IPv6 Display swallows zero runs, so the old
    /// bracket-free label for `2001:db8::1` port 443 is byte-identical to the one for the distinct
    /// address `2001:db8::1:443` with no port. Hashing either request blind would delete the other
    /// endpoint's rule; only the stored conditions can tell them apart.
    #[test]
    fn v6_legacy_names_are_never_hashed_blind() {
        let with_port: IpAddr = "2001:db8::1".parse().unwrap();
        let embedded: IpAddr = "2001:db8::1:443".parse().unwrap();
        assert_ne!(with_port, embedded);
        assert_eq!(
            format!("{REMOTE_PREFIX}{with_port}:443"),
            format!("{REMOTE_PREFIX}{embedded}")
        );
        for seeds in [
            remote_seeds(with_port, Some(443), None),
            remote_seeds(embedded, None, None),
        ] {
            assert!(
                !seeds
                    .iter()
                    .any(|(s, _)| s.starts_with(REMOTE_PREFIX) && !s.contains('[')),
                "a v6 seed hashed the bracket-free legacy form: {seeds:?}"
            );
        }
        // v4 keeps the blind sweep: a dotted-decimal plus a port tail can never be another
        // address's Display, so the legacy string can only ever name the requested endpoint.
        let v4: IpAddr = "203.0.113.7".parse().unwrap();
        assert!(remote_seeds(v4, Some(80), None)
            .iter()
            .any(|(s, _)| s == "pcdn-guard: block remote 203.0.113.7:80 connect"));
    }

    /// Build conditions exactly the way `block_remote` does. The address values are pointers at
    /// locals, so the callback sees them while that storage is still alive on the same frame.
    fn with_remote_conds(
        ip: IpAddr,
        port: Option<u16>,
        proto: Option<u8>,
        then: impl FnOnce(&mut Vec<FWPM_FILTER_CONDITION0>),
    ) {
        let mut v4 =
            ip.to_string()
                .parse::<std::net::Ipv4Addr>()
                .ok()
                .map(|a| FWP_V4_ADDR_AND_MASK {
                    addr: u32::from_be_bytes(a.octets()),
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
        let mut conds: Vec<FWPM_FILTER_CONDITION0> = Vec::new();
        if let Some(a) = v4.as_mut() {
            conds.push(FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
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
        if let Some(p) = port {
            conds.push(FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT16,
                    Anonymous: FWP_CONDITION_VALUE0_0 { uint16: p },
                },
            });
        }
        if let Some(q) = proto {
            conds.push(FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_PROTOCOL,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT8,
                    Anonymous: FWP_CONDITION_VALUE0_0 { uint8: q },
                },
            });
        }
        then(&mut conds);
    }

    /// The sight path is the only release that can reach a rule this build cannot name, so it has
    /// to read the installed condition shapes back exactly — and stay silent on every shape whose
    /// intent it cannot prove.
    #[test]
    fn stored_conditions_read_back_the_endpoint_they_pin() {
        let v4: IpAddr = "203.0.113.7".parse().unwrap();
        let v6: IpAddr = "2001:db8::1".parse().unwrap();
        let name = remote_label(v4, Some(5678), Some(47));
        with_remote_conds(v4, Some(5678), Some(47), |c| {
            assert_eq!(
                remote_fields(&name, true, c),
                Some(RemoteFields {
                    addr: v4,
                    port: Some(5678),
                    proto: Some(47),
                })
            );
            // Same conditions, wrong verdict for a release that named TCP: the sight path reads
            // what is there, not what the caller hopes is there.
            assert!(!endpoint_release_matches(
                &RemoteFields {
                    addr: v4,
                    port: Some(5678),
                    proto: Some(IPPROTO_TCP),
                },
                &remote_fields(&name, true, c).unwrap(),
                !label_declares_protocol(&name),
            ));
        });
        let n6 = remote_label(v6, None, None);
        with_remote_conds(v6, None, None, |c| {
            assert_eq!(
                remote_fields(&n6, true, c),
                Some(RemoteFields {
                    addr: v6,
                    port: None,
                    proto: None,
                })
            );
        });
        // Not ours to delete on sight: a foreign name, a permit, a NOT_EQUAL exemption clause, an
        // app-id condition no endpoint rule carries.
        assert!(remote_fields("something else", true, &[]).is_none());
        with_remote_conds(v4, Some(5678), Some(47), |c| {
            assert!(remote_fields(&name, false, c).is_none());
            c[0].matchType = FWP_MATCH_NOT_EQUAL;
            assert!(remote_fields(&name, true, c).is_none());
        });
        // A /24 is a wider rule than the one address an unblock names; it must not fall to it.
        let mut wide = FWP_V4_ADDR_AND_MASK {
            addr: u32::from_be_bytes([203, 0, 113, 0]),
            mask: u32::from_be_bytes([255, 255, 255, 0]),
        };
        let subnet = [FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_V4_ADDR_MASK,
                Anonymous: FWP_CONDITION_VALUE0_0 {
                    v4AddrMask: &mut wide as *mut FWP_V4_ADDR_AND_MASK,
                },
            },
        }];
        assert!(remote_fields(&name, true, &subnet).is_none());
        let blob = blob_of("\\device\\x\\a.exe");
        let mut bb = blob_ref(&blob);
        with_remote_conds(v4, None, None, |c| {
            // An app-id condition alongside the endpoint ones: not the rule `block_remote`
            // writes, so the sight path must not claim it. (`FWPM_FILTER_CONDITION0` is Copy.)
            let with_app = [c[0], app_cond(&mut bb)];
            assert!(remote_fields(&name, true, &with_app).is_none());
        });
    }

    /// Which stored rules answer a release request. The asymmetry is deliberate: omissions in the
    /// request widen it for protocol (the first build pinned none, and "stop blocking this peer"
    /// means every rule), never for address or for a whole-address rule facing a port-scoped call.
    #[test]
    fn a_partial_release_matches_whatever_the_operator_left_out() {
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        let pin47 = RemoteFields {
            addr: ip,
            port: Some(5678),
            proto: Some(47),
        };
        // The finding's exact miss: no seed hash of an IP-only release names proto 47, so only
        // the sight path can lift it.
        assert!(!remote_seeds(ip, None, None)
            .iter()
            .any(|(s, _)| s.contains("proto-47")));
        assert!(endpoint_release_matches(
            &RemoteFields {
                addr: ip,
                port: None,
                proto: None,
            },
            &pin47,
            true
        ));
        // A named protocol lifts that pin and the first build's protocol-less pin for the same
        // endpoint, and nothing else.
        let tcp = RemoteFields {
            addr: ip,
            port: Some(5678),
            proto: Some(IPPROTO_TCP),
        };
        assert!(!endpoint_release_matches(&tcp, &pin47, true));
        assert!(endpoint_release_matches(
            &tcp,
            &RemoteFields {
                addr: ip,
                port: Some(5678),
                proto: None,
            },
            true
        ));
        // A port-scoped request never lifts the whole-address rule: that would silently reopen
        // every other port the operator never mentioned.
        assert!(!endpoint_release_matches(
            &tcp,
            &RemoteFields {
                addr: ip,
                port: None,
                proto: Some(IPPROTO_TCP),
            },
            true
        ));
        // Never a neighbour's address either, however the legacy label once printed: the rule for
        // `2001:db8::1` port 443 stays put when the request names the *address* `2001:db8::1:443`.
        assert!(!endpoint_release_matches(
            &RemoteFields {
                addr: "2001:db8::1:443".parse().unwrap(),
                port: None,
                proto: None,
            },
            &RemoteFields {
                addr: "2001:db8::1".parse().unwrap(),
                port: Some(443),
                proto: None,
            },
            true
        ));
    }

    /// A rule this build wrote for *every* protocol is a rule of its own. Releasing TCP
    /// may reach the first build's protocol-less spelling of the same endpoint, and must not spend
    /// the current any-protocol pin that a later `unblock --domain` still owes.
    #[test]
    fn a_named_release_leaves_the_current_any_protocol_rule_alone() {
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        let tcp = RemoteFields {
            addr: ip,
            port: Some(443),
            proto: Some(IPPROTO_TCP),
        };
        let wide = RemoteFields {
            addr: ip,
            port: Some(443),
            proto: None,
        };
        // The seeds for a TCP release name TCP and the older bare label, never this build's
        // `any-proto` spelling: neither by hash nor by sight does it fall.
        let seeds = remote_seeds(ip, Some(443), Some(IPPROTO_TCP));
        assert!(
            !seeds.iter().any(|(s, _)| s.contains(" any-proto ")),
            "a TCP release hashes the any-protocol key: {seeds:?}"
        );
        assert!(!endpoint_release_matches(&tcp, &wide, false));
        // The legacy spelling is the one the leniency exists for, and the label is what tells the
        // two apart — the stored conditions are identical.
        assert!(endpoint_release_matches(&tcp, &wide, true));
        assert!(label_declares_protocol(&remote_label(ip, Some(443), None)));
        assert!(label_declares_protocol(&remote_label(
            ip,
            Some(443),
            Some(IPPROTO_TCP)
        )));
        assert!(!label_declares_protocol(&format!(
            "{REMOTE_PREFIX}{ip}:443 connect"
        )));
        // A release that named no protocol still takes everything on that endpoint, current
        // any-protocol rule included.
        assert!(endpoint_release_matches(
            &RemoteFields { proto: None, ..tcp },
            &wide,
            false
        ));
    }

    /// The ledger's release must not widen. Two domains can pin one address with different shapes,
    /// and the record only ever proves the row it holds — lifting the neighbour's rule would leave
    /// that domain's record claiming a block the engine no longer has.
    #[test]
    fn a_recorded_pin_lifts_only_the_rule_that_row_names() {
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        let any = RemoteFields {
            addr: ip,
            port: None,
            proto: None,
        };
        let tcp = RemoteFields {
            addr: ip,
            port: None,
            proto: Some(IPPROTO_TCP),
        };
        let scoped = RemoteFields {
            addr: ip,
            port: Some(443),
            proto: Some(IPPROTO_TCP),
        };
        // The row says "no protocol condition", so only that rule is theirs.
        assert!(endpoint_pin_matches(&any, &any));
        assert!(!endpoint_pin_matches(&any, &tcp));
        assert!(!endpoint_pin_matches(&any, &scoped));
        // And a narrow row does not reach the wide rule either, which the widening release would.
        assert!(!endpoint_pin_matches(&scoped, &any));
        assert!(endpoint_pin_matches(&scoped, &scoped));
        assert!(!endpoint_pin_matches(
            &scoped,
            &RemoteFields {
                port: Some(444),
                ..scoped.clone()
            }
        ));
        // The request that does name a protocol still only matches rules naming it — including the
        // legacy rule that named none, which is what the widening release exists for.
        assert!(endpoint_release_matches(&tcp, &any, true));
        assert!(!endpoint_pin_matches(&tcp, &any));
    }
}
