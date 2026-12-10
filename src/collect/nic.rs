use std::collections::HashMap;

use windows::Win32::Foundation::WIN32_ERROR;
use windows::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GetIfTable2, GetIpForwardTable2, GetIpInterfaceTable, MIB_IF_TABLE2,
    MIB_IPFORWARD_TABLE2, MIB_IPINTERFACE_TABLE,
};
use windows::Win32::Networking::WinSock::{ADDRESS_FAMILY, AF_INET, AF_INET6};

#[derive(Clone, Debug)]
pub struct Iface {
    pub index: u32,
    pub alias: String,
    pub description: String,
    pub if_type: u32,
    pub oper_up: bool,
    pub in_octets: u64,
    pub out_octets: u64,
    pub tx_link_bps: u64,
    /// `MIB_IF_ROW2.InterfaceAndOperStatusFlags`, kept as the raw bitfield: this build of
    /// the bindings exposes no named accessors for it.
    pub flags: u8,
}

/// Bit positions inside `MIB_IF_ROW2.InterfaceAndOperStatusFlags`. The union is documented as
/// `HardwareInterface : 1, FilterInterface : 1, Reserved : 1, Internal : 1, Wireless : 1,
/// Paused : 1, LowPower : 1`, so the two flags this file cares about are the *low* bits.
/// Reading them one nibble higher silently turns every paused or low-power adapter into a filter
/// binding — and every real binding into an adapter whose mirrored counters get added again.
const FLAG_HARDWARE: u8 = 0;
const FLAG_FILTER: u8 = 1;

const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;
const IF_TYPE_TUNNEL: u32 = 131;

fn from_utf16(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

impl Iface {
    fn flag(&self, bit: u8) -> bool {
        (self.flags >> bit) & 1 == 1
    }
    /// The adapter itself, not a driver binding layered on another one.
    pub fn is_hardware(&self) -> bool {
        self.flag(FLAG_HARDWARE)
    }
    /// A filter component's interface (WFP callout, QoS scheduler, packet scheduler). Its
    /// byte counters are a mirror of the parent adapter's, so counting both double-counts.
    pub fn is_filter_binding(&self) -> bool {
        self.flag(FLAG_FILTER)
    }
    pub fn counts_as_uplink(&self) -> bool {
        self.oper_up
            && !self.is_filter_binding()
            && self.if_type != IF_TYPE_SOFTWARE_LOOPBACK
            && self.if_type != IF_TYPE_TUNNEL
    }
    pub fn is_tunnel(&self) -> bool {
        self.if_type == IF_TYPE_TUNNEL
    }
    pub fn is_loopback(&self) -> bool {
        self.if_type == IF_TYPE_SOFTWARE_LOOPBACK
    }
}

pub fn snapshot() -> anyhow::Result<Vec<Iface>> {
    let mut table: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
    let code = unsafe { GetIfTable2(&mut table) };
    if code != WIN32_ERROR(0) || table.is_null() {
        anyhow::bail!("GetIfTable2 failed: {}", crate::win::win_err(code.0));
    }
    let out = unsafe {
        let hdr = &*table;
        let rows = std::slice::from_raw_parts(hdr.Table.as_ptr(), hdr.NumEntries as usize);
        rows.iter()
            .map(|r| Iface {
                index: r.InterfaceIndex,
                alias: from_utf16(&r.Alias),
                description: from_utf16(&r.Description),
                if_type: r.Type,
                oper_up: r.OperStatus.0 == 1,
                in_octets: r.InOctets,
                out_octets: r.OutOctets,
                tx_link_bps: r.TransmitLinkSpeed,
                flags: r.InterfaceAndOperStatusFlags._bitfield,
            })
            .collect()
    };
    unsafe { FreeMibTable(table as *const core::ffi::c_void) };
    Ok(out)
}

/// `ADDRESS_FAMILY` numbers used as the family tag in the tables below. Same constants the
/// `si_family` match reads.
const FAM_V4: u16 = 2;
const FAM_V6: u16 = 23;

fn fam_tag(family: ADDRESS_FAMILY) -> u16 {
    if family == AF_INET6 {
        FAM_V6
    } else {
        FAM_V4
    }
}

/// Interfaces carrying a default route, lowest effective cost first. This is what the OS itself
/// calls the uplink, so it does not care how much traffic an idle adapter moved last month.
pub fn default_route_indexes() -> Vec<u32> {
    order_routes(&route_rows(), &interface_metrics())
}

/// A default route as `(family tag, route metric offset, interface index)`.
fn route_rows() -> Vec<(u16, u32, u32)> {
    let mut hits: Vec<(u16, u32, u32)> = Vec::new();
    for family in [AF_INET, AF_INET6] {
        let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
        let code = unsafe { GetIpForwardTable2(family, &mut table) };
        if code != WIN32_ERROR(0) || table.is_null() {
            continue;
        }
        unsafe {
            let hdr = &*table;
            let rows = std::slice::from_raw_parts(hdr.Table.as_ptr(), hdr.NumEntries as usize);
            for r in rows {
                let unspecified = match r.DestinationPrefix.Prefix.si_family {
                    ADDRESS_FAMILY(FAM_V4) => {
                        r.DestinationPrefix.Prefix.Ipv4.sin_addr.S_un.S_addr == 0
                    }
                    ADDRESS_FAMILY(FAM_V6) => {
                        r.DestinationPrefix.Prefix.Ipv6.sin6_addr.u.Byte == [0u8; 16]
                    }
                    _ => false,
                };
                if unspecified
                    && r.DestinationPrefix.PrefixLength == 0
                    && !r.Loopback
                    && r.InterfaceIndex != 0
                {
                    hits.push((fam_tag(family), r.Metric, r.InterfaceIndex));
                }
            }
            FreeMibTable(table as *const core::ffi::c_void);
        }
    }
    hits
}

/// `MIB_IPINTERFACE_ROW.Metric` per `(family tag, interface index)`, the half of the route cost
/// that lives on the adapter rather than the route. The two families are separate tables with
/// separate numbers for one interface — see `order_routes`. Missing rows cost nothing: the route
/// offset still orders them.
fn interface_metrics() -> HashMap<(u16, u32), u32> {
    let mut out: HashMap<(u16, u32), u32> = HashMap::new();
    for family in [AF_INET, AF_INET6] {
        let mut table: *mut MIB_IPINTERFACE_TABLE = std::ptr::null_mut();
        if unsafe { GetIpInterfaceTable(family, &mut table) } != WIN32_ERROR(0) || table.is_null() {
            continue;
        }
        unsafe {
            let hdr = &*table;
            let rows = std::slice::from_raw_parts(hdr.Table.as_ptr(), hdr.NumEntries as usize);
            for r in rows {
                out.insert((fam_tag(family), r.InterfaceIndex), r.Metric);
            }
            FreeMibTable(table as *const core::ffi::c_void);
        }
    }
    out
}

/// `MIB_IPFORWARD_ROW2.Metric` is documented as an *offset* added to the interface's own metric,
/// and Windows picks the default route by that sum. Sorting on the route half alone keeps a
/// low-metric route on a high-metric adapter in front of the link actually in use — the interface
/// Windows assigns automatic metrics to, and the one the guard must read counters from.
///
/// The interface half is read under the route's own family tag: automatic metrics are per
/// address family, so an IPv6 route ranked with the IPv4 number is ordered against a cost the OS
/// never applied, which can move the whole run onto the wrong adapter's counters.
fn order_routes(rows: &[(u16, u32, u32)], metrics: &HashMap<(u16, u32), u32>) -> Vec<u32> {
    let mut hits: Vec<(u32, u32)> = rows
        .iter()
        .map(|&(family, route, index)| {
            let iface = metrics.get(&(family, index)).copied().unwrap_or(0);
            (route.saturating_add(iface), index)
        })
        .collect();
    hits.sort();
    let mut seen = Vec::new();
    for (_, idx) in hits {
        if !seen.contains(&idx) {
            seen.push(idx);
        }
    }
    seen
}

/// The default-route adapters in the shape the uplink choice needs: one merged cost order, plus
/// the same order kept per address family.
///
/// IPv4 and IPv6 hold separate default entries and cost them against separate per-family
/// interface metrics, so the merged order can put a family nobody is using first: an idle adapter
/// with a cheap IPv6 default outranks the adapter carrying every byte of this window's IPv4
/// upload, and the residual is then measured against a counter that never saw the traffic.
#[derive(Clone, Debug)]
pub struct Routes {
    merged: Vec<u32>,
    v4: Vec<u32>,
    v6: Vec<u32>,
}

impl Routes {
    /// A single cost order with no family split, for callers that cannot tell the families apart.
    /// Every family lookup returns the same head, so the selection below degenerates to the
    /// merged order alone.
    #[cfg(test)]
    fn single_order(indexes: &[u32]) -> Routes {
        Routes {
            merged: indexes.to_vec(),
            v4: indexes.to_vec(),
            v6: indexes.to_vec(),
        }
    }
}

/// `order_routes` over the whole table and over each family's rows separately.
fn split_routes(rows: &[(u16, u32, u32)], metrics: &HashMap<(u16, u32), u32>) -> Routes {
    let v4: Vec<(u16, u32, u32)> = rows.iter().filter(|r| r.0 == FAM_V4).copied().collect();
    let v6: Vec<(u16, u32, u32)> = rows.iter().filter(|r| r.0 == FAM_V6).copied().collect();
    Routes {
        merged: order_routes(rows, metrics),
        v4: order_routes(&v4, metrics),
        v6: order_routes(&v6, metrics),
    }
}

fn default_routes() -> Routes {
    split_routes(&route_rows(), &interface_metrics())
}

/// The adapter that actually carries our upload, or `None` when nothing can count as one.
///
/// Three traps this has to dodge. A TUN adapter and the physical NIC count the same bytes.
/// Every filter driver binding (WFP, the QoS scheduler) mirrors its parent adapter's
/// counters, which is what `is_filter_binding` now rejects by flag instead of by alias
/// guesswork. And `OutOctets` is a since-boot total, so an adapter that once carried a
/// torrent and now sits idle outranks the Wi-Fi link in use — the window deltas in `up`
/// settle that, and the since-boot total is only a cold-start fallback.
///
/// Order: the interface the routing table would use for the family that actually carries the
/// window's traffic, then the busiest in this window, then the busiest since boot.
pub fn select_uplink(ifaces: &[Iface], up: &HashMap<u32, u64>) -> Option<u32> {
    select_uplink_on_routes(ifaces, up, &default_routes())
}

/// `routes` is the routing table's answer, injected so the ordering below can be tested on
/// any host instead of only on one with no default route. Only the tests take a flat order: the
/// production path reads the table itself, and a hand-built order cannot say which family it came
/// from.
#[cfg(test)]
pub fn select_uplink_on(ifaces: &[Iface], up: &HashMap<u32, u64>, routes: &[u32]) -> Option<u32> {
    select_uplink_on_routes(ifaces, up, &Routes::single_order(routes))
}

/// `routes` carries the per-family orders, injected the same way; this is the whole rule.
pub fn select_uplink_on_routes(
    ifaces: &[Iface],
    up: &HashMap<u32, u64>,
    routes: &Routes,
) -> Option<u32> {
    let usable: Vec<&Iface> = ifaces.iter().filter(|i| i.counts_as_uplink()).collect();
    if usable.is_empty() {
        return None;
    }
    let first_usable = |order: &[u32]| {
        order
            .iter()
            .copied()
            .find(|i| usable.iter().any(|x| x.index == *i))
    };
    let route = match (first_usable(&routes.v4), first_usable(&routes.v6)) {
        // The families point at different adapters: the one whose counters moved this window
        // carries the traffic the residual is measured against, and it has to beat a cheaper
        // route on a dark adapter. With nothing to tell them apart, the cost order stands.
        (Some(a), Some(b)) if a != b => {
            let wa = up.get(&a).copied().unwrap_or(0);
            let wb = up.get(&b).copied().unwrap_or(0);
            match wa.cmp(&wb) {
                std::cmp::Ordering::Greater => Some(a),
                std::cmp::Ordering::Less => Some(b),
                std::cmp::Ordering::Equal => first_usable(&routes.merged),
            }
        }
        _ => first_usable(&routes.merged),
    };
    if let Some(idx) = route {
        return Some(idx);
    }
    if let Some((_, idx)) = usable
        .iter()
        .filter_map(|i| up.get(&i.index).map(|v| (*v, i.index)))
        .max()
        .filter(|(v, _)| *v > 0)
    {
        return Some(idx);
    }
    usable
        .iter()
        .max_by_key(|i| (i.out_octets, i.tx_link_bps))
        .map(|i| i.index)
}

/// Kept for callers that have no window measurements yet.
pub fn primary_uplink(ifaces: &[Iface]) -> Option<u32> {
    select_uplink(ifaces, &HashMap::new())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn iface(index: u32, if_type: u32, out: u64, flags: u8) -> Iface {
        Iface {
            index,
            alias: format!("if{index}"),
            description: String::new(),
            if_type,
            oper_up: true,
            in_octets: 0,
            out_octets: out,
            tx_link_bps: 1_000_000_000,
            flags,
        }
    }

    const HW: u8 = 1 << FLAG_HARDWARE;

    /// `(family tag, interface index, metric)` triples as the lookup table `order_routes` reads.
    fn metrics(rows: &[(u16, u32, u32)]) -> HashMap<(u16, u32), u32> {
        rows.iter().map(|&(f, i, m)| ((f, i), m)).collect()
    }

    #[test]
    fn a_filter_binding_never_wins_even_with_bigger_counters() {
        // The binding mirrors the parent's since-boot total, so without the flag it looks
        // like the busiest adapter on the box and every rate gets doubled.
        let ifaces = vec![
            iface(1, 6, 500, HW),
            iface(2, 6, 900, HW | (1 << FLAG_FILTER)),
        ];
        assert!(ifaces[1].is_filter_binding());
        assert!(!ifaces[1].counts_as_uplink());
        assert_eq!(select_uplink_on(&ifaces, &HashMap::new(), &[]), Some(1));
    }

    #[test]
    fn window_deltas_beat_a_stale_since_boot_total() {
        let mut up = HashMap::new();
        up.insert(3, 10_000u64);
        up.insert(4, 0);
        let ifaces = vec![iface(4, 6, 9_000_000_000_000, HW), iface(3, 71, 1_000, HW)];
        assert_eq!(select_uplink_on(&ifaces, &up, &[]), Some(3));
    }

    #[test]
    fn the_routing_table_outranks_measured_traffic() {
        // A second adapter can move bytes locally (a hotspot, a VM bridge) without ever being
        // the way out; the route is the authority on what the uplink is.
        let mut up = HashMap::new();
        up.insert(11, 5_000_000u64);
        let ifaces = vec![iface(11, 6, 8_000, HW), iface(12, 71, 1_000, HW)];
        assert_eq!(select_uplink_on(&ifaces, &up, &[12]), Some(12));
    }

    #[test]
    fn a_route_on_a_tunnel_adapter_does_not_double_count() {
        // Proxy VPNs put the default route on the TUN while the physical NIC carries it.
        let ifaces = vec![iface(13, 131, 10_000, HW), iface(14, 6, 5_000, HW)];
        assert_eq!(select_uplink_on(&ifaces, &HashMap::new(), &[13]), Some(14));
    }

    #[test]
    fn cold_start_falls_back_to_since_boot() {
        let ifaces = vec![iface(5, 6, 1_000, HW), iface(6, 6, 8_000, HW)];
        assert_eq!(select_uplink_on(&ifaces, &HashMap::new(), &[]), Some(6));
    }

    #[test]
    fn loopback_and_down_adapters_are_not_uplinks() {
        let mut down = iface(7, 6, 10_000, HW);
        down.oper_up = false;
        let ifaces = vec![down, iface(1, 24, 999, HW)];
        assert_eq!(select_uplink_on(&ifaces, &HashMap::new(), &[]), None);
    }

    /// Two adapters whose aliases stand in a prefix relationship (`Ethernet`, `Ethernet-USB`) are
    /// still two adapters. A binding is recognised by its flag, never by its name: an alias is
    /// operator-editable text, and deciding the uplink from it would drop a real dongle the moment
    /// somebody renamed an interface — or double-count a binding they renamed to something plain.
    #[test]
    fn an_alias_prefix_is_not_a_binding() {
        let mut parent = iface(31, 6, 8_000, HW);
        parent.alias = "Ethernet".into();
        let mut dongle = iface(32, 6, 9_000, HW);
        dongle.alias = "Ethernet-USB".into();
        let ifaces = vec![parent, dongle];
        for i in &ifaces {
            assert!(
                !i.is_filter_binding(),
                "{} reads as its own adapter",
                i.alias
            );
            assert!(i.counts_as_uplink());
        }
        let mut up = HashMap::new();
        up.insert(31, 100u64);
        up.insert(32, 900u64);
        assert_eq!(select_uplink_on(&ifaces, &up, &[]), Some(32));
    }

    #[test]
    fn flags_are_read_from_the_bitfield() {
        let plain = iface(20, 6, 0, HW);
        assert!(plain.is_hardware() && !plain.is_filter_binding());
        let bound = iface(21, 6, 0, 1 << FLAG_FILTER);
        assert!(!bound.is_hardware() && bound.is_filter_binding());
    }

    /// The union's layout is fixed by the header, not by this file, so the bit positions are
    /// written out literally here: a shift of one nibble makes every paused adapter look like a
    /// filter binding (and every real binding look like plain hardware).
    #[test]
    fn the_documented_bits_are_the_ones_read() {
        let hw = iface(22, 6, 0, 0x01);
        assert!(hw.is_hardware());
        assert!(!hw.is_filter_binding());
        let filter = iface(23, 6, 0, 0x03);
        assert!(filter.is_hardware());
        assert!(filter.is_filter_binding());
        assert!(!filter.counts_as_uplink());
        // Paused (bit 5) and LowPower (bit 6) are the neighbours a wrong offset would hit.
        for flags in [0x20u8, 0x40, 0x60] {
            let s = iface(24, 6, 0, flags);
            assert!(
                !s.is_filter_binding() && !s.is_hardware(),
                "{flags:#04x} read as a hardware or filter flag"
            );
            assert!(s.counts_as_uplink());
        }
    }

    #[test]
    fn a_default_route_costs_its_route_plus_its_interface() {
        // Equal route offsets on adapters with different interface metrics: only the interface
        // half separates them, which is what the Windows comparison uses.
        let even = metrics(&[(FAM_V4, 7, 500), (FAM_V4, 3, 25)]);
        assert_eq!(
            order_routes(&[(FAM_V4, 10, 7), (FAM_V4, 10, 3)], &even),
            vec![3, 7]
        );
        // A small offset on an expensive interface still loses to the sum.
        let skewed = metrics(&[(FAM_V4, 7, 1_000), (FAM_V4, 3, 5)]);
        assert_eq!(
            order_routes(&[(FAM_V4, 0, 7), (FAM_V4, 200, 3)], &skewed),
            vec![3, 7]
        );
        // The same interface published by both address families appears once.
        let both = metrics(&[(FAM_V4, 3, 1), (FAM_V6, 3, 1)]);
        assert_eq!(
            order_routes(&[(FAM_V4, 5, 3), (FAM_V6, 1, 3)], &both),
            vec![3]
        );
        // Two families disagree about the route offset: the cheaper total wins, and a saturated
        // sum cannot reorder the rest.
        let saturating = metrics(&[(FAM_V4, 9, u32::MAX), (FAM_V4, 8, 0)]);
        assert_eq!(
            order_routes(
                &[(FAM_V4, u32::MAX, 9), (FAM_V4, 700, 8), (FAM_V4, 0, 8)],
                &saturating
            ),
            vec![8, 9]
        );
        // An interface with no metric row in the route's family costs its offset alone: the other
        // family's number is not a substitute for it. The v4 row for interface 5 exists precisely
        // so a fallback that borrowed it would order 4 before 5 instead of the other way round.
        let missing = metrics(&[(FAM_V6, 4, 900), (FAM_V4, 5, 1_000)]);
        assert_eq!(
            order_routes(&[(FAM_V6, 500, 4), (FAM_V6, 600, 5)], &missing),
            vec![5, 4]
        );
    }

    /// Automatic interface metrics are kept per address family, and Windows
    /// scores each route against its own family's number. One metric per index — the IPv4 table read
    /// first — ranks an IPv6 default route against a cost that never applied to it, and the whole run
    /// then reads the counters of whichever adapter that ordering happened to prefer.
    #[test]
    fn an_ipv6_route_is_ranked_with_the_ipv6_interface_metric() {
        let m = metrics(&[
            (FAM_V4, 7, 1),
            (FAM_V4, 8, 20),
            (FAM_V6, 7, 70),
            (FAM_V6, 8, 30),
        ]);
        // The finding's numbers: v6 offsets 20 and 5 against v6 interface metrics 70 and 30, so
        // 90 versus 35 and interface 8 is the uplink.
        assert_eq!(
            order_routes(&[(FAM_V6, 20, 7), (FAM_V6, 5, 8)], &m),
            vec![8, 7],
            "an ipv6 route was costed with the ipv4 interface metric"
        );
        // The same two offsets read as IPv4 routes land on the other interface, because that index
        // really is cheaper over the v4 table: the family tag is what picks the number.
        assert_eq!(
            order_routes(&[(FAM_V4, 20, 7), (FAM_V4, 5, 8)], &m),
            vec![7, 8]
        );
    }

    /// A cheap IPv6 default on an idle adapter must not pull the run off the IPv4 uplink that is
    /// carrying the window. Merged, the v6 route's cost wins the head of the list; the family
    /// split sees the v4 default's adapter moving every byte and picks it instead. With no window
    /// traffic to contradict it, the cost order still stands — that is today's behaviour.
    #[test]
    fn a_split_default_route_follows_the_traffic_not_the_cheaper_family() {
        // The finding's numbers: v4 default via interface 7 (cost 15), idle interface 8 holds the
        // v6 default (cost 1), so merged order says 8.
        let routes = split_routes(&[(FAM_V4, 15, 7), (FAM_V6, 1, 8)], &metrics(&[]));
        assert_eq!(routes.merged, vec![8, 7]);
        assert_eq!(routes.v4, vec![7]);
        assert_eq!(routes.v6, vec![8]);
        let ifaces = vec![iface(7, 6, 0, HW), iface(8, 6, 0, HW)];
        let mut up = HashMap::new();
        up.insert(7, 40_000u64);
        up.insert(8, 0);
        assert_eq!(
            select_uplink_on_routes(&ifaces, &up, &routes),
            Some(7),
            "the residual was measured on an adapter the window never used"
        );
        // The merged-only view still lands on 8 — the selection, not the ordering, is what fixes it.
        assert_eq!(select_uplink_on(&ifaces, &up, &[8, 7]), Some(8));
        // Both adapters dark: nothing contradicts the cheaper cost, so today's order stands.
        assert_eq!(
            select_uplink_on_routes(&ifaces, &HashMap::new(), &routes),
            Some(8)
        );
        // Where the two families agree on the adapter, the split changes nothing.
        let agreed = split_routes(&[(FAM_V4, 15, 7), (FAM_V6, 1, 7)], &metrics(&[]));
        assert_eq!(select_uplink_on_routes(&ifaces, &up, &agreed), Some(7));
        assert_eq!(
            select_uplink_on_routes(&ifaces, &HashMap::new(), &agreed),
            Some(7)
        );
    }
}
