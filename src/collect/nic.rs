use std::collections::HashMap;

use windows::Win32::Foundation::WIN32_ERROR;
use windows::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GetIfTable2, GetIpForwardTable2, MIB_IF_TABLE2, MIB_IPFORWARD_TABLE2,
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

const FLAG_HARDWARE: u8 = 5;
const FLAG_FILTER: u8 = 6;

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

/// Interfaces carrying a default route, lowest metric first. This is what the OS itself
/// calls the uplink, so it does not care how much traffic an idle adapter moved last month.
pub fn default_route_indexes() -> Vec<u32> {
    let mut hits: Vec<(u32, u32)> = Vec::new();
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
                    ADDRESS_FAMILY(2) => r.DestinationPrefix.Prefix.Ipv4.sin_addr.S_un.S_addr == 0,
                    ADDRESS_FAMILY(23) => {
                        r.DestinationPrefix.Prefix.Ipv6.sin6_addr.u.Byte == [0u8; 16]
                    }
                    _ => false,
                };
                if unspecified
                    && r.DestinationPrefix.PrefixLength == 0
                    && !r.Loopback
                    && r.InterfaceIndex != 0
                {
                    hits.push((r.Metric, r.InterfaceIndex));
                }
            }
            FreeMibTable(table as *const core::ffi::c_void);
        }
    }
    hits.sort();
    let mut seen = Vec::new();
    for (_, idx) in hits {
        if !seen.contains(&idx) {
            seen.push(idx);
        }
    }
    seen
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
/// Order: the interface the routing table would use, then the busiest in this window, then
/// the busiest since boot.
pub fn select_uplink(ifaces: &[Iface], up: &HashMap<u32, u64>) -> Option<u32> {
    select_uplink_on(ifaces, up, &default_route_indexes())
}

/// `routes` is the routing table's answer, injected so the ordering below can be tested on
/// any host instead of only on one with no default route.
pub fn select_uplink_on(ifaces: &[Iface], up: &HashMap<u32, u64>, routes: &[u32]) -> Option<u32> {
    let usable: Vec<&Iface> = ifaces.iter().filter(|i| i.counts_as_uplink()).collect();
    if usable.is_empty() {
        return None;
    }
    for idx in routes {
        if usable.iter().any(|i| i.index == *idx) {
            return Some(*idx);
        }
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
}
