use windows::Win32::Foundation::WIN32_ERROR;
use windows::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GetIfTable2, MIB_IF_TABLE2,
};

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
}

const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;
const IF_TYPE_TUNNEL: u32 = 131;

fn from_utf16(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

impl Iface {
    pub fn counts_as_uplink(&self) -> bool {
        self.oper_up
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
            })
            .collect()
    };
    unsafe { FreeMibTable(table as *const core::ffi::c_void) };
    Ok(out)
}

/// The interface actually carrying our uplink.
///
/// Two traps: a TUN adapter and the physical NIC both count the same bytes, and
/// every filter driver binding (WFP, QoS scheduler) mirrors its parent adapter's
/// counters. Those bindings are literally named `<adapter>-<driver>-0000`, so an
/// interface whose alias extends another one's with a `-` is a binding, not a NIC.
pub fn primary_uplink(ifaces: &[Iface]) -> Option<usize> {
    let mut best: Option<(usize, u64)> = None;
    for i in ifaces {
        if !i.counts_as_uplink() || is_filter_binding(i, ifaces) {
            continue;
        }
        if best.map(|(_, v)| i.out_octets > v).unwrap_or(true) {
            best = Some((i.index as usize, i.out_octets));
        }
    }
    best.map(|(idx, _)| idx)
}

fn is_filter_binding(i: &Iface, ifaces: &[Iface]) -> bool {
    ifaces.iter().any(|j| {
        j.index != i.index
            && i.alias.len() > j.alias.len()
            && i.alias.starts_with(&j.alias)
            && i.alias.as_bytes()[j.alias.len()] == b'-'
    })
}
