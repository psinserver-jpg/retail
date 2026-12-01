//! The IPv4 address space reserved for one retail network.

use std::net::Ipv4Addr;

use crate::route::Ipv4Net;

pub const DEFAULT_CIDR: Ipv4Net =
    Ipv4Net::new(crate::MESH_NETWORK, crate::MESH_PREFIX_LEN).unwrap();
pub const CAPABILITY_HEADER: &str = "x-retail-mesh-cidr";

pub fn default_cidr() -> Ipv4Net {
    DEFAULT_CIDR
}

pub fn validate(cidr: Ipv4Net) -> Result<(), String> {
    if cidr == DEFAULT_CIDR {
        return Ok(());
    }
    if (8..=29).contains(&cidr.prefix_len()) {
        let (first, last) = host_range(cidr);
        if Ipv4Addr::from(first).is_private() && Ipv4Addr::from(last).is_private() {
            return Ok(());
        }
    }
    Err(format!(
        "{cidr} must be inside a private IPv4 range (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16) with a prefix length of /8 to /29"
    ))
}

/// Usable addresses of a mesh CIDR that passed validation, before reserved addresses.
pub fn host_range(cidr: Ipv4Net) -> (u32, u32) {
    let base = u32::from(cidr.addr());
    (base + 1, base + ((1u32 << (32 - cidr.prefix_len())) - 2))
}

pub fn dns_ip(cidr: Ipv4Net) -> Ipv4Addr {
    if cidr == DEFAULT_CIDR {
        crate::MAGIC_DNS_IP
    } else {
        Ipv4Addr::from(host_range(cidr).1)
    }
}

pub fn is_device_ip(cidr: Ipv4Net, ip: Ipv4Addr) -> bool {
    let (first, last) = host_range(cidr);
    (first..=last).contains(&u32::from(ip)) && ip != dns_ip(cidr)
}
