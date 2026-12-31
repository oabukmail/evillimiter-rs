// Rust port of evillimiter-ng
// SPDX-License-Identifier: GPL-2.0-only
//
// Low-level ARP helpers built on `pnet`. These replace scapy's `Ether/ARP`
// packet construction and `srp1`/`sendp` send primitives.

use crate::errors::{Error, Result};
use pnet::datalink::{self, Channel, DataLinkReceiver, DataLinkSender, NetworkInterface};
use pnet::packet::arp::{
    ArpHardwareTypes, ArpOperation, ArpOperations, ArpPacket, MutableArpPacket,
};
use pnet::packet::ethernet::{EtherTypes, EthernetPacket, MutableEthernetPacket};
use pnet::packet::{MutablePacket, Packet};
use pnet::util::MacAddr;
use std::net::Ipv4Addr;

/// Look up a pnet `NetworkInterface` by name.
pub fn interface_by_name(name: &str) -> Result<NetworkInterface> {
    datalink::interfaces()
        .into_iter()
        .find(|i| i.name == name)
        .ok_or_else(|| Error::Envnet(format!("interface {name} does not exist.")))
}

/// The interface's primary IPv4 address, if any.
pub fn interface_ipv4(iface: &NetworkInterface) -> Option<Ipv4Addr> {
    iface.ips.iter().find_map(|ip| match ip.ip() {
        std::net::IpAddr::V4(v4) => Some(v4),
        _ => None,
    })
}

/// Open a datalink (layer-2) channel on the interface with an optional read
/// timeout, returning the sender/receiver pair.
#[allow(clippy::field_reassign_with_default)]
pub fn open_channel(
    iface: &NetworkInterface,
    read_timeout: Option<std::time::Duration>,
) -> Result<(Box<dyn DataLinkSender>, Box<dyn DataLinkReceiver>)> {
    let mut config = datalink::Config::default();
    config.read_timeout = read_timeout;
    match datalink::channel(iface, config) {
        Ok(Channel::Ethernet(tx, rx)) => Ok((tx, rx)),
        Ok(_) => Err(Error::Envnet("unsupported channel type.".into())),
        Err(e) => Err(Error::Envnet(format!("could not open channel: {e}"))),
    }
}

/// Build an Ethernet-framed ARP packet.
///
/// `eth_dst` is the destination MAC of the frame; the remaining arguments fill
/// the ARP payload. Returns the 42-byte frame.
#[allow(clippy::too_many_arguments)]
pub fn build_arp(
    eth_dst: MacAddr,
    eth_src: MacAddr,
    op: ArpOperation,
    sender_hw: MacAddr,
    sender_ip: Ipv4Addr,
    target_hw: MacAddr,
    target_ip: Ipv4Addr,
) -> Vec<u8> {
    let mut eth_buf = vec![0u8; 42];
    {
        let mut eth = MutableEthernetPacket::new(&mut eth_buf).unwrap();
        eth.set_destination(eth_dst);
        eth.set_source(eth_src);
        eth.set_ethertype(EtherTypes::Arp);

        let mut arp_buf = [0u8; 28];
        let mut arp = MutableArpPacket::new(&mut arp_buf).unwrap();
        arp.set_hardware_type(ArpHardwareTypes::Ethernet);
        arp.set_protocol_type(EtherTypes::Ipv4);
        arp.set_hw_addr_len(6);
        arp.set_proto_addr_len(4);
        arp.set_operation(op);
        arp.set_sender_hw_addr(sender_hw);
        arp.set_sender_proto_addr(sender_ip);
        arp.set_target_hw_addr(target_hw);
        arp.set_target_proto_addr(target_ip);

        eth.set_payload(arp.packet_mut());
    }
    eth_buf
}

/// Parse an ARP reply from a raw Ethernet frame, returning
/// `(sender_ip, sender_mac)` if it is a valid ARP response.
pub fn parse_arp_reply(frame: &[u8]) -> Option<(Ipv4Addr, MacAddr)> {
    let eth = EthernetPacket::new(frame)?;
    if eth.get_ethertype() != EtherTypes::Arp {
        return None;
    }
    let arp = ArpPacket::new(eth.payload())?;
    if arp.get_operation() != ArpOperations::Reply {
        return None;
    }
    Some((arp.get_sender_proto_addr(), arp.get_sender_hw_addr()))
}
