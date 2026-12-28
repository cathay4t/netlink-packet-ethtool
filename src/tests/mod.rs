// SPDX-License-Identifier: MIT

mod channels;
mod coalesce;
mod features;
mod fec;
mod link_modes;
mod link_state;
mod pause;
mod rings;
mod tsinfo;

use netlink_packet_core::{
    DefaultNla, Emitable, ParseableParametrized, NLA_F_NESTED,
};
use netlink_packet_generic::GenlHeader;

use crate::{EthtoolAttr, EthtoolCmd, EthtoolMessage};

/// Parse a captured generic netlink payload (starting at the generic netlink
/// header, the 16 bytes netlink header having been stripped) and verify it
/// can be emitted back byte for byte.
fn parse_and_round_trip(raw: &[u8]) -> EthtoolMessage {
    let header = GenlHeader::parse(raw).unwrap();
    let msg = EthtoolMessage::parse_with_param(&raw[4..], header).unwrap();
    let mut buffer = Vec::new();
    header.emit(&mut buffer).unwrap();
    msg.emit(&mut buffer).unwrap();
    assert_eq!(buffer, raw);
    msg
}

#[test]
fn unknown_command_round_trip() {
    // ETHTOOL_MSG_LINKINFO_NTF with a header holding DEV_INDEX 2
    let raw = [
        0x03, 0x01, 0x00, 0x00, // cmd 3, version 1
        0x0c, 0x00, 0x01, 0x80, // ETHTOOL_A_LINKINFO_HEADER, nested
        0x08, 0x00, 0x01, 0x00, // ETHTOOL_A_HEADER_DEV_INDEX
        0x02, 0x00, 0x00, 0x00, // 2
    ];

    let msg = parse_and_round_trip(&raw);

    assert_eq!(msg.cmd, EthtoolCmd::Other(3));
    assert_eq!(
        msg.attrs,
        vec![EthtoolAttr::Other(DefaultNla::new(
            1 | NLA_F_NESTED,
            raw[8..].to_vec()
        ))]
    );
}

#[test]
fn set_command_ids() {
    assert_eq!(u8::from(EthtoolCmd::LinkModeSet), 5);
    assert_eq!(u8::from(EthtoolCmd::LinkStateGet), 6);
    assert_eq!(u8::from(EthtoolCmd::LinkStateGetReply), 6);
    assert_eq!(u8::from(EthtoolCmd::FeatureSet), 12);
    assert_eq!(u8::from(EthtoolCmd::FeatureSetReply), 12);
    assert_eq!(u8::from(EthtoolCmd::RingSet), 16);
    assert_eq!(u8::from(EthtoolCmd::CoalesceSet), 20);
    assert_eq!(u8::from(EthtoolCmd::FecSet), 30);
}
