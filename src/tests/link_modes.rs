// SPDX-License-Identifier: MIT

// Generated from kernel emitted ethtool netlink packets captured with an
// nlmon device (`modprobe nlmon`, `ip link add nl0 type nlmon`,
// `ip link set nl0 up`, `tcpdump -i nl0 -w capture.pcap`) on Linux 7.2 and
// inlined here. The 16 bytes netlink header is stripped, so the data starts
// at the generic netlink header exactly like the buffers parsed by
// `EthtoolMessage::parse_with_param()`. Each test verifies the captured
// packet is parsed into the expected attributes and emitted back byte for
// byte.

use super::parse_and_round_trip;
use crate::{
    EthtoolAttr, EthtoolBitset, EthtoolBitsetValue, EthtoolCmd,
    EthtoolHeaderAttr, EthtoolLinkModeAttr, EthtoolLinkModeDuplex,
    EthtoolLinkModeRateMatching, EthtoolMessage,
};

#[test]
fn test_parsing_link_modes_virtio() {
    let raw: Vec<u8> = vec![
        0x04, 0x01, 0x00, 0x00, 0x18, 0x00, 0x01, 0x80, 0x08, 0x00, 0x01, 0x00,
        0x02, 0x00, 0x00, 0x00, 0x0b, 0x00, 0x02, 0x00, 0x65, 0x6e, 0x70, 0x32,
        0x73, 0x30, 0x00, 0x00, 0x05, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x10, 0x00, 0x03, 0x80, 0x08, 0x00, 0x02, 0x00, 0x7d, 0x00, 0x00, 0x00,
        0x04, 0x00, 0x03, 0x80, 0x08, 0x00, 0x05, 0x00, 0xff, 0xff, 0xff, 0xff,
        0x05, 0x00, 0x06, 0x00, 0xff, 0x00, 0x00, 0x00, 0x05, 0x00, 0x0a, 0x00,
        0x00, 0x00, 0x00, 0x00,
    ];

    // ethtool enp2s0
    let msg = parse_and_round_trip(&raw);

    assert_eq!(
        msg,
        EthtoolMessage {
            cmd: EthtoolCmd::LinkModeGetReply,
            attrs: vec![
                EthtoolAttr::LinkMode(EthtoolLinkModeAttr::Header(vec![
                    EthtoolHeaderAttr::DevIndex(2),
                    EthtoolHeaderAttr::DevName("enp2s0".to_string()),
                ])),
                EthtoolAttr::LinkMode(EthtoolLinkModeAttr::Autoneg(false)),
                EthtoolAttr::LinkMode(EthtoolLinkModeAttr::Ours(
                    EthtoolBitset {
                        size: 125,
                        value: EthtoolBitsetValue::Bits {
                            bits: vec![],
                            no_mask: false
                        },
                        other_attrs: vec![],
                    }
                )),
                EthtoolAttr::LinkMode(EthtoolLinkModeAttr::Speed(u32::MAX)),
                EthtoolAttr::LinkMode(EthtoolLinkModeAttr::Duplex(
                    EthtoolLinkModeDuplex::Unknown
                )),
                EthtoolAttr::LinkMode(EthtoolLinkModeAttr::RateMatching(
                    EthtoolLinkModeRateMatching::None
                )),
            ],
        }
    );
}

#[test]
fn test_parsing_link_modes_notify() {
    // Notification emitted by `ethtool -s enp1s0 speed 100 duplex full
    // autoneg off`, captured from the ethtool monitor multicast group on
    // Linux 7.3.
    let raw: Vec<u8> = vec![
        0x05, 0x01, 0x00, 0x00, 0x18, 0x00, 0x01, 0x80, 0x08, 0x00, 0x01, 0x00,
        0x03, 0x00, 0x00, 0x00, 0x0b, 0x00, 0x02, 0x00, 0x65, 0x6e, 0x70, 0x31,
        0x73, 0x30, 0x00, 0x00, 0x05, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x34, 0x00, 0x03, 0x80, 0x08, 0x00, 0x02, 0x00, 0x7d, 0x00, 0x00, 0x00,
        0x14, 0x00, 0x04, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x14, 0x00, 0x05, 0x00,
        0xef, 0x60, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x05, 0x00, 0x64, 0x00, 0x00, 0x00,
        0x05, 0x00, 0x06, 0x00, 0x01, 0x00, 0x00, 0x00, 0x05, 0x00, 0x0a, 0x00,
        0x00, 0x00, 0x00, 0x00,
    ];

    let msg = parse_and_round_trip(&raw);

    assert_eq!(msg.cmd, EthtoolCmd::LinkModeNotify);
    assert_eq!(u8::from(msg.cmd), 0x05);
    assert_eq!(
        msg,
        EthtoolMessage {
            cmd: EthtoolCmd::LinkModeNotify,
            attrs: vec![
                EthtoolAttr::LinkMode(EthtoolLinkModeAttr::Header(vec![
                    EthtoolHeaderAttr::DevIndex(3),
                    EthtoolHeaderAttr::DevName("enp1s0".to_string()),
                ])),
                EthtoolAttr::LinkMode(EthtoolLinkModeAttr::Autoneg(false)),
                EthtoolAttr::LinkMode(EthtoolLinkModeAttr::Ours(
                    EthtoolBitset {
                        size: 125,
                        value: EthtoolBitsetValue::Compact {
                            value: vec![128, 0, 0, 0],
                            mask: Some(vec![24815, 0, 0, 0]),
                        },
                        other_attrs: vec![],
                    }
                )),
                EthtoolAttr::LinkMode(EthtoolLinkModeAttr::Speed(100)),
                EthtoolAttr::LinkMode(EthtoolLinkModeAttr::Duplex(
                    EthtoolLinkModeDuplex::Full
                )),
                EthtoolAttr::LinkMode(EthtoolLinkModeAttr::RateMatching(
                    EthtoolLinkModeRateMatching::None
                )),
            ],
        }
    );
}

#[test]
fn test_parsing_link_modes_veth() {
    let raw: Vec<u8> = vec![
        0x04, 0x01, 0x00, 0x00, 0x18, 0x00, 0x01, 0x80, 0x08, 0x00, 0x01, 0x00,
        0x00, 0x01, 0x00, 0x00, 0x0a, 0x00, 0x02, 0x00, 0x76, 0x65, 0x74, 0x68,
        0x30, 0x00, 0x00, 0x00, 0x05, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x10, 0x00, 0x03, 0x80, 0x08, 0x00, 0x02, 0x00, 0x7d, 0x00, 0x00, 0x00,
        0x04, 0x00, 0x03, 0x80, 0x08, 0x00, 0x05, 0x00, 0x10, 0x27, 0x00, 0x00,
        0x05, 0x00, 0x06, 0x00, 0x01, 0x00, 0x00, 0x00, 0x05, 0x00, 0x0a, 0x00,
        0x00, 0x00, 0x00, 0x00,
    ];

    // ethtool veth0
    let msg = parse_and_round_trip(&raw);

    assert_eq!(
        msg,
        EthtoolMessage {
            cmd: EthtoolCmd::LinkModeGetReply,
            attrs: vec![
                EthtoolAttr::LinkMode(EthtoolLinkModeAttr::Header(vec![
                    EthtoolHeaderAttr::DevIndex(256),
                    EthtoolHeaderAttr::DevName("veth0".to_string()),
                ])),
                EthtoolAttr::LinkMode(EthtoolLinkModeAttr::Autoneg(false)),
                EthtoolAttr::LinkMode(EthtoolLinkModeAttr::Ours(
                    EthtoolBitset {
                        size: 125,
                        value: EthtoolBitsetValue::Bits {
                            bits: vec![],
                            no_mask: false
                        },
                        other_attrs: vec![],
                    }
                )),
                EthtoolAttr::LinkMode(EthtoolLinkModeAttr::Speed(10000)),
                EthtoolAttr::LinkMode(EthtoolLinkModeAttr::Duplex(
                    EthtoolLinkModeDuplex::Full
                )),
                EthtoolAttr::LinkMode(EthtoolLinkModeAttr::RateMatching(
                    EthtoolLinkModeRateMatching::None
                )),
            ],
        }
    );
}
