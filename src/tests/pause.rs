// SPDX-License-Identifier: MIT

// Generated from kernel emitted ethtool netlink packets captured with an
// nlmon device (`modprobe nlmon`, `ip link add nl0 type nlmon`,
// `ip link set nl0 up`, `tcpdump -i nl0 -w capture.pcap`) on Linux 7.2 and
// inlined here. The 16 bytes netlink header is stripped, so the data starts
// at the generic netlink header exactly like the buffers parsed by
// `EthtoolMessage::parse_with_param()`. Each test verifies the captured
// packet is parsed into the expected attributes and emitted back byte for
// byte.

use netlink_packet_core::Emitable;
use netlink_packet_generic::GenlHeader;

use super::parse_and_round_trip;
use crate::{
    EthtoolAttr, EthtoolCmd, EthtoolHeaderAttr, EthtoolMacStatsSrc,
    EthtoolMessage, EthtoolPauseAttr, EthtoolPauseStatAttr,
};

#[test]
fn test_parsing_pause_netdevsim() {
    let raw: Vec<u8> = vec![
        0x16, 0x01, 0x00, 0x00, 0x18, 0x00, 0x01, 0x80, 0x08, 0x00, 0x01, 0x00,
        0xa3, 0x00, 0x00, 0x00, 0x09, 0x00, 0x02, 0x00, 0x73, 0x69, 0x6d, 0x30,
        0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x05, 0x00, 0x03, 0x00, 0x01, 0x00, 0x00, 0x00, 0x05, 0x00, 0x04, 0x00,
        0x01, 0x00, 0x00, 0x00,
    ];

    // ethtool -a sim0 after ethtool -A sim0 autoneg off rx on tx on
    let msg = parse_and_round_trip(&raw);

    assert_eq!(
        msg,
        EthtoolMessage {
            cmd: EthtoolCmd::PauseGetReply,
            attrs: vec![
                EthtoolAttr::Pause(EthtoolPauseAttr::Header(vec![
                    EthtoolHeaderAttr::DevIndex(163),
                    EthtoolHeaderAttr::DevName("sim0".to_string()),
                ])),
                EthtoolAttr::Pause(EthtoolPauseAttr::Autoneg(false)),
                EthtoolAttr::Pause(EthtoolPauseAttr::Rx(true)),
                EthtoolAttr::Pause(EthtoolPauseAttr::Tx(true)),
            ],
        }
    );
}

#[test]
fn test_parsing_pause_notify() {
    // Notification emitted by `ethtool -A eni1np1 autoneg off rx on tx
    // off`, captured from the ethtool monitor multicast group on Linux
    // 7.3.
    let raw: Vec<u8> = vec![
        0x17, 0x01, 0x00, 0x00, 0x18, 0x00, 0x01, 0x80, 0x08, 0x00, 0x01, 0x00,
        0xa4, 0x01, 0x00, 0x00, 0x0c, 0x00, 0x02, 0x00, 0x65, 0x6e, 0x69, 0x31,
        0x6e, 0x70, 0x31, 0x00, 0x05, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x05, 0x00, 0x03, 0x00, 0x01, 0x00, 0x00, 0x00, 0x05, 0x00, 0x04, 0x00,
        0x00, 0x00, 0x00, 0x00,
    ];

    let msg = parse_and_round_trip(&raw);

    assert_eq!(msg.cmd, EthtoolCmd::PauseNotify);
    assert_eq!(u8::from(msg.cmd), 0x17);
    assert_eq!(
        msg,
        EthtoolMessage {
            cmd: EthtoolCmd::PauseNotify,
            attrs: vec![
                EthtoolAttr::Pause(EthtoolPauseAttr::Header(vec![
                    EthtoolHeaderAttr::DevIndex(420),
                    EthtoolHeaderAttr::DevName("eni1np1".to_string()),
                ])),
                EthtoolAttr::Pause(EthtoolPauseAttr::Autoneg(false)),
                EthtoolAttr::Pause(EthtoolPauseAttr::Rx(true)),
                EthtoolAttr::Pause(EthtoolPauseAttr::Tx(false)),
            ],
        }
    );
}

#[test]
fn test_parsing_pause_stats_netdevsim() {
    let raw: Vec<u8> = vec![
        0x16, 0x01, 0x00, 0x00, 0x18, 0x00, 0x01, 0x80, 0x08, 0x00, 0x01, 0x00,
        0xa3, 0x00, 0x00, 0x00, 0x09, 0x00, 0x02, 0x00, 0x73, 0x69, 0x6d, 0x30,
        0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x05, 0x00, 0x03, 0x00, 0x01, 0x00, 0x00, 0x00, 0x05, 0x00, 0x04, 0x00,
        0x01, 0x00, 0x00, 0x00, 0x08, 0x00, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x1c, 0x00, 0x05, 0x80, 0x0c, 0x00, 0x02, 0x00, 0x02, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x03, 0x00, 0x01, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00,
    ];

    // ethtool -a --include-statistics sim0
    let msg = parse_and_round_trip(&raw);

    assert_eq!(
        msg,
        EthtoolMessage {
            cmd: EthtoolCmd::PauseGetReply,
            attrs: vec![
                EthtoolAttr::Pause(EthtoolPauseAttr::Header(vec![
                    EthtoolHeaderAttr::DevIndex(163),
                    EthtoolHeaderAttr::DevName("sim0".to_string()),
                ])),
                EthtoolAttr::Pause(EthtoolPauseAttr::Autoneg(false)),
                EthtoolAttr::Pause(EthtoolPauseAttr::Rx(true)),
                EthtoolAttr::Pause(EthtoolPauseAttr::Tx(true)),
                EthtoolAttr::Pause(EthtoolPauseAttr::StatsSrc(
                    EthtoolMacStatsSrc::Aggregate
                )),
                EthtoolAttr::Pause(EthtoolPauseAttr::Stats(vec![
                    EthtoolPauseStatAttr::TxFrames(2),
                    EthtoolPauseStatAttr::RxFrames(1),
                ])),
            ],
        }
    );
}

#[test]
fn test_emitting_pause_set_netdevsim() {
    // Request of `ethtool -A sim0 autoneg off rx on tx on`, captured with an
    // nlmon device on Linux 7.3.
    let raw: Vec<u8> = vec![
        0x16, 0x01, 0x00, 0x00, 0x10, 0x00, 0x01, 0x80, 0x09, 0x00, 0x02, 0x00,
        0x73, 0x69, 0x6d, 0x30, 0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x02, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x03, 0x00, 0x01, 0x00, 0x00, 0x00,
        0x05, 0x00, 0x04, 0x00, 0x01, 0x00, 0x00, 0x00,
    ];

    let msg = EthtoolMessage::new(
        EthtoolCmd::PauseSet,
        vec![
            EthtoolAttr::Pause(EthtoolPauseAttr::Header(vec![
                EthtoolHeaderAttr::DevName("sim0".to_string()),
            ])),
            EthtoolAttr::Pause(EthtoolPauseAttr::Autoneg(false)),
            EthtoolAttr::Pause(EthtoolPauseAttr::Rx(true)),
            EthtoolAttr::Pause(EthtoolPauseAttr::Tx(true)),
        ],
    );
    let header = GenlHeader {
        cmd: EthtoolCmd::PauseSet.into(),
        version: 1,
    };
    let mut buffer = Vec::new();
    header.emit(&mut buffer).unwrap();
    msg.emit(&mut buffer).unwrap();

    assert_eq!(buffer, raw);
}
