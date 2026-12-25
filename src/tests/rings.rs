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
    EthtoolAttr, EthtoolCmd, EthtoolHeaderAttr, EthtoolMessage,
    EthtoolRingAttr, EthtoolTcpDataSplit,
};

#[test]
fn test_parsing_rings_netdevsim() {
    let raw: Vec<u8> = vec![
        0x10, 0x01, 0x00, 0x00, 0x18, 0x00, 0x01, 0x80, 0x08, 0x00, 0x01, 0x00,
        0xa3, 0x00, 0x00, 0x00, 0x09, 0x00, 0x02, 0x00, 0x73, 0x69, 0x6d, 0x30,
        0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x02, 0x00, 0x00, 0x10, 0x00, 0x00,
        0x08, 0x00, 0x06, 0x00, 0x00, 0x02, 0x00, 0x00, 0x08, 0x00, 0x03, 0x00,
        0x00, 0x10, 0x00, 0x00, 0x08, 0x00, 0x07, 0x00, 0x08, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x04, 0x00, 0x00, 0x10, 0x00, 0x00, 0x08, 0x00, 0x08, 0x00,
        0x10, 0x00, 0x00, 0x00, 0x08, 0x00, 0x05, 0x00, 0x00, 0x10, 0x00, 0x00,
        0x08, 0x00, 0x09, 0x00, 0x00, 0x02, 0x00, 0x00, 0x05, 0x00, 0x0b, 0x00,
        0x02, 0x00, 0x00, 0x00, 0x05, 0x00, 0x0d, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x05, 0x00, 0x0e, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x11, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x12, 0x00, 0x00, 0x04, 0x00, 0x00,
    ];

    // ethtool -g sim0 after ethtool -G sim0 rx 512 tx 512 rx-mini 8 rx-jumbo 16
    let msg = parse_and_round_trip(&raw);

    assert_eq!(
        msg,
        EthtoolMessage {
            cmd: EthtoolCmd::RingGetReply,
            attrs: vec![
                EthtoolAttr::Ring(EthtoolRingAttr::Header(vec![
                    EthtoolHeaderAttr::DevIndex(163),
                    EthtoolHeaderAttr::DevName("sim0".to_string()),
                ])),
                EthtoolAttr::Ring(EthtoolRingAttr::RxMax(4096)),
                EthtoolAttr::Ring(EthtoolRingAttr::Rx(512)),
                EthtoolAttr::Ring(EthtoolRingAttr::RxMiniMax(4096)),
                EthtoolAttr::Ring(EthtoolRingAttr::RxMini(8)),
                EthtoolAttr::Ring(EthtoolRingAttr::RxJumboMax(4096)),
                EthtoolAttr::Ring(EthtoolRingAttr::RxJumbo(16)),
                EthtoolAttr::Ring(EthtoolRingAttr::TxMax(4096)),
                EthtoolAttr::Ring(EthtoolRingAttr::Tx(512)),
                EthtoolAttr::Ring(EthtoolRingAttr::TcpDataSplit(
                    EthtoolTcpDataSplit::Enabled
                )),
                EthtoolAttr::Ring(EthtoolRingAttr::TxPush(false)),
                EthtoolAttr::Ring(EthtoolRingAttr::RxPush(false)),
                EthtoolAttr::Ring(EthtoolRingAttr::HdsThresh(0)),
                EthtoolAttr::Ring(EthtoolRingAttr::HdsThreshMax(1024)),
            ],
        }
    );
}

#[test]
fn test_parsing_rings_virtio() {
    let raw: Vec<u8> = vec![
        0x10, 0x01, 0x00, 0x00, 0x18, 0x00, 0x01, 0x80, 0x08, 0x00, 0x01, 0x00,
        0x02, 0x00, 0x00, 0x00, 0x0b, 0x00, 0x02, 0x00, 0x65, 0x6e, 0x70, 0x32,
        0x73, 0x30, 0x00, 0x00, 0x08, 0x00, 0x02, 0x00, 0x00, 0x01, 0x00, 0x00,
        0x08, 0x00, 0x06, 0x00, 0x00, 0x01, 0x00, 0x00, 0x08, 0x00, 0x05, 0x00,
        0x00, 0x01, 0x00, 0x00, 0x08, 0x00, 0x09, 0x00, 0x00, 0x01, 0x00, 0x00,
        0x05, 0x00, 0x0d, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x0e, 0x00,
        0x00, 0x00, 0x00, 0x00,
    ];

    // ethtool -g enp2s0
    let msg = parse_and_round_trip(&raw);

    assert_eq!(
        msg,
        EthtoolMessage {
            cmd: EthtoolCmd::RingGetReply,
            attrs: vec![
                EthtoolAttr::Ring(EthtoolRingAttr::Header(vec![
                    EthtoolHeaderAttr::DevIndex(2),
                    EthtoolHeaderAttr::DevName("enp2s0".to_string()),
                ])),
                EthtoolAttr::Ring(EthtoolRingAttr::RxMax(256)),
                EthtoolAttr::Ring(EthtoolRingAttr::Rx(256)),
                EthtoolAttr::Ring(EthtoolRingAttr::TxMax(256)),
                EthtoolAttr::Ring(EthtoolRingAttr::Tx(256)),
                EthtoolAttr::Ring(EthtoolRingAttr::TxPush(false)),
                EthtoolAttr::Ring(EthtoolRingAttr::RxPush(false)),
            ],
        }
    );
}

#[test]
fn test_parsing_rings_notify() {
    // Notification emitted by `ethtool -G eni1np1 rx 256`, captured from
    // the ethtool monitor multicast group on Linux 7.3.
    let raw: Vec<u8> = vec![
        0x11, 0x01, 0x00, 0x00, 0x18, 0x00, 0x01, 0x80, 0x08, 0x00, 0x01, 0x00,
        0xa4, 0x01, 0x00, 0x00, 0x0c, 0x00, 0x02, 0x00, 0x65, 0x6e, 0x69, 0x31,
        0x6e, 0x70, 0x31, 0x00, 0x08, 0x00, 0x02, 0x00, 0x00, 0x10, 0x00, 0x00,
        0x08, 0x00, 0x06, 0x00, 0x00, 0x01, 0x00, 0x00, 0x08, 0x00, 0x03, 0x00,
        0x00, 0x10, 0x00, 0x00, 0x08, 0x00, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x04, 0x00, 0x00, 0x10, 0x00, 0x00, 0x08, 0x00, 0x08, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x05, 0x00, 0x00, 0x10, 0x00, 0x00,
        0x08, 0x00, 0x09, 0x00, 0x00, 0x02, 0x00, 0x00, 0x05, 0x00, 0x0b, 0x00,
        0x02, 0x00, 0x00, 0x00, 0x05, 0x00, 0x0d, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x05, 0x00, 0x0e, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x11, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x12, 0x00, 0x00, 0x04, 0x00, 0x00,
    ];

    let msg = parse_and_round_trip(&raw);

    assert_eq!(msg.cmd, EthtoolCmd::RingNotify);
    assert_eq!(u8::from(msg.cmd), 0x11);
    assert_eq!(
        msg,
        EthtoolMessage {
            cmd: EthtoolCmd::RingNotify,
            attrs: vec![
                EthtoolAttr::Ring(EthtoolRingAttr::Header(vec![
                    EthtoolHeaderAttr::DevIndex(420),
                    EthtoolHeaderAttr::DevName("eni1np1".to_string()),
                ])),
                EthtoolAttr::Ring(EthtoolRingAttr::RxMax(4096)),
                EthtoolAttr::Ring(EthtoolRingAttr::Rx(256)),
                EthtoolAttr::Ring(EthtoolRingAttr::RxMiniMax(4096)),
                EthtoolAttr::Ring(EthtoolRingAttr::RxMini(0)),
                EthtoolAttr::Ring(EthtoolRingAttr::RxJumboMax(4096)),
                EthtoolAttr::Ring(EthtoolRingAttr::RxJumbo(0)),
                EthtoolAttr::Ring(EthtoolRingAttr::TxMax(4096)),
                EthtoolAttr::Ring(EthtoolRingAttr::Tx(512)),
                EthtoolAttr::Ring(EthtoolRingAttr::TcpDataSplit(
                    EthtoolTcpDataSplit::Enabled
                )),
                EthtoolAttr::Ring(EthtoolRingAttr::TxPush(false)),
                EthtoolAttr::Ring(EthtoolRingAttr::RxPush(false)),
                EthtoolAttr::Ring(EthtoolRingAttr::HdsThresh(0)),
                EthtoolAttr::Ring(EthtoolRingAttr::HdsThreshMax(1024)),
            ],
        }
    );
}

#[test]
fn test_ring_all_new_attributes() {
    let raw: Vec<u8> = vec![
        0x10, 0x01, 0x00, 0x00, // RINGS_GET_REPLY
        0x05, 0x00, 0x0e, 0x00, 0x01, 0x00, 0x00, 0x00, // RX_PUSH
        0x08, 0x00, 0x0f, 0x00, 0x40, 0x00, 0x00, 0x00, // TX_PUSH_BUF_LEN
        0x08, 0x00, 0x10, 0x00, 0x00, 0x01, 0x00, 0x00, // PUSH_BUF_MAX
        0x08, 0x00, 0x11, 0x00, 0x80, 0x00, 0x00, 0x00, // HDS_THRESH
        0x08, 0x00, 0x12, 0x00, 0x00, 0x04, 0x00, 0x00, // HDS_MAX
    ];

    let msg = parse_and_round_trip(&raw);

    assert_eq!(
        msg,
        EthtoolMessage {
            cmd: EthtoolCmd::RingGetReply,
            attrs: vec![
                EthtoolAttr::Ring(EthtoolRingAttr::RxPush(true)),
                EthtoolAttr::Ring(EthtoolRingAttr::TxPushBufLen(64)),
                EthtoolAttr::Ring(EthtoolRingAttr::TxPushBufLenMax(256)),
                EthtoolAttr::Ring(EthtoolRingAttr::HdsThresh(128)),
                EthtoolAttr::Ring(EthtoolRingAttr::HdsThreshMax(1024)),
            ],
        }
    );
}
