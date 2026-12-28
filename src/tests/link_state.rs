// SPDX-License-Identifier: MIT

// Generated from kernel emitted ethtool netlink packets captured with an
// nlmon device (`modprobe nlmon`, `ip link add nl0 type nlmon`,
// `ip link set nl0 up`, `tcpdump -i nl0 -w capture.pcap`) on Linux 7.3 and
// inlined here. The 16 bytes netlink header is stripped, so the data starts
// at the generic netlink header exactly like the buffers parsed by
// `EthtoolMessage::parse_with_param()`. Each test verifies the captured
// packet is parsed into the expected attributes and emitted back byte for
// byte.

use netlink_packet_core::{Emitable, ParseableParametrized};
use netlink_packet_generic::GenlHeader;

use crate::{
    EthtoolAttr, EthtoolCmd, EthtoolHeaderAttr, EthtoolLinkStateAttr,
    EthtoolMessage,
};

#[test]
fn test_link_state_round_trip() {
    // Requests and replies captured from `ethtool` on the `dev` host for an
    // up interface and a down interface.
    let cases: Vec<(u32, &str, bool, Vec<u8>, Vec<u8>)> = vec![
        (
            2,
            "enp2s0",
            true,
            vec![
                0x06, 0x01, 0x00, 0x00, // LINKSTATE_GET
                0x10, 0x00, 0x01, 0x80, // ETHTOOL_A_LINKSTATE_HEADER
                0x0b, 0x00, 0x02, 0x00, 0x65, 0x6e, 0x70, 0x32, 0x73, 0x30,
                0x00, 0x00, // DEV_NAME "enp2s0"
            ],
            vec![
                0x06, 0x01, 0x00, 0x00, // LINKSTATE_GET_REPLY
                0x18, 0x00, 0x01, 0x80, // ETHTOOL_A_LINKSTATE_HEADER
                0x08, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00,
                0x00, // DEV_INDEX 2
                0x0b, 0x00, 0x02, 0x00, 0x65, 0x6e, 0x70, 0x32, 0x73, 0x30,
                0x00, 0x00, // DEV_NAME "enp2s0"
                0x05, 0x00, 0x02, 0x00, 0x01, 0x00, 0x00,
                0x00, // LINK true
            ],
        ),
        (
            3,
            "enp1s0",
            false,
            vec![
                0x06, 0x01, 0x00, 0x00, // LINKSTATE_GET
                0x10, 0x00, 0x01, 0x80, // ETHTOOL_A_LINKSTATE_HEADER
                0x0b, 0x00, 0x02, 0x00, 0x65, 0x6e, 0x70, 0x31, 0x73, 0x30,
                0x00, 0x00, // DEV_NAME "enp1s0"
            ],
            vec![
                0x06, 0x01, 0x00, 0x00, // LINKSTATE_GET_REPLY
                0x18, 0x00, 0x01, 0x80, // ETHTOOL_A_LINKSTATE_HEADER
                0x08, 0x00, 0x01, 0x00, 0x03, 0x00, 0x00,
                0x00, // DEV_INDEX 3
                0x0b, 0x00, 0x02, 0x00, 0x65, 0x6e, 0x70, 0x31, 0x73, 0x30,
                0x00, 0x00, // DEV_NAME "enp1s0"
                0x05, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00,
                0x00, // LINK false
            ],
        ),
    ];

    for (index, name, link, raw_request, raw_reply) in cases {
        let request = EthtoolMessage::new(
            EthtoolCmd::LinkStateGet,
            vec![EthtoolAttr::LinkState(EthtoolLinkStateAttr::Header(vec![
                EthtoolHeaderAttr::DevName(name.to_string()),
            ]))],
        );
        let header = GenlHeader {
            cmd: EthtoolCmd::LinkStateGet.into(),
            version: 1,
        };
        let mut emitted = Vec::new();
        header.emit(&mut emitted).unwrap();
        request.emit(&mut emitted).unwrap();
        assert_eq!(emitted, raw_request);

        let expected = EthtoolMessage {
            cmd: EthtoolCmd::LinkStateGetReply,
            attrs: vec![
                EthtoolAttr::LinkState(EthtoolLinkStateAttr::Header(vec![
                    EthtoolHeaderAttr::DevIndex(index),
                    EthtoolHeaderAttr::DevName(name.to_string()),
                ])),
                EthtoolAttr::LinkState(EthtoolLinkStateAttr::Link(link)),
            ],
        };
        let header = GenlHeader::parse(&raw_reply).unwrap();
        let parsed =
            EthtoolMessage::parse_with_param(&raw_reply[4..], header).unwrap();
        assert_eq!(parsed, expected);

        let mut emitted = Vec::new();
        header.emit(&mut emitted).unwrap();
        expected.emit(&mut emitted).unwrap();
        assert_eq!(emitted, raw_reply);
    }
}

#[test]
fn test_link_state_all_attributes_round_trip() {
    let raw: Vec<u8> = vec![
        0x06, 0x01, 0x00, 0x00, // LINKSTATE_GET_REPLY
        0x18, 0x00, 0x01, 0x80, // ETHTOOL_A_LINKSTATE_HEADER
        0x08, 0x00, 0x01, 0x00, 0xa3, 0x00, 0x00, 0x00, // DEV_INDEX 163
        0x09, 0x00, 0x02, 0x00, 0x73, 0x69, 0x6d, 0x30, 0x00, 0x00, 0x00,
        0x00, // DEV_NAME "sim0"
        0x05, 0x00, 0x02, 0x00, 0x01, 0x00, 0x00, 0x00, // LINK true
        0x08, 0x00, 0x03, 0x00, 0x0a, 0x00, 0x00, 0x00, // SQI 10
        0x08, 0x00, 0x04, 0x00, 0x64, 0x00, 0x00, 0x00, // SQI_MAX 100
        0x05, 0x00, 0x05, 0x00, 0x04, 0x00, 0x00, 0x00, // EXT_STATE 4
        0x05, 0x00, 0x06, 0x00, 0x01, 0x00, 0x00, 0x00, // EXT_SUBSTATE 1
        0x08, 0x00, 0x07, 0x00, 0x05, 0x00, 0x00, 0x00, // EXT_DOWN_CNT 5
    ];

    let expected = EthtoolMessage {
        cmd: EthtoolCmd::LinkStateGetReply,
        attrs: vec![
            EthtoolAttr::LinkState(EthtoolLinkStateAttr::Header(vec![
                EthtoolHeaderAttr::DevIndex(163),
                EthtoolHeaderAttr::DevName("sim0".to_string()),
            ])),
            EthtoolAttr::LinkState(EthtoolLinkStateAttr::Link(true)),
            EthtoolAttr::LinkState(EthtoolLinkStateAttr::Sqi(10)),
            EthtoolAttr::LinkState(EthtoolLinkStateAttr::SqiMax(100)),
            EthtoolAttr::LinkState(EthtoolLinkStateAttr::ExtState(4)),
            EthtoolAttr::LinkState(EthtoolLinkStateAttr::ExtSubstate(1)),
            EthtoolAttr::LinkState(EthtoolLinkStateAttr::ExtDownCnt(5)),
        ],
    };

    let header = GenlHeader::parse(&raw).unwrap();
    let parsed = EthtoolMessage::parse_with_param(&raw[4..], header).unwrap();
    assert_eq!(parsed, expected);

    let mut emitted = Vec::new();
    header.emit(&mut emitted).unwrap();
    expected.emit(&mut emitted).unwrap();
    assert_eq!(emitted, raw);
}
