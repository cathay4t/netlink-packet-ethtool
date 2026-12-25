// SPDX-License-Identifier: MIT

use netlink_packet_core::{
    append_u32, parse_u32, parse_u8, DecodeError, DefaultNla, EmitWriter,
    Emitable, EncodeError, ErrorContext, Nla, NlaBuffer, NlasIterator,
    Parseable, NLA_F_NESTED,
};

use crate::{EthtoolAttr, EthtoolHeaderAttr};

const ETHTOOL_A_RINGS_HEADER: u16 = 1;
const ETHTOOL_A_RINGS_RX_MAX: u16 = 2;
const ETHTOOL_A_RINGS_RX_MINI_MAX: u16 = 3;
const ETHTOOL_A_RINGS_RX_JUMBO_MAX: u16 = 4;
const ETHTOOL_A_RINGS_TX_MAX: u16 = 5;
const ETHTOOL_A_RINGS_RX: u16 = 6;
const ETHTOOL_A_RINGS_RX_MINI: u16 = 7;
const ETHTOOL_A_RINGS_RX_JUMBO: u16 = 8;
const ETHTOOL_A_RINGS_TX: u16 = 9;
const ETHTOOL_A_RINGS_RX_BUF_LEN: u16 = 10;
const ETHTOOL_A_RINGS_TCP_DATA_SPLIT: u16 = 11;
const ETHTOOL_A_RINGS_CQE_SIZE: u16 = 12;
const ETHTOOL_A_RINGS_TX_PUSH: u16 = 13;
const ETHTOOL_A_RINGS_RX_PUSH: u16 = 14;
const ETHTOOL_A_RINGS_TX_PUSH_BUF_LEN: u16 = 15;
const ETHTOOL_A_RINGS_TX_PUSH_BUF_LEN_MAX: u16 = 16;
const ETHTOOL_A_RINGS_HDS_THRESH: u16 = 17;
const ETHTOOL_A_RINGS_HDS_THRESH_MAX: u16 = 18;

const ETHTOOL_TCP_DATA_SPLIT_UNKNOWN: u8 = 0;
const ETHTOOL_TCP_DATA_SPLIT_DISABLED: u8 = 1;
const ETHTOOL_TCP_DATA_SPLIT_ENABLED: u8 = 2;

/// TCP header/data split setting, `enum ethtool_tcp_data_split` in the
/// kernel UAPI.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[non_exhaustive]
pub enum EthtoolTcpDataSplit {
    Unknown,
    Disabled,
    Enabled,
    Other(u8),
}

impl From<u8> for EthtoolTcpDataSplit {
    fn from(d: u8) -> Self {
        match d {
            ETHTOOL_TCP_DATA_SPLIT_UNKNOWN => Self::Unknown,
            ETHTOOL_TCP_DATA_SPLIT_DISABLED => Self::Disabled,
            ETHTOOL_TCP_DATA_SPLIT_ENABLED => Self::Enabled,
            _ => Self::Other(d),
        }
    }
}

impl From<EthtoolTcpDataSplit> for u8 {
    fn from(v: EthtoolTcpDataSplit) -> u8 {
        match v {
            EthtoolTcpDataSplit::Unknown => ETHTOOL_TCP_DATA_SPLIT_UNKNOWN,
            EthtoolTcpDataSplit::Disabled => ETHTOOL_TCP_DATA_SPLIT_DISABLED,
            EthtoolTcpDataSplit::Enabled => ETHTOOL_TCP_DATA_SPLIT_ENABLED,
            EthtoolTcpDataSplit::Other(d) => d,
        }
    }
}

#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum EthtoolRingAttr {
    Header(Vec<EthtoolHeaderAttr>),
    RxMax(u32),
    RxMiniMax(u32),
    RxJumboMax(u32),
    TxMax(u32),
    Rx(u32),
    RxMini(u32),
    RxJumbo(u32),
    Tx(u32),
    RxBufLen(u32),
    TcpDataSplit(EthtoolTcpDataSplit),
    CqeSize(u32),
    TxPush(bool),
    RxPush(bool),
    TxPushBufLen(u32),
    TxPushBufLenMax(u32),
    HdsThresh(u32),
    HdsThreshMax(u32),
    Other(DefaultNla),
}

impl Nla for EthtoolRingAttr {
    fn kind(&self) -> u16 {
        match self {
            Self::Header(_) => ETHTOOL_A_RINGS_HEADER | NLA_F_NESTED,
            Self::RxMax(_) => ETHTOOL_A_RINGS_RX_MAX,
            Self::RxMiniMax(_) => ETHTOOL_A_RINGS_RX_MINI_MAX,
            Self::RxJumboMax(_) => ETHTOOL_A_RINGS_RX_JUMBO_MAX,
            Self::TxMax(_) => ETHTOOL_A_RINGS_TX_MAX,
            Self::Rx(_) => ETHTOOL_A_RINGS_RX,
            Self::RxMini(_) => ETHTOOL_A_RINGS_RX_MINI,
            Self::RxJumbo(_) => ETHTOOL_A_RINGS_RX_JUMBO,
            Self::Tx(_) => ETHTOOL_A_RINGS_TX,
            Self::RxBufLen(_) => ETHTOOL_A_RINGS_RX_BUF_LEN,
            Self::TcpDataSplit(_) => ETHTOOL_A_RINGS_TCP_DATA_SPLIT,
            Self::CqeSize(_) => ETHTOOL_A_RINGS_CQE_SIZE,
            Self::TxPush(_) => ETHTOOL_A_RINGS_TX_PUSH,
            Self::RxPush(_) => ETHTOOL_A_RINGS_RX_PUSH,
            Self::TxPushBufLen(_) => ETHTOOL_A_RINGS_TX_PUSH_BUF_LEN,
            Self::TxPushBufLenMax(_) => ETHTOOL_A_RINGS_TX_PUSH_BUF_LEN_MAX,
            Self::HdsThresh(_) => ETHTOOL_A_RINGS_HDS_THRESH,
            Self::HdsThreshMax(_) => ETHTOOL_A_RINGS_HDS_THRESH_MAX,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Header(ref attrs) => attrs.emit_nested(out)?,
            Self::RxMax(d)
            | Self::RxMiniMax(d)
            | Self::RxJumboMax(d)
            | Self::TxMax(d)
            | Self::Rx(d)
            | Self::RxMini(d)
            | Self::RxJumbo(d)
            | Self::RxBufLen(d)
            | Self::CqeSize(d)
            | Self::TxPushBufLen(d)
            | Self::TxPushBufLenMax(d)
            | Self::HdsThresh(d)
            | Self::HdsThreshMax(d)
            | Self::Tx(d) => append_u32(out, *d),
            Self::TcpDataSplit(d) => out.push(u8::from(*d)),
            Self::TxPush(d) | Self::RxPush(d) => out.push(*d as u8),
            Self::Other(ref attr) => attr.emit_value(out)?,
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for EthtoolRingAttr {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            ETHTOOL_A_RINGS_HEADER => {
                let mut attrs = Vec::new();
                let error_msg = "failed to parse ring header attributes";
                for nla in NlasIterator::new(payload).context(error_msg)? {
                    let parsed =
                        EthtoolHeaderAttr::parse(&nla).context(error_msg)?;
                    attrs.push(parsed);
                }
                Self::Header(attrs)
            }
            ETHTOOL_A_RINGS_RX_MAX => Self::RxMax(
                parse_u32(payload)
                    .context("Invalid ETHTOOL_A_RINGS_RX_MAX value")?,
            ),

            ETHTOOL_A_RINGS_RX_MINI_MAX => Self::RxMiniMax(
                parse_u32(payload)
                    .context("Invalid ETHTOOL_A_RINGS_RX_MINI_MAX value")?,
            ),
            ETHTOOL_A_RINGS_RX_JUMBO_MAX => Self::RxJumboMax(
                parse_u32(payload)
                    .context("Invalid ETHTOOL_A_RINGS_RX_JUMBO_MAX value")?,
            ),
            ETHTOOL_A_RINGS_TX_MAX => Self::TxMax(
                parse_u32(payload)
                    .context("Invalid ETHTOOL_A_RINGS_TX_MAX value")?,
            ),
            ETHTOOL_A_RINGS_RX => Self::Rx(
                parse_u32(payload)
                    .context("Invalid ETHTOOL_A_RINGS_RX value")?,
            ),
            ETHTOOL_A_RINGS_RX_MINI => Self::RxMini(
                parse_u32(payload)
                    .context("Invalid ETHTOOL_A_RINGS_RX_MINI value")?,
            ),
            ETHTOOL_A_RINGS_RX_JUMBO => Self::RxJumbo(
                parse_u32(payload)
                    .context("Invalid ETHTOOL_A_RINGS_RX_JUMBO value")?,
            ),
            ETHTOOL_A_RINGS_TX => Self::Tx(
                parse_u32(payload)
                    .context("Invalid ETHTOOL_A_RINGS_TX value")?,
            ),
            ETHTOOL_A_RINGS_RX_BUF_LEN => Self::RxBufLen(
                parse_u32(payload)
                    .context("Invalid ETHTOOL_A_RINGS_RX_BUF_LEN value")?,
            ),
            ETHTOOL_A_RINGS_TCP_DATA_SPLIT => Self::TcpDataSplit(
                parse_u8(payload)
                    .context("Invalid ETHTOOL_A_RINGS_TCP_DATA_SPLIT value")?
                    .into(),
            ),
            ETHTOOL_A_RINGS_CQE_SIZE => Self::CqeSize(
                parse_u32(payload)
                    .context("Invalid ETHTOOL_A_RINGS_CQE_SIZE value")?,
            ),
            ETHTOOL_A_RINGS_TX_PUSH => Self::TxPush(
                parse_u8(payload)
                    .context("Invalid ETHTOOL_A_RINGS_TX_PUSH value")?
                    > 0,
            ),
            ETHTOOL_A_RINGS_RX_PUSH => Self::RxPush(
                parse_u8(payload)
                    .context("Invalid ETHTOOL_A_RINGS_RX_PUSH value")?
                    > 0,
            ),
            ETHTOOL_A_RINGS_TX_PUSH_BUF_LEN => Self::TxPushBufLen(
                parse_u32(payload)
                    .context("Invalid ETHTOOL_A_RINGS_TX_PUSH_BUF_LEN value")?,
            ),
            ETHTOOL_A_RINGS_TX_PUSH_BUF_LEN_MAX => {
                Self::TxPushBufLenMax(parse_u32(payload).context(
                    "Invalid ETHTOOL_A_RINGS_TX_PUSH_BUF_LEN_MAX value",
                )?)
            }
            ETHTOOL_A_RINGS_HDS_THRESH => Self::HdsThresh(
                parse_u32(payload)
                    .context("Invalid ETHTOOL_A_RINGS_HDS_THRESH value")?,
            ),
            ETHTOOL_A_RINGS_HDS_THRESH_MAX => Self::HdsThreshMax(
                parse_u32(payload)
                    .context("Invalid ETHTOOL_A_RINGS_HDS_THRESH_MAX value")?,
            ),
            kind => Self::Other(
                DefaultNla::parse(buf)
                    .context(format!("invalid ethtool ring NLA kind {kind}"))?,
            ),
        })
    }
}

pub(crate) fn parse_ring_attrs(
    buffer: &[u8],
) -> Result<Vec<EthtoolAttr>, DecodeError> {
    let mut attrs = Vec::new();
    let error_msg = "Failed to parse ethtool ring message attributes";
    for nla in NlasIterator::new(buffer).context(error_msg)? {
        let parsed = EthtoolRingAttr::parse(&nla).context(error_msg)?;
        attrs.push(EthtoolAttr::Ring(parsed));
    }
    Ok(attrs)
}
