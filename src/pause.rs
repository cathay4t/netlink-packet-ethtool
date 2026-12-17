// SPDX-License-Identifier: MIT

use netlink_packet_core::{
    append_u32, append_u64, parse_u32, parse_u64, parse_u8, DecodeError,
    DefaultNla, EmitWriter, Emitable, EncodeError, ErrorContext, Nla,
    NlaBuffer, NlasIterator, Parseable, NLA_F_NESTED,
};

use crate::{EthtoolAttr, EthtoolHeaderAttr};

const ETHTOOL_A_PAUSE_HEADER: u16 = 1;
const ETHTOOL_A_PAUSE_AUTONEG: u16 = 2;
const ETHTOOL_A_PAUSE_RX: u16 = 3;
const ETHTOOL_A_PAUSE_TX: u16 = 4;
const ETHTOOL_A_PAUSE_STATS: u16 = 5;
const ETHTOOL_A_PAUSE_STATS_SRC: u16 = 6;

const ETHTOOL_A_PAUSE_STAT_TX_FRAMES: u16 = 2;
const ETHTOOL_A_PAUSE_STAT_RX_FRAMES: u16 = 3;
const ETHTOOL_A_PAUSE_STAT_TX_PAUSE_STORM_EVENTS: u16 = 4;

const ETHTOOL_MAC_STATS_SRC_AGGREGATE: u32 = 0;
const ETHTOOL_MAC_STATS_SRC_EMAC: u32 = 1;
const ETHTOOL_MAC_STATS_SRC_PMAC: u32 = 2;

/// Source of the MAC statistics, `enum ethtool_mac_stats_src` in the kernel
/// UAPI.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[non_exhaustive]
pub enum EthtoolMacStatsSrc {
    /// Aggregate statistics of the express MAC (eMAC) and the preemptible
    /// MAC (pMAC) if the device supports a MAC merge layer, otherwise the
    /// statistics of the single MAC.
    Aggregate,
    /// Statistics of the express MAC (eMAC) if the device supports a MAC
    /// merge layer, otherwise the statistics of the single MAC.
    Emac,
    /// Statistics of the preemptible MAC (pMAC).
    Pmac,
    Other(u32),
}

impl From<u32> for EthtoolMacStatsSrc {
    fn from(d: u32) -> Self {
        match d {
            ETHTOOL_MAC_STATS_SRC_AGGREGATE => Self::Aggregate,
            ETHTOOL_MAC_STATS_SRC_EMAC => Self::Emac,
            ETHTOOL_MAC_STATS_SRC_PMAC => Self::Pmac,
            _ => Self::Other(d),
        }
    }
}

impl From<EthtoolMacStatsSrc> for u32 {
    fn from(v: EthtoolMacStatsSrc) -> u32 {
        match v {
            EthtoolMacStatsSrc::Aggregate => ETHTOOL_MAC_STATS_SRC_AGGREGATE,
            EthtoolMacStatsSrc::Emac => ETHTOOL_MAC_STATS_SRC_EMAC,
            EthtoolMacStatsSrc::Pmac => ETHTOOL_MAC_STATS_SRC_PMAC,
            EthtoolMacStatsSrc::Other(d) => d,
        }
    }
}

#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum EthtoolPauseStatAttr {
    RxFrames(u64),
    TxFrames(u64),
    TxPauseStormEvents(u64),
    Other(DefaultNla),
}

impl Nla for EthtoolPauseStatAttr {
    fn kind(&self) -> u16 {
        match self {
            Self::RxFrames(_) => ETHTOOL_A_PAUSE_STAT_RX_FRAMES,
            Self::TxFrames(_) => ETHTOOL_A_PAUSE_STAT_TX_FRAMES,
            Self::TxPauseStormEvents(_) => {
                ETHTOOL_A_PAUSE_STAT_TX_PAUSE_STORM_EVENTS
            }
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::RxFrames(value)
            | Self::TxFrames(value)
            | Self::TxPauseStormEvents(value) => append_u64(out, *value),
            Self::Other(ref attr) => attr.emit_value(out)?,
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for EthtoolPauseStatAttr {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            ETHTOOL_A_PAUSE_STAT_TX_FRAMES => Self::TxFrames(
                parse_u64(payload)
                    .context("invalid ETHTOOL_A_PAUSE_STAT_TX_FRAMES value")?,
            ),
            ETHTOOL_A_PAUSE_STAT_RX_FRAMES => Self::RxFrames(
                parse_u64(payload)
                    .context("invalid ETHTOOL_A_PAUSE_STAT_RX_FRAMES value")?,
            ),
            ETHTOOL_A_PAUSE_STAT_TX_PAUSE_STORM_EVENTS => {
                Self::TxPauseStormEvents(parse_u64(payload).context(
                    "invalid ETHTOOL_A_PAUSE_STAT_TX_PAUSE_STORM_EVENTS value",
                )?)
            }
            _ => Self::Other(
                DefaultNla::parse(buf).context("invalid NLA (unknown kind)")?,
            ),
        })
    }
}

#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum EthtoolPauseAttr {
    Header(Vec<EthtoolHeaderAttr>),
    Autoneg(bool),
    Rx(bool),
    Tx(bool),
    Stats(Vec<EthtoolPauseStatAttr>),
    StatsSrc(EthtoolMacStatsSrc),
    Other(DefaultNla),
}

impl Nla for EthtoolPauseAttr {
    fn kind(&self) -> u16 {
        match self {
            Self::Header(_) => ETHTOOL_A_PAUSE_HEADER | NLA_F_NESTED,
            Self::Autoneg(_) => ETHTOOL_A_PAUSE_AUTONEG,
            Self::Rx(_) => ETHTOOL_A_PAUSE_RX,
            Self::Tx(_) => ETHTOOL_A_PAUSE_TX,
            Self::Stats(_) => ETHTOOL_A_PAUSE_STATS | NLA_F_NESTED,
            Self::StatsSrc(_) => ETHTOOL_A_PAUSE_STATS_SRC,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Header(ref attrs) => attrs.emit_nested(out)?,
            Self::Autoneg(value) | Self::Rx(value) | Self::Tx(value) => {
                out.push(*value as u8)
            }
            Self::Stats(ref attrs) => attrs.emit_nested(out)?,
            Self::StatsSrc(value) => append_u32(out, u32::from(*value)),
            Self::Other(ref attr) => attr.emit_value(out)?,
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for EthtoolPauseAttr {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            ETHTOOL_A_PAUSE_HEADER => {
                let mut attrs = Vec::new();
                let error_msg = "failed to parse pause header attributes";
                for nla in NlasIterator::new(payload).context(error_msg)? {
                    let parsed =
                        EthtoolHeaderAttr::parse(&nla).context(error_msg)?;
                    attrs.push(parsed);
                }
                Self::Header(attrs)
            }
            ETHTOOL_A_PAUSE_AUTONEG => Self::Autoneg(
                parse_u8(payload)
                    .context("invalid ETHTOOL_A_PAUSE_AUTONEG value")?
                    != 0,
            ),
            ETHTOOL_A_PAUSE_RX => Self::Rx(
                parse_u8(payload)
                    .context("invalid ETHTOOL_A_PAUSE_RX value")?
                    != 0,
            ),
            ETHTOOL_A_PAUSE_TX => Self::Tx(
                parse_u8(payload)
                    .context("invalid ETHTOOL_A_PAUSE_TX value")?
                    != 0,
            ),
            ETHTOOL_A_PAUSE_STATS => {
                let mut attrs = Vec::new();
                let error_msg = "failed to parse pause stats attributes";
                for nla in NlasIterator::new(payload).context(error_msg)? {
                    let parsed =
                        EthtoolPauseStatAttr::parse(&nla).context(error_msg)?;
                    attrs.push(parsed);
                }
                Self::Stats(attrs)
            }
            ETHTOOL_A_PAUSE_STATS_SRC => Self::StatsSrc(
                parse_u32(payload)
                    .context("invalid ETHTOOL_A_PAUSE_STATS_SRC value")?
                    .into(),
            ),
            _ => Self::Other(
                DefaultNla::parse(buf).context("invalid NLA (unknown kind)")?,
            ),
        })
    }
}

pub(crate) fn parse_pause_attrs(
    buffer: &[u8],
) -> Result<Vec<EthtoolAttr>, DecodeError> {
    let mut attrs = Vec::new();
    let error_msg = "Failed to parse ethtool pause message attributes";
    for nla in NlasIterator::new(buffer).context(error_msg)? {
        let parsed = EthtoolPauseAttr::parse(&nla).context(error_msg)?;
        attrs.push(EthtoolAttr::Pause(parsed));
    }
    Ok(attrs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn any_nonzero_boolean_value_is_true() {
        let raw = [5, 0, 2, 0, 2, 0, 0, 0];
        let nla = NlaBuffer::new(&raw).unwrap();

        assert_eq!(
            EthtoolPauseAttr::parse(&nla).unwrap(),
            EthtoolPauseAttr::Autoneg(true)
        );
    }
}
