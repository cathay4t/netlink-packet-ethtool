// SPDX-License-Identifier: MIT

use netlink_packet_core::{
    append_u32, parse_u32, parse_u8, DecodeError, DefaultNla, EmitWriter,
    Emitable, EncodeError, ErrorContext, Nla, NlaBuffer, NlasIterator,
    Parseable, NLA_F_NESTED,
};

use crate::{bitset::EthtoolBitset, EthtoolAttr, EthtoolHeaderAttr};

const ETHTOOL_A_LINKMODES_HEADER: u16 = 1;
const ETHTOOL_A_LINKMODES_AUTONEG: u16 = 2;
const ETHTOOL_A_LINKMODES_OURS: u16 = 3;
const ETHTOOL_A_LINKMODES_PEER: u16 = 4;
const ETHTOOL_A_LINKMODES_SPEED: u16 = 5;
const ETHTOOL_A_LINKMODES_DUPLEX: u16 = 6;
const ETHTOOL_A_LINKMODES_CONTROLLER_SUBORDINATE_CFG: u16 = 7;
const ETHTOOL_A_LINKMODES_CONTROLLER_SUBORDINATE_STATE: u16 = 8;
const ETHTOOL_A_LINKMODES_LANES: u16 = 9;
const ETHTOOL_A_LINKMODES_RATE_MATCHING: u16 = 10;

const DUPLEX_HALF: u8 = 0x00;
const DUPLEX_FULL: u8 = 0x01;
const DUPLEX_UNKNOWN: u8 = 0xff;

// The kernel UAPI names these values `MASTER_SLAVE_CFG_*`.
const CONTROLLER_SUBORDINATE_CFG_UNSUPPORTED: u8 = 0;
const CONTROLLER_SUBORDINATE_CFG_UNKNOWN: u8 = 1;
const CONTROLLER_SUBORDINATE_CFG_CONTROLLER_PREFERRED: u8 = 2;
const CONTROLLER_SUBORDINATE_CFG_SUBORDINATE_PREFERRED: u8 = 3;
const CONTROLLER_SUBORDINATE_CFG_CONTROLLER_FORCE: u8 = 4;
const CONTROLLER_SUBORDINATE_CFG_SUBORDINATE_FORCE: u8 = 5;

// The kernel UAPI names these values `MASTER_SLAVE_STATE_*`.
const CONTROLLER_SUBORDINATE_STATE_UNSUPPORTED: u8 = 0;
const CONTROLLER_SUBORDINATE_STATE_UNKNOWN: u8 = 1;
const CONTROLLER_SUBORDINATE_STATE_CONTROLLER: u8 = 2;
const CONTROLLER_SUBORDINATE_STATE_SUBORDINATE: u8 = 3;
const CONTROLLER_SUBORDINATE_STATE_ERR: u8 = 4;

const RATE_MATCH_NONE: u8 = 0;
const RATE_MATCH_PAUSE: u8 = 1;
const RATE_MATCH_CRS: u8 = 2;
const RATE_MATCH_OPEN_LOOP: u8 = 3;

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[non_exhaustive]
pub enum EthtoolLinkModeDuplex {
    Half,
    Full,
    Unknown,
    Other(u8),
}

impl From<u8> for EthtoolLinkModeDuplex {
    fn from(d: u8) -> Self {
        match d {
            DUPLEX_HALF => Self::Half,
            DUPLEX_FULL => Self::Full,
            DUPLEX_UNKNOWN => Self::Unknown,
            _ => Self::Other(d),
        }
    }
}

impl From<EthtoolLinkModeDuplex> for u8 {
    fn from(v: EthtoolLinkModeDuplex) -> u8 {
        match v {
            EthtoolLinkModeDuplex::Half => DUPLEX_HALF,
            EthtoolLinkModeDuplex::Full => DUPLEX_FULL,
            EthtoolLinkModeDuplex::Unknown => DUPLEX_UNKNOWN,
            EthtoolLinkModeDuplex::Other(d) => d,
        }
    }
}

/// Controller/subordinate configuration of the port, `MASTER_SLAVE_CFG_*` in
/// the kernel UAPI.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[non_exhaustive]
pub enum EthtoolLinkModeControllerSubordinateCfg {
    /// The device does not support controller/subordinate configuration.
    Unsupported,
    Unknown,
    ControllerPreferred,
    SubordinatePreferred,
    ControllerForce,
    SubordinateForce,
    Other(u8),
}

impl From<u8> for EthtoolLinkModeControllerSubordinateCfg {
    fn from(d: u8) -> Self {
        match d {
            CONTROLLER_SUBORDINATE_CFG_UNSUPPORTED => Self::Unsupported,
            CONTROLLER_SUBORDINATE_CFG_UNKNOWN => Self::Unknown,
            CONTROLLER_SUBORDINATE_CFG_CONTROLLER_PREFERRED => {
                Self::ControllerPreferred
            }
            CONTROLLER_SUBORDINATE_CFG_SUBORDINATE_PREFERRED => {
                Self::SubordinatePreferred
            }
            CONTROLLER_SUBORDINATE_CFG_CONTROLLER_FORCE => {
                Self::ControllerForce
            }
            CONTROLLER_SUBORDINATE_CFG_SUBORDINATE_FORCE => {
                Self::SubordinateForce
            }
            _ => Self::Other(d),
        }
    }
}

impl From<EthtoolLinkModeControllerSubordinateCfg> for u8 {
    fn from(v: EthtoolLinkModeControllerSubordinateCfg) -> u8 {
        match v {
            EthtoolLinkModeControllerSubordinateCfg::Unsupported => {
                CONTROLLER_SUBORDINATE_CFG_UNSUPPORTED
            }
            EthtoolLinkModeControllerSubordinateCfg::Unknown => {
                CONTROLLER_SUBORDINATE_CFG_UNKNOWN
            }
            EthtoolLinkModeControllerSubordinateCfg::ControllerPreferred => {
                CONTROLLER_SUBORDINATE_CFG_CONTROLLER_PREFERRED
            }
            EthtoolLinkModeControllerSubordinateCfg::SubordinatePreferred => {
                CONTROLLER_SUBORDINATE_CFG_SUBORDINATE_PREFERRED
            }
            EthtoolLinkModeControllerSubordinateCfg::ControllerForce => {
                CONTROLLER_SUBORDINATE_CFG_CONTROLLER_FORCE
            }
            EthtoolLinkModeControllerSubordinateCfg::SubordinateForce => {
                CONTROLLER_SUBORDINATE_CFG_SUBORDINATE_FORCE
            }
            EthtoolLinkModeControllerSubordinateCfg::Other(d) => d,
        }
    }
}

/// Controller/subordinate state of the port, `MASTER_SLAVE_STATE_*` in the
/// kernel UAPI.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[non_exhaustive]
pub enum EthtoolLinkModeControllerSubordinateState {
    /// The device does not support controller/subordinate configuration.
    Unsupported,
    Unknown,
    Controller,
    Subordinate,
    /// Controller/subordinate resolution failed.
    Error,
    Other(u8),
}

impl From<u8> for EthtoolLinkModeControllerSubordinateState {
    fn from(d: u8) -> Self {
        match d {
            CONTROLLER_SUBORDINATE_STATE_UNSUPPORTED => Self::Unsupported,
            CONTROLLER_SUBORDINATE_STATE_UNKNOWN => Self::Unknown,
            CONTROLLER_SUBORDINATE_STATE_CONTROLLER => Self::Controller,
            CONTROLLER_SUBORDINATE_STATE_SUBORDINATE => Self::Subordinate,
            CONTROLLER_SUBORDINATE_STATE_ERR => Self::Error,
            _ => Self::Other(d),
        }
    }
}

impl From<EthtoolLinkModeControllerSubordinateState> for u8 {
    fn from(v: EthtoolLinkModeControllerSubordinateState) -> u8 {
        match v {
            EthtoolLinkModeControllerSubordinateState::Unsupported => {
                CONTROLLER_SUBORDINATE_STATE_UNSUPPORTED
            }
            EthtoolLinkModeControllerSubordinateState::Unknown => {
                CONTROLLER_SUBORDINATE_STATE_UNKNOWN
            }
            EthtoolLinkModeControllerSubordinateState::Controller => {
                CONTROLLER_SUBORDINATE_STATE_CONTROLLER
            }
            EthtoolLinkModeControllerSubordinateState::Subordinate => {
                CONTROLLER_SUBORDINATE_STATE_SUBORDINATE
            }
            EthtoolLinkModeControllerSubordinateState::Error => {
                CONTROLLER_SUBORDINATE_STATE_ERR
            }
            EthtoolLinkModeControllerSubordinateState::Other(d) => d,
        }
    }
}

/// Rate matching performed by the PHY to adapt the data rate of the PHY
/// interface to the link speed, `RATE_MATCH_*` in the kernel UAPI.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[non_exhaustive]
pub enum EthtoolLinkModeRateMatching {
    /// No rate matching performed.
    None,
    /// The PHY sends pause frames to throttle the MAC.
    Pause,
    /// The PHY asserts CRS to prevent the MAC from transmitting.
    Crs,
    /// The MAC is programmed with a sufficiently large inter-packet gap.
    OpenLoop,
    Other(u8),
}

impl From<u8> for EthtoolLinkModeRateMatching {
    fn from(d: u8) -> Self {
        match d {
            RATE_MATCH_NONE => Self::None,
            RATE_MATCH_PAUSE => Self::Pause,
            RATE_MATCH_CRS => Self::Crs,
            RATE_MATCH_OPEN_LOOP => Self::OpenLoop,
            _ => Self::Other(d),
        }
    }
}

impl From<EthtoolLinkModeRateMatching> for u8 {
    fn from(v: EthtoolLinkModeRateMatching) -> u8 {
        match v {
            EthtoolLinkModeRateMatching::None => RATE_MATCH_NONE,
            EthtoolLinkModeRateMatching::Pause => RATE_MATCH_PAUSE,
            EthtoolLinkModeRateMatching::Crs => RATE_MATCH_CRS,
            EthtoolLinkModeRateMatching::OpenLoop => RATE_MATCH_OPEN_LOOP,
            EthtoolLinkModeRateMatching::Other(d) => d,
        }
    }
}

#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum EthtoolLinkModeAttr {
    Header(Vec<EthtoolHeaderAttr>),
    Autoneg(bool),
    Ours(EthtoolBitset),
    Peer(EthtoolBitset),
    Speed(u32),
    Duplex(EthtoolLinkModeDuplex),
    /// Controller/subordinate preference. The wire ID maps to the kernel's
    /// legacy `MASTER_SLAVE_CFG` UAPI name.
    ControllerSubordinateCfg(EthtoolLinkModeControllerSubordinateCfg),
    /// Current controller/subordinate state. The wire ID maps to the
    /// kernel's legacy `MASTER_SLAVE_STATE` UAPI name.
    ControllerSubordinateState(EthtoolLinkModeControllerSubordinateState),
    Lanes(u32),
    RateMatching(EthtoolLinkModeRateMatching),
    Other(DefaultNla),
}

impl Nla for EthtoolLinkModeAttr {
    fn kind(&self) -> u16 {
        match self {
            Self::Header(_) => ETHTOOL_A_LINKMODES_HEADER | NLA_F_NESTED,
            Self::Autoneg(_) => ETHTOOL_A_LINKMODES_AUTONEG,
            Self::Ours(_) => ETHTOOL_A_LINKMODES_OURS | NLA_F_NESTED,
            Self::Peer(_) => ETHTOOL_A_LINKMODES_PEER | NLA_F_NESTED,
            Self::Speed(_) => ETHTOOL_A_LINKMODES_SPEED,
            Self::Duplex(_) => ETHTOOL_A_LINKMODES_DUPLEX,
            Self::ControllerSubordinateCfg(_) => {
                ETHTOOL_A_LINKMODES_CONTROLLER_SUBORDINATE_CFG
            }
            Self::ControllerSubordinateState(_) => {
                ETHTOOL_A_LINKMODES_CONTROLLER_SUBORDINATE_STATE
            }
            Self::Lanes(_) => ETHTOOL_A_LINKMODES_LANES,
            Self::RateMatching(_) => ETHTOOL_A_LINKMODES_RATE_MATCHING,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Header(ref attrs) => attrs.emit_nested(out)?,
            Self::Other(ref attr) => attr.emit_value(out)?,
            Self::Autoneg(value) => out.push(*value as u8),
            Self::Duplex(value) => out.push(u8::from(*value)),
            Self::ControllerSubordinateCfg(value) => out.push(u8::from(*value)),
            Self::ControllerSubordinateState(value) => {
                out.push(u8::from(*value))
            }
            Self::RateMatching(value) => out.push(u8::from(*value)),
            Self::Speed(value) | Self::Lanes(value) => append_u32(out, *value),
            Self::Ours(bitset) | Self::Peer(bitset) => {
                bitset.emit_nested(out)?
            }
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for EthtoolLinkModeAttr {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            ETHTOOL_A_LINKMODES_HEADER => {
                let mut attrs = Vec::new();
                let error_msg = "failed to parse link_mode header attributes";
                for nla in NlasIterator::new(payload).context(error_msg)? {
                    let parsed =
                        EthtoolHeaderAttr::parse(&nla).context(error_msg)?;
                    attrs.push(parsed);
                }
                Self::Header(attrs)
            }
            ETHTOOL_A_LINKMODES_AUTONEG => Self::Autoneg(
                parse_u8(payload)
                    .context("Invalid ETHTOOL_A_LINKMODES_AUTONEG value")?
                    != 0,
            ),

            ETHTOOL_A_LINKMODES_OURS => Self::Ours(
                EthtoolBitset::parse(payload)
                    .context("Invalid ETHTOOL_A_LINKMODES_OURS value")?,
            ),
            ETHTOOL_A_LINKMODES_PEER => Self::Peer(
                EthtoolBitset::parse(payload)
                    .context("Invalid ETHTOOL_A_LINKMODES_PEER value")?,
            ),
            ETHTOOL_A_LINKMODES_SPEED => Self::Speed(
                parse_u32(payload)
                    .context("Invalid ETHTOOL_A_LINKMODES_SPEED value")?,
            ),
            ETHTOOL_A_LINKMODES_DUPLEX => Self::Duplex(
                parse_u8(payload)
                    .context("Invalid ETHTOOL_A_LINKMODES_DUPLEX value")?
                    .into(),
            ),
            ETHTOOL_A_LINKMODES_CONTROLLER_SUBORDINATE_CFG => {
                Self::ControllerSubordinateCfg(
                    parse_u8(payload)
                        .context(
                            "Invalid \
                             ETHTOOL_A_LINKMODES_CONTROLLER_SUBORDINATE_CFG \
                             value",
                        )?
                        .into(),
                )
            }
            ETHTOOL_A_LINKMODES_CONTROLLER_SUBORDINATE_STATE => {
                Self::ControllerSubordinateState(
                    parse_u8(payload)
                        .context(
                            "Invalid \
                             ETHTOOL_A_LINKMODES_CONTROLLER_SUBORDINATE_STATE \
                             value",
                        )?
                        .into(),
                )
            }
            ETHTOOL_A_LINKMODES_LANES => Self::Lanes(
                parse_u32(payload)
                    .context("Invalid ETHTOOL_A_LINKMODES_LANES value")?,
            ),
            ETHTOOL_A_LINKMODES_RATE_MATCHING => Self::RateMatching(
                parse_u8(payload)
                    .context("Invalid ETHTOOL_A_LINKMODES_RATE_MATCHING value")?
                    .into(),
            ),
            _ => Self::Other(
                DefaultNla::parse(buf).context("invalid NLA (unknown kind)")?,
            ),
        })
    }
}

pub(crate) fn parse_link_mode_attrs(
    buffer: &[u8],
) -> Result<Vec<EthtoolAttr>, DecodeError> {
    let mut attrs = Vec::new();
    let error_msg = "Failed to parse ethtool link_mode message attributes";
    for nla in NlasIterator::new(buffer).context(error_msg)? {
        let parsed = EthtoolLinkModeAttr::parse(&nla).context(error_msg)?;
        attrs.push(EthtoolAttr::LinkMode(parsed));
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
            EthtoolLinkModeAttr::parse(&nla).unwrap(),
            EthtoolLinkModeAttr::Autoneg(true)
        );
    }
}
