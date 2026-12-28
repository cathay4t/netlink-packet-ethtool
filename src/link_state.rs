// SPDX-License-Identifier: MIT

use netlink_packet_core::{
    append_u32, parse_u32, parse_u8, DecodeError, DefaultNla, EmitWriter,
    Emitable, EncodeError, ErrorContext, Nla, NlaBuffer, NlasIterator,
    Parseable, NLA_F_NESTED,
};

use crate::{EthtoolAttr, EthtoolHeaderAttr};

const ETHTOOL_A_LINKSTATE_HEADER: u16 = 1;
const ETHTOOL_A_LINKSTATE_LINK: u16 = 2;
const ETHTOOL_A_LINKSTATE_SQI: u16 = 3;
const ETHTOOL_A_LINKSTATE_SQI_MAX: u16 = 4;
const ETHTOOL_A_LINKSTATE_EXT_STATE: u16 = 5;
const ETHTOOL_A_LINKSTATE_EXT_SUBSTATE: u16 = 6;
const ETHTOOL_A_LINKSTATE_EXT_DOWN_CNT: u16 = 7;

#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum EthtoolLinkStateAttr {
    Header(Vec<EthtoolHeaderAttr>),
    Link(bool),
    Sqi(u32),
    SqiMax(u32),
    ExtState(u8),
    ExtSubstate(u8),
    ExtDownCnt(u32),
    Other(DefaultNla),
}

impl Nla for EthtoolLinkStateAttr {
    fn kind(&self) -> u16 {
        match self {
            Self::Header(_) => ETHTOOL_A_LINKSTATE_HEADER | NLA_F_NESTED,
            Self::Link(_) => ETHTOOL_A_LINKSTATE_LINK,
            Self::Sqi(_) => ETHTOOL_A_LINKSTATE_SQI,
            Self::SqiMax(_) => ETHTOOL_A_LINKSTATE_SQI_MAX,
            Self::ExtState(_) => ETHTOOL_A_LINKSTATE_EXT_STATE,
            Self::ExtSubstate(_) => ETHTOOL_A_LINKSTATE_EXT_SUBSTATE,
            Self::ExtDownCnt(_) => ETHTOOL_A_LINKSTATE_EXT_DOWN_CNT,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Header(ref attrs) => attrs.emit_nested(out)?,
            Self::Link(value) => out.push(*value as u8),
            Self::Sqi(value)
            | Self::SqiMax(value)
            | Self::ExtDownCnt(value) => append_u32(out, *value),
            Self::ExtState(value) | Self::ExtSubstate(value) => {
                out.push(*value)
            }
            Self::Other(ref attr) => attr.emit_value(out)?,
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for EthtoolLinkStateAttr {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            ETHTOOL_A_LINKSTATE_HEADER => {
                let mut attrs = Vec::new();
                let error_msg = "failed to parse link state header attributes";
                for nla in NlasIterator::new(payload).context(error_msg)? {
                    let parsed =
                        EthtoolHeaderAttr::parse(&nla).context(error_msg)?;
                    attrs.push(parsed);
                }
                Self::Header(attrs)
            }
            ETHTOOL_A_LINKSTATE_LINK => Self::Link(
                parse_u8(payload)
                    .context("Invalid ETHTOOL_A_LINKSTATE_LINK value")?
                    != 0,
            ),
            ETHTOOL_A_LINKSTATE_SQI => Self::Sqi(
                parse_u32(payload)
                    .context("Invalid ETHTOOL_A_LINKSTATE_SQI value")?,
            ),
            ETHTOOL_A_LINKSTATE_SQI_MAX => Self::SqiMax(
                parse_u32(payload)
                    .context("Invalid ETHTOOL_A_LINKSTATE_SQI_MAX value")?,
            ),
            ETHTOOL_A_LINKSTATE_EXT_STATE => Self::ExtState(
                parse_u8(payload)
                    .context("Invalid ETHTOOL_A_LINKSTATE_EXT_STATE value")?,
            ),
            ETHTOOL_A_LINKSTATE_EXT_SUBSTATE => {
                Self::ExtSubstate(parse_u8(payload).context(
                    "Invalid ETHTOOL_A_LINKSTATE_EXT_SUBSTATE value",
                )?)
            }
            ETHTOOL_A_LINKSTATE_EXT_DOWN_CNT => {
                Self::ExtDownCnt(parse_u32(payload).context(
                    "Invalid ETHTOOL_A_LINKSTATE_EXT_DOWN_CNT value",
                )?)
            }
            _ => Self::Other(
                DefaultNla::parse(buf).context("invalid NLA (unknown kind)")?,
            ),
        })
    }
}

pub(crate) fn parse_link_state_attrs(
    buffer: &[u8],
) -> Result<Vec<EthtoolAttr>, DecodeError> {
    let mut attrs = Vec::new();
    let error_msg = "Failed to parse ethtool link state message attributes";
    for nla in NlasIterator::new(buffer).context(error_msg)? {
        let parsed = EthtoolLinkStateAttr::parse(&nla).context(error_msg)?;
        attrs.push(EthtoolAttr::LinkState(parsed));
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
            EthtoolLinkStateAttr::parse(&nla).unwrap(),
            EthtoolLinkStateAttr::Link(true)
        );
    }
}
