// SPDX-License-Identifier: MIT

use netlink_packet_core::{
    append_u32, parse_u32, parse_u8, DecodeError, DefaultNla, EmitWriter,
    Emitable, EncodeError, ErrorContext, Nla, NlaBuffer, NlasIterator,
    Parseable, NLA_F_NESTED,
};

use crate::{EthtoolAttr, EthtoolHeaderAttr};

const ETHTOOL_A_MODULE_EEPROM_HEADER: u16 = 1;
const ETHTOOL_A_MODULE_EEPROM_OFFSET: u16 = 2;
const ETHTOOL_A_MODULE_EEPROM_LENGTH: u16 = 3;
const ETHTOOL_A_MODULE_EEPROM_PAGE: u16 = 4;
const ETHTOOL_A_MODULE_EEPROM_BANK: u16 = 5;
const ETHTOOL_A_MODULE_EEPROM_I2C_ADDRESS: u16 = 6;
const ETHTOOL_A_MODULE_EEPROM_DATA: u16 = 7;

#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum EthtoolModuleEepromAttr {
    Header(Vec<EthtoolHeaderAttr>),
    Offset(u32),
    Length(u32),
    Page(u8),
    Bank(u8),
    I2cAddress(u8),
    Data(Vec<u8>),
    Other(DefaultNla),
}

impl Nla for EthtoolModuleEepromAttr {
    fn kind(&self) -> u16 {
        match self {
            Self::Header(_) => ETHTOOL_A_MODULE_EEPROM_HEADER | NLA_F_NESTED,
            Self::Offset(_) => ETHTOOL_A_MODULE_EEPROM_OFFSET,
            Self::Length(_) => ETHTOOL_A_MODULE_EEPROM_LENGTH,
            Self::Page(_) => ETHTOOL_A_MODULE_EEPROM_PAGE,
            Self::Bank(_) => ETHTOOL_A_MODULE_EEPROM_BANK,
            Self::I2cAddress(_) => ETHTOOL_A_MODULE_EEPROM_I2C_ADDRESS,
            Self::Data(_) => ETHTOOL_A_MODULE_EEPROM_DATA,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Header(ref attrs) => attrs.emit_nested(out)?,
            Self::Data(d) => out.extend_from_slice(d),
            Self::Page(d) | Self::Bank(d) | Self::I2cAddress(d) => out.push(*d),
            Self::Offset(d) | Self::Length(d) => append_u32(out, *d),
            Self::Other(ref attr) => attr.emit_value(out)?,
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for EthtoolModuleEepromAttr {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            ETHTOOL_A_MODULE_EEPROM_HEADER => {
                let mut attrs = Vec::new();
                let error_msg =
                    "failed to parse module eeprom header attributes";
                for nla in NlasIterator::new(payload).context(error_msg)? {
                    let parsed =
                        EthtoolHeaderAttr::parse(&nla).context(error_msg)?;
                    attrs.push(parsed);
                }
                Self::Header(attrs)
            }
            ETHTOOL_A_MODULE_EEPROM_OFFSET => Self::Offset(
                parse_u32(payload)
                    .context("Invalid ETHTOOL_A_MODULE_EEPROM_OFFSET value")?,
            ),
            ETHTOOL_A_MODULE_EEPROM_LENGTH => Self::Length(
                parse_u32(payload)
                    .context("Invalid ETHTOOL_A_MODULE_EEPROM_LENGTH value")?,
            ),
            ETHTOOL_A_MODULE_EEPROM_PAGE => Self::Page(
                parse_u8(payload)
                    .context("Invalid ETHTOOL_A_MODULE_EEPROM_PAGE value")?,
            ),
            ETHTOOL_A_MODULE_EEPROM_BANK => Self::Bank(
                parse_u8(payload)
                    .context("Invalid ETHTOOL_A_MODULE_EEPROM_BANK value")?,
            ),
            ETHTOOL_A_MODULE_EEPROM_I2C_ADDRESS => {
                Self::I2cAddress(parse_u8(payload).context(
                    "Invalid ETHTOOL_A_MODULE_EEPROM_I2C_ADDRESS value",
                )?)
            }
            ETHTOOL_A_MODULE_EEPROM_DATA => Self::Data(Vec::from(payload)),
            kind => Self::Other(DefaultNla::parse(buf).context(format!(
                "invalid ethtool module eeprom NLA kind {kind}"
            ))?),
        })
    }
}

pub(crate) fn parse_module_eeprom_attrs(
    buffer: &[u8],
) -> Result<Vec<EthtoolAttr>, DecodeError> {
    let mut attrs = Vec::new();
    let error_msg = "Failed to parse ethtool module eeprom message attributes";
    for nla in NlasIterator::new(buffer).context(error_msg)? {
        let parsed = EthtoolModuleEepromAttr::parse(&nla).context(error_msg)?;
        attrs.push(EthtoolAttr::ModuleEeprom(parsed));
    }
    Ok(attrs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_attributes_round_trip() {
        for attr in [
            EthtoolModuleEepromAttr::Offset(128),
            EthtoolModuleEepromAttr::Length(64),
            EthtoolModuleEepromAttr::Page(3),
            EthtoolModuleEepromAttr::Bank(1),
            EthtoolModuleEepromAttr::I2cAddress(0x50),
        ] {
            let mut buffer = Vec::new();
            attr.emit(&mut buffer).unwrap();
            let nla = NlaBuffer::new(&buffer).unwrap();

            assert_eq!(EthtoolModuleEepromAttr::parse(&nla).unwrap(), attr);
        }
    }
}
