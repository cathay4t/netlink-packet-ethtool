// SPDX-License-Identifier: MIT

use bitflags::bitflags;
use netlink_packet_core::{
    append_u32, parse_string, parse_u32, DecodeError, DefaultNla, EmitWriter,
    EncodeError, EncodeErrorKind, ErrorContext, Nla, NlaBuffer, Parseable,
};

pub(crate) const ALTIFNAMSIZ: usize = 128;
const ETHTOOL_A_HEADER_DEV_INDEX: u16 = 1;
const ETHTOOL_A_HEADER_DEV_NAME: u16 = 2;
const ETHTOOL_A_HEADER_FLAGS: u16 = 3;

const ETHTOOL_FLAG_COMPACT_BITSETS: u32 = 1 << 0;
const ETHTOOL_FLAG_OMIT_REPLY: u32 = 1 << 1;
const ETHTOOL_FLAG_STATS: u32 = 1 << 2;

bitflags! {
    /// Flags of the ethtool request header (`ETHTOOL_A_HEADER_FLAGS`).
    ///
    /// Unknown bits are retained when parsing.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    #[non_exhaustive]
    pub struct EthtoolHeaderFlags: u32 {
        /// Use compact format bitsets in the reply.
        const CompactBitsets = ETHTOOL_FLAG_COMPACT_BITSETS;
        /// Omit the optional reply of `SET` and `ACT` requests.
        const OmitReply = ETHTOOL_FLAG_OMIT_REPLY;
        /// Include optional device statistics in the reply.
        const Stats = ETHTOOL_FLAG_STATS;
        const _ = !0;
    }
}

#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum EthtoolHeaderAttr {
    DevIndex(u32),
    DevName(String),
    Flags(EthtoolHeaderFlags),
    Other(DefaultNla),
}

impl Nla for EthtoolHeaderAttr {
    fn kind(&self) -> u16 {
        match self {
            Self::DevIndex(_) => ETHTOOL_A_HEADER_DEV_INDEX,
            Self::DevName(_) => ETHTOOL_A_HEADER_DEV_NAME,
            Self::Flags(_) => ETHTOOL_A_HEADER_FLAGS,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::DevIndex(value) => append_u32(out, *value),
            Self::Flags(flags) => append_u32(out, flags.bits()),
            Self::DevName(s) => {
                append_zero_ended_string(
                    out,
                    s,
                    ALTIFNAMSIZ,
                    "interface name",
                )?;
            }
            Self::Other(ref attr) => attr.emit_value(out)?,
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for EthtoolHeaderAttr {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            ETHTOOL_A_HEADER_DEV_INDEX => Self::DevIndex(
                parse_u32(payload)
                    .context("invalid ETHTOOL_A_HEADER_DEV_INDEX value")?,
            ),
            ETHTOOL_A_HEADER_FLAGS => {
                Self::Flags(EthtoolHeaderFlags::from_bits_retain(
                    parse_u32(payload)
                        .context("invalid ETHTOOL_A_HEADER_FLAGS value")?,
                ))
            }
            ETHTOOL_A_HEADER_DEV_NAME => Self::DevName(
                parse_string(payload)
                    .context("invalid ETHTOOL_A_HEADER_DEV_NAME value")?,
            ),
            _ => Self::Other(
                DefaultNla::parse(buf).context("invalid NLA (unknown kind)")?,
            ),
        })
    }
}

/// Append `src` with a trailing NUL, rejecting strings the kernel would
/// silently truncate (interior NUL) or reject (`max_size` includes the NUL).
/// `what` names the string in error messages.
pub(crate) fn append_zero_ended_string(
    out: &mut EmitWriter<'_>,
    src: &str,
    max_size: usize,
    what: &str,
) -> Result<(), EncodeError> {
    let bytes = src.as_bytes();
    if bytes.contains(&0) {
        return Err(EncodeError::new(
            EncodeErrorKind::InvalidValue,
            format!("{what} {src:?} contains a NUL byte"),
        ));
    }
    if bytes.len() + 1 > max_size {
        return Err(EncodeError::too_large(format!(
            "{what} {src:?} is {} bytes, the maximum is {} bytes",
            bytes.len(),
            max_size - 1
        )));
    }
    out.extend_from_slice(bytes);
    out.push(0);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dev_name_rejects_nul_byte() {
        let header = EthtoolHeaderAttr::DevName("eth0\0eth1".to_string());
        let mut out = Vec::new();

        assert!(header.emit(&mut out).is_err());
        assert!(out.is_empty());
    }

    #[test]
    fn dev_name_rejects_name_that_does_not_fit() {
        let header = EthtoolHeaderAttr::DevName("a".repeat(ALTIFNAMSIZ));
        let mut out = Vec::new();

        assert!(header.emit(&mut out).is_err());
        assert!(out.is_empty());
    }

    #[test]
    fn flags_round_trip_with_unknown_bits() {
        let header = EthtoolHeaderAttr::Flags(
            EthtoolHeaderFlags::CompactBitsets
                | EthtoolHeaderFlags::Stats
                | EthtoolHeaderFlags::from_bits_retain(1 << 31),
        );
        let mut out = Vec::new();
        header.emit(&mut out).unwrap();
        let nla = NlaBuffer::new(&out).unwrap();

        assert_eq!(EthtoolHeaderAttr::parse(&nla).unwrap(), header);
    }
}
