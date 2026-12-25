// SPDX-License-Identifier: MIT

use netlink_packet_core::{
    append_u32, parse_string, parse_u32, DecodeError, DefaultNla, EmitWriter,
    Emitable, EncodeError, EncodeErrorKind, ErrorContext, Nla, NlasIterator,
    Parseable, NLA_F_NESTED,
};

use crate::header::append_zero_ended_string;

const ETH_GSTRING_LEN: usize = 32;

const ETHTOOL_A_BITSET_NOMASK: u16 = 1;
const ETHTOOL_A_BITSET_SIZE: u16 = 2;
const ETHTOOL_A_BITSET_BITS: u16 = 3;
const ETHTOOL_A_BITSET_VALUE: u16 = 4;
const ETHTOOL_A_BITSET_MASK: u16 = 5;

const ETHTOOL_A_BITSET_BITS_BIT: u16 = 1;

const ETHTOOL_A_BITSET_BIT_INDEX: u16 = 1;
const ETHTOOL_A_BITSET_BIT_NAME: u16 = 2;
const ETHTOOL_A_BITSET_BIT_VALUE: u16 = 3;

#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct EthtoolBit {
    /// The bit index (`ETHTOOL_A_BITSET_BIT_INDEX`). The kernel always
    /// includes it in replies, while requests may identify a bit by its
    /// name only, see [`EthtoolBit::named`]. A bit needs an index, a name or
    /// both; if both are set, the kernel requires them to match.
    pub index: Option<u32>,
    /// The optional bit name. `None` means the kernel omitted
    /// `ETHTOOL_A_BITSET_BIT_NAME`; `Some("")` preserves a present but empty
    /// name. Emitting fails if the name contains a NUL byte or is longer
    /// than 32 bytes (`ETH_GSTRING_LEN`), as the kernel would silently
    /// truncate or never match it.
    pub name: Option<String>,
    /// Whether the bit is set (`ETHTOOL_A_BITSET_BIT_VALUE`). Bits listed in
    /// a no-mask bitset (`EthtoolBitsetValue::Bits { no_mask: true, .. }`)
    /// are set by definition, hence this is always `true` when parsed and
    /// bits with `false` are not emitted.
    pub value: bool,
    /// Unknown `ETHTOOL_A_BITSET_BIT_*` attributes, emitted after the known
    /// ones.
    pub other_attrs: Vec<DefaultNla>,
}

impl EthtoolBit {
    /// Create a bit with the given index, optional name and value.
    pub fn new(index: u32, name: Option<String>, value: bool) -> Self {
        Self {
            index: Some(index),
            name,
            value,
            other_attrs: Vec::new(),
        }
    }

    /// Create a bit identified by its name only, the kernel looks up the
    /// index.
    pub fn named(name: impl Into<String>, value: bool) -> Self {
        Self {
            index: None,
            name: Some(name.into()),
            value,
            other_attrs: Vec::new(),
        }
    }
}

#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum EthtoolBitsetValue {
    /// Verbose (bit-by-bit) bitset. When `no_mask` is false, the listed bits
    /// are the mask and [`EthtoolBit::value`] holds their values; when
    /// modifying a bitmap, only the listed bits are changed. When `no_mask`
    /// is true (`ETHTOOL_A_BITSET_NOMASK`), the listed bits are set and all
    /// other bits are cleared.
    Bits {
        bits: Vec<EthtoolBit>,
        no_mask: bool,
    },
    /// Compact (`ETHTOOL_FLAG_COMPACT_BITSETS`) bitmap words. When `mask` is
    /// `Some`, it is a value/mask pair and only the bits set in `mask` are
    /// changed. When `mask` is `None` (`ETHTOOL_A_BITSET_NOMASK`), the bits
    /// set in `value` are set and all other bits are cleared.
    Compact {
        value: Vec<u32>,
        mask: Option<Vec<u32>>,
    },
}

#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct EthtoolBitset {
    /// Number of bits in this bitset (`ETHTOOL_A_BITSET_SIZE`). The kernel
    /// ignores it in requests listing bits
    /// ([`EthtoolBitsetValue::Bits`]), e.g. bits created by
    /// [`EthtoolBit::named`].
    pub size: u32,
    pub value: EthtoolBitsetValue,
    /// Unknown `ETHTOOL_A_BITSET_*` attributes, emitted after the known ones.
    pub other_attrs: Vec<DefaultNla>,
}

impl EthtoolBitset {
    /// Create a bitset with the given size in bits and value.
    pub fn new(size: u32, value: EthtoolBitsetValue) -> Self {
        Self {
            size,
            value,
            other_attrs: Vec::new(),
        }
    }

    /// Iterate over the bits as resolved `(index, name, value)` tuples.
    ///
    /// Verbose bits are yielded as stored, except that bits without an index
    /// (name-only request bits) are skipped and an empty bit name is
    /// returned as `None`. Compact bitsets are expanded into individual bits
    /// with a synthesized index and no name.
    ///
    /// No-mask bitsets only yield set bits with `value` set to `true`.
    /// Masked bitsets yield every bit present in the mask, with `value`
    /// indicating whether the bit is set.
    pub fn iter_bits(
        &self,
    ) -> impl Iterator<Item = (u32, Option<&str>, bool)> + '_ {
        match &self.value {
            EthtoolBitsetValue::Bits { bits, no_mask } => BitsetBitIter::Bits {
                iter: bits.iter(),
                no_mask: *no_mask,
            },
            EthtoolBitsetValue::Compact { value, mask } => {
                BitsetBitIter::Compact {
                    value,
                    mask: mask.as_deref(),
                    word_index: 0,
                    bit_index: 0,
                }
            }
        }
    }

    pub(crate) fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let mut nomask = false;
        let mut size = 0u32;
        let mut bits = None;
        let mut value = None;
        let mut mask = None;
        let mut other_attrs = Vec::new();
        let error_msg = "failed to parse bitset attributes";
        for nla in NlasIterator::new(payload).context(error_msg)? {
            match nla.kind_bare() {
                ETHTOOL_A_BITSET_NOMASK => nomask = true,
                ETHTOOL_A_BITSET_SIZE => {
                    size = parse_u32(nla.value())
                        .context("Invalid ETHTOOL_A_BITSET_SIZE value")?
                }
                ETHTOOL_A_BITSET_BITS => {
                    bits = Some(parse_bits(nla.value())?);
                }
                ETHTOOL_A_BITSET_VALUE => {
                    value = Some(parse_u32_words(nla.value())?);
                }
                ETHTOOL_A_BITSET_MASK => {
                    mask = Some(parse_u32_words(nla.value())?);
                }
                _ => other_attrs.push(
                    DefaultNla::parse(&nla)
                        .context("invalid NLA (unknown kind)")?,
                ),
            }
        }
        let value = match (bits, value) {
            (Some(mut bits), _) if nomask => {
                // For bitsets without mask, only set bits are listed and
                // the kernel ignores ETHTOOL_A_BITSET_BIT_VALUE.
                for bit in bits.iter_mut() {
                    bit.value = true;
                }
                EthtoolBitsetValue::Bits {
                    bits,
                    no_mask: true,
                }
            }
            (Some(bits), _) => EthtoolBitsetValue::Bits {
                bits,
                no_mask: false,
            },
            (None, Some(value)) if nomask => {
                EthtoolBitsetValue::Compact { value, mask: None }
            }
            (None, Some(value)) => EthtoolBitsetValue::Compact {
                value,
                mask: Some(mask.unwrap_or_default()),
            },
            (None, None) => {
                return Err("Invalid bitset: neither BITS nor VALUE".into())
            }
        };
        Ok(Self {
            size,
            value,
            other_attrs,
        })
    }
}

enum BitsetBitIter<'a> {
    Bits {
        iter: std::slice::Iter<'a, EthtoolBit>,
        no_mask: bool,
    },
    Compact {
        value: &'a [u32],
        mask: Option<&'a [u32]>,
        word_index: usize,
        bit_index: u32,
    },
}

impl<'a> Iterator for BitsetBitIter<'a> {
    type Item = (u32, Option<&'a str>, bool);

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Bits { iter, no_mask } => loop {
                let bit = iter.next()?;
                if *no_mask && !bit.value {
                    continue;
                }
                let Some(index) = bit.index else {
                    continue;
                };
                let name = bit.name.as_deref().filter(|name| !name.is_empty());
                let value = if *no_mask { true } else { bit.value };
                return Some((index, name, value));
            },
            Self::Compact {
                value,
                mask,
                word_index,
                bit_index,
            } => loop {
                if *word_index >= value.len() {
                    return None;
                }
                if *bit_index >= u32::BITS {
                    *word_index += 1;
                    *bit_index = 0;
                    continue;
                }
                let word = value[*word_index];
                let bit = *bit_index;
                *bit_index += 1;
                let bit_mask = 1u32 << bit;
                let mask = *mask;
                let (selected, selected_value) = match mask {
                    Some(mask) => {
                        let word_mask =
                            mask.get(*word_index).copied().unwrap_or(0);
                        (word_mask & bit_mask != 0, word & bit_mask != 0)
                    }
                    None => {
                        let set = word & bit_mask != 0;
                        (set, true)
                    }
                };
                if selected {
                    let index = *word_index as u32 * u32::BITS + bit;
                    return Some((index, None, selected_value));
                }
            },
        }
    }
}

fn parse_bits(raw: &[u8]) -> Result<Vec<EthtoolBit>, DecodeError> {
    let error_msg = "Failed to parse ETHTOOL_A_BITSET_BITS attributes";
    let mut bits = Vec::new();
    for bit_nla in NlasIterator::new(raw).context(error_msg)? {
        match bit_nla.kind_bare() {
            ETHTOOL_A_BITSET_BITS_BIT => {
                bits.push(parse_bit(bit_nla.value())?);
            }
            // Like the kernel, reject anything else in this array of bits.
            kind => {
                return Err(format!(
                    "Invalid attribute {kind} in ETHTOOL_A_BITSET_BITS, only \
                     ETHTOOL_A_BITSET_BITS_BIT is allowed"
                )
                .into());
            }
        }
    }
    Ok(bits)
}

fn parse_bit(raw: &[u8]) -> Result<EthtoolBit, DecodeError> {
    let error_msg = "Failed to parse ETHTOOL_A_BITSET_BITS_BIT attributes";
    let mut bit = EthtoolBit::default();
    for nla in NlasIterator::new(raw).context(error_msg)? {
        let payload = nla.value();
        match nla.kind_bare() {
            ETHTOOL_A_BITSET_BIT_INDEX => {
                bit.index = Some(
                    parse_u32(payload)
                        .context("Invalid ETHTOOL_A_BITSET_BIT_INDEX value")?,
                );
            }
            ETHTOOL_A_BITSET_BIT_NAME => {
                bit.name = Some(
                    parse_string(payload)
                        .context("Invalid ETHTOOL_A_BITSET_BIT_NAME value")?,
                );
            }
            ETHTOOL_A_BITSET_BIT_VALUE => bit.value = true,
            _ => bit.other_attrs.push(
                DefaultNla::parse(&nla)
                    .context("invalid NLA (unknown kind)")?,
            ),
        }
    }
    if bit.index.is_none() && bit.name.is_none() {
        return Err("Invalid ETHTOOL_A_BITSET_BITS_BIT: neither \
                    ETHTOOL_A_BITSET_BIT_INDEX nor ETHTOOL_A_BITSET_BIT_NAME"
            .into());
    }
    Ok(bit)
}

fn parse_u32_words(raw: &[u8]) -> Result<Vec<u32>, DecodeError> {
    if raw.len() % 4 != 0 {
        return Err(format!(
            "Invalid bitmap length {}, not multiple of 4",
            raw.len()
        )
        .into());
    }
    Ok(raw
        .chunks_exact(4)
        .map(|w| u32::from_ne_bytes([w[0], w[1], w[2], w[3]]))
        .collect())
}

struct BitsetFlag(u16);

impl Nla for BitsetFlag {
    fn kind(&self) -> u16 {
        self.0
    }

    fn emit_value(&self, _out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        Ok(())
    }
}

struct BitsetU32(u16, u32);

impl Nla for BitsetU32 {
    fn kind(&self) -> u16 {
        self.0
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        append_u32(out, self.1);
        Ok(())
    }
}

struct BitsetStr<'a>(u16, &'a str);

impl Nla for BitsetStr<'_> {
    fn kind(&self) -> u16 {
        self.0
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        // The kernel only matches names of up to ETH_GSTRING_LEN bytes.
        append_zero_ended_string(out, self.1, ETH_GSTRING_LEN + 1, "bit name")
    }
}

struct BitsetWords<'a>(u16, &'a [u32]);

impl Nla for BitsetWords<'_> {
    fn kind(&self) -> u16 {
        self.0
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        for word in self.1 {
            append_u32(out, *word);
        }
        Ok(())
    }
}

struct BitsetBitNla<'a>(&'a EthtoolBit, bool);

impl Nla for BitsetBitNla<'_> {
    fn kind(&self) -> u16 {
        ETHTOOL_A_BITSET_BITS_BIT | NLA_F_NESTED
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        if self.0.index.is_none() && self.0.name.is_none() {
            return Err(EncodeError::new(
                EncodeErrorKind::InvalidValue,
                "bit has neither index nor name",
            ));
        }
        if let Some(index) = self.0.index {
            BitsetU32(ETHTOOL_A_BITSET_BIT_INDEX, index).emit_nested(out)?;
        }
        if let Some(name) = self.0.name.as_deref() {
            BitsetStr(ETHTOOL_A_BITSET_BIT_NAME, name).emit_nested(out)?;
        }
        if self.1 && self.0.value {
            BitsetFlag(ETHTOOL_A_BITSET_BIT_VALUE).emit_nested(out)?;
        }
        self.0.other_attrs.emit_nested(out)
    }
}

struct BitsetBitsNla<'a>(&'a [EthtoolBit], bool);

impl Nla for BitsetBitsNla<'_> {
    fn kind(&self) -> u16 {
        ETHTOOL_A_BITSET_BITS | NLA_F_NESTED
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let masked = self.1;
        // Without mask, the kernel sets every listed bit, so unset bits must
        // not be listed.
        for bit in self.0.iter().filter(|bit| masked || bit.value) {
            BitsetBitNla(bit, masked).emit_nested(out)?;
        }
        Ok(())
    }
}

impl Emitable for EthtoolBitset {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let no_mask = match &self.value {
            EthtoolBitsetValue::Bits { no_mask, .. } => *no_mask,
            EthtoolBitsetValue::Compact { mask, .. } => mask.is_none(),
        };
        if no_mask {
            BitsetFlag(ETHTOOL_A_BITSET_NOMASK).emit_nested(out)?;
        }
        BitsetU32(ETHTOOL_A_BITSET_SIZE, self.size).emit_nested(out)?;
        match &self.value {
            EthtoolBitsetValue::Bits { bits, no_mask } => {
                BitsetBitsNla(bits, !*no_mask).emit_nested(out)?;
            }
            EthtoolBitsetValue::Compact { value, mask } => {
                BitsetWords(ETHTOOL_A_BITSET_VALUE, value).emit_nested(out)?;
                if let Some(mask) = mask {
                    BitsetWords(ETHTOOL_A_BITSET_MASK, mask)
                        .emit_nested(out)?;
                }
            }
        }
        self.other_attrs.emit_nested(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn round_trip(bitset: &EthtoolBitset) -> EthtoolBitset {
        let mut buffer = Vec::new();
        bitset.emit(&mut buffer).unwrap();
        EthtoolBitset::parse(&buffer).unwrap()
    }

    fn bits(bits: Vec<EthtoolBit>, no_mask: bool) -> EthtoolBitsetValue {
        EthtoolBitsetValue::Bits { bits, no_mask }
    }

    #[test]
    fn nameless_bit_round_trips_without_name_attribute() {
        let bitset = EthtoolBitset::new(
            2,
            bits(vec![EthtoolBit::new(1, None, true)], true),
        );

        assert_eq!(round_trip(&bitset), bitset);
    }

    #[test]
    fn empty_bit_name_round_trips_as_present_attribute() {
        let bitset = EthtoolBitset::new(
            2,
            bits(vec![EthtoolBit::new(1, Some(String::new()), true)], true),
        );

        assert_eq!(round_trip(&bitset), bitset);
    }

    #[test]
    fn unset_bits_are_not_emitted_without_mask() {
        let bitset = EthtoolBitset::new(
            3,
            bits(
                vec![
                    EthtoolBit::new(0, None, false),
                    EthtoolBit::new(1, None, true),
                    EthtoolBit::new(2, None, false),
                ],
                true,
            ),
        );

        assert_eq!(
            round_trip(&bitset),
            EthtoolBitset::new(
                3,
                bits(vec![EthtoolBit::new(1, None, true)], true),
            )
        );
    }

    #[test]
    fn unknown_attributes_round_trip() {
        let raw = [
            8, 0, 2, 0, 2, 0, 0, 0, // ETHTOOL_A_BITSET_SIZE
            28, 0, 3, 0x80, // ETHTOOL_A_BITSET_BITS
            24, 0, 1, 0x80, // ETHTOOL_A_BITSET_BITS_BIT
            8, 0, 1, 0, 1, 0, 0, 0, // ETHTOOL_A_BITSET_BIT_INDEX
            4, 0, 3, 0, // ETHTOOL_A_BITSET_BIT_VALUE
            8, 0, 9, 0, 42, 0, 0, 0, // Unknown bit attribute
            8, 0, 9, 0, 7, 0, 0, 0, // Unknown bitset attribute
        ];
        let mut bit = EthtoolBit::new(1, None, true);
        bit.other_attrs = vec![DefaultNla::new(9, vec![42, 0, 0, 0])];
        let mut expected = EthtoolBitset::new(2, bits(vec![bit], false));
        expected.other_attrs = vec![DefaultNla::new(9, vec![7, 0, 0, 0])];

        let bitset = EthtoolBitset::parse(&raw).unwrap();
        assert_eq!(bitset, expected);

        let mut buffer = Vec::new();
        bitset.emit(&mut buffer).unwrap();
        assert_eq!(buffer, raw);
    }

    #[test]
    fn non_bit_attribute_in_bits_is_rejected() {
        let raw = [
            8, 0, 2, 0, 2, 0, 0, 0, // ETHTOOL_A_BITSET_SIZE
            12, 0, 3, 0x80, // ETHTOOL_A_BITSET_BITS
            8, 0, 2, 0, 1, 0, 0, 0, // Not ETHTOOL_A_BITSET_BITS_BIT
        ];

        assert!(EthtoolBitset::parse(&raw).is_err());
    }

    fn emit_bit_name(name: &str) -> Result<(), EncodeError> {
        let bitset = EthtoolBitset::new(
            1,
            bits(vec![EthtoolBit::new(0, Some(name.to_string()), true)], true),
        );
        bitset.emit(&mut Vec::new())
    }

    #[test]
    fn bit_name_with_nul_byte_is_rejected() {
        assert!(emit_bit_name("tx\0rx").is_err());
    }

    #[test]
    fn bit_name_longer_than_eth_gstring_len_is_rejected() {
        assert!(emit_bit_name(&"a".repeat(ETH_GSTRING_LEN)).is_ok());
        assert!(emit_bit_name(&"a".repeat(ETH_GSTRING_LEN + 1)).is_err());
    }

    #[test]
    fn name_only_bit_round_trips_without_index() {
        let bitset = EthtoolBitset::new(
            0,
            bits(vec![EthtoolBit::named("rx-gro", false)], false),
        );

        assert_eq!(round_trip(&bitset), bitset);
    }

    #[test]
    fn bit_without_index_and_name_is_rejected() {
        let bitset =
            EthtoolBitset::new(1, bits(vec![EthtoolBit::default()], false));
        assert!(bitset.emit(&mut Vec::new()).is_err());

        let raw = [
            8, 0, 2, 0, 1, 0, 0, 0, // ETHTOOL_A_BITSET_SIZE
            12, 0, 3, 0x80, // ETHTOOL_A_BITSET_BITS
            8, 0, 1, 0x80, // ETHTOOL_A_BITSET_BITS_BIT
            4, 0, 3, 0, // ETHTOOL_A_BITSET_BIT_VALUE
        ];
        assert!(EthtoolBitset::parse(&raw).is_err());
    }

    #[test]
    fn iter_bits_yields_verbose_bits() {
        let bitset = EthtoolBitset::new(
            4,
            bits(
                vec![
                    EthtoolBit::named("name-only", true),
                    EthtoolBit::new(1, Some("rx-gro".to_string()), true),
                    EthtoolBit::new(2, Some(String::new()), false),
                    EthtoolBit::new(3, None, false),
                ],
                false,
            ),
        );

        assert_eq!(
            bitset.iter_bits().collect::<Vec<_>>(),
            vec![
                (1, Some("rx-gro"), true),
                (2, None, false),
                (3, None, false),
            ]
        );
    }

    #[test]
    fn iter_bits_yields_only_set_bits_without_mask() {
        let bitset = EthtoolBitset::new(
            4,
            bits(
                vec![
                    EthtoolBit::new(0, None, false),
                    EthtoolBit::new(1, Some("rx-gro".to_string()), true),
                    EthtoolBit::new(2, Some(String::new()), true),
                ],
                true,
            ),
        );

        assert_eq!(
            bitset.iter_bits().collect::<Vec<_>>(),
            vec![(1, Some("rx-gro"), true), (2, None, true)]
        );
    }

    #[test]
    fn iter_bits_expands_masked_compact_bitset() {
        let bitset = EthtoolBitset::new(
            40,
            EthtoolBitsetValue::Compact {
                value: vec![0b101, 0],
                mask: Some(vec![0b111, 0b10]),
            },
        );

        assert_eq!(
            bitset.iter_bits().collect::<Vec<_>>(),
            vec![
                (0, None, true),
                (1, None, false),
                (2, None, true),
                (33, None, false),
            ]
        );

        let empty_mask = EthtoolBitset::new(
            1,
            EthtoolBitsetValue::Compact {
                value: vec![1],
                mask: Some(vec![]),
            },
        );
        assert_eq!(empty_mask.iter_bits().next(), None);
    }

    #[test]
    fn iter_bits_expands_compact_no_mask_bitset() {
        let bitset = EthtoolBitset::new(
            40,
            EthtoolBitsetValue::Compact {
                value: vec![0b101, 1],
                mask: None,
            },
        );

        assert_eq!(
            bitset.iter_bits().collect::<Vec<_>>(),
            vec![(0, None, true), (2, None, true), (32, None, true)]
        );
    }
}
