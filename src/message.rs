// SPDX-License-Identifier: MIT

use netlink_packet_core::{
    DecodeError, DefaultNla, EmitWriter, Emitable, EncodeError, ErrorContext,
    Nla, NlasIterator, Parseable, ParseableParametrized,
};
use netlink_packet_generic::{GenlFamily, GenlHeader};

use crate::{
    channel::{parse_channel_attrs, EthtoolChannelAttr},
    coalesce::{parse_coalesce_attrs, EthtoolCoalesceAttr},
    eeprom::{parse_module_eeprom_attrs, EthtoolModuleEepromAttr},
    feature::{parse_feature_attrs, EthtoolFeatureAttr},
    fec::{parse_fec_attrs, EthtoolFecAttr},
    link_mode::{parse_link_mode_attrs, EthtoolLinkModeAttr},
    link_state::{parse_link_state_attrs, EthtoolLinkStateAttr},
    pause::{parse_pause_attrs, EthtoolPauseAttr},
    ring::{parse_ring_attrs, EthtoolRingAttr},
    tsinfo::{parse_tsinfo_attrs, EthtoolTsInfoAttr},
};

const ETHTOOL_MSG_PAUSE_GET: u8 = 21;
/// The kernel uses the same numeric value for the `GET_REPLY` (kernel
/// namespace) and the `SET` (user namespace) command.
const ETHTOOL_MSG_PAUSE_SET: u8 = 22;
const ETHTOOL_MSG_PAUSE_GET_REPLY: u8 = 22;
const ETHTOOL_MSG_PAUSE_NTF: u8 = 23;
const ETHTOOL_MSG_FEATURES_GET: u8 = 11;
const ETHTOOL_MSG_FEATURES_SET: u8 = 12;
const ETHTOOL_MSG_FEATURES_GET_REPLY: u8 = 11;
/// The kernel uses the same numeric value for `FEATURES_SET_REPLY` and
/// `FEATURES_SET`.
const ETHTOOL_MSG_FEATURES_SET_REPLY: u8 = 12;
const ETHTOOL_MSG_FEATURES_NTF: u8 = 13;
const ETHTOOL_MSG_LINKMODES_GET: u8 = 4;
/// The kernel uses the same numeric value for `LINKMODES_GET_REPLY` and
/// `LINKMODES_GET`.
const ETHTOOL_MSG_LINKMODES_GET_REPLY: u8 = 4;
/// The kernel uses the same numeric value for `LINKMODES_NTF` and
/// `LINKMODES_SET`.
const ETHTOOL_MSG_LINKMODES_SET: u8 = 5;
const ETHTOOL_MSG_LINKMODES_NTF: u8 = 5;
const ETHTOOL_MSG_LINKSTATE_GET: u8 = 6;
/// The kernel uses the same numeric value for `LINKSTATE_GET_REPLY` (kernel
/// namespace) and `LINKSTATE_GET` (user namespace) command.
const ETHTOOL_MSG_LINKSTATE_GET_REPLY: u8 = 6;
const ETHTOOL_MSG_RINGS_GET: u8 = 15;
const ETHTOOL_MSG_RINGS_SET: u8 = 16;
const ETHTOOL_MSG_RINGS_GET_REPLY: u8 = 16;
const ETHTOOL_MSG_RINGS_NTF: u8 = 17;
const ETHTOOL_MSG_COALESCE_GET: u8 = 19;
const ETHTOOL_MSG_COALESCE_SET: u8 = 20;
const ETHTOOL_MSG_COALESCE_GET_REPLY: u8 = 20;
const ETHTOOL_MSG_COALESCE_NTF: u8 = 21;
const ETHTOOL_MSG_TSINFO_GET: u8 = 25;
const ETHTOOL_MSG_TSINFO_GET_REPLY: u8 = 26;
const ETHTOOL_MSG_FEC_GET: u8 = 29;
const ETHTOOL_MSG_FEC_SET: u8 = 30;
const ETHTOOL_MSG_FEC_GET_REPLY: u8 = 30;
const ETHTOOL_MSG_FEC_NTF: u8 = 31;
const ETHTOOL_MSG_CHANNELS_GET: u8 = 17;
const ETHTOOL_MSG_CHANNELS_GET_REPLY: u8 = 18;
const ETHTOOL_MSG_CHANNELS_SET: u8 = 18;
const ETHTOOL_MSG_CHANNELS_NTF: u8 = 19;
const ETHTOOL_MSG_MODULE_EEPROM_GET: u8 = 31;
const ETHTOOL_MSG_MODULE_EEPROM_GET_REPLY: u8 = 32;

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[non_exhaustive]
pub enum EthtoolCmd {
    PauseGet,
    PauseGetReply,
    PauseSet,
    PauseNotify,
    FeatureGet,
    FeatureGetReply,
    FeatureSet,
    FeatureSetReply,
    FeatureNotify,
    LinkModeGet,
    LinkModeGetReply,
    LinkModeSet,
    LinkModeNotify,
    LinkStateGet,
    LinkStateGetReply,
    RingGet,
    RingGetReply,
    RingSet,
    RingNotify,
    CoalesceGet,
    CoalesceGetReply,
    CoalesceSet,
    CoalesceNotify,
    TsInfoGet,
    TsInfoGetReply,
    FecGet,
    FecGetReply,
    FecSet,
    FecNotify,
    ChannelGet,
    ChannelGetReply,
    ChannelSet,
    ChannelNotify,
    ModuleEepromGet,
    ModuleEepromGetReply,
    /// Command unknown to this crate, e.g. a notification. Parsed values
    /// are in the kernel to user space command namespace, which overlaps
    /// with the user to kernel space one. Its attributes are held as
    /// [`EthtoolAttr::Other`].
    Other(u8),
}

impl From<EthtoolCmd> for u8 {
    fn from(cmd: EthtoolCmd) -> Self {
        match cmd {
            EthtoolCmd::PauseGet => ETHTOOL_MSG_PAUSE_GET,
            EthtoolCmd::PauseGetReply => ETHTOOL_MSG_PAUSE_GET_REPLY,
            EthtoolCmd::PauseSet => ETHTOOL_MSG_PAUSE_SET,
            EthtoolCmd::PauseNotify => ETHTOOL_MSG_PAUSE_NTF,
            EthtoolCmd::FeatureGet => ETHTOOL_MSG_FEATURES_GET,
            EthtoolCmd::FeatureGetReply => ETHTOOL_MSG_FEATURES_GET_REPLY,
            EthtoolCmd::FeatureSet => ETHTOOL_MSG_FEATURES_SET,
            EthtoolCmd::FeatureSetReply => ETHTOOL_MSG_FEATURES_SET_REPLY,
            EthtoolCmd::FeatureNotify => ETHTOOL_MSG_FEATURES_NTF,
            EthtoolCmd::LinkModeGet => ETHTOOL_MSG_LINKMODES_GET,
            EthtoolCmd::LinkModeGetReply => ETHTOOL_MSG_LINKMODES_GET_REPLY,
            EthtoolCmd::LinkModeSet => ETHTOOL_MSG_LINKMODES_SET,
            EthtoolCmd::LinkModeNotify => ETHTOOL_MSG_LINKMODES_NTF,
            EthtoolCmd::LinkStateGet => ETHTOOL_MSG_LINKSTATE_GET,
            EthtoolCmd::LinkStateGetReply => ETHTOOL_MSG_LINKSTATE_GET_REPLY,
            EthtoolCmd::RingGet => ETHTOOL_MSG_RINGS_GET,
            EthtoolCmd::RingGetReply => ETHTOOL_MSG_RINGS_GET_REPLY,
            EthtoolCmd::RingSet => ETHTOOL_MSG_RINGS_SET,
            EthtoolCmd::RingNotify => ETHTOOL_MSG_RINGS_NTF,
            EthtoolCmd::CoalesceGet => ETHTOOL_MSG_COALESCE_GET,
            EthtoolCmd::CoalesceGetReply => ETHTOOL_MSG_COALESCE_GET_REPLY,
            EthtoolCmd::CoalesceSet => ETHTOOL_MSG_COALESCE_SET,
            EthtoolCmd::CoalesceNotify => ETHTOOL_MSG_COALESCE_NTF,
            EthtoolCmd::TsInfoGet => ETHTOOL_MSG_TSINFO_GET,
            EthtoolCmd::TsInfoGetReply => ETHTOOL_MSG_TSINFO_GET_REPLY,
            EthtoolCmd::FecGet => ETHTOOL_MSG_FEC_GET,
            EthtoolCmd::FecGetReply => ETHTOOL_MSG_FEC_GET_REPLY,
            EthtoolCmd::FecSet => ETHTOOL_MSG_FEC_SET,
            EthtoolCmd::FecNotify => ETHTOOL_MSG_FEC_NTF,
            EthtoolCmd::ChannelGet => ETHTOOL_MSG_CHANNELS_GET,
            EthtoolCmd::ChannelGetReply => ETHTOOL_MSG_CHANNELS_GET_REPLY,
            EthtoolCmd::ChannelSet => ETHTOOL_MSG_CHANNELS_SET,
            EthtoolCmd::ChannelNotify => ETHTOOL_MSG_CHANNELS_NTF,
            EthtoolCmd::ModuleEepromGet => ETHTOOL_MSG_MODULE_EEPROM_GET,
            EthtoolCmd::ModuleEepromGetReply => {
                ETHTOOL_MSG_MODULE_EEPROM_GET_REPLY
            }
            EthtoolCmd::Other(cmd) => cmd,
        }
    }
}

#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum EthtoolAttr {
    Pause(EthtoolPauseAttr),
    Feature(EthtoolFeatureAttr),
    LinkMode(EthtoolLinkModeAttr),
    LinkState(EthtoolLinkStateAttr),
    Ring(EthtoolRingAttr),
    Coalesce(EthtoolCoalesceAttr),
    TsInfo(EthtoolTsInfoAttr),
    Fec(EthtoolFecAttr),
    Channel(EthtoolChannelAttr),
    ModuleEeprom(EthtoolModuleEepromAttr),
    /// Attribute of an [`EthtoolCmd::Other`] message.
    Other(DefaultNla),
}

impl Nla for EthtoolAttr {
    fn kind(&self) -> u16 {
        match self {
            Self::Pause(attr) => attr.kind(),
            Self::Feature(attr) => attr.kind(),
            Self::LinkMode(attr) => attr.kind(),
            Self::LinkState(attr) => attr.kind(),
            Self::Ring(attr) => attr.kind(),
            Self::Coalesce(attr) => attr.kind(),
            Self::TsInfo(attr) => attr.kind(),
            Self::Fec(attr) => attr.kind(),
            Self::Channel(attr) => attr.kind(),
            Self::ModuleEeprom(attr) => attr.kind(),
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Pause(attr) => attr.emit_value(out),
            Self::Feature(attr) => attr.emit_value(out),
            Self::LinkMode(attr) => attr.emit_value(out),
            Self::LinkState(attr) => attr.emit_value(out),
            Self::Ring(attr) => attr.emit_value(out),
            Self::Coalesce(attr) => attr.emit_value(out),
            Self::TsInfo(attr) => attr.emit_value(out),
            Self::Fec(attr) => attr.emit_value(out),
            Self::Channel(attr) => attr.emit_value(out),
            Self::ModuleEeprom(attr) => attr.emit_value(out),
            Self::Other(attr) => attr.emit_value(out),
        }
    }
}

#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct EthtoolMessage {
    pub cmd: EthtoolCmd,
    pub attrs: Vec<EthtoolAttr>,
}

impl GenlFamily for EthtoolMessage {
    fn family_name() -> &'static str {
        "ethtool"
    }

    fn outbound_version() -> u8 {
        1
    }

    fn command(&self) -> u8 {
        self.cmd.into()
    }
}

impl EthtoolMessage {
    pub fn new(cmd: EthtoolCmd, attrs: Vec<EthtoolAttr>) -> Self {
        Self { cmd, attrs }
    }
}

impl Emitable for EthtoolMessage {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        self.attrs.emit_nested(out)
    }
}

impl ParseableParametrized<[u8], GenlHeader> for EthtoolMessage {
    fn parse_with_param(
        buffer: &[u8],
        header: GenlHeader,
    ) -> Result<Self, DecodeError> {
        Ok(match header.cmd {
            ETHTOOL_MSG_PAUSE_GET_REPLY => Self {
                cmd: EthtoolCmd::PauseGetReply,
                attrs: parse_pause_attrs(buffer)?,
            },
            ETHTOOL_MSG_PAUSE_NTF => Self {
                cmd: EthtoolCmd::PauseNotify,
                attrs: parse_pause_attrs(buffer)?,
            },
            ETHTOOL_MSG_FEATURES_GET_REPLY => Self {
                cmd: EthtoolCmd::FeatureGetReply,
                attrs: parse_feature_attrs(buffer)?,
            },
            ETHTOOL_MSG_FEATURES_SET_REPLY => Self {
                cmd: EthtoolCmd::FeatureSetReply,
                attrs: parse_feature_attrs(buffer)?,
            },
            ETHTOOL_MSG_FEATURES_NTF => Self {
                cmd: EthtoolCmd::FeatureNotify,
                attrs: parse_feature_attrs(buffer)?,
            },
            ETHTOOL_MSG_LINKMODES_GET_REPLY => Self {
                cmd: EthtoolCmd::LinkModeGetReply,
                attrs: parse_link_mode_attrs(buffer)?,
            },
            ETHTOOL_MSG_LINKMODES_NTF => Self {
                cmd: EthtoolCmd::LinkModeNotify,
                attrs: parse_link_mode_attrs(buffer)?,
            },
            ETHTOOL_MSG_LINKSTATE_GET_REPLY => Self {
                cmd: EthtoolCmd::LinkStateGetReply,
                attrs: parse_link_state_attrs(buffer)?,
            },
            ETHTOOL_MSG_RINGS_GET_REPLY => Self {
                cmd: EthtoolCmd::RingGetReply,
                attrs: parse_ring_attrs(buffer)?,
            },
            ETHTOOL_MSG_RINGS_NTF => Self {
                cmd: EthtoolCmd::RingNotify,
                attrs: parse_ring_attrs(buffer)?,
            },
            ETHTOOL_MSG_COALESCE_GET_REPLY => Self {
                cmd: EthtoolCmd::CoalesceGetReply,
                attrs: parse_coalesce_attrs(buffer)?,
            },
            ETHTOOL_MSG_COALESCE_NTF => Self {
                cmd: EthtoolCmd::CoalesceNotify,
                attrs: parse_coalesce_attrs(buffer)?,
            },
            ETHTOOL_MSG_TSINFO_GET_REPLY => Self {
                cmd: EthtoolCmd::TsInfoGetReply,
                attrs: parse_tsinfo_attrs(buffer)?,
            },
            ETHTOOL_MSG_FEC_GET_REPLY => Self {
                cmd: EthtoolCmd::FecGetReply,
                attrs: parse_fec_attrs(buffer)?,
            },
            ETHTOOL_MSG_FEC_NTF => Self {
                cmd: EthtoolCmd::FecNotify,
                attrs: parse_fec_attrs(buffer)?,
            },
            ETHTOOL_MSG_CHANNELS_GET_REPLY => Self {
                cmd: EthtoolCmd::ChannelGetReply,
                attrs: parse_channel_attrs(buffer)?,
            },
            ETHTOOL_MSG_CHANNELS_NTF => Self {
                cmd: EthtoolCmd::ChannelNotify,
                attrs: parse_channel_attrs(buffer)?,
            },
            ETHTOOL_MSG_MODULE_EEPROM_GET_REPLY => Self {
                cmd: EthtoolCmd::ModuleEepromGetReply,
                attrs: parse_module_eeprom_attrs(buffer)?,
            },
            cmd => Self {
                cmd: EthtoolCmd::Other(cmd),
                attrs: parse_other_attrs(buffer)?,
            },
        })
    }
}

fn parse_other_attrs(buffer: &[u8]) -> Result<Vec<EthtoolAttr>, DecodeError> {
    let mut attrs = Vec::new();
    let error_msg = "Failed to parse ethtool message attributes";
    for nla in NlasIterator::new(buffer).context(error_msg)? {
        let parsed = DefaultNla::parse(&nla).context(error_msg)?;
        attrs.push(EthtoolAttr::Other(parsed));
    }
    Ok(attrs)
}
