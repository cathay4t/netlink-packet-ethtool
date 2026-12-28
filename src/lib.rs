// SPDX-License-Identifier: MIT

//! The `netlink-packet-ethtool` crate provides Rust types for parsing and
//! emitting Linux ethtool generic netlink packets.
//!
//! The top-level [`EthtoolMessage`] type combines an [`EthtoolCmd`] with its
//! [`EthtoolAttr`] attributes. Each ethtool subsystem has its own attribute
//! type, such as [`EthtoolPauseAttr`] or [`EthtoolFeatureAttr`], and the
//! [`EthtoolHeaderAttr`] attributes identify the target network interface.
//! Unknown attributes are preserved as raw attributes.
//!
//! To communicate with the kernel, use the
//! [`ethtool`](https://crates.io/crates/ethtool) crate.

mod bitset;
mod channel;
mod coalesce;
mod eeprom;
mod feature;
mod fec;
mod header;
mod link_mode;
mod link_state;
mod message;
mod pause;
mod ring;
// test data are using hard coded little endian byte order, not for big-endian
#[cfg(not(target_endian = "big"))]
#[cfg(test)]
mod tests;
mod tsinfo;

pub use self::{
    bitset::{EthtoolBit, EthtoolBitset, EthtoolBitsetValue},
    channel::EthtoolChannelAttr,
    coalesce::{
        EthtoolCoalesceAttr, EthtoolCoalesceIrqModerationAttr,
        EthtoolCoalesceProfileAttr,
    },
    eeprom::EthtoolModuleEepromAttr,
    feature::EthtoolFeatureAttr,
    fec::{EthtoolFecAttr, EthtoolFecMode, EthtoolFecStatAttr},
    header::{EthtoolHeaderAttr, EthtoolHeaderFlags},
    link_mode::{
        EthtoolLinkModeAttr, EthtoolLinkModeControllerSubordinateCfg,
        EthtoolLinkModeControllerSubordinateState, EthtoolLinkModeDuplex,
        EthtoolLinkModeRateMatching,
    },
    link_state::EthtoolLinkStateAttr,
    message::{EthtoolAttr, EthtoolCmd, EthtoolMessage},
    pause::{EthtoolMacStatsSrc, EthtoolPauseAttr, EthtoolPauseStatAttr},
    ring::{EthtoolRingAttr, EthtoolTcpDataSplit},
    tsinfo::EthtoolTsInfoAttr,
};
