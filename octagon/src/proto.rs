// Automatically generated rust module for 'octagon.proto' file

#![allow(non_snake_case)]
#![allow(non_upper_case_globals)]
#![allow(non_camel_case_types)]
#![allow(unused_imports)]
#![allow(unknown_lints)]
#![allow(clippy::all)]
#![cfg_attr(rustfmt, rustfmt_skip)]


use quick_protobuf::{MessageInfo, MessageRead, MessageWrite, BytesReader, Writer, WriterBackend, Result};
use quick_protobuf::sizeofs::*;
use super::*;

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum SupportType {
    Unknown = 0,
    Supported = 1,
    NotSupported = 2,
}

impl Default for SupportType {
    fn default() -> Self {
        SupportType::Unknown
    }
}

impl From<i32> for SupportType {
    fn from(i: i32) -> Self {
        match i {
            0 => SupportType::Unknown,
            1 => SupportType::Supported,
            2 => SupportType::NotSupported,
            _ => Self::default(),
        }
    }
}

impl<'a> From<&'a str> for SupportType {
    fn from(s: &'a str) -> Self {
        match s {
            "Unknown" => SupportType::Unknown,
            "Supported" => SupportType::Supported,
            "NotSupported" => SupportType::NotSupported,
            _ => Self::default(),
        }
    }
}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct PeerPermanentInfo {
    pub epoch: Option<u64>,
    pub signing_pub_key: Option<Vec<u8>>,
    pub encryption_pub_key: Option<Vec<u8>>,
    pub machine_id: Option<String>,
    pub model_id: Option<String>,
    pub creation_time: Option<u64>,
}

impl<'a> MessageRead<'a> for PeerPermanentInfo {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(8) => msg.epoch = Some(r.read_uint64(bytes)?),
                Ok(18) => msg.signing_pub_key = Some(r.read_bytes(bytes)?.to_owned()),
                Ok(26) => msg.encryption_pub_key = Some(r.read_bytes(bytes)?.to_owned()),
                Ok(34) => msg.machine_id = Some(r.read_string(bytes)?.to_owned()),
                Ok(42) => msg.model_id = Some(r.read_string(bytes)?.to_owned()),
                Ok(48) => msg.creation_time = Some(r.read_uint64(bytes)?),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for PeerPermanentInfo {
    fn get_size(&self) -> usize {
        0
        + self.epoch.as_ref().map_or(0, |m| 1 + sizeof_varint(*(m) as u64))
        + self.signing_pub_key.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
        + self.encryption_pub_key.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
        + self.machine_id.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
        + self.model_id.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
        + self.creation_time.as_ref().map_or(0, |m| 1 + sizeof_varint(*(m) as u64))
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if let Some(ref s) = self.epoch { w.write_with_tag(8, |w| w.write_uint64(*s))?; }
        if let Some(ref s) = self.signing_pub_key { w.write_with_tag(18, |w| w.write_bytes(&**s))?; }
        if let Some(ref s) = self.encryption_pub_key { w.write_with_tag(26, |w| w.write_bytes(&**s))?; }
        if let Some(ref s) = self.machine_id { w.write_with_tag(34, |w| w.write_string(&**s))?; }
        if let Some(ref s) = self.model_id { w.write_with_tag(42, |w| w.write_string(&**s))?; }
        if let Some(ref s) = self.creation_time { w.write_with_tag(48, |w| w.write_uint64(*s))?; }
        Ok(())
    }
}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct PeerStableInfo {
    pub clock: Option<u64>,
    pub frozen_policy_version: Option<u64>,
    pub frozen_policy_hash: Option<String>,
    pub os_version: Option<String>,
    pub device_name: Option<String>,
    pub serial_number: Option<String>,
    pub flexible_policy_version: Option<u64>,
    pub flexible_policy_hash: Option<String>,
    pub user_controllable_view_status: Option<i32>,
}

impl<'a> MessageRead<'a> for PeerStableInfo {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(8) => msg.clock = Some(r.read_uint64(bytes)?),
                Ok(16) => msg.frozen_policy_version = Some(r.read_uint64(bytes)?),
                Ok(26) => msg.frozen_policy_hash = Some(r.read_string(bytes)?.to_owned()),
                Ok(42) => msg.os_version = Some(r.read_string(bytes)?.to_owned()),
                Ok(50) => msg.device_name = Some(r.read_string(bytes)?.to_owned()),
                Ok(74) => msg.serial_number = Some(r.read_string(bytes)?.to_owned()),
                Ok(80) => msg.flexible_policy_version = Some(r.read_uint64(bytes)?),
                Ok(90) => msg.flexible_policy_hash = Some(r.read_string(bytes)?.to_owned()),
                Ok(96) => msg.user_controllable_view_status = Some(r.read_int32(bytes)?),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for PeerStableInfo {
    fn get_size(&self) -> usize {
        0
        + self.clock.as_ref().map_or(0, |m| 1 + sizeof_varint(*(m) as u64))
        + self.frozen_policy_version.as_ref().map_or(0, |m| 1 + sizeof_varint(*(m) as u64))
        + self.frozen_policy_hash.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
        + self.os_version.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
        + self.device_name.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
        + self.serial_number.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
        + self.flexible_policy_version.as_ref().map_or(0, |m| 1 + sizeof_varint(*(m) as u64))
        + self.flexible_policy_hash.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
        + self.user_controllable_view_status.as_ref().map_or(0, |m| 1 + sizeof_varint(*(m) as u64))
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if let Some(ref s) = self.clock { w.write_with_tag(8, |w| w.write_uint64(*s))?; }
        if let Some(ref s) = self.frozen_policy_version { w.write_with_tag(16, |w| w.write_uint64(*s))?; }
        if let Some(ref s) = self.frozen_policy_hash { w.write_with_tag(26, |w| w.write_string(&**s))?; }
        if let Some(ref s) = self.os_version { w.write_with_tag(42, |w| w.write_string(&**s))?; }
        if let Some(ref s) = self.device_name { w.write_with_tag(50, |w| w.write_string(&**s))?; }
        if let Some(ref s) = self.serial_number { w.write_with_tag(74, |w| w.write_string(&**s))?; }
        if let Some(ref s) = self.flexible_policy_version { w.write_with_tag(80, |w| w.write_uint64(*s))?; }
        if let Some(ref s) = self.flexible_policy_hash { w.write_with_tag(90, |w| w.write_string(&**s))?; }
        if let Some(ref s) = self.user_controllable_view_status { w.write_with_tag(96, |w| w.write_int32(*s))?; }
        Ok(())
    }
}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct PeerDynamicInfo {
    pub clock: Option<u64>,
    pub included: Vec<String>,
    pub excluded: Vec<String>,
    pub preapprovals: Vec<Vec<u8>>,
}

impl<'a> MessageRead<'a> for PeerDynamicInfo {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(8) => msg.clock = Some(r.read_uint64(bytes)?),
                Ok(18) => msg.included.push(r.read_string(bytes)?.to_owned()),
                Ok(26) => msg.excluded.push(r.read_string(bytes)?.to_owned()),
                Ok(42) => msg.preapprovals.push(r.read_bytes(bytes)?.to_owned()),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for PeerDynamicInfo {
    fn get_size(&self) -> usize {
        0
        + self.clock.as_ref().map_or(0, |m| 1 + sizeof_varint(*(m) as u64))
        + self.included.iter().map(|s| 1 + sizeof_len((s).len())).sum::<usize>()
        + self.excluded.iter().map(|s| 1 + sizeof_len((s).len())).sum::<usize>()
        + self.preapprovals.iter().map(|s| 1 + sizeof_len((s).len())).sum::<usize>()
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if let Some(ref s) = self.clock { w.write_with_tag(8, |w| w.write_uint64(*s))?; }
        for s in &self.included { w.write_with_tag(18, |w| w.write_string(&**s))?; }
        for s in &self.excluded { w.write_with_tag(26, |w| w.write_string(&**s))?; }
        for s in &self.preapprovals { w.write_with_tag(42, |w| w.write_bytes(&**s))?; }
        Ok(())
    }
}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct PeerVoucher {
    pub reason: Option<i32>,
    pub beneficiary: Option<String>,
    pub sponsor: Option<String>,
}

impl<'a> MessageRead<'a> for PeerVoucher {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(8) => msg.reason = Some(r.read_int32(bytes)?),
                Ok(18) => msg.beneficiary = Some(r.read_string(bytes)?.to_owned()),
                Ok(26) => msg.sponsor = Some(r.read_string(bytes)?.to_owned()),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for PeerVoucher {
    fn get_size(&self) -> usize {
        0
        + self.reason.as_ref().map_or(0, |m| 1 + sizeof_varint(*(m) as u64))
        + self.beneficiary.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
        + self.sponsor.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if let Some(ref s) = self.reason { w.write_with_tag(8, |w| w.write_int32(*s))?; }
        if let Some(ref s) = self.beneficiary { w.write_with_tag(18, |w| w.write_string(&**s))?; }
        if let Some(ref s) = self.sponsor { w.write_with_tag(26, |w| w.write_string(&**s))?; }
        Ok(())
    }
}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct SignedInfo {
    pub data: Option<Vec<u8>>,
    pub signature: Option<Vec<u8>>,
}

impl<'a> MessageRead<'a> for SignedInfo {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(10) => msg.data = Some(r.read_bytes(bytes)?.to_owned()),
                Ok(18) => msg.signature = Some(r.read_bytes(bytes)?.to_owned()),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for SignedInfo {
    fn get_size(&self) -> usize {
        0
        + self.data.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
        + self.signature.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if let Some(ref s) = self.data { w.write_with_tag(10, |w| w.write_bytes(&**s))?; }
        if let Some(ref s) = self.signature { w.write_with_tag(18, |w| w.write_bytes(&**s))?; }
        Ok(())
    }
}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct Peer {
    pub peer_id: Option<String>,
    pub permanent_info: Option<SignedInfo>,
    pub stable_info: Option<SignedInfo>,
    pub dynamic_info: Option<SignedInfo>,
    pub vouchers: Vec<SignedInfo>,
}

impl<'a> MessageRead<'a> for Peer {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(10) => msg.peer_id = Some(r.read_string(bytes)?.to_owned()),
                Ok(18) => msg.permanent_info = Some(r.read_message::<SignedInfo>(bytes)?),
                Ok(26) => msg.stable_info = Some(r.read_message::<SignedInfo>(bytes)?),
                Ok(34) => msg.dynamic_info = Some(r.read_message::<SignedInfo>(bytes)?),
                Ok(42) => msg.vouchers.push(r.read_message::<SignedInfo>(bytes)?),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for Peer {
    fn get_size(&self) -> usize {
        0
        + self.peer_id.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
        + self.permanent_info.as_ref().map_or(0, |m| 1 + sizeof_len((m).get_size()))
        + self.stable_info.as_ref().map_or(0, |m| 1 + sizeof_len((m).get_size()))
        + self.dynamic_info.as_ref().map_or(0, |m| 1 + sizeof_len((m).get_size()))
        + self.vouchers.iter().map(|s| 1 + sizeof_len((s).get_size())).sum::<usize>()
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if let Some(ref s) = self.peer_id { w.write_with_tag(10, |w| w.write_string(&**s))?; }
        if let Some(ref s) = self.permanent_info { w.write_with_tag(18, |w| w.write_message(s))?; }
        if let Some(ref s) = self.stable_info { w.write_with_tag(26, |w| w.write_message(s))?; }
        if let Some(ref s) = self.dynamic_info { w.write_with_tag(34, |w| w.write_message(s))?; }
        for s in &self.vouchers { w.write_with_tag(42, |w| w.write_message(s))?; }
        Ok(())
    }
}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct PeerDifference {
    pub peer: Option<Peer>,
}

impl<'a> MessageRead<'a> for PeerDifference {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(26) => msg.peer = Some(r.read_message::<Peer>(bytes)?),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for PeerDifference {
    fn get_size(&self) -> usize {
        0
        + self.peer.as_ref().map_or(0, |m| 1 + sizeof_len((m).get_size()))
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if let Some(ref s) = self.peer { w.write_with_tag(26, |w| w.write_message(s))?; }
        Ok(())
    }
}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct Changes {
    pub change_token: Option<String>,
    pub differences: Vec<PeerDifference>,
    pub recovery_signing_pub_key: Option<Vec<u8>>,
    pub recovery_encryption_pub_key: Option<Vec<u8>>,
    pub more: Option<bool>,
}

impl<'a> MessageRead<'a> for Changes {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(10) => msg.change_token = Some(r.read_string(bytes)?.to_owned()),
                Ok(18) => msg.differences.push(r.read_message::<PeerDifference>(bytes)?),
                Ok(26) => msg.recovery_signing_pub_key = Some(r.read_bytes(bytes)?.to_owned()),
                Ok(34) => msg.recovery_encryption_pub_key = Some(r.read_bytes(bytes)?.to_owned()),
                Ok(40) => msg.more = Some(r.read_bool(bytes)?),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for Changes {
    fn get_size(&self) -> usize {
        0
        + self.change_token.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
        + self.differences.iter().map(|s| 1 + sizeof_len((s).get_size())).sum::<usize>()
        + self.recovery_signing_pub_key.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
        + self.recovery_encryption_pub_key.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
        + self.more.as_ref().map_or(0, |m| 1 + sizeof_varint(*(m) as u64))
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if let Some(ref s) = self.change_token { w.write_with_tag(10, |w| w.write_string(&**s))?; }
        for s in &self.differences { w.write_with_tag(18, |w| w.write_message(s))?; }
        if let Some(ref s) = self.recovery_signing_pub_key { w.write_with_tag(26, |w| w.write_bytes(&**s))?; }
        if let Some(ref s) = self.recovery_encryption_pub_key { w.write_with_tag(34, |w| w.write_bytes(&**s))?; }
        if let Some(ref s) = self.more { w.write_with_tag(40, |w| w.write_bool(*s))?; }
        Ok(())
    }
}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct Reply {
    pub changes: Option<Changes>,
    pub key_hierarchy_records: Vec<Vec<u8>>,
}

impl<'a> MessageRead<'a> for Reply {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(10) => msg.changes = Some(r.read_message::<Changes>(bytes)?),
                Ok(18) => msg.key_hierarchy_records.push(r.read_bytes(bytes)?.to_owned()),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for Reply {
    fn get_size(&self) -> usize {
        0
        + self.changes.as_ref().map_or(0, |m| 1 + sizeof_len((m).get_size()))
        + self.key_hierarchy_records.iter().map(|s| 1 + sizeof_len((s).len())).sum::<usize>()
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if let Some(ref s) = self.changes { w.write_with_tag(10, |w| w.write_message(s))?; }
        for s in &self.key_hierarchy_records { w.write_with_tag(18, |w| w.write_bytes(&**s))?; }
        Ok(())
    }
}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct FetchChangesRequest {
    pub change_token: Option<String>,
}

impl<'a> MessageRead<'a> for FetchChangesRequest {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(10) => msg.change_token = Some(r.read_string(bytes)?.to_owned()),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for FetchChangesRequest {
    fn get_size(&self) -> usize {
        0
        + self.change_token.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if let Some(ref s) = self.change_token { w.write_with_tag(10, |w| w.write_string(&**s))?; }
        Ok(())
    }
}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct EstablishRequest {
    pub peer: Option<Peer>,
    pub view_keys: Vec<Vec<u8>>,
    pub tlk_shares: Vec<Vec<u8>>,
}

impl<'a> MessageRead<'a> for EstablishRequest {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(10) => msg.peer = Some(r.read_message::<Peer>(bytes)?),
                Ok(26) => msg.view_keys.push(r.read_bytes(bytes)?.to_owned()),
                Ok(34) => msg.tlk_shares.push(r.read_bytes(bytes)?.to_owned()),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for EstablishRequest {
    fn get_size(&self) -> usize {
        0
        + self.peer.as_ref().map_or(0, |m| 1 + sizeof_len((m).get_size()))
        + self.view_keys.iter().map(|s| 1 + sizeof_len((s).len())).sum::<usize>()
        + self.tlk_shares.iter().map(|s| 1 + sizeof_len((s).len())).sum::<usize>()
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if let Some(ref s) = self.peer { w.write_with_tag(10, |w| w.write_message(s))?; }
        for s in &self.view_keys { w.write_with_tag(26, |w| w.write_bytes(&**s))?; }
        for s in &self.tlk_shares { w.write_with_tag(34, |w| w.write_bytes(&**s))?; }
        Ok(())
    }
}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct JoinWithVoucherRequest {
    pub change_token: Option<String>,
    pub peer: Option<Peer>,
    pub tlk_shares: Vec<Vec<u8>>,
    pub view_keys: Vec<Vec<u8>>,
}

impl<'a> MessageRead<'a> for JoinWithVoucherRequest {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(10) => msg.change_token = Some(r.read_string(bytes)?.to_owned()),
                Ok(18) => msg.peer = Some(r.read_message::<Peer>(bytes)?),
                Ok(34) => msg.tlk_shares.push(r.read_bytes(bytes)?.to_owned()),
                Ok(42) => msg.view_keys.push(r.read_bytes(bytes)?.to_owned()),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for JoinWithVoucherRequest {
    fn get_size(&self) -> usize {
        0
        + self.change_token.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
        + self.peer.as_ref().map_or(0, |m| 1 + sizeof_len((m).get_size()))
        + self.tlk_shares.iter().map(|s| 1 + sizeof_len((s).len())).sum::<usize>()
        + self.view_keys.iter().map(|s| 1 + sizeof_len((s).len())).sum::<usize>()
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if let Some(ref s) = self.change_token { w.write_with_tag(10, |w| w.write_string(&**s))?; }
        if let Some(ref s) = self.peer { w.write_with_tag(18, |w| w.write_message(s))?; }
        for s in &self.tlk_shares { w.write_with_tag(34, |w| w.write_bytes(&**s))?; }
        for s in &self.view_keys { w.write_with_tag(42, |w| w.write_bytes(&**s))?; }
        Ok(())
    }
}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct FetchRecoverableTLKSharesRequest {
    pub peer_id: Option<String>,
}

impl<'a> MessageRead<'a> for FetchRecoverableTLKSharesRequest {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(10) => msg.peer_id = Some(r.read_string(bytes)?.to_owned()),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for FetchRecoverableTLKSharesRequest {
    fn get_size(&self) -> usize {
        0
        + self.peer_id.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if let Some(ref s) = self.peer_id { w.write_with_tag(10, |w| w.write_string(&**s))?; }
        Ok(())
    }
}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct FetchViableBottlesRequest {
    pub filter: Option<u64>,
    pub unknown: Option<Vec<u8>>,
}

impl<'a> MessageRead<'a> for FetchViableBottlesRequest {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(8) => msg.filter = Some(r.read_uint64(bytes)?),
                Ok(18) => msg.unknown = Some(r.read_bytes(bytes)?.to_owned()),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for FetchViableBottlesRequest {
    fn get_size(&self) -> usize {
        0
        + self.filter.as_ref().map_or(0, |m| 1 + sizeof_varint(*(m) as u64))
        + self.unknown.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if let Some(ref s) = self.filter { w.write_with_tag(8, |w| w.write_uint64(*s))?; }
        if let Some(ref s) = self.unknown { w.write_with_tag(18, |w| w.write_bytes(&**s))?; }
        Ok(())
    }
}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct BottleWrapper {
    pub otbottle: Option<Vec<u8>>,
    pub escrowed_key_signature: Option<Vec<u8>>,
    pub peer_key_signature: Option<Vec<u8>>,
}

impl<'a> MessageRead<'a> for BottleWrapper {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(18) => msg.otbottle = Some(r.read_bytes(bytes)?.to_owned()),
                Ok(34) => msg.escrowed_key_signature = Some(r.read_bytes(bytes)?.to_owned()),
                Ok(42) => msg.peer_key_signature = Some(r.read_bytes(bytes)?.to_owned()),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for BottleWrapper {
    fn get_size(&self) -> usize {
        0
        + self.otbottle.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
        + self.escrowed_key_signature.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
        + self.peer_key_signature.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if let Some(ref s) = self.otbottle { w.write_with_tag(18, |w| w.write_bytes(&**s))?; }
        if let Some(ref s) = self.escrowed_key_signature { w.write_with_tag(34, |w| w.write_bytes(&**s))?; }
        if let Some(ref s) = self.peer_key_signature { w.write_with_tag(42, |w| w.write_bytes(&**s))?; }
        Ok(())
    }
}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct ViableBottleEntry {
    pub bottle_id: Option<String>,
    pub wrapper: Option<BottleWrapper>,
}

impl<'a> MessageRead<'a> for ViableBottleEntry {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(10) => msg.bottle_id = Some(r.read_string(bytes)?.to_owned()),
                Ok(18) => msg.wrapper = Some(r.read_message::<BottleWrapper>(bytes)?),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for ViableBottleEntry {
    fn get_size(&self) -> usize {
        0
        + self.bottle_id.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
        + self.wrapper.as_ref().map_or(0, |m| 1 + sizeof_len((m).get_size()))
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if let Some(ref s) = self.bottle_id { w.write_with_tag(10, |w| w.write_string(&**s))?; }
        if let Some(ref s) = self.wrapper { w.write_with_tag(18, |w| w.write_message(s))?; }
        Ok(())
    }
}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct FetchViableBottlesResponse {
    pub bottles: Vec<ViableBottleEntry>,
}

impl<'a> MessageRead<'a> for FetchViableBottlesResponse {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(10) => msg.bottles.push(r.read_message::<ViableBottleEntry>(bytes)?),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for FetchViableBottlesResponse {
    fn get_size(&self) -> usize {
        0
        + self.bottles.iter().map(|s| 1 + sizeof_len((s).get_size())).sum::<usize>()
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        for s in &self.bottles { w.write_with_tag(10, |w| w.write_message(s))?; }
        Ok(())
    }
}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct BottleCipher {
    pub ciphertext: Option<Vec<u8>>,
    pub auth_code: Option<Vec<u8>>,
    pub iv: Option<Vec<u8>>,
}

impl<'a> MessageRead<'a> for BottleCipher {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(10) => msg.ciphertext = Some(r.read_bytes(bytes)?.to_owned()),
                Ok(18) => msg.auth_code = Some(r.read_bytes(bytes)?.to_owned()),
                Ok(26) => msg.iv = Some(r.read_bytes(bytes)?.to_owned()),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for BottleCipher {
    fn get_size(&self) -> usize {
        0
        + self.ciphertext.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
        + self.auth_code.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
        + self.iv.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if let Some(ref s) = self.ciphertext { w.write_with_tag(10, |w| w.write_bytes(&**s))?; }
        if let Some(ref s) = self.auth_code { w.write_with_tag(18, |w| w.write_bytes(&**s))?; }
        if let Some(ref s) = self.iv { w.write_with_tag(26, |w| w.write_bytes(&**s))?; }
        Ok(())
    }
}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct OTBottle {
    pub peer_id: Option<String>,
    pub bottle_id: Option<String>,
    pub escrowed_signing_spki: Option<Vec<u8>>,
    pub escrowed_encryption_spki: Option<Vec<u8>>,
    pub contents: Option<BottleCipher>,
}

impl<'a> MessageRead<'a> for OTBottle {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(10) => msg.peer_id = Some(r.read_string(bytes)?.to_owned()),
                Ok(18) => msg.bottle_id = Some(r.read_string(bytes)?.to_owned()),
                Ok(66) => msg.escrowed_signing_spki = Some(r.read_bytes(bytes)?.to_owned()),
                Ok(74) => msg.escrowed_encryption_spki = Some(r.read_bytes(bytes)?.to_owned()),
                Ok(98) => msg.contents = Some(r.read_message::<BottleCipher>(bytes)?),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for OTBottle {
    fn get_size(&self) -> usize {
        0
        + self.peer_id.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
        + self.bottle_id.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
        + self.escrowed_signing_spki.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
        + self.escrowed_encryption_spki.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
        + self.contents.as_ref().map_or(0, |m| 1 + sizeof_len((m).get_size()))
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if let Some(ref s) = self.peer_id { w.write_with_tag(10, |w| w.write_string(&**s))?; }
        if let Some(ref s) = self.bottle_id { w.write_with_tag(18, |w| w.write_string(&**s))?; }
        if let Some(ref s) = self.escrowed_signing_spki { w.write_with_tag(66, |w| w.write_bytes(&**s))?; }
        if let Some(ref s) = self.escrowed_encryption_spki { w.write_with_tag(74, |w| w.write_bytes(&**s))?; }
        if let Some(ref s) = self.contents { w.write_with_tag(98, |w| w.write_message(s))?; }
        Ok(())
    }
}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct OTPrivateKey {
    pub key_type: Option<i32>,
    pub key_data: Option<Vec<u8>>,
}

impl<'a> MessageRead<'a> for OTPrivateKey {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(8) => msg.key_type = Some(r.read_int32(bytes)?),
                Ok(18) => msg.key_data = Some(r.read_bytes(bytes)?.to_owned()),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for OTPrivateKey {
    fn get_size(&self) -> usize {
        0
        + self.key_type.as_ref().map_or(0, |m| 1 + sizeof_varint(*(m) as u64))
        + self.key_data.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if let Some(ref s) = self.key_type { w.write_with_tag(8, |w| w.write_int32(*s))?; }
        if let Some(ref s) = self.key_data { w.write_with_tag(18, |w| w.write_bytes(&**s))?; }
        Ok(())
    }
}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct OTInternalBottle {
    pub signing: Option<OTPrivateKey>,
    pub encryption: Option<OTPrivateKey>,
}

impl<'a> MessageRead<'a> for OTInternalBottle {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(26) => msg.signing = Some(r.read_message::<OTPrivateKey>(bytes)?),
                Ok(34) => msg.encryption = Some(r.read_message::<OTPrivateKey>(bytes)?),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for OTInternalBottle {
    fn get_size(&self) -> usize {
        0
        + self.signing.as_ref().map_or(0, |m| 1 + sizeof_len((m).get_size()))
        + self.encryption.as_ref().map_or(0, |m| 1 + sizeof_len((m).get_size()))
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if let Some(ref s) = self.signing { w.write_with_tag(26, |w| w.write_message(s))?; }
        if let Some(ref s) = self.encryption { w.write_with_tag(34, |w| w.write_message(s))?; }
        Ok(())
    }
}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct SerializedKey {
    pub uuid: Option<String>,
    pub zone_name: Option<String>,
    pub keyclass: Option<String>,
    pub key: Option<Vec<u8>>,
}

impl<'a> MessageRead<'a> for SerializedKey {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(10) => msg.uuid = Some(r.read_string(bytes)?.to_owned()),
                Ok(18) => msg.zone_name = Some(r.read_string(bytes)?.to_owned()),
                Ok(26) => msg.keyclass = Some(r.read_string(bytes)?.to_owned()),
                Ok(34) => msg.key = Some(r.read_bytes(bytes)?.to_owned()),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for SerializedKey {
    fn get_size(&self) -> usize {
        0
        + self.uuid.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
        + self.zone_name.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
        + self.keyclass.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
        + self.key.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if let Some(ref s) = self.uuid { w.write_with_tag(10, |w| w.write_string(&**s))?; }
        if let Some(ref s) = self.zone_name { w.write_with_tag(18, |w| w.write_string(&**s))?; }
        if let Some(ref s) = self.keyclass { w.write_with_tag(26, |w| w.write_string(&**s))?; }
        if let Some(ref s) = self.key { w.write_with_tag(34, |w| w.write_bytes(&**s))?; }
        Ok(())
    }
}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct SupportMessage {
    pub supported: Option<SupportType>,
}

impl<'a> MessageRead<'a> for SupportMessage {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(8) => msg.supported = Some(r.read_enum(bytes)?),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for SupportMessage {
    fn get_size(&self) -> usize {
        0
        + self.supported.as_ref().map_or(0, |m| 1 + sizeof_varint(*(m) as u64))
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if let Some(ref s) = self.supported { w.write_with_tag(8, |w| w.write_enum(*s as i32))?; }
        Ok(())
    }
}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct ApplicantToSponsorRound2M1 {
    pub peer_id: Option<String>,
    pub permanent_info: Option<Vec<u8>>,
    pub permanent_info_sig: Option<Vec<u8>>,
    pub stable_info: Option<Vec<u8>>,
    pub stable_info_sig: Option<Vec<u8>>,
}

impl<'a> MessageRead<'a> for ApplicantToSponsorRound2M1 {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(10) => msg.peer_id = Some(r.read_string(bytes)?.to_owned()),
                Ok(18) => msg.permanent_info = Some(r.read_bytes(bytes)?.to_owned()),
                Ok(26) => msg.permanent_info_sig = Some(r.read_bytes(bytes)?.to_owned()),
                Ok(34) => msg.stable_info = Some(r.read_bytes(bytes)?.to_owned()),
                Ok(42) => msg.stable_info_sig = Some(r.read_bytes(bytes)?.to_owned()),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for ApplicantToSponsorRound2M1 {
    fn get_size(&self) -> usize {
        0
        + self.peer_id.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
        + self.permanent_info.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
        + self.permanent_info_sig.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
        + self.stable_info.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
        + self.stable_info_sig.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if let Some(ref s) = self.peer_id { w.write_with_tag(10, |w| w.write_string(&**s))?; }
        if let Some(ref s) = self.permanent_info { w.write_with_tag(18, |w| w.write_bytes(&**s))?; }
        if let Some(ref s) = self.permanent_info_sig { w.write_with_tag(26, |w| w.write_bytes(&**s))?; }
        if let Some(ref s) = self.stable_info { w.write_with_tag(34, |w| w.write_bytes(&**s))?; }
        if let Some(ref s) = self.stable_info_sig { w.write_with_tag(42, |w| w.write_bytes(&**s))?; }
        Ok(())
    }
}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct SponsorToApplicantRound2M2 {
    pub voucher: Option<Vec<u8>>,
    pub voucher_signature: Option<Vec<u8>>,
}

impl<'a> MessageRead<'a> for SponsorToApplicantRound2M2 {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(10) => msg.voucher = Some(r.read_bytes(bytes)?.to_owned()),
                Ok(18) => msg.voucher_signature = Some(r.read_bytes(bytes)?.to_owned()),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for SponsorToApplicantRound2M2 {
    fn get_size(&self) -> usize {
        0
        + self.voucher.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
        + self.voucher_signature.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if let Some(ref s) = self.voucher { w.write_with_tag(10, |w| w.write_bytes(&**s))?; }
        if let Some(ref s) = self.voucher_signature { w.write_with_tag(18, |w| w.write_bytes(&**s))?; }
        Ok(())
    }
}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct PairingMessage {
    pub epoch: Option<u64>,
    pub prepare: Option<ApplicantToSponsorRound2M1>,
    pub voucher: Option<SponsorToApplicantRound2M2>,
    pub supports_octagon: Option<SupportMessage>,
    pub supports_sos: Option<SupportMessage>,
}

impl<'a> MessageRead<'a> for PairingMessage {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(8) => msg.epoch = Some(r.read_uint64(bytes)?),
                Ok(18) => msg.prepare = Some(r.read_message::<ApplicantToSponsorRound2M1>(bytes)?),
                Ok(26) => msg.voucher = Some(r.read_message::<SponsorToApplicantRound2M2>(bytes)?),
                Ok(42) => msg.supports_octagon = Some(r.read_message::<SupportMessage>(bytes)?),
                Ok(50) => msg.supports_sos = Some(r.read_message::<SupportMessage>(bytes)?),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for PairingMessage {
    fn get_size(&self) -> usize {
        0
        + self.epoch.as_ref().map_or(0, |m| 1 + sizeof_varint(*(m) as u64))
        + self.prepare.as_ref().map_or(0, |m| 1 + sizeof_len((m).get_size()))
        + self.voucher.as_ref().map_or(0, |m| 1 + sizeof_len((m).get_size()))
        + self.supports_octagon.as_ref().map_or(0, |m| 1 + sizeof_len((m).get_size()))
        + self.supports_sos.as_ref().map_or(0, |m| 1 + sizeof_len((m).get_size()))
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if let Some(ref s) = self.epoch { w.write_with_tag(8, |w| w.write_uint64(*s))?; }
        if let Some(ref s) = self.prepare { w.write_with_tag(18, |w| w.write_message(s))?; }
        if let Some(ref s) = self.voucher { w.write_with_tag(26, |w| w.write_message(s))?; }
        if let Some(ref s) = self.supports_octagon { w.write_with_tag(42, |w| w.write_message(s))?; }
        if let Some(ref s) = self.supports_sos { w.write_with_tag(50, |w| w.write_message(s))?; }
        Ok(())
    }
}

