// Automatically generated rust module for 'cloudkit.proto' file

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
pub enum DatabaseType {
    Public = 1,
    Private = 2,
    Shared = 3,
}

impl Default for DatabaseType {
    fn default() -> Self {
        DatabaseType::Public
    }
}

impl From<i32> for DatabaseType {
    fn from(i: i32) -> Self {
        match i {
            1 => DatabaseType::Public,
            2 => DatabaseType::Private,
            3 => DatabaseType::Shared,
            _ => Self::default(),
        }
    }
}

impl<'a> From<&'a str> for DatabaseType {
    fn from(s: &'a str) -> Self {
        match s {
            "Public" => DatabaseType::Public,
            "Private" => DatabaseType::Private,
            "Shared" => DatabaseType::Shared,
            _ => Self::default(),
        }
    }
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum ApnsEnv {
    Development = 1,
    Production = 2,
}

impl Default for ApnsEnv {
    fn default() -> Self {
        ApnsEnv::Development
    }
}

impl From<i32> for ApnsEnv {
    fn from(i: i32) -> Self {
        match i {
            1 => ApnsEnv::Development,
            2 => ApnsEnv::Production,
            _ => Self::default(),
        }
    }
}

impl<'a> From<&'a str> for ApnsEnv {
    fn from(s: &'a str) -> Self {
        match s {
            "Development" => ApnsEnv::Development,
            "Production" => ApnsEnv::Production,
            _ => Self::default(),
        }
    }
}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct Identifier {
    pub name: Option<String>,
    pub type_pb: Option<i32>,
}

impl<'a> MessageRead<'a> for Identifier {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(10) => msg.name = Some(r.read_string(bytes)?.to_owned()),
                Ok(16) => msg.type_pb = Some(r.read_int32(bytes)?),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for Identifier {
    fn get_size(&self) -> usize {
        0
        + self.name.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
        + self.type_pb.as_ref().map_or(0, |m| 1 + sizeof_varint(*(m) as u64))
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if let Some(ref s) = self.name { w.write_with_tag(10, |w| w.write_string(&**s))?; }
        if let Some(ref s) = self.type_pb { w.write_with_tag(16, |w| w.write_int32(*s))?; }
        Ok(())
    }
}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct Name {
    pub name: Option<String>,
}

impl<'a> MessageRead<'a> for Name {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(10) => msg.name = Some(r.read_string(bytes)?.to_owned()),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for Name {
    fn get_size(&self) -> usize {
        0
        + self.name.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if let Some(ref s) = self.name { w.write_with_tag(10, |w| w.write_string(&**s))?; }
        Ok(())
    }
}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct RecordZoneIdentifier {
    pub zone: Option<Identifier>,
    pub owner: Option<Identifier>,
    pub database_type: Option<DatabaseType>,
}

impl<'a> MessageRead<'a> for RecordZoneIdentifier {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(10) => msg.zone = Some(r.read_message::<Identifier>(bytes)?),
                Ok(18) => msg.owner = Some(r.read_message::<Identifier>(bytes)?),
                Ok(24) => msg.database_type = Some(r.read_enum(bytes)?),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for RecordZoneIdentifier {
    fn get_size(&self) -> usize {
        0
        + self.zone.as_ref().map_or(0, |m| 1 + sizeof_len((m).get_size()))
        + self.owner.as_ref().map_or(0, |m| 1 + sizeof_len((m).get_size()))
        + self.database_type.as_ref().map_or(0, |m| 1 + sizeof_varint(*(m) as u64))
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if let Some(ref s) = self.zone { w.write_with_tag(10, |w| w.write_message(s))?; }
        if let Some(ref s) = self.owner { w.write_with_tag(18, |w| w.write_message(s))?; }
        if let Some(ref s) = self.database_type { w.write_with_tag(24, |w| w.write_enum(*s as i32))?; }
        Ok(())
    }
}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct RecordIdentifier {
    pub name: Option<Identifier>,
    pub zone: Option<RecordZoneIdentifier>,
}

impl<'a> MessageRead<'a> for RecordIdentifier {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(10) => msg.name = Some(r.read_message::<Identifier>(bytes)?),
                Ok(18) => msg.zone = Some(r.read_message::<RecordZoneIdentifier>(bytes)?),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for RecordIdentifier {
    fn get_size(&self) -> usize {
        0
        + self.name.as_ref().map_or(0, |m| 1 + sizeof_len((m).get_size()))
        + self.zone.as_ref().map_or(0, |m| 1 + sizeof_len((m).get_size()))
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if let Some(ref s) = self.name { w.write_with_tag(10, |w| w.write_message(s))?; }
        if let Some(ref s) = self.zone { w.write_with_tag(18, |w| w.write_message(s))?; }
        Ok(())
    }
}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct ProtectionInfo {
    pub data: Option<Vec<u8>>,
}

impl<'a> MessageRead<'a> for ProtectionInfo {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(10) => msg.data = Some(r.read_bytes(bytes)?.to_owned()),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for ProtectionInfo {
    fn get_size(&self) -> usize {
        0
        + self.data.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if let Some(ref s) = self.data { w.write_with_tag(10, |w| w.write_bytes(&**s))?; }
        Ok(())
    }
}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct Reference {
    pub kind: Option<i32>,
    pub record: Option<RecordIdentifier>,
}

impl<'a> MessageRead<'a> for Reference {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(8) => msg.kind = Some(r.read_int32(bytes)?),
                Ok(18) => msg.record = Some(r.read_message::<RecordIdentifier>(bytes)?),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for Reference {
    fn get_size(&self) -> usize {
        0
        + self.kind.as_ref().map_or(0, |m| 1 + sizeof_varint(*(m) as u64))
        + self.record.as_ref().map_or(0, |m| 1 + sizeof_len((m).get_size()))
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if let Some(ref s) = self.kind { w.write_with_tag(8, |w| w.write_int32(*s))?; }
        if let Some(ref s) = self.record { w.write_with_tag(18, |w| w.write_message(s))?; }
        Ok(())
    }
}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct Asset {
    pub signature: Option<Vec<u8>>,
    pub size: Option<u64>,
    pub download_token: Option<Vec<u8>>,
    pub content_base_url: Option<String>,
    pub record_id: Option<RecordIdentifier>,
    pub upload_receipt: Option<String>,
    pub protection_info: Option<ProtectionInfo>,
    pub reference_signature: Option<Vec<u8>>,
}

impl<'a> MessageRead<'a> for Asset {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(18) => msg.signature = Some(r.read_bytes(bytes)?.to_owned()),
                Ok(32) => msg.size = Some(r.read_uint64(bytes)?),
                Ok(42) => msg.download_token = Some(r.read_bytes(bytes)?.to_owned()),
                Ok(66) => msg.content_base_url = Some(r.read_string(bytes)?.to_owned()),
                Ok(82) => msg.record_id = Some(r.read_message::<RecordIdentifier>(bytes)?),
                Ok(90) => msg.upload_receipt = Some(r.read_string(bytes)?.to_owned()),
                Ok(122) => msg.protection_info = Some(r.read_message::<ProtectionInfo>(bytes)?),
                Ok(138) => msg.reference_signature = Some(r.read_bytes(bytes)?.to_owned()),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for Asset {
    fn get_size(&self) -> usize {
        0
        + self.signature.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
        + self.size.as_ref().map_or(0, |m| 1 + sizeof_varint(*(m) as u64))
        + self.download_token.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
        + self.content_base_url.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
        + self.record_id.as_ref().map_or(0, |m| 1 + sizeof_len((m).get_size()))
        + self.upload_receipt.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
        + self.protection_info.as_ref().map_or(0, |m| 1 + sizeof_len((m).get_size()))
        + self.reference_signature.as_ref().map_or(0, |m| 2 + sizeof_len((m).len()))
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if let Some(ref s) = self.signature { w.write_with_tag(18, |w| w.write_bytes(&**s))?; }
        if let Some(ref s) = self.size { w.write_with_tag(32, |w| w.write_uint64(*s))?; }
        if let Some(ref s) = self.download_token { w.write_with_tag(42, |w| w.write_bytes(&**s))?; }
        if let Some(ref s) = self.content_base_url { w.write_with_tag(66, |w| w.write_string(&**s))?; }
        if let Some(ref s) = self.record_id { w.write_with_tag(82, |w| w.write_message(s))?; }
        if let Some(ref s) = self.upload_receipt { w.write_with_tag(90, |w| w.write_string(&**s))?; }
        if let Some(ref s) = self.protection_info { w.write_with_tag(122, |w| w.write_message(s))?; }
        if let Some(ref s) = self.reference_signature { w.write_with_tag(138, |w| w.write_bytes(&**s))?; }
        Ok(())
    }
}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct Date {
    pub time: Option<f64>,
}

impl<'a> MessageRead<'a> for Date {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(9) => msg.time = Some(r.read_double(bytes)?),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for Date {
    fn get_size(&self) -> usize {
        0
        + self.time.as_ref().map_or(0, |_| 1 + 8)
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if let Some(ref s) = self.time { w.write_with_tag(9, |w| w.write_double(*s))?; }
        Ok(())
    }
}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct RecordFieldValue {
    pub type_pb: Option<i32>,
    pub bytes_value: Option<Vec<u8>>,
    pub signed_value: Option<i64>,
    pub double_value: Option<f64>,
    pub date_value: Option<Date>,
    pub string_value: Option<Vec<u8>>,
    pub reference_value: Option<Reference>,
    pub asset_value: Option<Asset>,
    pub is_encrypted: Option<bool>,
}

impl<'a> MessageRead<'a> for RecordFieldValue {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(8) => msg.type_pb = Some(r.read_int32(bytes)?),
                Ok(18) => msg.bytes_value = Some(r.read_bytes(bytes)?.to_owned()),
                Ok(32) => msg.signed_value = Some(r.read_int64(bytes)?),
                Ok(41) => msg.double_value = Some(r.read_double(bytes)?),
                Ok(50) => msg.date_value = Some(r.read_message::<Date>(bytes)?),
                Ok(58) => msg.string_value = Some(r.read_bytes(bytes)?.to_owned()),
                Ok(74) => msg.reference_value = Some(r.read_message::<Reference>(bytes)?),
                Ok(82) => msg.asset_value = Some(r.read_message::<Asset>(bytes)?),
                Ok(104) => msg.is_encrypted = Some(r.read_bool(bytes)?),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for RecordFieldValue {
    fn get_size(&self) -> usize {
        0
        + self.type_pb.as_ref().map_or(0, |m| 1 + sizeof_varint(*(m) as u64))
        + self.bytes_value.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
        + self.signed_value.as_ref().map_or(0, |m| 1 + sizeof_varint(*(m) as u64))
        + self.double_value.as_ref().map_or(0, |_| 1 + 8)
        + self.date_value.as_ref().map_or(0, |m| 1 + sizeof_len((m).get_size()))
        + self.string_value.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
        + self.reference_value.as_ref().map_or(0, |m| 1 + sizeof_len((m).get_size()))
        + self.asset_value.as_ref().map_or(0, |m| 1 + sizeof_len((m).get_size()))
        + self.is_encrypted.as_ref().map_or(0, |m| 1 + sizeof_varint(*(m) as u64))
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if let Some(ref s) = self.type_pb { w.write_with_tag(8, |w| w.write_int32(*s))?; }
        if let Some(ref s) = self.bytes_value { w.write_with_tag(18, |w| w.write_bytes(&**s))?; }
        if let Some(ref s) = self.signed_value { w.write_with_tag(32, |w| w.write_int64(*s))?; }
        if let Some(ref s) = self.double_value { w.write_with_tag(41, |w| w.write_double(*s))?; }
        if let Some(ref s) = self.date_value { w.write_with_tag(50, |w| w.write_message(s))?; }
        if let Some(ref s) = self.string_value { w.write_with_tag(58, |w| w.write_bytes(&**s))?; }
        if let Some(ref s) = self.reference_value { w.write_with_tag(74, |w| w.write_message(s))?; }
        if let Some(ref s) = self.asset_value { w.write_with_tag(82, |w| w.write_message(s))?; }
        if let Some(ref s) = self.is_encrypted { w.write_with_tag(104, |w| w.write_bool(*s))?; }
        Ok(())
    }
}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct RecordField {
    pub identifier: Option<Name>,
    pub value: Option<RecordFieldValue>,
}

impl<'a> MessageRead<'a> for RecordField {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(10) => msg.identifier = Some(r.read_message::<Name>(bytes)?),
                Ok(18) => msg.value = Some(r.read_message::<RecordFieldValue>(bytes)?),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for RecordField {
    fn get_size(&self) -> usize {
        0
        + self.identifier.as_ref().map_or(0, |m| 1 + sizeof_len((m).get_size()))
        + self.value.as_ref().map_or(0, |m| 1 + sizeof_len((m).get_size()))
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if let Some(ref s) = self.identifier { w.write_with_tag(10, |w| w.write_message(s))?; }
        if let Some(ref s) = self.value { w.write_with_tag(18, |w| w.write_message(s))?; }
        Ok(())
    }
}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct Record {
    pub etag: Option<String>,
    pub record_identifier: Option<RecordIdentifier>,
    pub type_pb: Option<Name>,
    pub record_field: Vec<RecordField>,
    pub protection_info: Option<ProtectionInfo>,
    pub pcs_key: Option<Vec<u8>>,
}

impl<'a> MessageRead<'a> for Record {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(10) => msg.etag = Some(r.read_string(bytes)?.to_owned()),
                Ok(18) => msg.record_identifier = Some(r.read_message::<RecordIdentifier>(bytes)?),
                Ok(26) => msg.type_pb = Some(r.read_message::<Name>(bytes)?),
                Ok(58) => msg.record_field.push(r.read_message::<RecordField>(bytes)?),
                Ok(106) => msg.protection_info = Some(r.read_message::<ProtectionInfo>(bytes)?),
                Ok(194) => msg.pcs_key = Some(r.read_bytes(bytes)?.to_owned()),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for Record {
    fn get_size(&self) -> usize {
        0
        + self.etag.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
        + self.record_identifier.as_ref().map_or(0, |m| 1 + sizeof_len((m).get_size()))
        + self.type_pb.as_ref().map_or(0, |m| 1 + sizeof_len((m).get_size()))
        + self.record_field.iter().map(|s| 1 + sizeof_len((s).get_size())).sum::<usize>()
        + self.protection_info.as_ref().map_or(0, |m| 1 + sizeof_len((m).get_size()))
        + self.pcs_key.as_ref().map_or(0, |m| 2 + sizeof_len((m).len()))
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if let Some(ref s) = self.etag { w.write_with_tag(10, |w| w.write_string(&**s))?; }
        if let Some(ref s) = self.record_identifier { w.write_with_tag(18, |w| w.write_message(s))?; }
        if let Some(ref s) = self.type_pb { w.write_with_tag(26, |w| w.write_message(s))?; }
        for s in &self.record_field { w.write_with_tag(58, |w| w.write_message(s))?; }
        if let Some(ref s) = self.protection_info { w.write_with_tag(106, |w| w.write_message(s))?; }
        if let Some(ref s) = self.pcs_key { w.write_with_tag(194, |w| w.write_bytes(&**s))?; }
        Ok(())
    }
}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct RecordSaveRequest {
    pub record: Option<Record>,
    pub merge: Option<bool>,
    pub fields_to_delete_if_exist_on_merge: Vec<String>,
    pub save_semantics: Option<u32>,
    pub zone_protection_info_tag: Option<String>,
    pub record_protection_info_tag: Option<String>,
}

impl<'a> MessageRead<'a> for RecordSaveRequest {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(10) => msg.record = Some(r.read_message::<Record>(bytes)?),
                Ok(16) => msg.merge = Some(r.read_bool(bytes)?),
                Ok(26) => msg.fields_to_delete_if_exist_on_merge.push(r.read_string(bytes)?.to_owned()),
                Ok(48) => msg.save_semantics = Some(r.read_uint32(bytes)?),
                Ok(58) => msg.zone_protection_info_tag = Some(r.read_string(bytes)?.to_owned()),
                Ok(66) => msg.record_protection_info_tag = Some(r.read_string(bytes)?.to_owned()),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for RecordSaveRequest {
    fn get_size(&self) -> usize {
        0
        + self.record.as_ref().map_or(0, |m| 1 + sizeof_len((m).get_size()))
        + self.merge.as_ref().map_or(0, |m| 1 + sizeof_varint(*(m) as u64))
        + self.fields_to_delete_if_exist_on_merge.iter().map(|s| 1 + sizeof_len((s).len())).sum::<usize>()
        + self.save_semantics.as_ref().map_or(0, |m| 1 + sizeof_varint(*(m) as u64))
        + self.zone_protection_info_tag.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
        + self.record_protection_info_tag.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if let Some(ref s) = self.record { w.write_with_tag(10, |w| w.write_message(s))?; }
        if let Some(ref s) = self.merge { w.write_with_tag(16, |w| w.write_bool(*s))?; }
        for s in &self.fields_to_delete_if_exist_on_merge { w.write_with_tag(26, |w| w.write_string(&**s))?; }
        if let Some(ref s) = self.save_semantics { w.write_with_tag(48, |w| w.write_uint32(*s))?; }
        if let Some(ref s) = self.zone_protection_info_tag { w.write_with_tag(58, |w| w.write_string(&**s))?; }
        if let Some(ref s) = self.record_protection_info_tag { w.write_with_tag(66, |w| w.write_string(&**s))?; }
        Ok(())
    }
}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct AssetUploadData {
    pub container: Option<String>,
    pub sig: Option<Vec<u8>>,
    pub size: Option<u32>,
    pub host: Option<String>,
    pub dsid: Option<String>,
    pub associated_record: Option<RecordIdentifier>,
    pub ford_sig: Option<Vec<u8>>,
}

impl<'a> MessageRead<'a> for AssetUploadData {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(10) => msg.container = Some(r.read_string(bytes)?.to_owned()),
                Ok(18) => msg.sig = Some(r.read_bytes(bytes)?.to_owned()),
                Ok(32) => msg.size = Some(r.read_uint32(bytes)?),
                Ok(66) => msg.host = Some(r.read_string(bytes)?.to_owned()),
                Ok(74) => msg.dsid = Some(r.read_string(bytes)?.to_owned()),
                Ok(82) => msg.associated_record = Some(r.read_message::<RecordIdentifier>(bytes)?),
                Ok(138) => msg.ford_sig = Some(r.read_bytes(bytes)?.to_owned()),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for AssetUploadData {
    fn get_size(&self) -> usize {
        0
        + self.container.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
        + self.sig.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
        + self.size.as_ref().map_or(0, |m| 1 + sizeof_varint(*(m) as u64))
        + self.host.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
        + self.dsid.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
        + self.associated_record.as_ref().map_or(0, |m| 1 + sizeof_len((m).get_size()))
        + self.ford_sig.as_ref().map_or(0, |m| 2 + sizeof_len((m).len()))
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if let Some(ref s) = self.container { w.write_with_tag(10, |w| w.write_string(&**s))?; }
        if let Some(ref s) = self.sig { w.write_with_tag(18, |w| w.write_bytes(&**s))?; }
        if let Some(ref s) = self.size { w.write_with_tag(32, |w| w.write_uint32(*s))?; }
        if let Some(ref s) = self.host { w.write_with_tag(66, |w| w.write_string(&**s))?; }
        if let Some(ref s) = self.dsid { w.write_with_tag(74, |w| w.write_string(&**s))?; }
        if let Some(ref s) = self.associated_record { w.write_with_tag(82, |w| w.write_message(s))?; }
        if let Some(ref s) = self.ford_sig { w.write_with_tag(138, |w| w.write_bytes(&**s))?; }
        Ok(())
    }
}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct AssetUploadName {
    pub name: Option<String>,
}

impl<'a> MessageRead<'a> for AssetUploadName {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(10) => msg.name = Some(r.read_string(bytes)?.to_owned()),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for AssetUploadName {
    fn get_size(&self) -> usize {
        0
        + self.name.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if let Some(ref s) = self.name { w.write_with_tag(10, |w| w.write_string(&**s))?; }
        Ok(())
    }
}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct AssetUploadAsset {
    pub name: Option<AssetUploadName>,
    pub data: Option<AssetUploadData>,
}

impl<'a> MessageRead<'a> for AssetUploadAsset {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(10) => msg.name = Some(r.read_message::<AssetUploadName>(bytes)?),
                Ok(18) => msg.data = Some(r.read_message::<AssetUploadData>(bytes)?),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for AssetUploadAsset {
    fn get_size(&self) -> usize {
        0
        + self.name.as_ref().map_or(0, |m| 1 + sizeof_len((m).get_size()))
        + self.data.as_ref().map_or(0, |m| 1 + sizeof_len((m).get_size()))
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if let Some(ref s) = self.name { w.write_with_tag(10, |w| w.write_message(s))?; }
        if let Some(ref s) = self.data { w.write_with_tag(18, |w| w.write_message(s))?; }
        Ok(())
    }
}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct AssetUpload {
    pub record: Option<RecordIdentifier>,
    pub record_type: Option<Name>,
    pub asset: Option<AssetUploadAsset>,
}

impl<'a> MessageRead<'a> for AssetUpload {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(10) => msg.record = Some(r.read_message::<RecordIdentifier>(bytes)?),
                Ok(18) => msg.record_type = Some(r.read_message::<Name>(bytes)?),
                Ok(26) => msg.asset = Some(r.read_message::<AssetUploadAsset>(bytes)?),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for AssetUpload {
    fn get_size(&self) -> usize {
        0
        + self.record.as_ref().map_or(0, |m| 1 + sizeof_len((m).get_size()))
        + self.record_type.as_ref().map_or(0, |m| 1 + sizeof_len((m).get_size()))
        + self.asset.as_ref().map_or(0, |m| 1 + sizeof_len((m).get_size()))
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if let Some(ref s) = self.record { w.write_with_tag(10, |w| w.write_message(s))?; }
        if let Some(ref s) = self.record_type { w.write_with_tag(18, |w| w.write_message(s))?; }
        if let Some(ref s) = self.asset { w.write_with_tag(26, |w| w.write_message(s))?; }
        Ok(())
    }
}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct AssetUploadTokenRetrieveRequest {
    pub asset_upload: Vec<AssetUpload>,
    pub header: Vec<NamedHeader>,
    pub authorize_put: Option<Vec<u8>>,
    pub unk1: Option<i32>,
}

impl<'a> MessageRead<'a> for AssetUploadTokenRetrieveRequest {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(34) => msg.asset_upload.push(r.read_message::<AssetUpload>(bytes)?),
                Ok(42) => msg.header.push(r.read_message::<NamedHeader>(bytes)?),
                Ok(50) => msg.authorize_put = Some(r.read_bytes(bytes)?.to_owned()),
                Ok(64) => msg.unk1 = Some(r.read_int32(bytes)?),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for AssetUploadTokenRetrieveRequest {
    fn get_size(&self) -> usize {
        0
        + self.asset_upload.iter().map(|s| 1 + sizeof_len((s).get_size())).sum::<usize>()
        + self.header.iter().map(|s| 1 + sizeof_len((s).get_size())).sum::<usize>()
        + self.authorize_put.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
        + self.unk1.as_ref().map_or(0, |m| 1 + sizeof_varint(*(m) as u64))
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        for s in &self.asset_upload { w.write_with_tag(34, |w| w.write_message(s))?; }
        for s in &self.header { w.write_with_tag(42, |w| w.write_message(s))?; }
        if let Some(ref s) = self.authorize_put { w.write_with_tag(50, |w| w.write_bytes(&**s))?; }
        if let Some(ref s) = self.unk1 { w.write_with_tag(64, |w| w.write_int32(*s))?; }
        Ok(())
    }
}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct AssetUploadInfo {
    pub encoded_inner_proto: Option<String>,
    pub asset: Option<AssetUploadData>,
    pub expiry_timestamp: Option<u64>,
}

impl<'a> MessageRead<'a> for AssetUploadInfo {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(10) => msg.encoded_inner_proto = Some(r.read_string(bytes)?.to_owned()),
                Ok(18) => msg.asset = Some(r.read_message::<AssetUploadData>(bytes)?),
                Ok(24) => msg.expiry_timestamp = Some(r.read_uint64(bytes)?),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for AssetUploadInfo {
    fn get_size(&self) -> usize {
        0
        + self.encoded_inner_proto.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
        + self.asset.as_ref().map_or(0, |m| 1 + sizeof_len((m).get_size()))
        + self.expiry_timestamp.as_ref().map_or(0, |m| 1 + sizeof_varint(*(m) as u64))
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if let Some(ref s) = self.encoded_inner_proto { w.write_with_tag(10, |w| w.write_string(&**s))?; }
        if let Some(ref s) = self.asset { w.write_with_tag(18, |w| w.write_message(s))?; }
        if let Some(ref s) = self.expiry_timestamp { w.write_with_tag(24, |w| w.write_uint64(*s))?; }
        Ok(())
    }
}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct AssetUploadTokenRetrieveResponse {
    pub asset_info: Vec<AssetUploadInfo>,
    pub upload_info: Option<Vec<u8>>,
    pub header: Vec<NamedHeader>,
}

impl<'a> MessageRead<'a> for AssetUploadTokenRetrieveResponse {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(18) => msg.asset_info.push(r.read_message::<AssetUploadInfo>(bytes)?),
                Ok(26) => msg.upload_info = Some(r.read_bytes(bytes)?.to_owned()),
                Ok(34) => msg.header.push(r.read_message::<NamedHeader>(bytes)?),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for AssetUploadTokenRetrieveResponse {
    fn get_size(&self) -> usize {
        0
        + self.asset_info.iter().map(|s| 1 + sizeof_len((s).get_size())).sum::<usize>()
        + self.upload_info.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
        + self.header.iter().map(|s| 1 + sizeof_len((s).get_size())).sum::<usize>()
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        for s in &self.asset_info { w.write_with_tag(18, |w| w.write_message(s))?; }
        if let Some(ref s) = self.upload_info { w.write_with_tag(26, |w| w.write_bytes(&**s))?; }
        for s in &self.header { w.write_with_tag(34, |w| w.write_message(s))?; }
        Ok(())
    }
}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct RecordDeleteRequest {
    pub record: Option<RecordIdentifier>,
}

impl<'a> MessageRead<'a> for RecordDeleteRequest {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(10) => msg.record = Some(r.read_message::<RecordIdentifier>(bytes)?),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for RecordDeleteRequest {
    fn get_size(&self) -> usize {
        0
        + self.record.as_ref().map_or(0, |m| 1 + sizeof_len((m).get_size()))
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if let Some(ref s) = self.record { w.write_with_tag(10, |w| w.write_message(s))?; }
        Ok(())
    }
}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct ZoneRetrieveRequest {
    pub zone: Option<RecordZoneIdentifier>,
    pub unknown: Option<i32>,
}

impl<'a> MessageRead<'a> for ZoneRetrieveRequest {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(10) => msg.zone = Some(r.read_message::<RecordZoneIdentifier>(bytes)?),
                Ok(16) => msg.unknown = Some(r.read_int32(bytes)?),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for ZoneRetrieveRequest {
    fn get_size(&self) -> usize {
        0
        + self.zone.as_ref().map_or(0, |m| 1 + sizeof_len((m).get_size()))
        + self.unknown.as_ref().map_or(0, |m| 1 + sizeof_varint(*(m) as u64))
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if let Some(ref s) = self.zone { w.write_with_tag(10, |w| w.write_message(s))?; }
        if let Some(ref s) = self.unknown { w.write_with_tag(16, |w| w.write_int32(*s))?; }
        Ok(())
    }
}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct AssetsToDownload {
    pub all_assets: Option<bool>,
}

impl<'a> MessageRead<'a> for AssetsToDownload {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(8) => msg.all_assets = Some(r.read_bool(bytes)?),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for AssetsToDownload {
    fn get_size(&self) -> usize {
        0
        + self.all_assets.as_ref().map_or(0, |m| 1 + sizeof_varint(*(m) as u64))
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if let Some(ref s) = self.all_assets { w.write_with_tag(8, |w| w.write_bool(*s))?; }
        Ok(())
    }
}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct RecordRetrieveRequest {
    pub record: Option<RecordIdentifier>,
    pub assets_to_download: Option<AssetsToDownload>,
}

impl<'a> MessageRead<'a> for RecordRetrieveRequest {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(10) => msg.record = Some(r.read_message::<RecordIdentifier>(bytes)?),
                Ok(50) => msg.assets_to_download = Some(r.read_message::<AssetsToDownload>(bytes)?),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for RecordRetrieveRequest {
    fn get_size(&self) -> usize {
        0
        + self.record.as_ref().map_or(0, |m| 1 + sizeof_len((m).get_size()))
        + self.assets_to_download.as_ref().map_or(0, |m| 1 + sizeof_len((m).get_size()))
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if let Some(ref s) = self.record { w.write_with_tag(10, |w| w.write_message(s))?; }
        if let Some(ref s) = self.assets_to_download { w.write_with_tag(50, |w| w.write_message(s))?; }
        Ok(())
    }
}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct QueryCursor {
    pub value: Option<u64>,
}

impl<'a> MessageRead<'a> for QueryCursor {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(9) => msg.value = Some(r.read_fixed64(bytes)?),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for QueryCursor {
    fn get_size(&self) -> usize {
        0
        + self.value.as_ref().map_or(0, |_| 1 + 8)
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if let Some(ref s) = self.value { w.write_with_tag(9, |w| w.write_fixed64(*s))?; }
        Ok(())
    }
}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct QueryParameter {
    pub name: Option<Name>,
    pub value: Option<RecordFieldValue>,
    pub cursor: Option<QueryCursor>,
    pub unknown: Option<i32>,
}

impl<'a> MessageRead<'a> for QueryParameter {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(10) => msg.name = Some(r.read_message::<Name>(bytes)?),
                Ok(18) => msg.value = Some(r.read_message::<RecordFieldValue>(bytes)?),
                Ok(26) => msg.cursor = Some(r.read_message::<QueryCursor>(bytes)?),
                Ok(32) => msg.unknown = Some(r.read_int32(bytes)?),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for QueryParameter {
    fn get_size(&self) -> usize {
        0
        + self.name.as_ref().map_or(0, |m| 1 + sizeof_len((m).get_size()))
        + self.value.as_ref().map_or(0, |m| 1 + sizeof_len((m).get_size()))
        + self.cursor.as_ref().map_or(0, |m| 1 + sizeof_len((m).get_size()))
        + self.unknown.as_ref().map_or(0, |m| 1 + sizeof_varint(*(m) as u64))
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if let Some(ref s) = self.name { w.write_with_tag(10, |w| w.write_message(s))?; }
        if let Some(ref s) = self.value { w.write_with_tag(18, |w| w.write_message(s))?; }
        if let Some(ref s) = self.cursor { w.write_with_tag(26, |w| w.write_message(s))?; }
        if let Some(ref s) = self.unknown { w.write_with_tag(32, |w| w.write_int32(*s))?; }
        Ok(())
    }
}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct Query {
    pub type_pb: Option<Name>,
    pub parameters: Vec<QueryParameter>,
}

impl<'a> MessageRead<'a> for Query {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(10) => msg.type_pb = Some(r.read_message::<Name>(bytes)?),
                Ok(18) => msg.parameters.push(r.read_message::<QueryParameter>(bytes)?),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for Query {
    fn get_size(&self) -> usize {
        0
        + self.type_pb.as_ref().map_or(0, |m| 1 + sizeof_len((m).get_size()))
        + self.parameters.iter().map(|s| 1 + sizeof_len((s).get_size())).sum::<usize>()
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if let Some(ref s) = self.type_pb { w.write_with_tag(10, |w| w.write_message(s))?; }
        for s in &self.parameters { w.write_with_tag(18, |w| w.write_message(s))?; }
        Ok(())
    }
}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct QueryRetrieveRequest {
    pub query: Option<Query>,
    pub zone: Option<RecordZoneIdentifier>,
}

impl<'a> MessageRead<'a> for QueryRetrieveRequest {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(10) => msg.query = Some(r.read_message::<Query>(bytes)?),
                Ok(34) => msg.zone = Some(r.read_message::<RecordZoneIdentifier>(bytes)?),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for QueryRetrieveRequest {
    fn get_size(&self) -> usize {
        0
        + self.query.as_ref().map_or(0, |m| 1 + sizeof_len((m).get_size()))
        + self.zone.as_ref().map_or(0, |m| 1 + sizeof_len((m).get_size()))
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if let Some(ref s) = self.query { w.write_with_tag(10, |w| w.write_message(s))?; }
        if let Some(ref s) = self.zone { w.write_with_tag(34, |w| w.write_message(s))?; }
        Ok(())
    }
}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct RecordRetrieveChangesRequest {
    pub sync_continuation_token: Option<Vec<u8>>,
    pub zone: Option<RecordZoneIdentifier>,
    pub max_changes: Option<i32>,
}

impl<'a> MessageRead<'a> for RecordRetrieveChangesRequest {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(10) => msg.sync_continuation_token = Some(r.read_bytes(bytes)?.to_owned()),
                Ok(18) => msg.zone = Some(r.read_message::<RecordZoneIdentifier>(bytes)?),
                Ok(32) => msg.max_changes = Some(r.read_int32(bytes)?),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for RecordRetrieveChangesRequest {
    fn get_size(&self) -> usize {
        0
        + self.sync_continuation_token.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
        + self.zone.as_ref().map_or(0, |m| 1 + sizeof_len((m).get_size()))
        + self.max_changes.as_ref().map_or(0, |m| 1 + sizeof_varint(*(m) as u64))
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if let Some(ref s) = self.sync_continuation_token { w.write_with_tag(10, |w| w.write_bytes(&**s))?; }
        if let Some(ref s) = self.zone { w.write_with_tag(18, |w| w.write_message(s))?; }
        if let Some(ref s) = self.max_changes { w.write_with_tag(32, |w| w.write_int32(*s))?; }
        Ok(())
    }
}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct TokenRegistrationBody {
    pub token: Option<Vec<u8>>,
    pub bundle_identifier: Option<String>,
    pub apns_env: Option<ApnsEnv>,
}

impl<'a> MessageRead<'a> for TokenRegistrationBody {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(10) => msg.token = Some(r.read_bytes(bytes)?.to_owned()),
                Ok(18) => msg.bundle_identifier = Some(r.read_string(bytes)?.to_owned()),
                Ok(24) => msg.apns_env = Some(r.read_enum(bytes)?),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for TokenRegistrationBody {
    fn get_size(&self) -> usize {
        0
        + self.token.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
        + self.bundle_identifier.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
        + self.apns_env.as_ref().map_or(0, |m| 1 + sizeof_varint(*(m) as u64))
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if let Some(ref s) = self.token { w.write_with_tag(10, |w| w.write_bytes(&**s))?; }
        if let Some(ref s) = self.bundle_identifier { w.write_with_tag(18, |w| w.write_string(&**s))?; }
        if let Some(ref s) = self.apns_env { w.write_with_tag(24, |w| w.write_enum(*s as i32))?; }
        Ok(())
    }
}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct CodeFunctionInvokeRequest {
    pub service_name: Option<String>,
    pub function_name: Option<String>,
    pub serialized_parameters: Option<Vec<u8>>,
}

impl<'a> MessageRead<'a> for CodeFunctionInvokeRequest {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(10) => msg.service_name = Some(r.read_string(bytes)?.to_owned()),
                Ok(18) => msg.function_name = Some(r.read_string(bytes)?.to_owned()),
                Ok(26) => msg.serialized_parameters = Some(r.read_bytes(bytes)?.to_owned()),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for CodeFunctionInvokeRequest {
    fn get_size(&self) -> usize {
        0
        + self.service_name.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
        + self.function_name.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
        + self.serialized_parameters.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if let Some(ref s) = self.service_name { w.write_with_tag(10, |w| w.write_string(&**s))?; }
        if let Some(ref s) = self.function_name { w.write_with_tag(18, |w| w.write_string(&**s))?; }
        if let Some(ref s) = self.serialized_parameters { w.write_with_tag(26, |w| w.write_bytes(&**s))?; }
        Ok(())
    }
}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct Operation {
    pub operation_uuid: Option<String>,
    pub type_pb: Option<i32>,
    pub last: Option<bool>,
}

impl<'a> MessageRead<'a> for Operation {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(10) => msg.operation_uuid = Some(r.read_string(bytes)?.to_owned()),
                Ok(16) => msg.type_pb = Some(r.read_int32(bytes)?),
                Ok(32) => msg.last = Some(r.read_bool(bytes)?),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for Operation {
    fn get_size(&self) -> usize {
        0
        + self.operation_uuid.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
        + self.type_pb.as_ref().map_or(0, |m| 1 + sizeof_varint(*(m) as u64))
        + self.last.as_ref().map_or(0, |m| 1 + sizeof_varint(*(m) as u64))
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if let Some(ref s) = self.operation_uuid { w.write_with_tag(10, |w| w.write_string(&**s))?; }
        if let Some(ref s) = self.type_pb { w.write_with_tag(16, |w| w.write_int32(*s))?; }
        if let Some(ref s) = self.last { w.write_with_tag(32, |w| w.write_bool(*s))?; }
        Ok(())
    }
}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct NamedHeader {
    pub name: Option<String>,
    pub value: Option<String>,
}

impl<'a> MessageRead<'a> for NamedHeader {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(10) => msg.name = Some(r.read_string(bytes)?.to_owned()),
                Ok(18) => msg.value = Some(r.read_string(bytes)?.to_owned()),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for NamedHeader {
    fn get_size(&self) -> usize {
        0
        + self.name.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
        + self.value.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if let Some(ref s) = self.name { w.write_with_tag(10, |w| w.write_string(&**s))?; }
        if let Some(ref s) = self.value { w.write_with_tag(18, |w| w.write_string(&**s))?; }
        Ok(())
    }
}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct AssetAuthorizeGetRequestOptions {
    pub headers: Vec<NamedHeader>,
    pub unknown: Option<i32>,
}

impl<'a> MessageRead<'a> for AssetAuthorizeGetRequestOptions {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(10) => msg.headers.push(r.read_message::<NamedHeader>(bytes)?),
                Ok(16) => msg.unknown = Some(r.read_int32(bytes)?),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for AssetAuthorizeGetRequestOptions {
    fn get_size(&self) -> usize {
        0
        + self.headers.iter().map(|s| 1 + sizeof_len((s).get_size())).sum::<usize>()
        + self.unknown.as_ref().map_or(0, |m| 1 + sizeof_varint(*(m) as u64))
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        for s in &self.headers { w.write_with_tag(10, |w| w.write_message(s))?; }
        if let Some(ref s) = self.unknown { w.write_with_tag(16, |w| w.write_int32(*s))?; }
        Ok(())
    }
}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct RequestOperationHeader {
    pub container: Option<String>,
    pub bundle: Option<String>,
    pub version: Option<String>,
    pub device_identifier: Option<Identifier>,
    pub software_version: Option<String>,
    pub hardware_version: Option<String>,
    pub library_name: Option<String>,
    pub library_version: Option<String>,
    pub device_protocol_version: Option<i32>,
    pub device_hardware_id: Option<String>,
    pub asset_authorize_get_request_options: Option<AssetAuthorizeGetRequestOptions>,
}

impl<'a> MessageRead<'a> for RequestOperationHeader {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(18) => msg.container = Some(r.read_string(bytes)?.to_owned()),
                Ok(26) => msg.bundle = Some(r.read_string(bytes)?.to_owned()),
                Ok(34) => msg.version = Some(r.read_string(bytes)?.to_owned()),
                Ok(58) => msg.device_identifier = Some(r.read_message::<Identifier>(bytes)?),
                Ok(66) => msg.software_version = Some(r.read_string(bytes)?.to_owned()),
                Ok(74) => msg.hardware_version = Some(r.read_string(bytes)?.to_owned()),
                Ok(82) => msg.library_name = Some(r.read_string(bytes)?.to_owned()),
                Ok(90) => msg.library_version = Some(r.read_string(bytes)?.to_owned()),
                Ok(128) => msg.device_protocol_version = Some(r.read_int32(bytes)?),
                Ok(178) => msg.device_hardware_id = Some(r.read_string(bytes)?.to_owned()),
                Ok(242) => msg.asset_authorize_get_request_options = Some(r.read_message::<AssetAuthorizeGetRequestOptions>(bytes)?),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for RequestOperationHeader {
    fn get_size(&self) -> usize {
        0
        + self.container.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
        + self.bundle.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
        + self.version.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
        + self.device_identifier.as_ref().map_or(0, |m| 1 + sizeof_len((m).get_size()))
        + self.software_version.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
        + self.hardware_version.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
        + self.library_name.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
        + self.library_version.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
        + self.device_protocol_version.as_ref().map_or(0, |m| 2 + sizeof_varint(*(m) as u64))
        + self.device_hardware_id.as_ref().map_or(0, |m| 2 + sizeof_len((m).len()))
        + self.asset_authorize_get_request_options.as_ref().map_or(0, |m| 2 + sizeof_len((m).get_size()))
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if let Some(ref s) = self.container { w.write_with_tag(18, |w| w.write_string(&**s))?; }
        if let Some(ref s) = self.bundle { w.write_with_tag(26, |w| w.write_string(&**s))?; }
        if let Some(ref s) = self.version { w.write_with_tag(34, |w| w.write_string(&**s))?; }
        if let Some(ref s) = self.device_identifier { w.write_with_tag(58, |w| w.write_message(s))?; }
        if let Some(ref s) = self.software_version { w.write_with_tag(66, |w| w.write_string(&**s))?; }
        if let Some(ref s) = self.hardware_version { w.write_with_tag(74, |w| w.write_string(&**s))?; }
        if let Some(ref s) = self.library_name { w.write_with_tag(82, |w| w.write_string(&**s))?; }
        if let Some(ref s) = self.library_version { w.write_with_tag(90, |w| w.write_string(&**s))?; }
        if let Some(ref s) = self.device_protocol_version { w.write_with_tag(128, |w| w.write_int32(*s))?; }
        if let Some(ref s) = self.device_hardware_id { w.write_with_tag(178, |w| w.write_string(&**s))?; }
        if let Some(ref s) = self.asset_authorize_get_request_options { w.write_with_tag(242, |w| w.write_message(s))?; }
        Ok(())
    }
}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct RequestOperation {
    pub header: Option<RequestOperationHeader>,
    pub operation: Option<Operation>,
    pub zone_retrieve_request: Option<ZoneRetrieveRequest>,
    pub record_save_request: Option<RecordSaveRequest>,
    pub record_retrieve_request: Option<RecordRetrieveRequest>,
    pub record_retrieve_changes_request: Option<RecordRetrieveChangesRequest>,
    pub record_delete_request: Option<RecordDeleteRequest>,
    pub query_retrieve_request: Option<QueryRetrieveRequest>,
    pub asset_upload_token_retrieve_request: Option<AssetUploadTokenRetrieveRequest>,
    pub token_registration_body: Option<TokenRegistrationBody>,
    pub code_function_invoke_request: Option<CodeFunctionInvokeRequest>,
}

impl<'a> MessageRead<'a> for RequestOperation {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(10) => msg.header = Some(r.read_message::<RequestOperationHeader>(bytes)?),
                Ok(18) => msg.operation = Some(r.read_message::<Operation>(bytes)?),
                Ok(1610) => msg.zone_retrieve_request = Some(r.read_message::<ZoneRetrieveRequest>(bytes)?),
                Ok(1682) => msg.record_save_request = Some(r.read_message::<RecordSaveRequest>(bytes)?),
                Ok(1690) => msg.record_retrieve_request = Some(r.read_message::<RecordRetrieveRequest>(bytes)?),
                Ok(1706) => msg.record_retrieve_changes_request = Some(r.read_message::<RecordRetrieveChangesRequest>(bytes)?),
                Ok(1714) => msg.record_delete_request = Some(r.read_message::<RecordDeleteRequest>(bytes)?),
                Ok(1762) => msg.query_retrieve_request = Some(r.read_message::<QueryRetrieveRequest>(bytes)?),
                Ok(1842) => msg.asset_upload_token_retrieve_request = Some(r.read_message::<AssetUploadTokenRetrieveRequest>(bytes)?),
                Ok(6402) => msg.token_registration_body = Some(r.read_message::<TokenRegistrationBody>(bytes)?),
                Ok(8810) => msg.code_function_invoke_request = Some(r.read_message::<CodeFunctionInvokeRequest>(bytes)?),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for RequestOperation {
    fn get_size(&self) -> usize {
        0
        + self.header.as_ref().map_or(0, |m| 1 + sizeof_len((m).get_size()))
        + self.operation.as_ref().map_or(0, |m| 1 + sizeof_len((m).get_size()))
        + self.zone_retrieve_request.as_ref().map_or(0, |m| 2 + sizeof_len((m).get_size()))
        + self.record_save_request.as_ref().map_or(0, |m| 2 + sizeof_len((m).get_size()))
        + self.record_retrieve_request.as_ref().map_or(0, |m| 2 + sizeof_len((m).get_size()))
        + self.record_retrieve_changes_request.as_ref().map_or(0, |m| 2 + sizeof_len((m).get_size()))
        + self.record_delete_request.as_ref().map_or(0, |m| 2 + sizeof_len((m).get_size()))
        + self.query_retrieve_request.as_ref().map_or(0, |m| 2 + sizeof_len((m).get_size()))
        + self.asset_upload_token_retrieve_request.as_ref().map_or(0, |m| 2 + sizeof_len((m).get_size()))
        + self.token_registration_body.as_ref().map_or(0, |m| 2 + sizeof_len((m).get_size()))
        + self.code_function_invoke_request.as_ref().map_or(0, |m| 2 + sizeof_len((m).get_size()))
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if let Some(ref s) = self.header { w.write_with_tag(10, |w| w.write_message(s))?; }
        if let Some(ref s) = self.operation { w.write_with_tag(18, |w| w.write_message(s))?; }
        if let Some(ref s) = self.zone_retrieve_request { w.write_with_tag(1610, |w| w.write_message(s))?; }
        if let Some(ref s) = self.record_save_request { w.write_with_tag(1682, |w| w.write_message(s))?; }
        if let Some(ref s) = self.record_retrieve_request { w.write_with_tag(1690, |w| w.write_message(s))?; }
        if let Some(ref s) = self.record_retrieve_changes_request { w.write_with_tag(1706, |w| w.write_message(s))?; }
        if let Some(ref s) = self.record_delete_request { w.write_with_tag(1714, |w| w.write_message(s))?; }
        if let Some(ref s) = self.query_retrieve_request { w.write_with_tag(1762, |w| w.write_message(s))?; }
        if let Some(ref s) = self.asset_upload_token_retrieve_request { w.write_with_tag(1842, |w| w.write_message(s))?; }
        if let Some(ref s) = self.token_registration_body { w.write_with_tag(6402, |w| w.write_message(s))?; }
        if let Some(ref s) = self.code_function_invoke_request { w.write_with_tag(8810, |w| w.write_message(s))?; }
        Ok(())
    }
}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct ResultDetail {
    pub message: Option<String>,
}

impl<'a> MessageRead<'a> for ResultDetail {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(34) => msg.message = Some(r.read_string(bytes)?.to_owned()),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for ResultDetail {
    fn get_size(&self) -> usize {
        0
        + self.message.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if let Some(ref s) = self.message { w.write_with_tag(34, |w| w.write_string(&**s))?; }
        Ok(())
    }
}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct OperationResult {
    pub code: Option<i64>,
    pub detail: Option<ResultDetail>,
}

impl<'a> MessageRead<'a> for OperationResult {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(8) => msg.code = Some(r.read_int64(bytes)?),
                Ok(18) => msg.detail = Some(r.read_message::<ResultDetail>(bytes)?),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for OperationResult {
    fn get_size(&self) -> usize {
        0
        + self.code.as_ref().map_or(0, |m| 1 + sizeof_varint(*(m) as u64))
        + self.detail.as_ref().map_or(0, |m| 1 + sizeof_len((m).get_size()))
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if let Some(ref s) = self.code { w.write_with_tag(8, |w| w.write_int64(*s))?; }
        if let Some(ref s) = self.detail { w.write_with_tag(18, |w| w.write_message(s))?; }
        Ok(())
    }
}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct ZoneMetadata {
    pub zone: Option<RecordZoneIdentifier>,
    pub protection_info: Option<ProtectionInfo>,
}

impl<'a> MessageRead<'a> for ZoneMetadata {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(10) => msg.zone = Some(r.read_message::<RecordZoneIdentifier>(bytes)?),
                Ok(26) => msg.protection_info = Some(r.read_message::<ProtectionInfo>(bytes)?),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for ZoneMetadata {
    fn get_size(&self) -> usize {
        0
        + self.zone.as_ref().map_or(0, |m| 1 + sizeof_len((m).get_size()))
        + self.protection_info.as_ref().map_or(0, |m| 1 + sizeof_len((m).get_size()))
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if let Some(ref s) = self.zone { w.write_with_tag(10, |w| w.write_message(s))?; }
        if let Some(ref s) = self.protection_info { w.write_with_tag(26, |w| w.write_message(s))?; }
        Ok(())
    }
}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct RecordZone {
    pub metadata: Option<ZoneMetadata>,
}

impl<'a> MessageRead<'a> for RecordZone {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(10) => msg.metadata = Some(r.read_message::<ZoneMetadata>(bytes)?),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for RecordZone {
    fn get_size(&self) -> usize {
        0
        + self.metadata.as_ref().map_or(0, |m| 1 + sizeof_len((m).get_size()))
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if let Some(ref s) = self.metadata { w.write_with_tag(10, |w| w.write_message(s))?; }
        Ok(())
    }
}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct ZoneRetrieveResponse {
    pub zone: Option<RecordZone>,
}

impl<'a> MessageRead<'a> for ZoneRetrieveResponse {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(10) => msg.zone = Some(r.read_message::<RecordZone>(bytes)?),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for ZoneRetrieveResponse {
    fn get_size(&self) -> usize {
        0
        + self.zone.as_ref().map_or(0, |m| 1 + sizeof_len((m).get_size()))
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if let Some(ref s) = self.zone { w.write_with_tag(10, |w| w.write_message(s))?; }
        Ok(())
    }
}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct RecordRetrieveResponse {
    pub record: Option<Record>,
}

impl<'a> MessageRead<'a> for RecordRetrieveResponse {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(10) => msg.record = Some(r.read_message::<Record>(bytes)?),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for RecordRetrieveResponse {
    fn get_size(&self) -> usize {
        0
        + self.record.as_ref().map_or(0, |m| 1 + sizeof_len((m).get_size()))
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if let Some(ref s) = self.record { w.write_with_tag(10, |w| w.write_message(s))?; }
        Ok(())
    }
}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct QueryResult {
    pub identifier: Option<RecordIdentifier>,
    pub record: Option<Record>,
}

impl<'a> MessageRead<'a> for QueryResult {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(10) => msg.identifier = Some(r.read_message::<RecordIdentifier>(bytes)?),
                Ok(34) => msg.record = Some(r.read_message::<Record>(bytes)?),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for QueryResult {
    fn get_size(&self) -> usize {
        0
        + self.identifier.as_ref().map_or(0, |m| 1 + sizeof_len((m).get_size()))
        + self.record.as_ref().map_or(0, |m| 1 + sizeof_len((m).get_size()))
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if let Some(ref s) = self.identifier { w.write_with_tag(10, |w| w.write_message(s))?; }
        if let Some(ref s) = self.record { w.write_with_tag(34, |w| w.write_message(s))?; }
        Ok(())
    }
}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct QueryRetrieveResponse {
    pub results: Vec<QueryResult>,
}

impl<'a> MessageRead<'a> for QueryRetrieveResponse {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(10) => msg.results.push(r.read_message::<QueryResult>(bytes)?),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for QueryRetrieveResponse {
    fn get_size(&self) -> usize {
        0
        + self.results.iter().map(|s| 1 + sizeof_len((s).get_size())).sum::<usize>()
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        for s in &self.results { w.write_with_tag(10, |w| w.write_message(s))?; }
        Ok(())
    }
}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct RecordChange {
    pub record_identifier: Option<RecordIdentifier>,
    pub type_pb: Option<Name>,
    pub change_type: Option<u32>,
    pub record: Option<Record>,
}

impl<'a> MessageRead<'a> for RecordChange {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(10) => msg.record_identifier = Some(r.read_message::<RecordIdentifier>(bytes)?),
                Ok(26) => msg.type_pb = Some(r.read_message::<Name>(bytes)?),
                Ok(32) => msg.change_type = Some(r.read_uint32(bytes)?),
                Ok(42) => msg.record = Some(r.read_message::<Record>(bytes)?),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for RecordChange {
    fn get_size(&self) -> usize {
        0
        + self.record_identifier.as_ref().map_or(0, |m| 1 + sizeof_len((m).get_size()))
        + self.type_pb.as_ref().map_or(0, |m| 1 + sizeof_len((m).get_size()))
        + self.change_type.as_ref().map_or(0, |m| 1 + sizeof_varint(*(m) as u64))
        + self.record.as_ref().map_or(0, |m| 1 + sizeof_len((m).get_size()))
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if let Some(ref s) = self.record_identifier { w.write_with_tag(10, |w| w.write_message(s))?; }
        if let Some(ref s) = self.type_pb { w.write_with_tag(26, |w| w.write_message(s))?; }
        if let Some(ref s) = self.change_type { w.write_with_tag(32, |w| w.write_uint32(*s))?; }
        if let Some(ref s) = self.record { w.write_with_tag(42, |w| w.write_message(s))?; }
        Ok(())
    }
}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct RecordRetrieveChangesResponse {
    pub changes: Vec<RecordChange>,
    pub sync_continuation_token: Option<Vec<u8>>,
}

impl<'a> MessageRead<'a> for RecordRetrieveChangesResponse {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(10) => msg.changes.push(r.read_message::<RecordChange>(bytes)?),
                Ok(18) => msg.sync_continuation_token = Some(r.read_bytes(bytes)?.to_owned()),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for RecordRetrieveChangesResponse {
    fn get_size(&self) -> usize {
        0
        + self.changes.iter().map(|s| 1 + sizeof_len((s).get_size())).sum::<usize>()
        + self.sync_continuation_token.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        for s in &self.changes { w.write_with_tag(10, |w| w.write_message(s))?; }
        if let Some(ref s) = self.sync_continuation_token { w.write_with_tag(18, |w| w.write_bytes(&**s))?; }
        Ok(())
    }
}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct CodeFunctionInvokeResponse {
    pub serialized_result: Option<Vec<u8>>,
}

impl<'a> MessageRead<'a> for CodeFunctionInvokeResponse {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(10) => msg.serialized_result = Some(r.read_bytes(bytes)?.to_owned()),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for CodeFunctionInvokeResponse {
    fn get_size(&self) -> usize {
        0
        + self.serialized_result.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if let Some(ref s) = self.serialized_result { w.write_with_tag(10, |w| w.write_bytes(&**s))?; }
        Ok(())
    }
}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct RecordSaveResponse {
    pub server_fields: Option<Record>,
}

impl<'a> MessageRead<'a> for RecordSaveResponse {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(34) => msg.server_fields = Some(r.read_message::<Record>(bytes)?),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for RecordSaveResponse {
    fn get_size(&self) -> usize {
        0
        + self.server_fields.as_ref().map_or(0, |m| 1 + sizeof_len((m).get_size()))
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if let Some(ref s) = self.server_fields { w.write_with_tag(34, |w| w.write_message(s))?; }
        Ok(())
    }
}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct ResponseOperation {
    pub result: Option<OperationResult>,
    pub zone_retrieve_response: Option<ZoneRetrieveResponse>,
    pub record_save_response: Option<RecordSaveResponse>,
    pub record_retrieve_response: Option<RecordRetrieveResponse>,
    pub record_retrieve_changes_response: Option<RecordRetrieveChangesResponse>,
    pub query_retrieve_response: Option<QueryRetrieveResponse>,
    pub asset_upload_token_retrieve_response: Option<AssetUploadTokenRetrieveResponse>,
    pub code_function_invoke_response: Option<CodeFunctionInvokeResponse>,
}

impl<'a> MessageRead<'a> for ResponseOperation {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(26) => msg.result = Some(r.read_message::<OperationResult>(bytes)?),
                Ok(1610) => msg.zone_retrieve_response = Some(r.read_message::<ZoneRetrieveResponse>(bytes)?),
                Ok(1682) => msg.record_save_response = Some(r.read_message::<RecordSaveResponse>(bytes)?),
                Ok(1690) => msg.record_retrieve_response = Some(r.read_message::<RecordRetrieveResponse>(bytes)?),
                Ok(1706) => msg.record_retrieve_changes_response = Some(r.read_message::<RecordRetrieveChangesResponse>(bytes)?),
                Ok(1762) => msg.query_retrieve_response = Some(r.read_message::<QueryRetrieveResponse>(bytes)?),
                Ok(1842) => msg.asset_upload_token_retrieve_response = Some(r.read_message::<AssetUploadTokenRetrieveResponse>(bytes)?),
                Ok(8810) => msg.code_function_invoke_response = Some(r.read_message::<CodeFunctionInvokeResponse>(bytes)?),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for ResponseOperation {
    fn get_size(&self) -> usize {
        0
        + self.result.as_ref().map_or(0, |m| 1 + sizeof_len((m).get_size()))
        + self.zone_retrieve_response.as_ref().map_or(0, |m| 2 + sizeof_len((m).get_size()))
        + self.record_save_response.as_ref().map_or(0, |m| 2 + sizeof_len((m).get_size()))
        + self.record_retrieve_response.as_ref().map_or(0, |m| 2 + sizeof_len((m).get_size()))
        + self.record_retrieve_changes_response.as_ref().map_or(0, |m| 2 + sizeof_len((m).get_size()))
        + self.query_retrieve_response.as_ref().map_or(0, |m| 2 + sizeof_len((m).get_size()))
        + self.asset_upload_token_retrieve_response.as_ref().map_or(0, |m| 2 + sizeof_len((m).get_size()))
        + self.code_function_invoke_response.as_ref().map_or(0, |m| 2 + sizeof_len((m).get_size()))
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if let Some(ref s) = self.result { w.write_with_tag(26, |w| w.write_message(s))?; }
        if let Some(ref s) = self.zone_retrieve_response { w.write_with_tag(1610, |w| w.write_message(s))?; }
        if let Some(ref s) = self.record_save_response { w.write_with_tag(1682, |w| w.write_message(s))?; }
        if let Some(ref s) = self.record_retrieve_response { w.write_with_tag(1690, |w| w.write_message(s))?; }
        if let Some(ref s) = self.record_retrieve_changes_response { w.write_with_tag(1706, |w| w.write_message(s))?; }
        if let Some(ref s) = self.query_retrieve_response { w.write_with_tag(1762, |w| w.write_message(s))?; }
        if let Some(ref s) = self.asset_upload_token_retrieve_response { w.write_with_tag(1842, |w| w.write_message(s))?; }
        if let Some(ref s) = self.code_function_invoke_response { w.write_with_tag(8810, |w| w.write_message(s))?; }
        Ok(())
    }
}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct AssetDownloadRequest {
    pub host: Option<String>,
    pub port: Option<u32>,
    pub method: Option<String>,
    pub path: Option<String>,
    pub scheme: Option<String>,
    pub headers: Vec<NamedHeader>,
}

impl<'a> MessageRead<'a> for AssetDownloadRequest {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(10) => msg.host = Some(r.read_string(bytes)?.to_owned()),
                Ok(16) => msg.port = Some(r.read_uint32(bytes)?),
                Ok(26) => msg.method = Some(r.read_string(bytes)?.to_owned()),
                Ok(34) => msg.path = Some(r.read_string(bytes)?.to_owned()),
                Ok(58) => msg.scheme = Some(r.read_string(bytes)?.to_owned()),
                Ok(66) => msg.headers.push(r.read_message::<NamedHeader>(bytes)?),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for AssetDownloadRequest {
    fn get_size(&self) -> usize {
        0
        + self.host.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
        + self.port.as_ref().map_or(0, |m| 1 + sizeof_varint(*(m) as u64))
        + self.method.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
        + self.path.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
        + self.scheme.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
        + self.headers.iter().map(|s| 1 + sizeof_len((s).get_size())).sum::<usize>()
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if let Some(ref s) = self.host { w.write_with_tag(10, |w| w.write_string(&**s))?; }
        if let Some(ref s) = self.port { w.write_with_tag(16, |w| w.write_uint32(*s))?; }
        if let Some(ref s) = self.method { w.write_with_tag(26, |w| w.write_string(&**s))?; }
        if let Some(ref s) = self.path { w.write_with_tag(34, |w| w.write_string(&**s))?; }
        if let Some(ref s) = self.scheme { w.write_with_tag(58, |w| w.write_string(&**s))?; }
        for s in &self.headers { w.write_with_tag(66, |w| w.write_message(s))?; }
        Ok(())
    }
}

