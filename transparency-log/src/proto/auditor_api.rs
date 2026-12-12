// Automatically generated rust module for 'auditor_api.proto' file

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

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct ListTreesRequest {
    pub version: transparency::ProtocolVersion,
    pub requestUuid: String,
}

impl<'a> MessageRead<'a> for ListTreesRequest {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(8) => msg.version = r.read_enum(bytes)?,
                Ok(18) => msg.requestUuid = r.read_string(bytes)?.to_owned(),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for ListTreesRequest {
    fn get_size(&self) -> usize {
        0
        + if self.version == transparency::ProtocolVersion::UNKNOWN_VERSION { 0 } else { 1 + sizeof_varint(*(&self.version) as u64) }
        + if self.requestUuid == String::default() { 0 } else { 1 + sizeof_len((&self.requestUuid).len()) }
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if self.version != transparency::ProtocolVersion::UNKNOWN_VERSION { w.write_with_tag(8, |w| w.write_enum(*&self.version as i32))?; }
        if self.requestUuid != String::default() { w.write_with_tag(18, |w| w.write_string(&**&self.requestUuid))?; }
        Ok(())
    }
}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct ListTreesResponse {
    pub status: transparency::Status,
    pub trees: Vec<mod_ListTreesResponse::Tree>,
}

impl<'a> MessageRead<'a> for ListTreesResponse {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(8) => msg.status = r.read_enum(bytes)?,
                Ok(18) => msg.trees.push(r.read_message::<mod_ListTreesResponse::Tree>(bytes)?),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for ListTreesResponse {
    fn get_size(&self) -> usize {
        0
        + if self.status == transparency::Status::UNKNOWN_STATUS { 0 } else { 1 + sizeof_varint(*(&self.status) as u64) }
        + self.trees.iter().map(|s| 1 + sizeof_len((s).get_size())).sum::<usize>()
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if self.status != transparency::Status::UNKNOWN_STATUS { w.write_with_tag(8, |w| w.write_enum(*&self.status as i32))?; }
        for s in &self.trees { w.write_with_tag(18, |w| w.write_message(s))?; }
        Ok(())
    }
}

pub mod mod_ListTreesResponse {

use super::*;

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct Tree {
    pub treeId: u64,
    pub logBeginningMs: u64,
    pub application: transparency::Application,
    pub state: mod_ListTreesResponse::mod_Tree::State,
    pub mergeGroups: u64,
    pub publicKeyBytes: Vec<u8>,
    pub Type: mod_ListTreesResponse::mod_Tree::OneOfType,
}

impl<'a> MessageRead<'a> for Tree {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(8) => msg.treeId = r.read_uint64(bytes)?,
                Ok(16) => msg.logBeginningMs = r.read_uint64(bytes)?,
                Ok(40) => msg.application = r.read_enum(bytes)?,
                Ok(48) => msg.state = r.read_enum(bytes)?,
                Ok(56) => msg.mergeGroups = r.read_uint64(bytes)?,
                Ok(66) => msg.publicKeyBytes = r.read_bytes(bytes)?.to_owned(),
                Ok(24) => msg.Type = mod_ListTreesResponse::mod_Tree::OneOfType::logType(r.read_enum(bytes)?),
                Ok(32) => msg.Type = mod_ListTreesResponse::mod_Tree::OneOfType::mapType(r.read_enum(bytes)?),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for Tree {
    fn get_size(&self) -> usize {
        0
        + if self.treeId == 0u64 { 0 } else { 1 + sizeof_varint(*(&self.treeId) as u64) }
        + if self.logBeginningMs == 0u64 { 0 } else { 1 + sizeof_varint(*(&self.logBeginningMs) as u64) }
        + if self.application == transparency::Application::UNKNOWN_APPLICATION { 0 } else { 1 + sizeof_varint(*(&self.application) as u64) }
        + if self.state == auditor_api::mod_ListTreesResponse::mod_Tree::State::UNKNOWN { 0 } else { 1 + sizeof_varint(*(&self.state) as u64) }
        + if self.mergeGroups == 0u64 { 0 } else { 1 + sizeof_varint(*(&self.mergeGroups) as u64) }
        + if self.publicKeyBytes.is_empty() { 0 } else { 1 + sizeof_len((&self.publicKeyBytes).len()) }
        + match self.Type {
            mod_ListTreesResponse::mod_Tree::OneOfType::logType(ref m) => 1 + sizeof_varint(*(m) as u64),
            mod_ListTreesResponse::mod_Tree::OneOfType::mapType(ref m) => 1 + sizeof_varint(*(m) as u64),
            mod_ListTreesResponse::mod_Tree::OneOfType::None => 0,
    }    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if self.treeId != 0u64 { w.write_with_tag(8, |w| w.write_uint64(*&self.treeId))?; }
        if self.logBeginningMs != 0u64 { w.write_with_tag(16, |w| w.write_uint64(*&self.logBeginningMs))?; }
        if self.application != transparency::Application::UNKNOWN_APPLICATION { w.write_with_tag(40, |w| w.write_enum(*&self.application as i32))?; }
        if self.state != auditor_api::mod_ListTreesResponse::mod_Tree::State::UNKNOWN { w.write_with_tag(48, |w| w.write_enum(*&self.state as i32))?; }
        if self.mergeGroups != 0u64 { w.write_with_tag(56, |w| w.write_uint64(*&self.mergeGroups))?; }
        if !self.publicKeyBytes.is_empty() { w.write_with_tag(66, |w| w.write_bytes(&**&self.publicKeyBytes))?; }
        match self.Type {            mod_ListTreesResponse::mod_Tree::OneOfType::logType(ref m) => { w.write_with_tag(24, |w| w.write_enum(*m as i32))? },
            mod_ListTreesResponse::mod_Tree::OneOfType::mapType(ref m) => { w.write_with_tag(32, |w| w.write_enum(*m as i32))? },
            mod_ListTreesResponse::mod_Tree::OneOfType::None => {},
    }        Ok(())
    }
}

pub mod mod_Tree {

use super::*;

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum State {
    UNKNOWN = 0,
    STAGED = 1,
    ACTIVE = 2,
    RETIRED = 3,
}

impl Default for State {
    fn default() -> Self {
        State::UNKNOWN
    }
}

impl From<i32> for State {
    fn from(i: i32) -> Self {
        match i {
            0 => State::UNKNOWN,
            1 => State::STAGED,
            2 => State::ACTIVE,
            3 => State::RETIRED,
            _ => Self::default(),
        }
    }
}

impl<'a> From<&'a str> for State {
    fn from(s: &'a str) -> Self {
        match s {
            "UNKNOWN" => State::UNKNOWN,
            "STAGED" => State::STAGED,
            "ACTIVE" => State::ACTIVE,
            "RETIRED" => State::RETIRED,
            _ => Self::default(),
        }
    }
}

#[derive(Debug, PartialEq, Clone)]
pub enum OneOfType {
    logType(transparency::LogType),
    mapType(transparency::MapType),
    None,
}

impl Default for OneOfType {
    fn default() -> Self {
        OneOfType::None
    }
}

}

}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct LogLeavesRequest {
    pub version: transparency::ProtocolVersion,
    pub treeId: u64,
    pub startIndex: u64,
    pub endIndex: u64,
    pub requestUuid: String,
    pub startMergeGroup: u32,
    pub endMergeGroup: u32,
    pub dataType: at_service_api::ATLogDataType,
}

impl<'a> MessageRead<'a> for LogLeavesRequest {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(8) => msg.version = r.read_enum(bytes)?,
                Ok(16) => msg.treeId = r.read_uint64(bytes)?,
                Ok(32) => msg.startIndex = r.read_uint64(bytes)?,
                Ok(40) => msg.endIndex = r.read_uint64(bytes)?,
                Ok(50) => msg.requestUuid = r.read_string(bytes)?.to_owned(),
                Ok(56) => msg.startMergeGroup = r.read_uint32(bytes)?,
                Ok(64) => msg.endMergeGroup = r.read_uint32(bytes)?,
                Ok(400) => msg.dataType = r.read_enum(bytes)?,
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for LogLeavesRequest {
    fn get_size(&self) -> usize {
        0
        + if self.version == transparency::ProtocolVersion::UNKNOWN_VERSION { 0 } else { 1 + sizeof_varint(*(&self.version) as u64) }
        + if self.treeId == 0u64 { 0 } else { 1 + sizeof_varint(*(&self.treeId) as u64) }
        + if self.startIndex == 0u64 { 0 } else { 1 + sizeof_varint(*(&self.startIndex) as u64) }
        + if self.endIndex == 0u64 { 0 } else { 1 + sizeof_varint(*(&self.endIndex) as u64) }
        + if self.requestUuid == String::default() { 0 } else { 1 + sizeof_len((&self.requestUuid).len()) }
        + if self.startMergeGroup == 0u32 { 0 } else { 1 + sizeof_varint(*(&self.startMergeGroup) as u64) }
        + if self.endMergeGroup == 0u32 { 0 } else { 1 + sizeof_varint(*(&self.endMergeGroup) as u64) }
        + if self.dataType == at_service_api::ATLogDataType::UNKNOWN { 0 } else { 2 + sizeof_varint(*(&self.dataType) as u64) }
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if self.version != transparency::ProtocolVersion::UNKNOWN_VERSION { w.write_with_tag(8, |w| w.write_enum(*&self.version as i32))?; }
        if self.treeId != 0u64 { w.write_with_tag(16, |w| w.write_uint64(*&self.treeId))?; }
        if self.startIndex != 0u64 { w.write_with_tag(32, |w| w.write_uint64(*&self.startIndex))?; }
        if self.endIndex != 0u64 { w.write_with_tag(40, |w| w.write_uint64(*&self.endIndex))?; }
        if self.requestUuid != String::default() { w.write_with_tag(50, |w| w.write_string(&**&self.requestUuid))?; }
        if self.startMergeGroup != 0u32 { w.write_with_tag(56, |w| w.write_uint32(*&self.startMergeGroup))?; }
        if self.endMergeGroup != 0u32 { w.write_with_tag(64, |w| w.write_uint32(*&self.endMergeGroup))?; }
        if self.dataType != at_service_api::ATLogDataType::UNKNOWN { w.write_with_tag(400, |w| w.write_enum(*&self.dataType as i32))?; }
        Ok(())
    }
}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct LogLeavesResponse {
    pub status: transparency::Status,
    pub leaves: Vec<mod_LogLeavesResponse::Leaf>,
}

impl<'a> MessageRead<'a> for LogLeavesResponse {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(8) => msg.status = r.read_enum(bytes)?,
                Ok(26) => msg.leaves.push(r.read_message::<mod_LogLeavesResponse::Leaf>(bytes)?),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for LogLeavesResponse {
    fn get_size(&self) -> usize {
        0
        + if self.status == transparency::Status::UNKNOWN_STATUS { 0 } else { 1 + sizeof_varint(*(&self.status) as u64) }
        + self.leaves.iter().map(|s| 1 + sizeof_len((s).get_size())).sum::<usize>()
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if self.status != transparency::Status::UNKNOWN_STATUS { w.write_with_tag(8, |w| w.write_enum(*&self.status as i32))?; }
        for s in &self.leaves { w.write_with_tag(26, |w| w.write_message(s))?; }
        Ok(())
    }
}

pub mod mod_LogLeavesResponse {

use super::*;

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct Leaf {
    pub nodeType: transparency::NodeType,
    pub nodeBytes: Vec<u8>,
    pub index: u64,
    pub mergeGroup: u32,
    pub rawData: Vec<u8>,
    pub metadata: Vec<u8>,
}

impl<'a> MessageRead<'a> for Leaf {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(8) => msg.nodeType = r.read_enum(bytes)?,
                Ok(18) => msg.nodeBytes = r.read_bytes(bytes)?.to_owned(),
                Ok(24) => msg.index = r.read_uint64(bytes)?,
                Ok(32) => msg.mergeGroup = r.read_uint32(bytes)?,
                Ok(42) => msg.rawData = r.read_bytes(bytes)?.to_owned(),
                Ok(50) => msg.metadata = r.read_bytes(bytes)?.to_owned(),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for Leaf {
    fn get_size(&self) -> usize {
        0
        + if self.nodeType == transparency::NodeType::PACL_NODE { 0 } else { 1 + sizeof_varint(*(&self.nodeType) as u64) }
        + if self.nodeBytes.is_empty() { 0 } else { 1 + sizeof_len((&self.nodeBytes).len()) }
        + if self.index == 0u64 { 0 } else { 1 + sizeof_varint(*(&self.index) as u64) }
        + if self.mergeGroup == 0u32 { 0 } else { 1 + sizeof_varint(*(&self.mergeGroup) as u64) }
        + if self.rawData.is_empty() { 0 } else { 1 + sizeof_len((&self.rawData).len()) }
        + if self.metadata.is_empty() { 0 } else { 1 + sizeof_len((&self.metadata).len()) }
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if self.nodeType != transparency::NodeType::PACL_NODE { w.write_with_tag(8, |w| w.write_enum(*&self.nodeType as i32))?; }
        if !self.nodeBytes.is_empty() { w.write_with_tag(18, |w| w.write_bytes(&**&self.nodeBytes))?; }
        if self.index != 0u64 { w.write_with_tag(24, |w| w.write_uint64(*&self.index))?; }
        if self.mergeGroup != 0u32 { w.write_with_tag(32, |w| w.write_uint32(*&self.mergeGroup))?; }
        if !self.rawData.is_empty() { w.write_with_tag(42, |w| w.write_bytes(&**&self.rawData))?; }
        if !self.metadata.is_empty() { w.write_with_tag(50, |w| w.write_bytes(&**&self.metadata))?; }
        Ok(())
    }
}

}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct LogHeadRequest {
    pub version: transparency::ProtocolVersion,
    pub treeId: u64,
    pub revision: i64,
    pub requestUuid: String,
}

impl<'a> MessageRead<'a> for LogHeadRequest {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(8) => msg.version = r.read_enum(bytes)?,
                Ok(16) => msg.treeId = r.read_uint64(bytes)?,
                Ok(32) => msg.revision = r.read_int64(bytes)?,
                Ok(42) => msg.requestUuid = r.read_string(bytes)?.to_owned(),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for LogHeadRequest {
    fn get_size(&self) -> usize {
        0
        + if self.version == transparency::ProtocolVersion::UNKNOWN_VERSION { 0 } else { 1 + sizeof_varint(*(&self.version) as u64) }
        + if self.treeId == 0u64 { 0 } else { 1 + sizeof_varint(*(&self.treeId) as u64) }
        + if self.revision == 0i64 { 0 } else { 1 + sizeof_varint(*(&self.revision) as u64) }
        + if self.requestUuid == String::default() { 0 } else { 1 + sizeof_len((&self.requestUuid).len()) }
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if self.version != transparency::ProtocolVersion::UNKNOWN_VERSION { w.write_with_tag(8, |w| w.write_enum(*&self.version as i32))?; }
        if self.treeId != 0u64 { w.write_with_tag(16, |w| w.write_uint64(*&self.treeId))?; }
        if self.revision != 0i64 { w.write_with_tag(32, |w| w.write_int64(*&self.revision))?; }
        if self.requestUuid != String::default() { w.write_with_tag(42, |w| w.write_string(&**&self.requestUuid))?; }
        Ok(())
    }
}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct LogHeadResponse {
    pub status: transparency::Status,
    pub logHead: Option<transparency::SignedObject>,
}

impl<'a> MessageRead<'a> for LogHeadResponse {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(8) => msg.status = r.read_enum(bytes)?,
                Ok(34) => msg.logHead = Some(r.read_message::<transparency::SignedObject>(bytes)?),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for LogHeadResponse {
    fn get_size(&self) -> usize {
        0
        + if self.status == transparency::Status::UNKNOWN_STATUS { 0 } else { 1 + sizeof_varint(*(&self.status) as u64) }
        + self.logHead.as_ref().map_or(0, |m| 1 + sizeof_len((m).get_size()))
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if self.status != transparency::Status::UNKNOWN_STATUS { w.write_with_tag(8, |w| w.write_enum(*&self.status as i32))?; }
        if let Some(ref s) = self.logHead { w.write_with_tag(34, |w| w.write_message(s))?; }
        Ok(())
    }
}

