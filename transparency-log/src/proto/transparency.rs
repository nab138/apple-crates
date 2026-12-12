// Automatically generated rust module for 'transparency.proto' file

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
pub enum ProtocolVersion {
    UNKNOWN_VERSION = 0,
    V1 = 1,
    V2 = 2,
    V3 = 3,
    FUTURE = 999999999,
}

impl Default for ProtocolVersion {
    fn default() -> Self {
        ProtocolVersion::UNKNOWN_VERSION
    }
}

impl From<i32> for ProtocolVersion {
    fn from(i: i32) -> Self {
        match i {
            0 => ProtocolVersion::UNKNOWN_VERSION,
            1 => ProtocolVersion::V1,
            2 => ProtocolVersion::V2,
            3 => ProtocolVersion::V3,
            999999999 => ProtocolVersion::FUTURE,
            _ => Self::default(),
        }
    }
}

impl<'a> From<&'a str> for ProtocolVersion {
    fn from(s: &'a str) -> Self {
        match s {
            "UNKNOWN_VERSION" => ProtocolVersion::UNKNOWN_VERSION,
            "V1" => ProtocolVersion::V1,
            "V2" => ProtocolVersion::V2,
            "V3" => ProtocolVersion::V3,
            "FUTURE" => ProtocolVersion::FUTURE,
            _ => Self::default(),
        }
    }
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Application {
    UNKNOWN_APPLICATION = 0,
    IDS_MESSAGING = 1,
    PRIVATE_CLOUD_COMPUTE = 5,
    PRIVATE_CLOUD_COMPUTE_INTERNAL = 6,
}

impl Default for Application {
    fn default() -> Self {
        Application::UNKNOWN_APPLICATION
    }
}

impl From<i32> for Application {
    fn from(i: i32) -> Self {
        match i {
            0 => Application::UNKNOWN_APPLICATION,
            1 => Application::IDS_MESSAGING,
            5 => Application::PRIVATE_CLOUD_COMPUTE,
            6 => Application::PRIVATE_CLOUD_COMPUTE_INTERNAL,
            _ => Self::default(),
        }
    }
}

impl<'a> From<&'a str> for Application {
    fn from(s: &'a str) -> Self {
        match s {
            "UNKNOWN_APPLICATION" => Application::UNKNOWN_APPLICATION,
            "IDS_MESSAGING" => Application::IDS_MESSAGING,
            "PRIVATE_CLOUD_COMPUTE" => Application::PRIVATE_CLOUD_COMPUTE,
            "PRIVATE_CLOUD_COMPUTE_INTERNAL" => Application::PRIVATE_CLOUD_COMPUTE_INTERNAL,
            _ => Self::default(),
        }
    }
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Status {
    UNKNOWN_STATUS = 0,
    OK = 1,
    MUTATION_PENDING = 3,
    ALREADY_EXISTS = 4,
    INTERNAL_ERROR = 5,
    INVALID_REQUEST = 6,
    NOT_FOUND = 7,
}

impl Default for Status {
    fn default() -> Self {
        Status::UNKNOWN_STATUS
    }
}

impl From<i32> for Status {
    fn from(i: i32) -> Self {
        match i {
            0 => Status::UNKNOWN_STATUS,
            1 => Status::OK,
            3 => Status::MUTATION_PENDING,
            4 => Status::ALREADY_EXISTS,
            5 => Status::INTERNAL_ERROR,
            6 => Status::INVALID_REQUEST,
            7 => Status::NOT_FOUND,
            _ => Self::default(),
        }
    }
}

impl<'a> From<&'a str> for Status {
    fn from(s: &'a str) -> Self {
        match s {
            "UNKNOWN_STATUS" => Status::UNKNOWN_STATUS,
            "OK" => Status::OK,
            "MUTATION_PENDING" => Status::MUTATION_PENDING,
            "ALREADY_EXISTS" => Status::ALREADY_EXISTS,
            "INTERNAL_ERROR" => Status::INTERNAL_ERROR,
            "INVALID_REQUEST" => Status::INVALID_REQUEST,
            "NOT_FOUND" => Status::NOT_FOUND,
            _ => Self::default(),
        }
    }
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum LogType {
    UNKNOWN_LOG = 0,
    PER_APPLICATION_CHANGE_LOG = 1,
    PER_APPLICATION_TREE = 2,
    TOP_LEVEL_TREE = 3,
    CT_LOG = 4,
    AT_LOG = 5,
}

impl Default for LogType {
    fn default() -> Self {
        LogType::UNKNOWN_LOG
    }
}

impl From<i32> for LogType {
    fn from(i: i32) -> Self {
        match i {
            0 => LogType::UNKNOWN_LOG,
            1 => LogType::PER_APPLICATION_CHANGE_LOG,
            2 => LogType::PER_APPLICATION_TREE,
            3 => LogType::TOP_LEVEL_TREE,
            4 => LogType::CT_LOG,
            5 => LogType::AT_LOG,
            _ => Self::default(),
        }
    }
}

impl<'a> From<&'a str> for LogType {
    fn from(s: &'a str) -> Self {
        match s {
            "UNKNOWN_LOG" => LogType::UNKNOWN_LOG,
            "PER_APPLICATION_CHANGE_LOG" => LogType::PER_APPLICATION_CHANGE_LOG,
            "PER_APPLICATION_TREE" => LogType::PER_APPLICATION_TREE,
            "TOP_LEVEL_TREE" => LogType::TOP_LEVEL_TREE,
            "CT_LOG" => LogType::CT_LOG,
            "AT_LOG" => LogType::AT_LOG,
            _ => Self::default(),
        }
    }
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum MapType {
    UNKNOWN_MAP = 0,
    PER_APP_OBJECT_MAP = 1,
}

impl Default for MapType {
    fn default() -> Self {
        MapType::UNKNOWN_MAP
    }
}

impl From<i32> for MapType {
    fn from(i: i32) -> Self {
        match i {
            0 => MapType::UNKNOWN_MAP,
            1 => MapType::PER_APP_OBJECT_MAP,
            _ => Self::default(),
        }
    }
}

impl<'a> From<&'a str> for MapType {
    fn from(s: &'a str) -> Self {
        match s {
            "UNKNOWN_MAP" => MapType::UNKNOWN_MAP,
            "PER_APP_OBJECT_MAP" => MapType::PER_APP_OBJECT_MAP,
            _ => Self::default(),
        }
    }
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum NodeType {
    PACL_NODE = 0,
    PAT_NODE = 1,
    PAT_CONFIG_NODE = 2,
    TLT_NODE = 3,
    TLT_CONFIG_NODE = 4,
    LOG_CLOSED_NODE = 5,
    CT_NODE = 6,
    ATL_NODE = 7,
}

impl Default for NodeType {
    fn default() -> Self {
        NodeType::PACL_NODE
    }
}

impl From<i32> for NodeType {
    fn from(i: i32) -> Self {
        match i {
            0 => NodeType::PACL_NODE,
            1 => NodeType::PAT_NODE,
            2 => NodeType::PAT_CONFIG_NODE,
            3 => NodeType::TLT_NODE,
            4 => NodeType::TLT_CONFIG_NODE,
            5 => NodeType::LOG_CLOSED_NODE,
            6 => NodeType::CT_NODE,
            7 => NodeType::ATL_NODE,
            _ => Self::default(),
        }
    }
}

impl<'a> From<&'a str> for NodeType {
    fn from(s: &'a str) -> Self {
        match s {
            "PACL_NODE" => NodeType::PACL_NODE,
            "PAT_NODE" => NodeType::PAT_NODE,
            "PAT_CONFIG_NODE" => NodeType::PAT_CONFIG_NODE,
            "TLT_NODE" => NodeType::TLT_NODE,
            "TLT_CONFIG_NODE" => NodeType::TLT_CONFIG_NODE,
            "LOG_CLOSED_NODE" => NodeType::LOG_CLOSED_NODE,
            "CT_NODE" => NodeType::CT_NODE,
            "ATL_NODE" => NodeType::ATL_NODE,
            _ => Self::default(),
        }
    }
}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct Signature {
    pub signature: Vec<u8>,
    pub signingKeySPKIHash: Vec<u8>,
    pub algorithm: mod_Signature::SignatureAlgorithm,
}

impl<'a> MessageRead<'a> for Signature {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(10) => msg.signature = r.read_bytes(bytes)?.to_owned(),
                Ok(18) => msg.signingKeySPKIHash = r.read_bytes(bytes)?.to_owned(),
                Ok(24) => msg.algorithm = r.read_enum(bytes)?,
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for Signature {
    fn get_size(&self) -> usize {
        0
        + if self.signature.is_empty() { 0 } else { 1 + sizeof_len((&self.signature).len()) }
        + if self.signingKeySPKIHash.is_empty() { 0 } else { 1 + sizeof_len((&self.signingKeySPKIHash).len()) }
        + if self.algorithm == transparency::mod_Signature::SignatureAlgorithm::UNKNOWN { 0 } else { 1 + sizeof_varint(*(&self.algorithm) as u64) }
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if !self.signature.is_empty() { w.write_with_tag(10, |w| w.write_bytes(&**&self.signature))?; }
        if !self.signingKeySPKIHash.is_empty() { w.write_with_tag(18, |w| w.write_bytes(&**&self.signingKeySPKIHash))?; }
        if self.algorithm != transparency::mod_Signature::SignatureAlgorithm::UNKNOWN { w.write_with_tag(24, |w| w.write_enum(*&self.algorithm as i32))?; }
        Ok(())
    }
}

pub mod mod_Signature {


#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum SignatureAlgorithm {
    UNKNOWN = 0,
    ECDSA_SHA256 = 1,
}

impl Default for SignatureAlgorithm {
    fn default() -> Self {
        SignatureAlgorithm::UNKNOWN
    }
}

impl From<i32> for SignatureAlgorithm {
    fn from(i: i32) -> Self {
        match i {
            0 => SignatureAlgorithm::UNKNOWN,
            1 => SignatureAlgorithm::ECDSA_SHA256,
            _ => Self::default(),
        }
    }
}

impl<'a> From<&'a str> for SignatureAlgorithm {
    fn from(s: &'a str) -> Self {
        match s {
            "UNKNOWN" => SignatureAlgorithm::UNKNOWN,
            "ECDSA_SHA256" => SignatureAlgorithm::ECDSA_SHA256,
            _ => Self::default(),
        }
    }
}

}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct SignedObject {
    pub object: Vec<u8>,
    pub signature: Option<Signature>,
}

impl<'a> MessageRead<'a> for SignedObject {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(10) => msg.object = r.read_bytes(bytes)?.to_owned(),
                Ok(18) => msg.signature = Some(r.read_message::<Signature>(bytes)?),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for SignedObject {
    fn get_size(&self) -> usize {
        0
        + if self.object.is_empty() { 0 } else { 1 + sizeof_len((&self.object).len()) }
        + self.signature.as_ref().map_or(0, |m| 1 + sizeof_len((m).get_size()))
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if !self.object.is_empty() { w.write_with_tag(10, |w| w.write_bytes(&**&self.object))?; }
        if let Some(ref s) = self.signature { w.write_with_tag(18, |w| w.write_message(s))?; }
        Ok(())
    }
}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct LogHead {
    pub logBeginningMs: u64,
    pub logSize: u64,
    pub logHeadHash: Vec<u8>,
    pub revision: u64,
    pub logType: LogType,
    pub application: Application,
    pub treeId: u64,
    pub timestampMs: u64,
}

impl<'a> MessageRead<'a> for LogHead {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(8) => msg.logBeginningMs = r.read_uint64(bytes)?,
                Ok(16) => msg.logSize = r.read_uint64(bytes)?,
                Ok(26) => msg.logHeadHash = r.read_bytes(bytes)?.to_owned(),
                Ok(32) => msg.revision = r.read_uint64(bytes)?,
                Ok(40) => msg.logType = r.read_enum(bytes)?,
                Ok(48) => msg.application = r.read_enum(bytes)?,
                Ok(56) => msg.treeId = r.read_uint64(bytes)?,
                Ok(64) => msg.timestampMs = r.read_uint64(bytes)?,
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for LogHead {
    fn get_size(&self) -> usize {
        0
        + if self.logBeginningMs == 0u64 { 0 } else { 1 + sizeof_varint(*(&self.logBeginningMs) as u64) }
        + if self.logSize == 0u64 { 0 } else { 1 + sizeof_varint(*(&self.logSize) as u64) }
        + if self.logHeadHash.is_empty() { 0 } else { 1 + sizeof_len((&self.logHeadHash).len()) }
        + if self.revision == 0u64 { 0 } else { 1 + sizeof_varint(*(&self.revision) as u64) }
        + if self.logType == transparency::LogType::UNKNOWN_LOG { 0 } else { 1 + sizeof_varint(*(&self.logType) as u64) }
        + if self.application == transparency::Application::UNKNOWN_APPLICATION { 0 } else { 1 + sizeof_varint(*(&self.application) as u64) }
        + if self.treeId == 0u64 { 0 } else { 1 + sizeof_varint(*(&self.treeId) as u64) }
        + if self.timestampMs == 0u64 { 0 } else { 1 + sizeof_varint(*(&self.timestampMs) as u64) }
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if self.logBeginningMs != 0u64 { w.write_with_tag(8, |w| w.write_uint64(*&self.logBeginningMs))?; }
        if self.logSize != 0u64 { w.write_with_tag(16, |w| w.write_uint64(*&self.logSize))?; }
        if !self.logHeadHash.is_empty() { w.write_with_tag(26, |w| w.write_bytes(&**&self.logHeadHash))?; }
        if self.revision != 0u64 { w.write_with_tag(32, |w| w.write_uint64(*&self.revision))?; }
        if self.logType != transparency::LogType::UNKNOWN_LOG { w.write_with_tag(40, |w| w.write_enum(*&self.logType as i32))?; }
        if self.application != transparency::Application::UNKNOWN_APPLICATION { w.write_with_tag(48, |w| w.write_enum(*&self.application as i32))?; }
        if self.treeId != 0u64 { w.write_with_tag(56, |w| w.write_uint64(*&self.treeId))?; }
        if self.timestampMs != 0u64 { w.write_with_tag(64, |w| w.write_uint64(*&self.timestampMs))?; }
        Ok(())
    }
}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct ChangeLogNodeV2 {
    pub mutation: Vec<u8>,
}

impl<'a> MessageRead<'a> for ChangeLogNodeV2 {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(10) => msg.mutation = r.read_bytes(bytes)?.to_owned(),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for ChangeLogNodeV2 {
    fn get_size(&self) -> usize {
        0
        + if self.mutation.is_empty() { 0 } else { 1 + sizeof_len((&self.mutation).len()) }
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if !self.mutation.is_empty() { w.write_with_tag(10, |w| w.write_bytes(&**&self.mutation))?; }
        Ok(())
    }
}

