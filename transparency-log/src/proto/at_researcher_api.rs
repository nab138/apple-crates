// Automatically generated rust module for 'at_researcher_api.proto' file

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
pub struct ATLogInclusionProofRequest {
    pub version: transparency::ProtocolVersion,
    pub application: transparency::Application,
    pub identifier: Vec<Vec<u8>>,
}

impl<'a> MessageRead<'a> for ATLogInclusionProofRequest {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(8) => msg.version = r.read_enum(bytes)?,
                Ok(16) => msg.application = r.read_enum(bytes)?,
                Ok(26) => msg.identifier.push(r.read_bytes(bytes)?.to_owned()),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for ATLogInclusionProofRequest {
    fn get_size(&self) -> usize {
        0
        + if self.version == transparency::ProtocolVersion::UNKNOWN_VERSION { 0 } else { 1 + sizeof_varint(*(&self.version) as u64) }
        + if self.application == transparency::Application::UNKNOWN_APPLICATION { 0 } else { 1 + sizeof_varint(*(&self.application) as u64) }
        + self.identifier.iter().map(|s| 1 + sizeof_len((s).len())).sum::<usize>()
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if self.version != transparency::ProtocolVersion::UNKNOWN_VERSION { w.write_with_tag(8, |w| w.write_enum(*&self.version as i32))?; }
        if self.application != transparency::Application::UNKNOWN_APPLICATION { w.write_with_tag(16, |w| w.write_enum(*&self.application as i32))?; }
        for s in &self.identifier { w.write_with_tag(26, |w| w.write_bytes(&**s))?; }
        Ok(())
    }
}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct ATLogInclusionProofResponse {
    pub status: transparency::Status,
    pub slh: Option<transparency::SignedObject>,
    pub leaves: Vec<mod_ATLogInclusionProofResponse::Leaf>,
}

impl<'a> MessageRead<'a> for ATLogInclusionProofResponse {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(8) => msg.status = r.read_enum(bytes)?,
                Ok(18) => msg.slh = Some(r.read_message::<transparency::SignedObject>(bytes)?),
                Ok(26) => msg.leaves.push(r.read_message::<mod_ATLogInclusionProofResponse::Leaf>(bytes)?),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for ATLogInclusionProofResponse {
    fn get_size(&self) -> usize {
        0
        + if self.status == transparency::Status::UNKNOWN_STATUS { 0 } else { 1 + sizeof_varint(*(&self.status) as u64) }
        + self.slh.as_ref().map_or(0, |m| 1 + sizeof_len((m).get_size()))
        + self.leaves.iter().map(|s| 1 + sizeof_len((s).get_size())).sum::<usize>()
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if self.status != transparency::Status::UNKNOWN_STATUS { w.write_with_tag(8, |w| w.write_enum(*&self.status as i32))?; }
        if let Some(ref s) = self.slh { w.write_with_tag(18, |w| w.write_message(s))?; }
        for s in &self.leaves { w.write_with_tag(26, |w| w.write_message(s))?; }
        Ok(())
    }
}

pub mod mod_ATLogInclusionProofResponse {

use super::*;

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct Leaf {
    pub nodeType: transparency::NodeType,
    pub nodeBytes: Vec<u8>,
    pub nodePosition: u64,
    pub hashesOfPeersInPathToRoot: Vec<Vec<u8>>,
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
                Ok(24) => msg.nodePosition = r.read_uint64(bytes)?,
                Ok(34) => msg.hashesOfPeersInPathToRoot.push(r.read_bytes(bytes)?.to_owned()),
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
        + if self.nodePosition == 0u64 { 0 } else { 1 + sizeof_varint(*(&self.nodePosition) as u64) }
        + self.hashesOfPeersInPathToRoot.iter().map(|s| 1 + sizeof_len((s).len())).sum::<usize>()
        + if self.rawData.is_empty() { 0 } else { 1 + sizeof_len((&self.rawData).len()) }
        + if self.metadata.is_empty() { 0 } else { 1 + sizeof_len((&self.metadata).len()) }
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if self.nodeType != transparency::NodeType::PACL_NODE { w.write_with_tag(8, |w| w.write_enum(*&self.nodeType as i32))?; }
        if !self.nodeBytes.is_empty() { w.write_with_tag(18, |w| w.write_bytes(&**&self.nodeBytes))?; }
        if self.nodePosition != 0u64 { w.write_with_tag(24, |w| w.write_uint64(*&self.nodePosition))?; }
        for s in &self.hashesOfPeersInPathToRoot { w.write_with_tag(34, |w| w.write_bytes(&**s))?; }
        if !self.rawData.is_empty() { w.write_with_tag(42, |w| w.write_bytes(&**&self.rawData))?; }
        if !self.metadata.is_empty() { w.write_with_tag(50, |w| w.write_bytes(&**&self.metadata))?; }
        Ok(())
    }
}

}

