// Automatically generated rust module for 'mmcs_put.proto' file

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
pub struct AuthorizePut {
    pub data: Vec<mmcs_put::mod_AuthorizePut::PutData>,
    pub f3: u32,
}

impl<'a> MessageRead<'a> for AuthorizePut {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(10) => msg.data.push(r.read_message::<mmcs_put::mod_AuthorizePut::PutData>(bytes)?),
                Ok(24) => msg.f3 = r.read_uint32(bytes)?,
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for AuthorizePut {
    fn get_size(&self) -> usize {
        0
        + self.data.iter().map(|s| 1 + sizeof_len((s).get_size())).sum::<usize>()
        + 1 + sizeof_varint(*(&self.f3) as u64)
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        for s in &self.data { w.write_with_tag(10, |w| w.write_message(s))?; }
        w.write_with_tag(24, |w| w.write_uint32(*&self.f3))?;
        Ok(())
    }
}

pub mod mod_AuthorizePut {

use super::*;

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct PutData {
    pub sig: Vec<u8>,
    pub token: Option<String>,
    pub chunks: Vec<mmcs_put::mod_AuthorizePut::mod_PutData::Chunk>,
    pub ford_sig: Option<Vec<u8>>,
    pub ford_desc: Option<mmcs_put::mod_AuthorizePut::mod_PutData::FordDesc>,
    pub footer: mmcs_put::mod_AuthorizePut::mod_PutData::Footer,
}

impl<'a> MessageRead<'a> for PutData {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(10) => msg.sig = r.read_bytes(bytes)?.to_owned(),
                Ok(18) => msg.token = Some(r.read_string(bytes)?.to_owned()),
                Ok(26) => msg.chunks.push(r.read_message::<mmcs_put::mod_AuthorizePut::mod_PutData::Chunk>(bytes)?),
                Ok(34) => msg.ford_sig = Some(r.read_bytes(bytes)?.to_owned()),
                Ok(50) => msg.ford_desc = Some(r.read_message::<mmcs_put::mod_AuthorizePut::mod_PutData::FordDesc>(bytes)?),
                Ok(66) => msg.footer = r.read_message::<mmcs_put::mod_AuthorizePut::mod_PutData::Footer>(bytes)?,
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for PutData {
    fn get_size(&self) -> usize {
        0
        + 1 + sizeof_len((&self.sig).len())
        + self.token.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
        + self.chunks.iter().map(|s| 1 + sizeof_len((s).get_size())).sum::<usize>()
        + self.ford_sig.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
        + self.ford_desc.as_ref().map_or(0, |m| 1 + sizeof_len((m).get_size()))
        + 1 + sizeof_len((&self.footer).get_size())
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        w.write_with_tag(10, |w| w.write_bytes(&**&self.sig))?;
        if let Some(ref s) = self.token { w.write_with_tag(18, |w| w.write_string(&**s))?; }
        for s in &self.chunks { w.write_with_tag(26, |w| w.write_message(s))?; }
        if let Some(ref s) = self.ford_sig { w.write_with_tag(34, |w| w.write_bytes(&**s))?; }
        if let Some(ref s) = self.ford_desc { w.write_with_tag(50, |w| w.write_message(s))?; }
        w.write_with_tag(66, |w| w.write_message(&self.footer))?;
        Ok(())
    }
}

pub mod mod_PutData {

use super::*;

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct Chunk {
    pub sig: Vec<u8>,
    pub encryption_key: Option<Vec<u8>>,
    pub size: u32,
}

impl<'a> MessageRead<'a> for Chunk {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(10) => msg.sig = r.read_bytes(bytes)?.to_owned(),
                Ok(18) => msg.encryption_key = Some(r.read_bytes(bytes)?.to_owned()),
                Ok(24) => msg.size = r.read_uint32(bytes)?,
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for Chunk {
    fn get_size(&self) -> usize {
        0
        + 1 + sizeof_len((&self.sig).len())
        + self.encryption_key.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
        + 1 + sizeof_varint(*(&self.size) as u64)
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        w.write_with_tag(10, |w| w.write_bytes(&**&self.sig))?;
        if let Some(ref s) = self.encryption_key { w.write_with_tag(18, |w| w.write_bytes(&**s))?; }
        w.write_with_tag(24, |w| w.write_uint32(*&self.size))?;
        Ok(())
    }
}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct FordDesc {
    pub len: u32,
}

impl<'a> MessageRead<'a> for FordDesc {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(8) => msg.len = r.read_uint32(bytes)?,
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for FordDesc {
    fn get_size(&self) -> usize {
        0
        + 1 + sizeof_varint(*(&self.len) as u64)
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        w.write_with_tag(8, |w| w.write_uint32(*&self.len))?;
        Ok(())
    }
}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct Footer {
    pub chunk_count: u32,
    pub f102: Option<String>,
    pub f103: Option<u32>,
    pub f104: Option<String>,
    pub profile_type: String,
}

impl<'a> MessageRead<'a> for Footer {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(8) => msg.chunk_count = r.read_uint32(bytes)?,
                Ok(818) => msg.f102 = Some(r.read_string(bytes)?.to_owned()),
                Ok(824) => msg.f103 = Some(r.read_uint32(bytes)?),
                Ok(834) => msg.f104 = Some(r.read_string(bytes)?.to_owned()),
                Ok(810) => msg.profile_type = r.read_string(bytes)?.to_owned(),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for Footer {
    fn get_size(&self) -> usize {
        0
        + 1 + sizeof_varint(*(&self.chunk_count) as u64)
        + self.f102.as_ref().map_or(0, |m| 2 + sizeof_len((m).len()))
        + self.f103.as_ref().map_or(0, |m| 2 + sizeof_varint(*(m) as u64))
        + self.f104.as_ref().map_or(0, |m| 2 + sizeof_len((m).len()))
        + 2 + sizeof_len((&self.profile_type).len())
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        w.write_with_tag(8, |w| w.write_uint32(*&self.chunk_count))?;
        if let Some(ref s) = self.f102 { w.write_with_tag(818, |w| w.write_string(&**s))?; }
        if let Some(ref s) = self.f103 { w.write_with_tag(824, |w| w.write_uint32(*s))?; }
        if let Some(ref s) = self.f104 { w.write_with_tag(834, |w| w.write_string(&**s))?; }
        w.write_with_tag(810, |w| w.write_string(&**&self.profile_type))?;
        Ok(())
    }
}

}

}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct HTTPRequest {
    pub domain: String,
    pub port: u32,
    pub method: String,
    pub path: String,
    pub protocol: String,
    pub protocol_ver: String,
    pub scheme: String,
    pub headers: Vec<mmcs_put::mod_HTTPRequest::Header>,
    pub datacenter: Option<String>,
    pub f11: Option<u64>,
    pub f13: Option<u32>,
}

impl<'a> MessageRead<'a> for HTTPRequest {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(10) => msg.domain = r.read_string(bytes)?.to_owned(),
                Ok(16) => msg.port = r.read_uint32(bytes)?,
                Ok(26) => msg.method = r.read_string(bytes)?.to_owned(),
                Ok(34) => msg.path = r.read_string(bytes)?.to_owned(),
                Ok(42) => msg.protocol = r.read_string(bytes)?.to_owned(),
                Ok(50) => msg.protocol_ver = r.read_string(bytes)?.to_owned(),
                Ok(58) => msg.scheme = r.read_string(bytes)?.to_owned(),
                Ok(66) => msg.headers.push(r.read_message::<mmcs_put::mod_HTTPRequest::Header>(bytes)?),
                Ok(74) => msg.datacenter = Some(r.read_string(bytes)?.to_owned()),
                Ok(88) => msg.f11 = Some(r.read_uint64(bytes)?),
                Ok(104) => msg.f13 = Some(r.read_uint32(bytes)?),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for HTTPRequest {
    fn get_size(&self) -> usize {
        0
        + 1 + sizeof_len((&self.domain).len())
        + 1 + sizeof_varint(*(&self.port) as u64)
        + 1 + sizeof_len((&self.method).len())
        + 1 + sizeof_len((&self.path).len())
        + 1 + sizeof_len((&self.protocol).len())
        + 1 + sizeof_len((&self.protocol_ver).len())
        + 1 + sizeof_len((&self.scheme).len())
        + self.headers.iter().map(|s| 1 + sizeof_len((s).get_size())).sum::<usize>()
        + self.datacenter.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
        + self.f11.as_ref().map_or(0, |m| 1 + sizeof_varint(*(m) as u64))
        + self.f13.as_ref().map_or(0, |m| 1 + sizeof_varint(*(m) as u64))
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        w.write_with_tag(10, |w| w.write_string(&**&self.domain))?;
        w.write_with_tag(16, |w| w.write_uint32(*&self.port))?;
        w.write_with_tag(26, |w| w.write_string(&**&self.method))?;
        w.write_with_tag(34, |w| w.write_string(&**&self.path))?;
        w.write_with_tag(42, |w| w.write_string(&**&self.protocol))?;
        w.write_with_tag(50, |w| w.write_string(&**&self.protocol_ver))?;
        w.write_with_tag(58, |w| w.write_string(&**&self.scheme))?;
        for s in &self.headers { w.write_with_tag(66, |w| w.write_message(s))?; }
        if let Some(ref s) = self.datacenter { w.write_with_tag(74, |w| w.write_string(&**s))?; }
        if let Some(ref s) = self.f11 { w.write_with_tag(88, |w| w.write_uint64(*s))?; }
        if let Some(ref s) = self.f13 { w.write_with_tag(104, |w| w.write_uint32(*s))?; }
        Ok(())
    }
}

pub mod mod_HTTPRequest {

use super::*;

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct Header {
    pub name: String,
    pub value: String,
}

impl<'a> MessageRead<'a> for Header {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(10) => msg.name = r.read_string(bytes)?.to_owned(),
                Ok(18) => msg.value = r.read_string(bytes)?.to_owned(),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for Header {
    fn get_size(&self) -> usize {
        0
        + 1 + sizeof_len((&self.name).len())
        + 1 + sizeof_len((&self.value).len())
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        w.write_with_tag(10, |w| w.write_string(&**&self.name))?;
        w.write_with_tag(18, |w| w.write_string(&**&self.value))?;
        Ok(())
    }
}

}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct AuthorizePutResponse {
    pub targets: Vec<mmcs_put::mod_AuthorizePutResponse::UploadTarget>,
    pub f3: Option<u32>,
    pub current_states: Vec<mmcs_put::mod_AuthorizePutResponse::State>,
    pub confirm_data: Option<Vec<u8>>,
}

impl<'a> MessageRead<'a> for AuthorizePutResponse {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(10) => msg.targets.push(r.read_message::<mmcs_put::mod_AuthorizePutResponse::UploadTarget>(bytes)?),
                Ok(24) => msg.f3 = Some(r.read_uint32(bytes)?),
                Ok(34) => msg.current_states.push(r.read_message::<mmcs_put::mod_AuthorizePutResponse::State>(bytes)?),
                Ok(50) => msg.confirm_data = Some(r.read_bytes(bytes)?.to_owned()),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for AuthorizePutResponse {
    fn get_size(&self) -> usize {
        0
        + self.targets.iter().map(|s| 1 + sizeof_len((s).get_size())).sum::<usize>()
        + self.f3.as_ref().map_or(0, |m| 1 + sizeof_varint(*(m) as u64))
        + self.current_states.iter().map(|s| 1 + sizeof_len((s).get_size())).sum::<usize>()
        + self.confirm_data.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        for s in &self.targets { w.write_with_tag(10, |w| w.write_message(s))?; }
        if let Some(ref s) = self.f3 { w.write_with_tag(24, |w| w.write_uint32(*s))?; }
        for s in &self.current_states { w.write_with_tag(34, |w| w.write_message(s))?; }
        if let Some(ref s) = self.confirm_data { w.write_with_tag(50, |w| w.write_bytes(&**s))?; }
        Ok(())
    }
}

pub mod mod_AuthorizePutResponse {

use super::*;

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct UploadTarget {
    pub cl_auth_p1: String,
    pub request: mmcs_put::HTTPRequest,
    pub cl_auth_p2: String,
    pub chunks: Vec<mmcs_put::mod_AuthorizePutResponse::mod_UploadTarget::ChunkIdentifier>,
}

impl<'a> MessageRead<'a> for UploadTarget {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(10) => msg.cl_auth_p1 = r.read_string(bytes)?.to_owned(),
                Ok(18) => msg.request = r.read_message::<mmcs_put::HTTPRequest>(bytes)?,
                Ok(34) => msg.cl_auth_p2 = r.read_string(bytes)?.to_owned(),
                Ok(42) => msg.chunks.push(r.read_message::<mmcs_put::mod_AuthorizePutResponse::mod_UploadTarget::ChunkIdentifier>(bytes)?),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for UploadTarget {
    fn get_size(&self) -> usize {
        0
        + 1 + sizeof_len((&self.cl_auth_p1).len())
        + 1 + sizeof_len((&self.request).get_size())
        + 1 + sizeof_len((&self.cl_auth_p2).len())
        + self.chunks.iter().map(|s| 1 + sizeof_len((s).get_size())).sum::<usize>()
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        w.write_with_tag(10, |w| w.write_string(&**&self.cl_auth_p1))?;
        w.write_with_tag(18, |w| w.write_message(&self.request))?;
        w.write_with_tag(34, |w| w.write_string(&**&self.cl_auth_p2))?;
        for s in &self.chunks { w.write_with_tag(42, |w| w.write_message(s))?; }
        Ok(())
    }
}

pub mod mod_UploadTarget {

use super::*;

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct ChunkIdentifier {
    pub chunk_id: Option<Vec<u8>>,
    pub ford_index: Option<u32>,
}

impl<'a> MessageRead<'a> for ChunkIdentifier {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(10) => msg.chunk_id = Some(r.read_bytes(bytes)?.to_owned()),
                Ok(16) => msg.ford_index = Some(r.read_uint32(bytes)?),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for ChunkIdentifier {
    fn get_size(&self) -> usize {
        0
        + self.chunk_id.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
        + self.ford_index.as_ref().map_or(0, |m| 1 + sizeof_varint(*(m) as u64))
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if let Some(ref s) = self.chunk_id { w.write_with_tag(10, |w| w.write_bytes(&**s))?; }
        if let Some(ref s) = self.ford_index { w.write_with_tag(16, |w| w.write_uint32(*s))?; }
        Ok(())
    }
}

}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct State {
    pub signature: Vec<u8>,
    pub f2: Option<u32>,
    pub receipt: Option<String>,
    pub ford_id: Option<Vec<u8>>,
}

impl<'a> MessageRead<'a> for State {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(10) => msg.signature = r.read_bytes(bytes)?.to_owned(),
                Ok(16) => msg.f2 = Some(r.read_uint32(bytes)?),
                Ok(26) => msg.receipt = Some(r.read_string(bytes)?.to_owned()),
                Ok(34) => msg.ford_id = Some(r.read_bytes(bytes)?.to_owned()),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for State {
    fn get_size(&self) -> usize {
        0
        + 1 + sizeof_len((&self.signature).len())
        + self.f2.as_ref().map_or(0, |m| 1 + sizeof_varint(*(m) as u64))
        + self.receipt.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
        + self.ford_id.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        w.write_with_tag(10, |w| w.write_bytes(&**&self.signature))?;
        if let Some(ref s) = self.f2 { w.write_with_tag(16, |w| w.write_uint32(*s))?; }
        if let Some(ref s) = self.receipt { w.write_with_tag(26, |w| w.write_string(&**s))?; }
        if let Some(ref s) = self.ford_id { w.write_with_tag(34, |w| w.write_bytes(&**s))?; }
        Ok(())
    }
}

}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct ConfirmResponse {
    pub inner: Vec<mmcs_put::mod_ConfirmResponse::Request>,
    pub confirm_data: Option<Vec<u8>>,
}

impl<'a> MessageRead<'a> for ConfirmResponse {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(10) => msg.inner.push(r.read_message::<mmcs_put::mod_ConfirmResponse::Request>(bytes)?),
                Ok(18) => msg.confirm_data = Some(r.read_bytes(bytes)?.to_owned()),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for ConfirmResponse {
    fn get_size(&self) -> usize {
        0
        + self.inner.iter().map(|s| 1 + sizeof_len((s).get_size())).sum::<usize>()
        + self.confirm_data.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        for s in &self.inner { w.write_with_tag(10, |w| w.write_message(s))?; }
        if let Some(ref s) = self.confirm_data { w.write_with_tag(18, |w| w.write_bytes(&**s))?; }
        Ok(())
    }
}

pub mod mod_ConfirmResponse {

use super::*;

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct Request {
    pub url: String,
    pub status: u32,
    pub edge_info: Vec<mmcs_put::mod_ConfirmResponse::mod_Request::Metric>,
    pub upload_md5: Option<Vec<u8>>,
    pub metrics: Vec<mmcs_put::mod_ConfirmResponse::mod_Request::Metric>,
    pub metrics2: Vec<mmcs_put::mod_ConfirmResponse::mod_Request::Metric>,
    pub token: String,
    pub f13: Option<u32>,
}

impl<'a> MessageRead<'a> for Request {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(10) => msg.url = r.read_string(bytes)?.to_owned(),
                Ok(16) => msg.status = r.read_uint32(bytes)?,
                Ok(34) => msg.edge_info.push(r.read_message::<mmcs_put::mod_ConfirmResponse::mod_Request::Metric>(bytes)?),
                Ok(58) => msg.upload_md5 = Some(r.read_bytes(bytes)?.to_owned()),
                Ok(66) => msg.metrics.push(r.read_message::<mmcs_put::mod_ConfirmResponse::mod_Request::Metric>(bytes)?),
                Ok(74) => msg.metrics2.push(r.read_message::<mmcs_put::mod_ConfirmResponse::mod_Request::Metric>(bytes)?),
                Ok(82) => msg.token = r.read_string(bytes)?.to_owned(),
                Ok(104) => msg.f13 = Some(r.read_uint32(bytes)?),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for Request {
    fn get_size(&self) -> usize {
        0
        + 1 + sizeof_len((&self.url).len())
        + 1 + sizeof_varint(*(&self.status) as u64)
        + self.edge_info.iter().map(|s| 1 + sizeof_len((s).get_size())).sum::<usize>()
        + self.upload_md5.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
        + self.metrics.iter().map(|s| 1 + sizeof_len((s).get_size())).sum::<usize>()
        + self.metrics2.iter().map(|s| 1 + sizeof_len((s).get_size())).sum::<usize>()
        + 1 + sizeof_len((&self.token).len())
        + self.f13.as_ref().map_or(0, |m| 1 + sizeof_varint(*(m) as u64))
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        w.write_with_tag(10, |w| w.write_string(&**&self.url))?;
        w.write_with_tag(16, |w| w.write_uint32(*&self.status))?;
        for s in &self.edge_info { w.write_with_tag(34, |w| w.write_message(s))?; }
        if let Some(ref s) = self.upload_md5 { w.write_with_tag(58, |w| w.write_bytes(&**s))?; }
        for s in &self.metrics { w.write_with_tag(66, |w| w.write_message(s))?; }
        for s in &self.metrics2 { w.write_with_tag(74, |w| w.write_message(s))?; }
        w.write_with_tag(82, |w| w.write_string(&**&self.token))?;
        if let Some(ref s) = self.f13 { w.write_with_tag(104, |w| w.write_uint32(*s))?; }
        Ok(())
    }
}

pub mod mod_Request {

use super::*;

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct Metric {
    pub n: String,
    pub v: String,
}

impl<'a> MessageRead<'a> for Metric {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(10) => msg.n = r.read_string(bytes)?.to_owned(),
                Ok(18) => msg.v = r.read_string(bytes)?.to_owned(),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for Metric {
    fn get_size(&self) -> usize {
        0
        + 1 + sizeof_len((&self.n).len())
        + 1 + sizeof_len((&self.v).len())
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        w.write_with_tag(10, |w| w.write_string(&**&self.n))?;
        w.write_with_tag(18, |w| w.write_string(&**&self.v))?;
        Ok(())
    }
}

}

}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct PutCompleteResponse {
    pub finished: Vec<mmcs_put::mod_PutCompleteResponse::FinishedObject>,
}

impl<'a> MessageRead<'a> for PutCompleteResponse {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(26) => msg.finished.push(r.read_message::<mmcs_put::mod_PutCompleteResponse::FinishedObject>(bytes)?),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for PutCompleteResponse {
    fn get_size(&self) -> usize {
        0
        + self.finished.iter().map(|s| 1 + sizeof_len((s).get_size())).sum::<usize>()
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        for s in &self.finished { w.write_with_tag(26, |w| w.write_message(s))?; }
        Ok(())
    }
}

pub mod mod_PutCompleteResponse {

use super::*;

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct FinishedObject {
    pub signature: Vec<u8>,
    pub receipt: String,
}

impl<'a> MessageRead<'a> for FinishedObject {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(10) => msg.signature = r.read_bytes(bytes)?.to_owned(),
                Ok(26) => msg.receipt = r.read_string(bytes)?.to_owned(),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for FinishedObject {
    fn get_size(&self) -> usize {
        0
        + 1 + sizeof_len((&self.signature).len())
        + 1 + sizeof_len((&self.receipt).len())
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        w.write_with_tag(10, |w| w.write_bytes(&**&self.signature))?;
        w.write_with_tag(26, |w| w.write_string(&**&self.receipt))?;
        Ok(())
    }
}

}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct PutFooter {
    pub md5_sum: Vec<u8>,
    pub confirm_data: Option<Vec<u8>>,
}

impl<'a> MessageRead<'a> for PutFooter {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(10) => msg.md5_sum = r.read_bytes(bytes)?.to_owned(),
                Ok(18) => msg.confirm_data = Some(r.read_bytes(bytes)?.to_owned()),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for PutFooter {
    fn get_size(&self) -> usize {
        0
        + 1 + sizeof_len((&self.md5_sum).len())
        + self.confirm_data.as_ref().map_or(0, |m| 1 + sizeof_len((m).len()))
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        w.write_with_tag(10, |w| w.write_bytes(&**&self.md5_sum))?;
        if let Some(ref s) = self.confirm_data { w.write_with_tag(18, |w| w.write_bytes(&**s))?; }
        Ok(())
    }
}

