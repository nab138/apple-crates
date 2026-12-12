// Automatically generated rust module for 'release_metadata.proto' file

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
pub struct ReleaseMetadata {
    pub schema_version: mod_ReleaseMetadata::SchemaVersion,
    pub release_creation: Option<google::Timestamp>,
    pub release_digest: Vec<u8>,
    pub assets: Vec<mod_ReleaseMetadata::Asset>,
    pub darwin_init: Option<google::Struct>,
    pub requirements: Vec<mod_ReleaseMetadata::ToolRequirement>,
    pub application: Option<mod_ReleaseMetadata::Application>,
    pub build_version: String,
    pub references: Vec<mod_ReleaseMetadata::Reference>,
}

impl<'a> MessageRead<'a> for ReleaseMetadata {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(8) => msg.schema_version = r.read_enum(bytes)?,
                Ok(18) => msg.release_creation = Some(r.read_message::<google::Timestamp>(bytes)?),
                Ok(26) => msg.release_digest = r.read_bytes(bytes)?.to_owned(),
                Ok(34) => msg.assets.push(r.read_message::<mod_ReleaseMetadata::Asset>(bytes)?),
                Ok(42) => msg.darwin_init = Some(r.read_message::<google::Struct>(bytes)?),
                Ok(50) => msg.requirements.push(r.read_message::<mod_ReleaseMetadata::ToolRequirement>(bytes)?),
                Ok(58) => msg.application = Some(r.read_message::<mod_ReleaseMetadata::Application>(bytes)?),
                Ok(66) => msg.build_version = r.read_string(bytes)?.to_owned(),
                Ok(74) => msg.references.push(r.read_message::<mod_ReleaseMetadata::Reference>(bytes)?),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for ReleaseMetadata {
    fn get_size(&self) -> usize {
        0
        + if self.schema_version == release_metadata::mod_ReleaseMetadata::SchemaVersion::SCHEMA_VERSION_UNSPECIFIED { 0 } else { 1 + sizeof_varint(*(&self.schema_version) as u64) }
        + self.release_creation.as_ref().map_or(0, |m| 1 + sizeof_len((m).get_size()))
        + if self.release_digest.is_empty() { 0 } else { 1 + sizeof_len((&self.release_digest).len()) }
        + self.assets.iter().map(|s| 1 + sizeof_len((s).get_size())).sum::<usize>()
        + self.darwin_init.as_ref().map_or(0, |m| 1 + sizeof_len((m).get_size()))
        + self.requirements.iter().map(|s| 1 + sizeof_len((s).get_size())).sum::<usize>()
        + self.application.as_ref().map_or(0, |m| 1 + sizeof_len((m).get_size()))
        + if self.build_version == String::default() { 0 } else { 1 + sizeof_len((&self.build_version).len()) }
        + self.references.iter().map(|s| 1 + sizeof_len((s).get_size())).sum::<usize>()
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if self.schema_version != release_metadata::mod_ReleaseMetadata::SchemaVersion::SCHEMA_VERSION_UNSPECIFIED { w.write_with_tag(8, |w| w.write_enum(*&self.schema_version as i32))?; }
        if let Some(ref s) = self.release_creation { w.write_with_tag(18, |w| w.write_message(s))?; }
        if !self.release_digest.is_empty() { w.write_with_tag(26, |w| w.write_bytes(&**&self.release_digest))?; }
        for s in &self.assets { w.write_with_tag(34, |w| w.write_message(s))?; }
        if let Some(ref s) = self.darwin_init { w.write_with_tag(42, |w| w.write_message(s))?; }
        for s in &self.requirements { w.write_with_tag(50, |w| w.write_message(s))?; }
        if let Some(ref s) = self.application { w.write_with_tag(58, |w| w.write_message(s))?; }
        if self.build_version != String::default() { w.write_with_tag(66, |w| w.write_string(&**&self.build_version))?; }
        for s in &self.references { w.write_with_tag(74, |w| w.write_message(s))?; }
        Ok(())
    }
}

pub mod mod_ReleaseMetadata {

use super::*;

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct Digest {
    pub digest_alg: mod_ReleaseMetadata::DigestAlg,
    pub value: Vec<u8>,
}

impl<'a> MessageRead<'a> for Digest {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(8) => msg.digest_alg = r.read_enum(bytes)?,
                Ok(18) => msg.value = r.read_bytes(bytes)?.to_owned(),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for Digest {
    fn get_size(&self) -> usize {
        0
        + if self.digest_alg == release_metadata::mod_ReleaseMetadata::DigestAlg::DIGEST_ALG_UNSPECIFIED { 0 } else { 1 + sizeof_varint(*(&self.digest_alg) as u64) }
        + if self.value.is_empty() { 0 } else { 1 + sizeof_len((&self.value).len()) }
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if self.digest_alg != release_metadata::mod_ReleaseMetadata::DigestAlg::DIGEST_ALG_UNSPECIFIED { w.write_with_tag(8, |w| w.write_enum(*&self.digest_alg as i32))?; }
        if !self.value.is_empty() { w.write_with_tag(18, |w| w.write_bytes(&**&self.value))?; }
        Ok(())
    }
}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct Asset {
    pub type_pb: mod_ReleaseMetadata::AssetType,
    pub url: String,
    pub digest: Option<mod_ReleaseMetadata::Digest>,
    pub variant: String,
    pub ticket: Vec<u8>,
    pub file_type: mod_ReleaseMetadata::FileType,
}

impl<'a> MessageRead<'a> for Asset {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(8) => msg.type_pb = r.read_enum(bytes)?,
                Ok(18) => msg.url = r.read_string(bytes)?.to_owned(),
                Ok(26) => msg.digest = Some(r.read_message::<mod_ReleaseMetadata::Digest>(bytes)?),
                Ok(34) => msg.variant = r.read_string(bytes)?.to_owned(),
                Ok(42) => msg.ticket = r.read_bytes(bytes)?.to_owned(),
                Ok(48) => msg.file_type = r.read_enum(bytes)?,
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
        + if self.type_pb == release_metadata::mod_ReleaseMetadata::AssetType::ASSET_TYPE_UNSPECIFIED { 0 } else { 1 + sizeof_varint(*(&self.type_pb) as u64) }
        + if self.url == String::default() { 0 } else { 1 + sizeof_len((&self.url).len()) }
        + self.digest.as_ref().map_or(0, |m| 1 + sizeof_len((m).get_size()))
        + if self.variant == String::default() { 0 } else { 1 + sizeof_len((&self.variant).len()) }
        + if self.ticket.is_empty() { 0 } else { 1 + sizeof_len((&self.ticket).len()) }
        + if self.file_type == release_metadata::mod_ReleaseMetadata::FileType::FILE_TYPE_UNSPECIFIED { 0 } else { 1 + sizeof_varint(*(&self.file_type) as u64) }
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if self.type_pb != release_metadata::mod_ReleaseMetadata::AssetType::ASSET_TYPE_UNSPECIFIED { w.write_with_tag(8, |w| w.write_enum(*&self.type_pb as i32))?; }
        if self.url != String::default() { w.write_with_tag(18, |w| w.write_string(&**&self.url))?; }
        if let Some(ref s) = self.digest { w.write_with_tag(26, |w| w.write_message(s))?; }
        if self.variant != String::default() { w.write_with_tag(34, |w| w.write_string(&**&self.variant))?; }
        if !self.ticket.is_empty() { w.write_with_tag(42, |w| w.write_bytes(&**&self.ticket))?; }
        if self.file_type != release_metadata::mod_ReleaseMetadata::FileType::FILE_TYPE_UNSPECIFIED { w.write_with_tag(48, |w| w.write_enum(*&self.file_type as i32))?; }
        Ok(())
    }
}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct ToolRequirement {
    pub feature: String,
    pub availability: String,
}

impl<'a> MessageRead<'a> for ToolRequirement {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(10) => msg.feature = r.read_string(bytes)?.to_owned(),
                Ok(18) => msg.availability = r.read_string(bytes)?.to_owned(),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for ToolRequirement {
    fn get_size(&self) -> usize {
        0
        + if self.feature == String::default() { 0 } else { 1 + sizeof_len((&self.feature).len()) }
        + if self.availability == String::default() { 0 } else { 1 + sizeof_len((&self.availability).len()) }
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if self.feature != String::default() { w.write_with_tag(10, |w| w.write_string(&**&self.feature))?; }
        if self.availability != String::default() { w.write_with_tag(18, |w| w.write_string(&**&self.availability))?; }
        Ok(())
    }
}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct Application {
    pub name: String,
}

impl<'a> MessageRead<'a> for Application {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(10) => msg.name = r.read_string(bytes)?.to_owned(),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for Application {
    fn get_size(&self) -> usize {
        0
        + if self.name == String::default() { 0 } else { 1 + sizeof_len((&self.name).len()) }
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if self.name != String::default() { w.write_with_tag(10, |w| w.write_string(&**&self.name))?; }
        Ok(())
    }
}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct Reference {
    pub name: String,
    pub url: String,
}

impl<'a> MessageRead<'a> for Reference {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(10) => msg.name = r.read_string(bytes)?.to_owned(),
                Ok(18) => msg.url = r.read_string(bytes)?.to_owned(),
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
        + if self.name == String::default() { 0 } else { 1 + sizeof_len((&self.name).len()) }
        + if self.url == String::default() { 0 } else { 1 + sizeof_len((&self.url).len()) }
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if self.name != String::default() { w.write_with_tag(10, |w| w.write_string(&**&self.name))?; }
        if self.url != String::default() { w.write_with_tag(18, |w| w.write_string(&**&self.url))?; }
        Ok(())
    }
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum SchemaVersion {
    SCHEMA_VERSION_UNSPECIFIED = 0,
    SCHEMA_VERSION_V1 = 1,
}

impl Default for SchemaVersion {
    fn default() -> Self {
        SchemaVersion::SCHEMA_VERSION_UNSPECIFIED
    }
}

impl From<i32> for SchemaVersion {
    fn from(i: i32) -> Self {
        match i {
            0 => SchemaVersion::SCHEMA_VERSION_UNSPECIFIED,
            1 => SchemaVersion::SCHEMA_VERSION_V1,
            _ => Self::default(),
        }
    }
}

impl<'a> From<&'a str> for SchemaVersion {
    fn from(s: &'a str) -> Self {
        match s {
            "SCHEMA_VERSION_UNSPECIFIED" => SchemaVersion::SCHEMA_VERSION_UNSPECIFIED,
            "SCHEMA_VERSION_V1" => SchemaVersion::SCHEMA_VERSION_V1,
            _ => Self::default(),
        }
    }
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum AssetType {
    ASSET_TYPE_UNSPECIFIED = 0,
    ASSET_TYPE_OS = 1,
    ASSET_TYPE_PCS = 2,
    ASSET_TYPE_MODEL = 3,
    ASSET_TYPE_HOST_TOOLS = 4,
    ASSET_TYPE_DEBUG_SHELL = 5,
    ASSET_TYPE_FIRMWARE = 6,
}

impl Default for AssetType {
    fn default() -> Self {
        AssetType::ASSET_TYPE_UNSPECIFIED
    }
}

impl From<i32> for AssetType {
    fn from(i: i32) -> Self {
        match i {
            0 => AssetType::ASSET_TYPE_UNSPECIFIED,
            1 => AssetType::ASSET_TYPE_OS,
            2 => AssetType::ASSET_TYPE_PCS,
            3 => AssetType::ASSET_TYPE_MODEL,
            4 => AssetType::ASSET_TYPE_HOST_TOOLS,
            5 => AssetType::ASSET_TYPE_DEBUG_SHELL,
            6 => AssetType::ASSET_TYPE_FIRMWARE,
            _ => Self::default(),
        }
    }
}

impl<'a> From<&'a str> for AssetType {
    fn from(s: &'a str) -> Self {
        match s {
            "ASSET_TYPE_UNSPECIFIED" => AssetType::ASSET_TYPE_UNSPECIFIED,
            "ASSET_TYPE_OS" => AssetType::ASSET_TYPE_OS,
            "ASSET_TYPE_PCS" => AssetType::ASSET_TYPE_PCS,
            "ASSET_TYPE_MODEL" => AssetType::ASSET_TYPE_MODEL,
            "ASSET_TYPE_HOST_TOOLS" => AssetType::ASSET_TYPE_HOST_TOOLS,
            "ASSET_TYPE_DEBUG_SHELL" => AssetType::ASSET_TYPE_DEBUG_SHELL,
            "ASSET_TYPE_FIRMWARE" => AssetType::ASSET_TYPE_FIRMWARE,
            _ => Self::default(),
        }
    }
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum FileType {
    FILE_TYPE_UNSPECIFIED = 0,
    FILE_TYPE_IPSW = 1,
    FILE_TYPE_DISKIMAGE = 2,
    FILE_TYPE_APPLEARCHIVE = 3,
    FILE_TYPE_TARGZ = 4,
}

impl Default for FileType {
    fn default() -> Self {
        FileType::FILE_TYPE_UNSPECIFIED
    }
}

impl From<i32> for FileType {
    fn from(i: i32) -> Self {
        match i {
            0 => FileType::FILE_TYPE_UNSPECIFIED,
            1 => FileType::FILE_TYPE_IPSW,
            2 => FileType::FILE_TYPE_DISKIMAGE,
            3 => FileType::FILE_TYPE_APPLEARCHIVE,
            4 => FileType::FILE_TYPE_TARGZ,
            _ => Self::default(),
        }
    }
}

impl<'a> From<&'a str> for FileType {
    fn from(s: &'a str) -> Self {
        match s {
            "FILE_TYPE_UNSPECIFIED" => FileType::FILE_TYPE_UNSPECIFIED,
            "FILE_TYPE_IPSW" => FileType::FILE_TYPE_IPSW,
            "FILE_TYPE_DISKIMAGE" => FileType::FILE_TYPE_DISKIMAGE,
            "FILE_TYPE_APPLEARCHIVE" => FileType::FILE_TYPE_APPLEARCHIVE,
            "FILE_TYPE_TARGZ" => FileType::FILE_TYPE_TARGZ,
            _ => Self::default(),
        }
    }
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum DigestAlg {
    DIGEST_ALG_UNSPECIFIED = 0,
    DIGEST_ALG_SHA256 = 1,
    DIGEST_ALG_SHA384 = 2,
}

impl Default for DigestAlg {
    fn default() -> Self {
        DigestAlg::DIGEST_ALG_UNSPECIFIED
    }
}

impl From<i32> for DigestAlg {
    fn from(i: i32) -> Self {
        match i {
            0 => DigestAlg::DIGEST_ALG_UNSPECIFIED,
            1 => DigestAlg::DIGEST_ALG_SHA256,
            2 => DigestAlg::DIGEST_ALG_SHA384,
            _ => Self::default(),
        }
    }
}

impl<'a> From<&'a str> for DigestAlg {
    fn from(s: &'a str) -> Self {
        match s {
            "DIGEST_ALG_UNSPECIFIED" => DigestAlg::DIGEST_ALG_UNSPECIFIED,
            "DIGEST_ALG_SHA256" => DigestAlg::DIGEST_ALG_SHA256,
            "DIGEST_ALG_SHA384" => DigestAlg::DIGEST_ALG_SHA384,
            _ => Self::default(),
        }
    }
}

}

