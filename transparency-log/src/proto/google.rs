// Automatically generated rust module for 'google.proto' file

#![allow(non_snake_case)]
#![allow(non_upper_case_globals)]
#![allow(non_camel_case_types)]
#![allow(unused_imports)]
#![allow(unknown_lints)]
#![allow(clippy::all)]
#![cfg_attr(rustfmt, rustfmt_skip)]


use std::collections::HashMap;
type KVMap<K, V> = HashMap<K, V>;
use quick_protobuf::{MessageInfo, MessageRead, MessageWrite, BytesReader, Writer, WriterBackend, Result};
use quick_protobuf::sizeofs::*;
use super::*;

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum NullValue {
    NULL_VALUE = 0,
}

impl Default for NullValue {
    fn default() -> Self {
        NullValue::NULL_VALUE
    }
}

impl From<i32> for NullValue {
    fn from(i: i32) -> Self {
        match i {
            0 => NullValue::NULL_VALUE,
            _ => Self::default(),
        }
    }
}

impl<'a> From<&'a str> for NullValue {
    fn from(s: &'a str) -> Self {
        match s {
            "NULL_VALUE" => NullValue::NULL_VALUE,
            _ => Self::default(),
        }
    }
}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct Timestamp {
    pub seconds: i64,
    pub nanos: i32,
}

impl<'a> MessageRead<'a> for Timestamp {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(8) => msg.seconds = r.read_int64(bytes)?,
                Ok(16) => msg.nanos = r.read_int32(bytes)?,
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for Timestamp {
    fn get_size(&self) -> usize {
        0
        + if self.seconds == 0i64 { 0 } else { 1 + sizeof_varint(*(&self.seconds) as u64) }
        + if self.nanos == 0i32 { 0 } else { 1 + sizeof_varint(*(&self.nanos) as u64) }
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        if self.seconds != 0i64 { w.write_with_tag(8, |w| w.write_int64(*&self.seconds))?; }
        if self.nanos != 0i32 { w.write_with_tag(16, |w| w.write_int32(*&self.nanos))?; }
        Ok(())
    }
}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct Struct {
    pub fields: KVMap<String, Value>,
}

impl<'a> MessageRead<'a> for Struct {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(10) => {
                    let (key, value) = r.read_map(bytes, |r, bytes| Ok(r.read_string(bytes)?.to_owned()), |r, bytes| Ok(r.read_message::<Value>(bytes)?))?;
                    msg.fields.insert(key, value);
                }
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for Struct {
    fn get_size(&self) -> usize {
        0
        + self.fields.iter().map(|(k, v)| 1 + sizeof_len(2 + sizeof_len((k).len()) + sizeof_len((v).get_size()))).sum::<usize>()
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        for (k, v) in self.fields.iter() { w.write_with_tag(10, |w| w.write_map(2 + sizeof_len((k).len()) + sizeof_len((v).get_size()), 10, |w| w.write_string(&**k), 18, |w| w.write_message(v)))?; }
        Ok(())
    }
}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct Value {
    pub kind: mod_Value::OneOfkind,
}

impl<'a> MessageRead<'a> for Value {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(8) => msg.kind = mod_Value::OneOfkind::null_value(r.read_enum(bytes)?),
                Ok(17) => msg.kind = mod_Value::OneOfkind::number_value(r.read_double(bytes)?),
                Ok(26) => msg.kind = mod_Value::OneOfkind::string_value(r.read_string(bytes)?.to_owned()),
                Ok(32) => msg.kind = mod_Value::OneOfkind::bool_value(r.read_bool(bytes)?),
                Ok(42) => msg.kind = mod_Value::OneOfkind::struct_value(r.read_message::<Struct>(bytes)?),
                Ok(50) => msg.kind = mod_Value::OneOfkind::list_value(r.read_message::<ListValue>(bytes)?),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for Value {
    fn get_size(&self) -> usize {
        0
        + match self.kind {
            mod_Value::OneOfkind::null_value(ref m) => 1 + sizeof_varint(*(m) as u64),
            mod_Value::OneOfkind::number_value(_) => 1 + 8,
            mod_Value::OneOfkind::string_value(ref m) => 1 + sizeof_len((m).len()),
            mod_Value::OneOfkind::bool_value(ref m) => 1 + sizeof_varint(*(m) as u64),
            mod_Value::OneOfkind::struct_value(ref m) => 1 + sizeof_len((m).get_size()),
            mod_Value::OneOfkind::list_value(ref m) => 1 + sizeof_len((m).get_size()),
            mod_Value::OneOfkind::None => 0,
    }    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        match self.kind {            mod_Value::OneOfkind::null_value(ref m) => { w.write_with_tag(8, |w| w.write_enum(*m as i32))? },
            mod_Value::OneOfkind::number_value(ref m) => { w.write_with_tag(17, |w| w.write_double(*m))? },
            mod_Value::OneOfkind::string_value(ref m) => { w.write_with_tag(26, |w| w.write_string(&**m))? },
            mod_Value::OneOfkind::bool_value(ref m) => { w.write_with_tag(32, |w| w.write_bool(*m))? },
            mod_Value::OneOfkind::struct_value(ref m) => { w.write_with_tag(42, |w| w.write_message(m))? },
            mod_Value::OneOfkind::list_value(ref m) => { w.write_with_tag(50, |w| w.write_message(m))? },
            mod_Value::OneOfkind::None => {},
    }        Ok(())
    }
}

pub mod mod_Value {

use super::*;

#[derive(Debug, PartialEq, Clone)]
pub enum OneOfkind {
    null_value(NullValue),
    number_value(f64),
    string_value(String),
    bool_value(bool),
    struct_value(Struct),
    list_value(ListValue),
    None,
}

impl Default for OneOfkind {
    fn default() -> Self {
        OneOfkind::None
    }
}

}

#[allow(clippy::derive_partial_eq_without_eq)]
#[derive(Debug, Default, PartialEq, Clone)]
pub struct ListValue {
    pub values: Vec<Value>,
}

impl<'a> MessageRead<'a> for ListValue {
    fn from_reader(r: &mut BytesReader, bytes: &'a [u8]) -> Result<Self> {
        let mut msg = Self::default();
        while !r.is_eof() {
            match r.next_tag(bytes) {
                Ok(10) => msg.values.push(r.read_message::<Value>(bytes)?),
                Ok(t) => { r.read_unknown(bytes, t)?; }
                Err(e) => return Err(e),
            }
        }
        Ok(msg)
    }
}

impl MessageWrite for ListValue {
    fn get_size(&self) -> usize {
        0
        + self.values.iter().map(|s| 1 + sizeof_len((s).get_size())).sum::<usize>()
    }

    fn write_message<W: WriterBackend>(&self, w: &mut Writer<W>) -> Result<()> {
        for s in &self.values { w.write_with_tag(10, |w| w.write_message(s))?; }
        Ok(())
    }
}

