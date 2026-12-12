// Automatically generated rust module for 'at_service_api.proto' file

#![allow(non_snake_case)]
#![allow(non_upper_case_globals)]
#![allow(non_camel_case_types)]
#![allow(unused_imports)]
#![allow(unknown_lints)]
#![allow(clippy::all)]
#![cfg_attr(rustfmt, rustfmt_skip)]


use quick_protobuf::{BytesReader, Result, MessageInfo, MessageRead, MessageWrite};
use super::*;

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum ATLogDataType {
    UNKNOWN = 0,
    RELEASE = 1,
    KEYBUNDLE_TGT = 3,
    KEYBUNDLE_OTT = 4,
    KEYBUNDLE_OHTTP = 5,
    TEST_MARKER = 100,
}

impl Default for ATLogDataType {
    fn default() -> Self {
        ATLogDataType::UNKNOWN
    }
}

impl From<i32> for ATLogDataType {
    fn from(i: i32) -> Self {
        match i {
            0 => ATLogDataType::UNKNOWN,
            1 => ATLogDataType::RELEASE,
            3 => ATLogDataType::KEYBUNDLE_TGT,
            4 => ATLogDataType::KEYBUNDLE_OTT,
            5 => ATLogDataType::KEYBUNDLE_OHTTP,
            100 => ATLogDataType::TEST_MARKER,
            _ => Self::default(),
        }
    }
}

impl<'a> From<&'a str> for ATLogDataType {
    fn from(s: &'a str) -> Self {
        match s {
            "UNKNOWN" => ATLogDataType::UNKNOWN,
            "RELEASE" => ATLogDataType::RELEASE,
            "KEYBUNDLE_TGT" => ATLogDataType::KEYBUNDLE_TGT,
            "KEYBUNDLE_OTT" => ATLogDataType::KEYBUNDLE_OTT,
            "KEYBUNDLE_OHTTP" => ATLogDataType::KEYBUNDLE_OHTTP,
            "TEST_MARKER" => ATLogDataType::TEST_MARKER,
            _ => Self::default(),
        }
    }
}

