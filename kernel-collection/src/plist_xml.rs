// Derived from dyld-1378, kernel-collection-builder/AppCacheBuilder.cpp (CFPropertyListCreateData
// of the prelink info). Licensed under the Apple Public Source License 2.0, see ../LICENSE.

use plist::{Dictionary, Value};

const HEADER: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\">\n";

const BASE64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64(bytes: &[u8]) -> String {
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let word = chunk.iter().enumerate().fold(0u32, |word, (index, byte)| {
            word | u32::from(*byte) << (16 - 8 * index)
        });
        for index in 0..4 {
            if index <= chunk.len() {
                out.push(char::from(BASE64[(word >> (18 - 6 * index) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

fn escape(text: &str, out: &mut String) {
    text.chars().for_each(|character| match character {
        '&' => out.push_str("&amp;"),
        '<' => out.push_str("&lt;"),
        '>' => out.push_str("&gt;"),
        character => out.push(character),
    });
}

fn indent(out: &mut String, depth: usize) {
    out.extend(std::iter::repeat_n('\t', depth));
}

fn write_value(value: &Value, depth: usize, out: &mut String) {
    indent(out, depth);
    match value {
        Value::Dictionary(dictionary) => write_dictionary(dictionary, depth, out),
        Value::Array(array) => {
            if array.is_empty() {
                out.push_str("<array/>\n");
            } else {
                out.push_str("<array>\n");
                array
                    .iter()
                    .for_each(|item| write_value(item, depth + 1, out));
                indent(out, depth);
                out.push_str("</array>\n");
            }
        }
        Value::Boolean(true) => out.push_str("<true/>\n"),
        Value::Boolean(false) => out.push_str("<false/>\n"),
        Value::Data(data) => {
            // CoreFoundation wraps the base64 at 76 columns, the tabs included.
            out.push_str("<data>\n");
            let encoded = base64(data);
            let width = 76usize.saturating_sub(depth * 8).max(4) / 4 * 4;
            encoded.as_bytes().chunks(width).for_each(|line| {
                indent(out, depth);
                out.push_str(&String::from_utf8_lossy(line));
                out.push('\n');
            });
            indent(out, depth);
            out.push_str("</data>\n");
        }
        Value::Date(date) => out.push_str(&format!("<date>{}</date>\n", date.to_xml_format())),
        Value::Real(real) => out.push_str(&format!("<real>{real}</real>\n")),
        Value::Integer(integer) => out.push_str(&format!("<integer>{integer}</integer>\n")),
        Value::String(string) => {
            out.push_str("<string>");
            escape(string, out);
            out.push_str("</string>\n");
        }
        _ => out.push_str("<string></string>\n"),
    }
}

fn write_dictionary(dictionary: &Dictionary, depth: usize, out: &mut String) {
    if dictionary.is_empty() {
        out.push_str("<dict/>\n");
    } else {
        out.push_str("<dict>\n");
        // CoreFoundation writes the keys sorted.
        let mut keys: Vec<&String> = dictionary.keys().collect();
        keys.sort_by(|left, right| left.encode_utf16().cmp(right.encode_utf16()));
        for key in keys {
            indent(out, depth + 1);
            out.push_str("<key>");
            escape(key, out);
            out.push_str("</key>\n");
            write_value(&dictionary[key.as_str()], depth + 1, out);
        }
        indent(out, depth);
        out.push_str("</dict>\n");
    }
}

/// `dictionary` as the XML property list CoreFoundation writes.
pub fn dictionary_to_xml(dictionary: &Dictionary) -> Vec<u8> {
    let mut out = String::from(HEADER);
    write_dictionary(dictionary, 0, &mut out);
    out.push_str("</plist>\n");
    out.into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dictionaries_are_sorted_and_indented() {
        let mut inner = Dictionary::new();
        inner.insert("b".into(), Value::Boolean(true));
        inner.insert("a".into(), Value::Integer(5.into()));
        let mut dictionary = Dictionary::new();
        dictionary.insert("z".into(), Value::Dictionary(inner));
        dictionary.insert(
            "_k".into(),
            Value::Data(vec![
                1, 12, 66, 2, 115, 190, 146, 245, 86, 159, 229, 250, 23, 194, 222, 2,
            ]),
        );
        dictionary.insert("A".into(), Value::Array(vec![Value::String("x&y".into())]));
        let xml = String::from_utf8(dictionary_to_xml(&dictionary)).unwrap();
        let body = xml.split_once("<dict>\n").unwrap().1;
        assert_eq!(
            body,
            "\t<key>A</key>\n\t<array>\n\t\t<string>x&amp;y</string>\n\t</array>\n\t<key>_k</key>\n\t<data>\n\tAQxCAnO+kvVWn+X6F8LeAg==\n\t</data>\n\t<key>z</key>\n\t<dict>\n\t\t<key>a</key>\n\t\t<integer>5</integer>\n\t\t<key>b</key>\n\t\t<true/>\n\t</dict>\n</dict>\n</plist>\n"
        );
    }

    #[test]
    fn base64_pads() {
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foo"), "Zm9v");
    }
}
