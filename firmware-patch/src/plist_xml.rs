// Writes XML property lists byte for byte as CoreFoundation does (PropertyListSerialization with
// `.xml`, on Darwin and in swift-corelibs-foundation), so the manifests we write compare equal
// to vphone-cli's. The `plist` crate's writer wraps data and orders keys differently.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use plist::Value;

const HEADER: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\">\n";

/// `value` as CoreFoundation's XML format: tab indents, keys sorted, data wrapped at 76 columns
/// counting a tab as eight.
pub fn to_xml(value: &Value) -> Vec<u8> {
    let mut out = String::from(HEADER);
    append(&mut out, value, 0);
    out.push_str("</plist>\n");
    out.into_bytes()
}

fn indent(out: &mut String, depth: usize) {
    for _ in 0..depth {
        out.push('\t');
    }
}

fn escaped(out: &mut String, text: &str) {
    for character in text.chars() {
        match character {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            other => out.push(other),
        }
    }
}

fn append(out: &mut String, value: &Value, depth: usize) {
    match value {
        Value::Dictionary(dictionary) if dictionary.is_empty() => out.push_str("<dict/>\n"),
        Value::Dictionary(dictionary) => {
            out.push_str("<dict>\n");
            // CFStringCompare without options: plain code unit order, which for these keys is
            // byte order.
            let mut keys: Vec<&String> = dictionary.keys().collect();
            keys.sort_by(|left, right| left.encode_utf16().cmp(right.encode_utf16()));
            for key in keys {
                indent(out, depth + 1);
                out.push_str("<key>");
                escaped(out, key);
                out.push_str("</key>\n");
                if let Some(child) = dictionary.get(key) {
                    indent(out, depth + 1);
                    append(out, child, depth + 1);
                }
            }
            indent(out, depth);
            out.push_str("</dict>\n");
        }
        Value::Array(array) if array.is_empty() => out.push_str("<array/>\n"),
        Value::Array(array) => {
            out.push_str("<array>\n");
            for child in array {
                indent(out, depth + 1);
                append(out, child, depth + 1);
            }
            indent(out, depth);
            out.push_str("</array>\n");
        }
        Value::String(text) => {
            out.push_str("<string>");
            escaped(out, text);
            out.push_str("</string>\n");
        }
        Value::Boolean(true) => out.push_str("<true/>\n"),
        Value::Boolean(false) => out.push_str("<false/>\n"),
        Value::Integer(integer) => {
            let text: String = match (integer.as_signed(), integer.as_unsigned()) {
                (Some(signed), _) => signed.to_string(),
                (None, Some(unsigned)) => unsigned.to_string(),
                (None, None) => String::new(),
            };
            out.push_str(&format!("<integer>{text}</integer>\n"));
        }
        // CF prints reals with "%.17g"; no manifest we write holds one, so Rust's shortest
        // round-trip form stands in.
        Value::Real(real) => out.push_str(&format!("<real>{real}</real>\n")),
        Value::Date(date) => out.push_str(&format!("<date>{}</date>\n", date.to_xml_format())),
        Value::Data(bytes) => {
            out.push_str("<data>\n");
            append_data(out, bytes, depth);
            indent(out, depth);
            out.push_str("</data>\n");
        }
        Value::Uid(uid) => out.push_str(&format!("<integer>{}</integer>\n", uid.get())),
        _ => out.push_str("<string></string>\n"),
    }
}

// `_XMLPlistAppendDataUsingBase64`: lines of 76 columns less eight per indent, at most eight indents.
fn append_data(out: &mut String, bytes: &[u8], depth: usize) {
    let encoded: String = STANDARD.encode(bytes);
    let width: usize = 76 - 8 * depth.min(8);
    let mut rest: &str = &encoded;
    while !rest.is_empty() {
        let (line, tail) = rest.split_at(width.min(rest.len()));
        indent(out, depth);
        out.push_str(line);
        out.push('\n');
        rest = tail;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use plist::Dictionary;

    #[test]
    fn writes_like_core_foundation() {
        let mut inner = Dictionary::new();
        inner.insert("b".to_string(), Value::Boolean(false));
        inner.insert("a<&>".to_string(), Value::Integer(2415984129u64.into()));
        let mut root = Dictionary::new();
        root.insert("Z".to_string(), Value::Array(Vec::new()));
        root.insert("Digest".to_string(), Value::Data(vec![0xAB; 60]));
        root.insert("Ap,X".to_string(), Value::Dictionary(inner));
        root.insert("ApB".to_string(), Value::String(String::new()));
        let xml = String::from_utf8(to_xml(&Value::Dictionary(root))).unwrap();
        let expected = format!(
            "{HEADER}<dict>\n\t<key>Ap,X</key>\n\t<dict>\n\t\t<key>a&lt;&amp;&gt;</key>\n\t\t<integer>2415984129</integer>\n\t\t<key>b</key>\n\t\t<false/>\n\t</dict>\n\t<key>ApB</key>\n\t<string></string>\n\t<key>Digest</key>\n\t<data>\n\tq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6ur\n\tq6urq6urq6ur\n\t</data>\n\t<key>Z</key>\n\t<array/>\n</dict>\n</plist>\n"
        );
        assert_eq!(xml, expected);
    }
}
