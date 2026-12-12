/// DER-encoded Apple Root CA, which GrandSlam, the push service's configuration, the
/// transparency log and the software catalogs chain to, and which some Linux CA bundles omit.
/// Add it to the HTTP client's trust store (`tls_certs_merge`, `add_root_certificate`).
pub const APPLE_ROOT_CA: &[u8] = include_bytes!("../certs/AppleRootCA.der");

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_apple_root_ca_is_a_der_sequence() {
        // A certificate is a DER SEQUENCE whose long-form length covers the rest of the bytes.
        assert_eq!(APPLE_ROOT_CA[0], 0x30);
        assert_eq!(APPLE_ROOT_CA[1], 0x82);
        let length = usize::from(u16::from_be_bytes([APPLE_ROOT_CA[2], APPLE_ROOT_CA[3]]));
        assert_eq!(APPLE_ROOT_CA.len(), length + 4);
    }
}
