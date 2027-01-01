use crate::Kind;

const INDEX: &str = "https://www.apple.com/legal/sla/";
const VRESETUP: &str = "https://security.apple.com/documentation/private-cloud-compute/vresetup";

/// The terms an image is under, to be shown and accepted before it is downloaded.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Licence {
    pub title: String,
    pub url: String,
    /// Whether `url` is a licence agreement to accept (an Apple SLA), or only documentation Apple
    /// links to (the Private Cloud Compute research page has no licence text at an address).
    pub agreement: bool,
}

/// The Software License Agreement of an Apple system software release. Apple publishes one per
/// major version; the addresses below are the ones confirmed to exist, and any other version gets
/// the index of all agreements.
pub fn os_licence(product_type: &str, version: &str) -> Licence {
    let major: Option<u32> = version
        .split('.')
        .next()
        .and_then(|major| major.parse().ok());
    let released = |known: &[u32]| major.filter(|major| known.contains(major));
    let family = ["iPhone", "iPad", "iPod", "Watch", "AppleTV"]
        .into_iter()
        .find(|family| product_type.starts_with(family));
    let (title, url) = match (family, major) {
        (Some("iPhone" | "iPad" | "iPod"), Some(major)) => match released(&[10, 11, 12]) {
            Some(_) => (
                format!("iOS {major} Software License Agreement"),
                Some(format!("iOS{major}.pdf")),
            ),
            None => (
                format!("iOS {major} and iPadOS {major} Software License Agreement"),
                released(&[13, 14, 15, 16, 17, 18, 26, 27])
                    .map(|major| format!("iOS{major}_iPadOS{major}.pdf")),
            ),
        },
        (Some("Watch"), Some(major)) => (
            format!("watchOS {major} Software License Agreement"),
            released(&[2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 26, 27])
                .map(|major| format!("watchOS{major}.pdf")),
        ),
        (Some("AppleTV"), Some(major)) => (
            format!("tvOS {major} Software License Agreement"),
            released(&[10, 11, 12, 13, 14, 15, 16, 17, 18, 26, 27])
                .map(|major| format!("tvOS{major}.pdf")),
        ),
        _ => ("Apple Software License Agreements".to_string(), None),
    };
    Licence {
        title,
        agreement: true,
        url: url.map_or(INDEX.to_string(), |file| {
            format!("https://www.apple.com/legal/sla/docs/{file}")
        }),
    }
}

/// A cloudOS image's terms. Apple publishes no licence text at an address; `url` is its Private
/// Cloud Compute research documentation, which `agreement: false` marks as a link, not a licence.
pub fn cloud_os_licence() -> Licence {
    Licence {
        title: "Private Cloud Compute research use".to_string(),
        url: VRESETUP.to_string(),
        agreement: false,
    }
}

impl Kind {
    pub fn licence(self, product_type: &str, version: &str) -> Licence {
        match self {
            Kind::IOS => os_licence(product_type, version),
            Kind::CloudOS => cloud_os_licence(),
        }
    }
}

/// The version and build in the name of a restore image file, as Apple names them:
/// `iPhone17,3_26.6.2_23G90_Restore.ipsw`.
pub fn ipsw_file_version(name: &str) -> Option<(String, String)> {
    let name = name.rsplit('/').next()?.strip_suffix("_Restore.ipsw")?;
    let mut parts = name.rsplit('_');
    let build = parts.next()?;
    let version = parts.next()?;
    version
        .starts_with(|first: char| first.is_ascii_digit())
        .then(|| (version.to_string(), build.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_ios_agreement_is_per_major_version() {
        let url = |version| os_licence("iPhone17,3", version).url;
        assert_eq!(
            url("26.6.2"),
            "https://www.apple.com/legal/sla/docs/iOS26_iPadOS26.pdf"
        );
        assert_eq!(
            url("18.1"),
            "https://www.apple.com/legal/sla/docs/iOS18_iPadOS18.pdf"
        );
        assert_eq!(
            url("12.4"),
            "https://www.apple.com/legal/sla/docs/iOS12.pdf"
        );
        // An iPad reads the same file.
        assert_eq!(os_licence("iPad16,1", "26.0").url, url("26.0"));
    }

    #[test]
    fn a_version_apple_lists_no_agreement_for_gets_the_index() {
        assert_eq!(os_licence("iPhone17,3", "28.0").url, INDEX);
        assert_eq!(os_licence("iPhone17,3", "beta").url, INDEX);
        assert_eq!(os_licence("AudioAccessory6,1", "26.0").url, INDEX);
        assert_eq!(
            os_licence("Watch7,18", "5.0").url.rsplit('/').next(),
            Some("watchOS5.pdf")
        );
        assert_eq!(
            os_licence("AppleTV14,1", "26.4").url.rsplit('/').next(),
            Some("tvOS26.pdf")
        );
    }

    #[test]
    fn a_cloud_os_is_under_the_research_terms() {
        let licence = Kind::CloudOS.licence("iPhone17,3", "26.4");
        assert_eq!(licence.url, VRESETUP);
        assert_eq!(licence.title, "Private Cloud Compute research use");
        assert!(!licence.agreement);
    }

    #[test]
    fn a_file_name_gives_its_version() {
        assert_eq!(
            ipsw_file_version("/home/me/iPhone17,3_26.6.2_23G90_Restore.ipsw"),
            Some(("26.6.2".to_string(), "23G90".to_string()))
        );
        assert_eq!(ipsw_file_version("my image.ipsw"), None);
        assert_eq!(
            ipsw_file_version("iPad16,1,iPad16,2_26.0_23A341_Restore.ipsw")
                .unwrap()
                .0,
            "26.0"
        );
    }
}
