use crate::{Image, Kind};
use ios_catalog::version_key;

/// The images to install by default, and what to tell the user about the choice.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Selection {
    pub ios: Image,
    pub cloud_os: Image,
    pub notes: Vec<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum SelectionError {
    #[error("Apple offers no restore image for this device")]
    NoIOS,
    #[error("No cloudOS image that is known to have the virtual iPhone's board was found")]
    NoCloudOS,
    #[error("No cloudOS image that this host can build a virtual device from was found")]
    NoBuildableCloudOS,
}

/// The newest iOS of the device, and the newest cloudOS with the `vphone600ap` components; or,
/// when `research_board` says that this host can build the research board's kernelcache, the
/// newest cloudOS with either board. `ios` and `cloud_os` are inspected images, in any order.
pub fn default_selection(
    ios: &[Image],
    cloud_os: &[Image],
    research_board: bool,
) -> Result<Selection, SelectionError> {
    let ios = ios
        .iter()
        .filter(|image| image.kind == Kind::IOS)
        .max_by_key(|image| version_key(&image.version))
        .ok_or(SelectionError::NoIOS)?;
    let mut inspected: Vec<&Image> = cloud_os
        .iter()
        .filter(|image| image.kind == Kind::CloudOS && image.cloud_os.is_some())
        .collect();
    // Newest version first; a version released in several builds, the later log entry first.
    inspected.sort_by_key(|image| {
        let info = image.cloud_os.as_ref();
        (
            std::cmp::Reverse(info.map(|info| version_key(&info.version))),
            std::cmp::Reverse(image.pcc.as_ref().map(|pcc| pcc.index)),
        )
    });
    let usable = |image: &&Image| {
        image
            .cloud_os
            .as_ref()
            .is_some_and(|info| info.has_vphone600 || (research_board && info.has_research_board))
    };
    let chosen = inspected
        .iter()
        .copied()
        .find(usable)
        .ok_or(if inspected.is_empty() {
            SelectionError::NoCloudOS
        } else {
            SelectionError::NoBuildableCloudOS
        })?;
    let mut notes: Vec<String> = Vec::new();
    if let Some(newer) = inspected
        .first()
        .copied()
        .filter(|first| !std::ptr::eq(*first, chosen))
    {
        let info = newer
            .cloud_os
            .as_ref()
            .expect("inspected images have their info");
        notes.push(format!(
            "cloudOS {} ({}) is newer, but has only the research board, whose firmware this host cannot build a virtual iPhone from",
            info.version, info.build
        ));
    }
    Ok(Selection {
        ios: ios.clone(),
        cloud_os: chosen.clone(),
        notes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CloudOSInfo, PCCRelease, Source};

    fn ios(version: &str) -> Image {
        Image {
            kind: Kind::IOS,
            source: Source::Apple,
            version: version.to_string(),
            build: String::new(),
            url: format!("https://x.test/{version}"),
            digest: None,
            size: None,
            licence: None,
            cloud_os: None,
            pcc: None,
        }
    }

    fn cloud(index: u64, version: &str, vphone600: bool, research: bool) -> Image {
        Image {
            kind: Kind::CloudOS,
            version: version.to_string(),
            cloud_os: Some(CloudOSInfo {
                version: version.to_string(),
                build: format!("build{index}"),
                has_vphone600: vphone600,
                has_research_board: research,
            }),
            pcc: Some(PCCRelease {
                index,
                build: String::new(),
            }),
            url: format!("https://x.test/c{index}"),
            ..ios(version)
        }
    }

    fn images() -> (Vec<Image>, Vec<Image>) {
        (
            vec![ios("26.6"), ios("27.1"), ios("26.10")],
            // Newest in the log first, as the candidates come.
            vec![
                cloud(9, "26.6", false, true),
                cloud(8, "26.5", false, true),
                cloud(7, "26.4", true, true),
                cloud(6, "26.4", true, true),
                cloud(5, "26.3", true, false),
            ],
        )
    }

    #[test]
    fn the_default_is_the_newest_ios_and_the_newest_cloud_os_with_vphone600() {
        let (ios, cloud) = images();
        let selection = default_selection(&ios, &cloud, false).unwrap();
        assert_eq!(selection.ios.version, "27.1");
        assert_eq!(selection.cloud_os.pcc.unwrap().index, 7);
        // Said, so that the fallback is not silent.
        assert!(selection.notes[0].contains("cloudOS 26.6 (build9) is newer"));
    }

    #[test]
    fn a_host_that_builds_the_research_board_takes_the_newest_cloud_os() {
        let (ios, cloud) = images();
        let selection = default_selection(&ios, &cloud, true).unwrap();
        assert_eq!(selection.cloud_os.version, "26.6");
        assert!(selection.notes.is_empty());
    }

    #[test]
    fn what_cannot_be_chosen_is_said() {
        let (ios, cloud) = images();
        assert!(matches!(
            default_selection(&[], &cloud, false),
            Err(SelectionError::NoIOS)
        ));
        assert!(matches!(
            default_selection(&ios, &[], false),
            Err(SelectionError::NoCloudOS)
        ));
        // Images whose manifest could not be read are not known to have any board.
        let mut unread = cloud[0].clone();
        unread.cloud_os = None;
        assert!(matches!(
            default_selection(&ios, &[unread], true),
            Err(SelectionError::NoCloudOS)
        ));
        assert!(matches!(
            default_selection(&ios, &cloud[..2], false),
            Err(SelectionError::NoBuildableCloudOS)
        ));
    }
}
