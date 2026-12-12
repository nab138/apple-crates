//! The restore tree: an IPSW extracted to a directory (and, for virtual iPhones, patched there),
//! read by the boot chain and by the restore-mode state machine alike.

use idevice::IdeviceError;
use idevice::services::restore::{ComponentReader, ComponentSource, RestoreError};
use plist::Dictionary;
use std::collections::HashMap;
use std::future::Future;
use std::path::{Component, Path, PathBuf};
use std::pin::Pin;
use tokio::io::AsyncReadExt;

#[derive(Debug, thiserror::Error)]
pub enum TreeError {
    #[error("{0} is not a restore tree: it has no BuildManifest.plist")]
    NotARestoreTree(PathBuf),
    #[error("The BuildManifest is unreadable: {0}")]
    Manifest(plist::Error),
    #[error("The BuildManifest has no build identity for this device: {0}")]
    Identity(IdeviceError),
    #[error("The build identity has no path for {0}")]
    UnknownComponent(String),
    #[error("{0} is not a path inside the restore tree")]
    OutsideTree(String),
    #[error("{path} could not be read: {source}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
}

/// A restore tree on disk, read by the paths its BuildManifest names.
#[derive(Debug, Clone)]
pub struct RestoreTree {
    root: PathBuf,
    /// Files read in place of the tree's own, by manifest path: a virtual iPhone's SSH ramdisk
    /// boots from its restore tree with another ramdisk, trust cache and TXM.
    replacements: HashMap<String, PathBuf>,
}

impl RestoreTree {
    pub fn open(root: impl Into<PathBuf>) -> Result<Self, TreeError> {
        let root = root.into();
        if root.join("BuildManifest.plist").is_file() {
            Ok(RestoreTree {
                root,
                replacements: HashMap::new(),
            })
        } else {
            Err(TreeError::NotARestoreTree(root))
        }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn build_manifest(&self) -> Result<Dictionary, TreeError> {
        plist::from_file(self.root.join("BuildManifest.plist")).map_err(TreeError::Manifest)
    }

    /// The build identity for a chip and board, and a restore behaviour ("Erase" or "Update").
    pub fn build_identity(
        &self,
        chip: u64,
        board: u64,
        behavior: Option<&str>,
    ) -> Result<Dictionary, TreeError> {
        let manifest = self.build_manifest()?;
        idevice::tss::select_build_identity(&manifest, board, chip, behavior)
            .cloned()
            .map_err(TreeError::Identity)
    }

    /// Read `file` wherever the manifest names `path`, leaving the tree itself as it is.
    pub fn replace(&mut self, path: &str, file: PathBuf) {
        self.replacements.insert(path.to_string(), file);
    }

    /// The file at `path`, relative to the tree's root as BuildManifest paths are.
    pub fn resolve(&self, path: &str) -> Result<PathBuf, TreeError> {
        if let Some(file) = self.replacements.get(path) {
            return Ok(file.clone());
        }
        let relative = Path::new(path);
        let inside = relative
            .components()
            .all(|component| matches!(component, Component::Normal(_)));
        if inside && !path.is_empty() {
            Ok(self.root.join(relative))
        } else {
            Err(TreeError::OutsideTree(path.to_string()))
        }
    }

    pub async fn read(&self, path: &str) -> Result<Vec<u8>, TreeError> {
        let path = self.resolve(path)?;
        tokio::fs::read(&path)
            .await
            .map_err(|source| TreeError::Io { path, source })
    }

    /// The unpersonalised bytes of `component`, from `Manifest.<component>.Info.Path`.
    pub async fn read_component(
        &self,
        identity: &Dictionary,
        component: &str,
    ) -> Result<Vec<u8>, TreeError> {
        let path = idevice::services::restore::ipsw::component_path(identity, component)
            .map_err(|_| TreeError::UnknownComponent(component.to_string()))?;
        self.read(&path).await
    }
}

impl From<TreeError> for IdeviceError {
    fn from(error: TreeError) -> Self {
        match error {
            TreeError::Io { source, .. } => IdeviceError::Socket(source),
            TreeError::OutsideTree(path) | TreeError::UnknownComponent(path) => {
                IdeviceError::Restore(RestoreError::ComponentNotFound(path))
            }
            TreeError::Identity(error) => error,
            TreeError::NotARestoreTree(_) | TreeError::Manifest(_) => {
                IdeviceError::BadBuildManifest
            }
        }
    }
}

impl ComponentSource for RestoreTree {
    fn read_component<'lt>(
        &'lt mut self,
        path: &'lt str,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, IdeviceError>> + Send + 'lt>> {
        Box::pin(async move { Ok(self.read(path).await?) })
    }

    fn open_component<'lt>(
        &'lt mut self,
        path: &'lt str,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<Box<dyn ComponentReader + Send + 'lt>, IdeviceError>>
                + Send
                + 'lt,
        >,
    > {
        Box::pin(async move {
            let path = self.resolve(path)?;
            let file = tokio::fs::File::open(&path)
                .await
                .map_err(|source| TreeError::Io { path, source })?;
            Ok(Box::new(FileReader { file }) as Box<dyn ComponentReader + Send>)
        })
    }
}

/// Streams a component from its file, so the restore OS's big images aren't held in memory.
struct FileReader {
    file: tokio::fs::File,
}

impl ComponentReader for FileReader {
    fn read<'lt>(
        &'lt mut self,
        buf: &'lt mut [u8],
    ) -> Pin<Box<dyn Future<Output = Result<usize, IdeviceError>> + Send + 'lt>> {
        Box::pin(async move { Ok(self.file.read(buf).await?) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use plist::Value;

    fn identity() -> Dictionary {
        let mut info = Dictionary::new();
        info.insert("Path".into(), "Firmware/dfu/iBSS.im4p".into());
        let mut component = Dictionary::new();
        component.insert("Info".into(), Value::Dictionary(info));
        let mut manifest = Dictionary::new();
        manifest.insert("iBSS".into(), Value::Dictionary(component));
        let mut identity = Dictionary::new();
        identity.insert("ApBoardID".into(), "0x90".into());
        identity.insert("ApChipID".into(), "0xFE01".into());
        identity.insert("Manifest".into(), Value::Dictionary(manifest));
        identity
    }

    fn tree() -> (PathBuf, RestoreTree) {
        let root = std::env::temp_dir().join(format!(
            "restore-tree-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::create_dir_all(root.join("Firmware/dfu")).unwrap();
        let mut manifest = Dictionary::new();
        manifest.insert(
            "BuildIdentities".into(),
            Value::Array(vec![Value::Dictionary(identity())]),
        );
        plist::to_file_xml(root.join("BuildManifest.plist"), &manifest).unwrap();
        std::fs::write(root.join("Firmware/dfu/iBSS.im4p"), b"iBSS bytes").unwrap();
        let tree = RestoreTree::open(&root).unwrap();
        (root, tree)
    }

    #[tokio::test]
    async fn a_replaced_file_is_read_in_place_of_the_trees_own() {
        let (root, mut tree) = tree();
        let other = root.join("other.im4p");
        std::fs::write(&other, b"other bytes").unwrap();
        tree.replace("Firmware/dfu/iBSS.im4p", other);
        let identity = tree.build_identity(0xFE01, 0x90, None).unwrap();
        assert_eq!(
            tree.read_component(&identity, "iBSS").await.unwrap(),
            b"other bytes"
        );
        assert_eq!(
            std::fs::read(root.join("Firmware/dfu/iBSS.im4p")).unwrap(),
            b"iBSS bytes"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn components_are_read_and_streamed_by_their_manifest_path() {
        let (root, mut tree) = tree();
        let identity = tree.build_identity(0xFE01, 0x90, None).unwrap();
        assert_eq!(
            tree.read_component(&identity, "iBSS").await.unwrap(),
            b"iBSS bytes"
        );
        assert!(matches!(
            tree.read_component(&identity, "iBEC").await,
            Err(TreeError::UnknownComponent(_))
        ));

        let source: &mut dyn ComponentSource = &mut tree;
        assert_eq!(
            source
                .read_component("Firmware/dfu/iBSS.im4p")
                .await
                .unwrap(),
            b"iBSS bytes"
        );
        let mut reader = source
            .open_component("Firmware/dfu/iBSS.im4p")
            .await
            .unwrap();
        let mut streamed = Vec::new();
        let mut buf = [0u8; 4];
        loop {
            let read = reader.read(&mut buf).await.unwrap();
            if read == 0 {
                break;
            }
            streamed.extend_from_slice(&buf[..read]);
        }
        assert_eq!(streamed, b"iBSS bytes");
        drop(reader);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn paths_outside_the_tree_are_refused() {
        let tree = RestoreTree {
            root: PathBuf::from("/restore"),
            replacements: HashMap::new(),
        };
        for path in ["../etc/passwd", "/etc/passwd", "Firmware/../../x", ""] {
            assert!(matches!(tree.resolve(path), Err(TreeError::OutsideTree(_))));
        }
        assert_eq!(
            tree.resolve("Firmware/dfu/iBSS.im4p").unwrap(),
            PathBuf::from("/restore/Firmware/dfu/iBSS.im4p")
        );
    }

    #[test]
    fn a_directory_without_a_manifest_is_not_a_tree() {
        assert!(matches!(
            RestoreTree::open(std::env::temp_dir().join("restore-no-such-tree")),
            Err(TreeError::NotARestoreTree(_))
        ));
    }
}
