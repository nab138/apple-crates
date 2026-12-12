use crate::mode::{mode, set_mode};
use crate::read::entry_name;
use crate::{Error, Progress, io_error, zip_error};
use async_zip::base::read::mem::ZipFileReader as MemoryZipFileReader;
use async_zip::base::read::{WithEntry, ZipEntryReader};
use async_zip::base::write::ZipFileWriter;
use async_zip::error::ZipError;
use async_zip::tokio::read::fs::ZipFileReader;
use async_zip::{Compression, ZipEntry, ZipEntryBuilder};
use flate2::Compression as FlateCompression;
use flate2::write::DeflateEncoder;
use futures_lite::io::{AsyncBufRead, AsyncReadExt};
use std::fs;
use std::io::{Read as _, Write as _};
use std::path::{Component, Path, PathBuf};
use tokio::io::AsyncWriteExt;
use tokio::task::JoinSet;
use walkdir::WalkDir;

const MAX_WORKERS: usize = 4;
const FAST_DEFLATE_LEVEL: u32 = 4;
const IN_MEMORY_LIMIT: u64 = 256 * 1024 * 1024;
const COPY_BUFFER_SIZE: usize = 256 * 1024;
// One big file would otherwise keep a single core busy: Provenance's 317 MB library took 2.6 s of
// its 3.7 s of packaging. Bigger files are deflated in chunks on every core instead, as pigz does.
const PARALLEL_DEFLATE_THRESHOLD: u64 = 16 * 1024 * 1024;
const DEFLATE_CHUNK_SIZE: usize = 4 * 1024 * 1024;

/// Unpack the IPA at `source` into `destination`, a few entries at a time.
pub(crate) async fn extract(
    source: &Path,
    destination: &Path,
    progress: &mut impl FnMut(Progress),
) -> Result<(), Error> {
    let reader = Reader::open(source).await?;
    let total = reader.file().entries().len();
    progress(Progress::Extracting {
        completed: 0,
        total,
    });

    let mut files = Vec::new();
    let mut completed = 0;
    for (index, entry) in reader.file().entries().iter().enumerate() {
        let name = entry_name(entry)
            .ok_or_else(|| Error::UnsafePath(String::from("(not UTF-8)")))?
            .to_string();
        let output_path = destination.join(safe_entry_path(&name)?);
        let mode = entry.unix_permissions();
        if mode.is_some_and(|mode| mode & 0o170000 == 0o120000) {
            return Err(Error::SymbolicLink(name));
        }
        if name.ends_with('/') {
            fs::create_dir_all(&output_path).map_err(io_error("create", &output_path))?;
            completed += 1;
            report_item(progress, completed, total, extracting);
        } else {
            if let Some(parent) = output_path.parent() {
                fs::create_dir_all(parent).map_err(io_error("create", parent))?;
            }
            files.push(File {
                index,
                name,
                path: output_path,
                mode,
            });
        }
    }

    // The readers decompress independently, so I keep a few entries in flight.
    let mut files = files.into_iter();
    let mut workers = JoinSet::new();
    for file in files.by_ref().take(worker_count()) {
        workers.spawn(extract_file(reader.clone(), file));
    }
    while let Some(result) = workers.join_next().await {
        result??;
        completed += 1;
        report_item(progress, completed, total, extracting);
        if let Some(file) = files.next() {
            workers.spawn(extract_file(reader.clone(), file));
        }
    }
    Ok(())
}

struct File {
    index: usize,
    name: String,
    path: PathBuf,
    mode: Option<u16>,
}

async fn extract_file(reader: Reader, file: File) -> Result<(), Error> {
    match &reader {
        Reader::File(reader) => {
            let entry = reader
                .reader_with_entry(file.index)
                .await
                .map_err(zip_error(&file.name))?;
            copy_entry(entry, &file).await?
        }
        Reader::Memory(reader) => {
            let entry = reader
                .reader_with_entry(file.index)
                .await
                .map_err(zip_error(&file.name))?;
            copy_entry(entry, &file).await?
        }
    }
    match file.mode.map(|mode| mode & 0o7777) {
        Some(mode) if mode != 0 => set_mode(&file.path, u32::from(mode))
            .map_err(io_error("set the permissions of", &file.path)),
        _ => Ok(()),
    }
}

/// Stream an entry to its file, refusing more data than it declared and a wrong CRC.
async fn copy_entry<R: AsyncBufRead + Unpin>(
    mut entry: ZipEntryReader<'_, R, WithEntry<'_>>,
    file: &File,
) -> Result<(), Error> {
    let declared = entry.entry().uncompressed_size();
    let mut output = tokio::fs::File::create(&file.path)
        .await
        .map_err(io_error("create", &file.path))?;
    let mut buffer = vec![0; COPY_BUFFER_SIZE];
    let mut written = 0;
    loop {
        let read = entry
            .read(&mut buffer)
            .await
            .map_err(|source| zip_error(&file.name)(source.into()))?;
        written += read as u64;
        match (read, written > declared) {
            (0, _) => break,
            (_, true) => return Err(Error::TooLarge(file.name.clone())),
            (_, false) => output
                .write_all(&buffer[..read])
                .await
                .map_err(io_error("write", &file.path))?,
        }
    }
    output
        .flush()
        .await
        .map_err(io_error("write", &file.path))?;
    if entry.compute_hash() == entry.entry().crc32() {
        Ok(())
    } else {
        Err(zip_error(&file.name)(ZipError::CRC32CheckError))
    }
}

// Small archives are read into memory once, instead of reopening the file per entry.
#[derive(Clone)]
enum Reader {
    File(ZipFileReader),
    Memory(MemoryZipFileReader),
}

impl Reader {
    async fn open(path: &Path) -> Result<Reader, Error> {
        let size = tokio::fs::metadata(path)
            .await
            .map_err(io_error("inspect", path))?
            .len();
        if size <= IN_MEMORY_LIMIT {
            let data = tokio::fs::read(path)
                .await
                .map_err(io_error("read", path))?;
            let reader = MemoryZipFileReader::new(data)
                .await
                .map_err(zip_error("the archive"))?;
            Ok(Reader::Memory(reader))
        } else {
            let reader = ZipFileReader::new(path)
                .await
                .map_err(zip_error("the archive"))?;
            Ok(Reader::File(reader))
        }
    }

    fn file(&self) -> &async_zip::ZipFile {
        match self {
            Reader::File(reader) => reader.file(),
            Reader::Memory(reader) => reader.file(),
        }
    }
}

/// Pack `staging_root` into an IPA at `output_path`.
pub(crate) async fn package(
    staging_root: &Path,
    output_path: &Path,
    progress: &mut impl FnMut(Progress),
) -> Result<(), Error> {
    let mut entries = WalkDir::new(staging_root)
        .follow_links(false)
        .min_depth(1)
        .into_iter()
        .collect::<Result<Vec<_>, _>>()?;
    entries.sort_by(|left, right| left.path().cmp(right.path()));

    let output = tokio::fs::File::create(output_path)
        .await
        .map_err(io_error("create", output_path))?;
    let mut writer = ZipFileWriter::with_tokio(output);
    let total = entries.len();
    progress(Progress::Packaging {
        completed: 0,
        total,
    });

    let mut directories = Vec::new();
    let mut files = Vec::new();
    for entry in entries {
        let path = entry.path();
        let mut name = path
            .strip_prefix(staging_root)
            .unwrap_or(path)
            .to_string_lossy()
            .into_owned();
        let metadata = entry.metadata()?;
        let mode = (mode(&metadata) & 0xffff) as u16;
        if metadata.file_type().is_symlink() {
            return Err(Error::SymbolicLink(name));
        } else if metadata.is_dir() {
            name.push('/');
            directories.push((name, mode));
        } else if metadata.is_file() {
            files.push((path.to_path_buf(), name, mode));
        }
    }

    let mut completed = 0;
    for (name, mode) in directories {
        let entry =
            ZipEntryBuilder::new(name.clone().into(), Compression::Stored).unix_permissions(mode);
        writer
            .write_entry_whole(entry, &[])
            .await
            .map_err(zip_error(&name))?;
        completed += 1;
        report_item(progress, completed, total, packaging);
    }

    // Compress on blocking threads while this task writes finished entries in order of completion.
    let mut files = files.into_iter();
    let mut workers = JoinSet::new();
    for (path, name, mode) in files.by_ref().take(worker_count()) {
        workers.spawn_blocking(move || compress(path, name, mode));
    }
    while let Some(result) = workers.join_next().await {
        let (entry, data) = result??;
        let name = entry.filename().as_str().unwrap_or_default().to_string();
        writer
            .write_entry_whole_precompressed(entry, &data)
            .await
            .map_err(zip_error(&name))?;
        completed += 1;
        report_item(progress, completed, total, packaging);
        if let Some((path, name, mode)) = files.next() {
            workers.spawn_blocking(move || compress(path, name, mode));
        }
    }

    let mut output = writer
        .close()
        .await
        .map_err(zip_error("the archive"))?
        .into_inner();
    output
        .flush()
        .await
        .map_err(io_error("write", output_path))?;
    output
        .sync_all()
        .await
        .map_err(io_error("write", output_path))
}

/// Deflate a file as it is read, keeping it stored when that is no smaller.
fn compress(path: PathBuf, name: String, mode: u16) -> Result<(ZipEntry, Vec<u8>), Error> {
    let deflate = compression_for(&path) == Compression::Deflate;
    let length = fs::metadata(&path).map_err(io_error("read", &path))?.len();
    if deflate && length > PARALLEL_DEFLATE_THRESHOLD {
        return compress_in_chunks(path, name, mode);
    }
    let mut source = fs::File::open(&path).map_err(io_error("read", &path))?;
    let mut crc32 = crc32fast::Hasher::new();
    let mut size = 0u64;
    let mut encoder = DeflateEncoder::new(Vec::new(), FlateCompression::new(FAST_DEFLATE_LEVEL));
    let mut buffer = vec![0; COPY_BUFFER_SIZE];
    let mut stored = Vec::new();
    loop {
        let read = source.read(&mut buffer).map_err(io_error("read", &path))?;
        if read == 0 {
            break;
        }
        let chunk = &buffer[..read];
        crc32.update(chunk);
        size += read as u64;
        if deflate {
            encoder
                .write_all(chunk)
                .map_err(io_error("compress", &path))?;
        } else {
            stored.extend_from_slice(chunk);
        }
    }
    let deflated = encoder.finish().map_err(io_error("compress", &path))?;
    let (compression, data) = match (deflate, (deflated.len() as u64) < size) {
        (true, true) => (Compression::Deflate, deflated),
        // Deflating did not help, so I read the file again to store it as is.
        (true, false) => (
            Compression::Stored,
            fs::read(&path).map_err(io_error("read", &path))?,
        ),
        (false, _) => (Compression::Stored, stored),
    };
    let entry = ZipEntryBuilder::new(name.into(), compression)
        .unix_permissions(mode)
        .crc32(crc32.finalize())
        .uncompressed_size(size)
        .compressed_size(data.len() as u64)
        .build();
    Ok((entry, data))
}

/// Deflate a big file in chunks on every core. Each chunk but the last ends with a sync flush, which
/// leaves it byte-aligned and not final, so the chunks make one deflate stream once put end to end.
/// They don't refer back across chunks, which costs a little compression.
fn compress_in_chunks(
    path: PathBuf,
    name: String,
    mode: u16,
) -> Result<(ZipEntry, Vec<u8>), Error> {
    use rayon::prelude::*;
    let data = fs::read(&path).map_err(io_error("read", &path))?;
    let mut crc32 = crc32fast::Hasher::new();
    crc32.update(&data);
    let chunks: Vec<&[u8]> = data.chunks(DEFLATE_CHUNK_SIZE).collect();
    let last = chunks.len() - 1;
    let deflated: Result<Vec<Vec<u8>>, Error> = chunks
        .par_iter()
        .enumerate()
        .map(|(index, chunk)| {
            deflate_chunk(chunk, index == last).map_err(io_error("compress", &path))
        })
        .collect();
    let deflated: Vec<u8> = deflated?.concat();
    let (compression, data) = match deflated.len() < data.len() {
        true => (Compression::Deflate, deflated),
        false => (Compression::Stored, data),
    };
    let entry = ZipEntryBuilder::new(name.into(), compression)
        .unix_permissions(mode)
        .crc32(crc32.finalize())
        .uncompressed_size(fs::metadata(&path).map_err(io_error("read", &path))?.len())
        .compressed_size(data.len() as u64)
        .build();
    Ok((entry, data))
}

fn deflate_chunk(chunk: &[u8], last: bool) -> std::io::Result<Vec<u8>> {
    let mut compress = flate2::Compress::new(FlateCompression::new(FAST_DEFLATE_LEVEL), false);
    let flush = match last {
        true => flate2::FlushCompress::Finish,
        false => flate2::FlushCompress::Sync,
    };
    let mut output = Vec::with_capacity(chunk.len() / 2 + 1024);
    loop {
        if output.len() == output.capacity() {
            output.reserve(chunk.len() / 4 + 1024);
        }
        let consumed = compress.total_in() as usize;
        let status = compress
            .compress_vec(&chunk[consumed..], &mut output, flush)
            .map_err(std::io::Error::other)?;
        // A flush is complete once all input is in and it stopped with room to spare.
        let all_in = compress.total_in() as usize == chunk.len();
        match (last, status) {
            (true, flate2::Status::StreamEnd) => return Ok(output),
            (false, _) if all_in && output.len() < output.capacity() => return Ok(output),
            _ => {}
        }
    }
}

fn compression_for(path: &Path) -> Compression {
    const COMPRESSED: &[&str] = &[
        "7z", "aac", "bz2", "car", "gif", "gz", "heic", "heif", "ipa", "jpeg", "jpg", "m4a", "m4v",
        "mov", "mp3", "mp4", "pdf", "png", "rar", "webp", "xz", "zip", "zst",
    ];
    let compressed = path
        .extension()
        .and_then(std::ffi::OsStr::to_str)
        .is_some_and(|extension| COMPRESSED.contains(&extension.to_ascii_lowercase().as_str()));
    if compressed {
        Compression::Stored
    } else {
        Compression::Deflate
    }
}

fn safe_entry_path(name: &str) -> Result<PathBuf, Error> {
    let path: PathBuf = Path::new(name)
        .components()
        .map(|component| match component {
            Component::Normal(component) if !name.contains('\\') => Some(component),
            _ => None,
        })
        .collect::<Option<_>>()
        .ok_or_else(|| Error::UnsafePath(name.to_string()))?;
    if path.as_os_str().is_empty() {
        Err(Error::UnsafePath(name.to_string()))
    } else {
        Ok(path)
    }
}

fn worker_count() -> usize {
    std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1)
        .clamp(1, MAX_WORKERS)
}

fn extracting(completed: usize, total: usize) -> Progress {
    Progress::Extracting { completed, total }
}

fn packaging(completed: usize, total: usize) -> Progress {
    Progress::Packaging { completed, total }
}

/// Report at most once per percent.
fn report_item(
    progress: &mut impl FnMut(Progress),
    completed: usize,
    total: usize,
    event: fn(usize, usize) -> Progress,
) {
    let percent = |count: usize| count.saturating_mul(100) / total.max(1);
    if completed == 0 || completed >= total || percent(completed) != percent(completed - 1) {
        progress(event(completed, total));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn item_progress_is_reported_per_percent() {
        let mut events = Vec::new();
        for completed in 0..=1000 {
            report_item(&mut |event| events.push(event), completed, 1000, packaging);
        }
        assert_eq!(events.len(), 101);
    }

    #[test]
    fn already_compressed_files_are_stored() {
        for path in ["Icon.PNG", "Assets.car", "Video.mp4", "Nested/archive.zip"] {
            assert_eq!(compression_for(Path::new(path)), Compression::Stored);
        }
        for path in ["Info.plist", "Executable", "Framework.dylib"] {
            assert_eq!(compression_for(Path::new(path)), Compression::Deflate);
        }
    }

    #[test]
    fn entry_paths_reject_traversal() {
        assert_eq!(
            safe_entry_path("Payload/App.app/Info.plist").unwrap(),
            PathBuf::from("Payload/App.app/Info.plist")
        );
        for path in [
            "",
            "../outside",
            "Payload/../../x",
            "/absolute",
            "Payload\\..\\x",
        ] {
            assert!(safe_entry_path(path).is_err(), "accepted {path}");
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn packaging_round_trips_files_permissions_and_compression() {
        let temp = tempfile::tempdir().unwrap();
        let staging = temp.path().join("staging");
        let app = staging.join("Payload/Test.app");
        fs::create_dir_all(&app).unwrap();
        fs::write(app.join("Test"), b"executable").unwrap();
        set_mode(&app.join("Test"), 0o755).unwrap();
        let text = vec![b'A'; 64 * 1024];
        fs::write(app.join("Config.txt"), &text).unwrap();
        fs::write(app.join("Icon.png"), b"already-compressed").unwrap();

        let ipa = temp.path().join("signed.ipa");
        let mut events = Vec::new();
        package(&staging, &ipa, &mut |event| events.push(event))
            .await
            .unwrap();
        assert!(matches!(
            events.last(),
            Some(Progress::Packaging { completed, total }) if completed == total
        ));

        let reader = ZipFileReader::new(&ipa).await.unwrap();
        let entry = |name: &str| {
            reader
                .file()
                .entries()
                .iter()
                .find(|entry| entry_name(entry) == Some(name))
                .unwrap()
                .clone()
        };
        assert_ne!(
            entry("Payload/Test.app/Test")
                .unix_permissions()
                .unwrap_or_default()
                & 0o111,
            0
        );
        assert_eq!(
            entry("Payload/Test.app/Config.txt").compression(),
            Compression::Deflate
        );
        assert_eq!(
            entry("Payload/Test.app/Icon.png").compression(),
            Compression::Stored
        );

        let extracted = temp.path().join("extracted");
        fs::create_dir(&extracted).unwrap();
        let mut events = Vec::new();
        extract(&ipa, &extracted, &mut |event| events.push(event))
            .await
            .unwrap();
        assert_eq!(
            fs::read(extracted.join("Payload/Test.app/Test")).unwrap(),
            b"executable"
        );
        assert_eq!(
            fs::read(extracted.join("Payload/Test.app/Config.txt")).unwrap(),
            text
        );
        assert!(matches!(
            events.last(),
            Some(Progress::Extracting { completed, total }) if completed == total
        ));
        assert_ne!(
            mode(&fs::metadata(extracted.join("Payload/Test.app/Test")).unwrap()) & 0o111,
            0
        );
    }
}

#[cfg(test)]
mod chunk_tests {
    use super::*;
    use std::io::Read;

    #[test]
    fn chunked_deflate_is_one_stream() {
        // Repetitive and random parts, so chunks compress unevenly; 2.5 chunks long.
        let mut data: Vec<u8> = (0..DEFLATE_CHUNK_SIZE * 2 + DEFLATE_CHUNK_SIZE / 2)
            .map(|index| (index % 251) as u8)
            .collect();
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        for byte in data.iter_mut().step_by(7) {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            *byte = state as u8;
        }
        let dir = std::env::temp_dir().join(format!("ipa-chunks-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("big.bin");
        fs::write(&path, &data).unwrap();

        let (entry, compressed) = compress_in_chunks(path, String::from("big.bin"), 0o644).unwrap();
        assert_eq!(entry.compression(), Compression::Deflate);
        assert_eq!(entry.crc32(), crc32fast::hash(&data));
        let mut inflated = Vec::new();
        flate2::read::DeflateDecoder::new(compressed.as_slice())
            .read_to_end(&mut inflated)
            .unwrap();
        assert!(inflated == data);
        fs::remove_dir_all(dir).unwrap();
    }
}
