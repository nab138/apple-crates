use crc32fast::Hasher;
use flate2::Compression;
use flate2::read::DeflateDecoder;
use flate2::write::ZlibEncoder;
use image::imageops::FilterType;
use image::{DynamicImage, ImageFormat, Rgba};
use std::fs;
use std::io::{self, Cursor, Read, Write};
use std::path::{Path, PathBuf};
use thiserror::Error;

// App icons come in Apple's CgBI PNG variant, and overriding one writes every size iOS asks for.

const PNG_SIGNATURE: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
const GENERATED_ICON_PREFIX: &str = "SuperSideloaderIcon";

#[derive(Debug, Error)]
pub enum IconError {
    #[error("Cannot {action} {}: {source}", path.display())]
    IO {
        action: &'static str,
        path: PathBuf,
        source: io::Error,
    },
    #[error("The icon is not a PNG image")]
    NotPNG,
    #[error("The PNG image is truncated")]
    Truncated,
    #[error("The PNG image has no {0} chunk")]
    MissingChunk(&'static str),
    #[error("The iOS-optimised PNG image must use 8-bit RGBA pixels")]
    NotRGBA,
    #[error("A PNG chunk is too large")]
    TooLarge,
    #[error("Cannot convert the iOS-optimised pixel data: {0}")]
    Pixels(io::Error),
    #[error("Cannot read the PNG image: {0}")]
    Image(#[from] image::ImageError),
    #[error("The app icon must be square, but it is {width}×{height} pixels")]
    NotSquare { width: u32, height: u32 },
}

fn io_error(action: &'static str, path: &Path) -> impl FnOnce(io::Error) -> IconError {
    let path = path.to_path_buf();
    move |source| IconError::IO {
        action,
        path,
        source,
    }
}

pub(crate) const IPHONE_ICON_NAMES: &[&str] = &[
    "SuperSideloaderIcon20",
    "SuperSideloaderIcon29",
    "SuperSideloaderIcon40",
    "SuperSideloaderIcon60",
];
pub(crate) const IPAD_ICON_NAMES: &[&str] = &[
    "SuperSideloaderIcon20",
    "SuperSideloaderIcon29",
    "SuperSideloaderIcon40",
    "SuperSideloaderIcon76",
    "SuperSideloaderIcon83_5",
];
pub(crate) const IPHONE_PRIMARY_ICON_NAME: &str = "SuperSideloaderIcon60";
pub(crate) const IPAD_PRIMARY_ICON_NAME: &str = "SuperSideloaderIcon76";

struct IconVariant {
    file_name: &'static str,
    pixels: u32,
}

const ICON_VARIANTS: &[IconVariant] = &[
    IconVariant {
        file_name: "SuperSideloaderIcon20.png",
        pixels: 20,
    },
    IconVariant {
        file_name: "SuperSideloaderIcon20@2x.png",
        pixels: 40,
    },
    IconVariant {
        file_name: "SuperSideloaderIcon20@3x.png",
        pixels: 60,
    },
    IconVariant {
        file_name: "SuperSideloaderIcon29.png",
        pixels: 29,
    },
    IconVariant {
        file_name: "SuperSideloaderIcon29@2x.png",
        pixels: 58,
    },
    IconVariant {
        file_name: "SuperSideloaderIcon29@3x.png",
        pixels: 87,
    },
    IconVariant {
        file_name: "SuperSideloaderIcon40.png",
        pixels: 40,
    },
    IconVariant {
        file_name: "SuperSideloaderIcon40@2x.png",
        pixels: 80,
    },
    IconVariant {
        file_name: "SuperSideloaderIcon40@3x.png",
        pixels: 120,
    },
    IconVariant {
        file_name: "SuperSideloaderIcon60.png",
        pixels: 60,
    },
    IconVariant {
        file_name: "SuperSideloaderIcon60@2x.png",
        pixels: 120,
    },
    IconVariant {
        file_name: "SuperSideloaderIcon60@3x.png",
        pixels: 180,
    },
    IconVariant {
        file_name: "SuperSideloaderIcon76.png",
        pixels: 76,
    },
    IconVariant {
        file_name: "SuperSideloaderIcon76@2x.png",
        pixels: 152,
    },
    IconVariant {
        file_name: "SuperSideloaderIcon83_5@2x.png",
        pixels: 167,
    },
];

pub(crate) fn normalize_png_for_display(bytes: &[u8]) -> Result<Vec<u8>, IconError> {
    let image = decode_png(bytes)?;
    let mut output = Cursor::new(Vec::new());
    image.write_to(&mut output, ImageFormat::Png)?;
    Ok(output.into_inner())
}

pub(crate) fn write_icon_variants(app_path: &Path, source_path: &Path) -> Result<(), IconError> {
    let source_bytes = fs::read(source_path).map_err(io_error("read", source_path))?;
    let source = decode_png(&source_bytes)?;
    if source.width() != source.height() {
        return Err(IconError::NotSquare {
            width: source.width(),
            height: source.height(),
        });
    }

    remove_previous_variants(app_path)?;
    for variant in ICON_VARIANTS {
        source
            .resize_exact(variant.pixels, variant.pixels, FilterType::Lanczos3)
            .save_with_format(app_path.join(variant.file_name), ImageFormat::Png)?;
    }
    Ok(())
}

fn decode_png(bytes: &[u8]) -> Result<DynamicImage, IconError> {
    let chunks = parse_png_chunks(bytes)?;
    if chunks.iter().any(|chunk| chunk.kind == *b"CgBI") {
        decode_cgbi_png(&chunks)
    } else {
        Ok(image::load_from_memory_with_format(
            bytes,
            ImageFormat::Png,
        )?)
    }
}

fn decode_cgbi_png(chunks: &[PngChunk<'_>]) -> Result<DynamicImage, IconError> {
    let ihdr = chunks
        .iter()
        .find(|chunk| chunk.kind == *b"IHDR")
        .ok_or(IconError::MissingChunk("IHDR"))?;
    let (width, height) = match ihdr.data {
        [w0, w1, w2, w3, h0, h1, h2, h3, 8, 6, ..] if ihdr.data.len() == 13 => (
            u32::from_be_bytes([*w0, *w1, *w2, *w3]),
            u32::from_be_bytes([*h0, *h1, *h2, *h3]),
        ),
        _ => return Err(IconError::NotRGBA),
    };

    let compressed: Vec<u8> = chunks
        .iter()
        .filter(|chunk| chunk.kind == *b"IDAT")
        .flat_map(|chunk| chunk.data.iter().copied())
        .collect();
    if compressed.is_empty() {
        return Err(IconError::MissingChunk("IDAT"));
    }

    // Each row holds a filter byte, then four bytes per pixel. Anything more is not
    // pixel data, so I refuse to inflate past it.
    let expected = (u64::from(width) * 4 + 1) * u64::from(height);
    let mut filtered_pixels = Vec::new();
    DeflateDecoder::new(compressed.as_slice())
        .take(expected + 1)
        .read_to_end(&mut filtered_pixels)
        .map_err(IconError::Pixels)?;
    if filtered_pixels.len() as u64 > expected {
        return Err(IconError::TooLarge);
    }
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    let standard_idat = encoder
        .write_all(&filtered_pixels)
        .and_then(|()| encoder.finish())
        .map_err(IconError::Pixels)?;

    let mut standard_png = PNG_SIGNATURE.to_vec();
    let mut wrote_idat = false;
    for chunk in chunks {
        match &chunk.kind {
            b"CgBI" => {}
            b"IDAT" if !wrote_idat => {
                write_png_chunk(&mut standard_png, *b"IDAT", &standard_idat)?;
                wrote_idat = true;
            }
            b"IDAT" => {}
            _ => write_png_chunk(&mut standard_png, chunk.kind, chunk.data)?,
        }
    }

    // CgBI stores premultiplied BGRA.
    let mut image =
        image::load_from_memory_with_format(&standard_png, ImageFormat::Png)?.to_rgba8();
    for pixel in image.pixels_mut() {
        let [blue, green, red, alpha] = pixel.0;
        *pixel = Rgba([
            unpremultiply(red, alpha),
            unpremultiply(green, alpha),
            unpremultiply(blue, alpha),
            alpha,
        ]);
    }
    Ok(DynamicImage::ImageRgba8(image))
}

fn unpremultiply(value: u8, alpha: u8) -> u8 {
    if alpha == 0 {
        0
    } else {
        ((u32::from(value) * 255 + u32::from(alpha) / 2) / u32::from(alpha)).min(255) as u8
    }
}

struct PngChunk<'a> {
    kind: [u8; 4],
    data: &'a [u8],
}

fn parse_png_chunks(bytes: &[u8]) -> Result<Vec<PngChunk<'_>>, IconError> {
    let mut rest = bytes.strip_prefix(PNG_SIGNATURE).ok_or(IconError::NotPNG)?;
    let mut chunks = Vec::new();
    while !rest.is_empty()
        && chunks
            .last()
            .is_none_or(|chunk: &PngChunk| chunk.kind != *b"IEND")
    {
        let header: &[u8; 8] = rest.first_chunk().ok_or(IconError::Truncated)?;
        let [l0, l1, l2, l3, k0, k1, k2, k3] = *header;
        let length = u32::from_be_bytes([l0, l1, l2, l3]) as usize;
        let (data, after) = rest[8..]
            .split_at_checked(length)
            .ok_or(IconError::Truncated)?;
        // Then comes the chunk's CRC.
        rest = after.get(4..).ok_or(IconError::Truncated)?;
        chunks.push(PngChunk {
            kind: [k0, k1, k2, k3],
            data,
        });
    }

    match (
        chunks.iter().any(|chunk| chunk.kind == *b"IHDR"),
        chunks.iter().any(|chunk| chunk.kind == *b"IEND"),
    ) {
        (true, true) => Ok(chunks),
        (false, _) => Err(IconError::MissingChunk("IHDR")),
        (true, false) => Err(IconError::MissingChunk("IEND")),
    }
}

fn write_png_chunk(output: &mut Vec<u8>, kind: [u8; 4], data: &[u8]) -> Result<(), IconError> {
    let length = u32::try_from(data.len()).map_err(|_| IconError::TooLarge)?;
    output.extend_from_slice(&length.to_be_bytes());
    output.extend_from_slice(&kind);
    output.extend_from_slice(data);
    let mut crc = Hasher::new();
    crc.update(&kind);
    crc.update(data);
    output.extend_from_slice(&crc.finalize().to_be_bytes());
    Ok(())
}

fn remove_previous_variants(app_path: &Path) -> Result<(), IconError> {
    for entry in fs::read_dir(app_path).map_err(io_error("read", app_path))? {
        let path = entry.map_err(io_error("read", app_path))?.path();
        let generated_png = path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| {
                name.starts_with(GENERATED_ICON_PREFIX)
                    && name.to_ascii_lowercase().ends_with(".png")
            });
        if generated_png {
            fs::remove_file(&path).map_err(io_error("remove", &path))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::DeflateEncoder;
    use image::{GenericImageView, RgbaImage};

    #[test]
    fn cgbi_png_is_normalized_to_standard_rgba_png() {
        let cgbi = cgbi_test_png();

        let normalized = normalize_png_for_display(&cgbi).unwrap();
        assert!(
            !parse_png_chunks(&normalized)
                .unwrap()
                .iter()
                .any(|chunk| chunk.kind == *b"CgBI")
        );

        let image = image::load_from_memory_with_format(&normalized, ImageFormat::Png).unwrap();
        assert_eq!(image.dimensions(), (2, 1));
        assert_eq!(image.to_rgba8().get_pixel(0, 0).0, [128, 64, 32, 128]);
        assert_eq!(image.to_rgba8().get_pixel(1, 0).0, [20, 40, 80, 255]);
    }

    #[test]
    fn icon_variants_have_the_expected_pixel_sizes() {
        let temp = tempfile::tempdir().unwrap();
        let app_path = temp.path().join("Example.app");
        fs::create_dir(&app_path).unwrap();
        let source_path = temp.path().join("source.png");
        RgbaImage::from_pixel(180, 180, Rgba([20, 40, 80, 255]))
            .save(&source_path)
            .unwrap();

        write_icon_variants(&app_path, &source_path).unwrap();

        for variant in ICON_VARIANTS {
            let image = image::open(app_path.join(variant.file_name)).unwrap();
            assert_eq!(
                image.dimensions(),
                (variant.pixels, variant.pixels),
                "{}",
                variant.file_name
            );
        }
    }

    #[test]
    fn icon_override_must_be_square() {
        let temp = tempfile::tempdir().unwrap();
        let app_path = temp.path().join("Example.app");
        fs::create_dir(&app_path).unwrap();
        let source_path = temp.path().join("source.png");
        RgbaImage::new(180, 120).save(&source_path).unwrap();

        let error = write_icon_variants(&app_path, &source_path).unwrap_err();
        assert!(error.to_string().contains("must be square"));
    }

    fn cgbi_test_png() -> Vec<u8> {
        let mut raw_pixels = vec![0];
        raw_pixels.extend_from_slice(&[16, 32, 64, 128]);
        raw_pixels.extend_from_slice(&[80, 40, 20, 255]);
        let mut deflater = DeflateEncoder::new(Vec::new(), Compression::default());
        deflater.write_all(&raw_pixels).unwrap();
        let idat = deflater.finish().unwrap();

        let mut png = PNG_SIGNATURE.to_vec();
        write_png_chunk(&mut png, *b"CgBI", &[0x40, 0, 0, 0]).unwrap();
        let mut ihdr = Vec::new();
        ihdr.extend_from_slice(&2u32.to_be_bytes());
        ihdr.extend_from_slice(&1u32.to_be_bytes());
        ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
        write_png_chunk(&mut png, *b"IHDR", &ihdr).unwrap();
        write_png_chunk(&mut png, *b"IDAT", &idat).unwrap();
        write_png_chunk(&mut png, *b"IEND", &[]).unwrap();
        png
    }
}
