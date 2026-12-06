//! Encoded image MIME and layout validation for input and tool attachments.
use crate::Error;
use async_trait::async_trait;
use std::io::{BufRead, BufReader, Cursor, Read, Seek, SeekFrom};
use tokio_util::sync::CancellationToken;
mod inspect;

// Legacy carrier limits still consumed by Host, Server and WASM callers.
pub const MAX_IMAGE_BYTES: usize = 20 * 1024 * 1024;
pub const MAX_IMAGES_PER_INPUT: usize = 20;
/// Canonical tool history admits self-contained bytes.
pub(crate) fn validate_tool_parts(parts: &[microcrab_protocol::InputPart]) -> Result<(), Error> {
    use microcrab_protocol::{AttachmentType, ImageSource, InputPart};
    for part in parts {
        match part {
            InputPart::Text { .. } => {}
            InputPart::Image {
                source: ImageSource::Data { media_type, data },
            } => {
                inspect_tool_image(media_type, data)?;
            }
            InputPart::Attachment { attachment_type, media_type, .. } => {
                if *attachment_type == AttachmentType::Image {
                    return Err(Error::protocol("tool history requires the canonical image part"));
                }
                validate_attachment_mime(*attachment_type, media_type)?;
            }
            InputPart::Image { .. } => {
                return Err(Error::protocol(
                    "tool history requires self-contained image Data",
                ));
            }
        }
    }
    Ok(())
}
pub(crate) fn validate_attachment_mime(
    attachment_type: microcrab_protocol::AttachmentType,
    media_type: &str,
) -> Result<(), Error> {
    use microcrab_protocol::AttachmentType;
    if !microcrab_agent_types::is_capture_mime(media_type) {
        return Err(Error::tool("invalid tool attachment MIME type"));
    }
    let matches_type = match attachment_type {
        AttachmentType::Image => media_type.starts_with("image/"),
        AttachmentType::Audio => media_type.starts_with("audio/"),
        AttachmentType::Video => media_type.starts_with("video/"),
        AttachmentType::Binary => !["image/", "audio/", "video/"]
            .iter()
            .any(|family| media_type.starts_with(family)),
    };
    if !matches_type {
        return Err(Error::tool("tool attachment MIME does not match its type"));
    }
    Ok(())
}

/// Tool outputs need the encoded format witness. User image admission has a separate policy.
pub(crate) fn inspect_tool_image(media_type: &str, data: &[u8]) -> Result<ImageMetadata, Error> {
    let metadata = inspect::inspect(media_type, Cursor::new(data), data.len() as u64)?;
    if metadata.width == 0 || metadata.height == 0 {
        return Err(Error::tool("image dimensions must be positive"));
    }
    Ok(metadata)
}

pub const MAX_INPUT_IMAGE_BYTES: usize = 200 * 1024 * 1024;
pub const MAX_IMAGE_PIXELS: u64 = 64_000_000;
pub const MAX_IMAGE_DIMENSION: u32 = 8192;

/// The only admission allow-list for encoded images. Storage extensions and
/// provider path fallbacks are separate owners and must not copy this match.
pub fn image_type(media_type: &str) -> Option<&'static str> {
    Some(match media_type {
        "image/png" => "image/png",
        "image/jpeg" => "image/jpeg",
        "image/gif" => "image/gif",
        "image/webp" => "image/webp",
        _ => return None,
    })
}

/// Derive a canonical encoded image type from signature, never from a filename
/// or caller assertion. Call validation separately for header and dimensions.
pub(crate) fn signature_type(data: &[u8]) -> Result<&'static str, Error> {
    if data.starts_with(b"\x89PNG\r\n\x1a\n") {
        Ok("image/png")
    } else if data.starts_with(&[0xff, 0xd8]) {
        Ok("image/jpeg")
    } else if data.starts_with(b"GIF87a") || data.starts_with(b"GIF89a") {
        Ok("image/gif")
    } else if data.starts_with(b"RIFF") && data.get(8..12) == Some(b"WEBP") {
        Ok("image/webp")
    } else {
        Err(Error::tool("unsupported or missing image signature"))
    }
}

/// Raw image bytes loaded from a Session-authorized attachment identity.
pub struct ResolvedAttachment {
    pub media_type: String,
    pub data: Vec<u8>,
}

/// Optional stable public route hint. Canonical Context always retains Data.
/// The embedder owns identity scope and must not disclose private carrier URLs.
pub struct UploadedAttachment {
    pub attachment_id: String,
    pub public_url: Option<String>,
}

/// The embedding application owns identity scope, durable bytes and cancellation.
#[async_trait]
pub trait AttachmentResolver: Send + Sync {
    async fn resolve(
        &self,
        id: &str,
        cancellation: CancellationToken,
    ) -> Result<ResolvedAttachment, Error>;

    /// Optional upload authority; no upload occurs unless an embedder overrides it.
    async fn upload_attachment(
        &self,
        _media_type: &str,
        _data: &[u8],
        _cancellation: CancellationToken,
    ) -> Result<Option<UploadedAttachment>, Error> {
        Ok(None)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ImageMetadata {
    pub width: u32,
    pub height: u32,
}

/// Inspect encoded MIME and layout without allocating or decoding the raster.
/// Compressed pixel data is interpreted by the destination's decoder.
pub fn validate_image(media_type: &str, data: &[u8]) -> Result<ImageMetadata, Error> {
    validate_image_layout(media_type, Cursor::new(data), data.len() as u64)
}

/// Inspect an encoded image starting at the reader's current position.
/// `byte_length` must equal the bytes remaining through EOF. The reader may be
/// repositioned during validation and its position on return is unspecified.
pub fn validate_image_reader(
    media_type: &str,
    mut data: impl Read + Seek,
    byte_length: u64,
) -> Result<ImageMetadata, Error> {
    let start = data.stream_position()?;
    let end = data.seek(SeekFrom::End(0))?;
    if end.checked_sub(start) != Some(byte_length) {
        return Err(Error::config("image data length does not match the reader"));
    }
    data.seek(SeekFrom::Start(start))?;
    let data = BufReader::with_capacity(8 * 1024, data);
    validate_image_layout(media_type, data, byte_length)
}

fn validate_image_layout(
    media_type: &str,
    data: impl BufRead + Seek,
    byte_length: u64,
) -> Result<ImageMetadata, Error> {
    if byte_length == 0 {
        return Err(Error::config("image data must be nonempty"));
    }
    let metadata = inspect::inspect(media_type, data, byte_length)?;
    require_positive_dimensions(metadata.width, metadata.height)?;
    Ok(metadata)
}

fn require_positive_dimensions(width: u32, height: u32) -> Result<(), Error> {
    if width == 0 || height == 0 {
        return Err(Error::config("image dimensions must be positive"));
    }
    Ok(())
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    pub(super) fn png(width: u32, height: u32) -> Vec<u8> {
        let mut bytes = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR".to_vec();
        bytes.extend_from_slice(&width.to_be_bytes());
        bytes.extend_from_slice(&height.to_be_bytes());
        bytes.extend_from_slice(&[8, 2, 0, 0, 0, 0, 0, 0, 0]);
        bytes
    }

    #[test]
    fn path_signature_detection_agrees_with_every_supported_header() {
        let webp = b"RIFF\x12\0\0\0WEBPVP8L\x05\0\0\0\x2f\x01\x80\0\0\0";
        let jpeg = [0xff, 0xd8, 0xff, 0xc0, 0, 11, 8, 0, 2, 0, 3, 1, 1, 0x11, 0];
        let gif = b"GIF89a\x02\0\x03\0\0\0\0\x2c\0\0\0\0\x02\0\x03\0\0\x02\x01\0\0\x3b";
        for (media_type, bytes) in [
            ("image/png", png(1, 1).as_slice()),
            ("image/jpeg", jpeg.as_slice()),
            ("image/webp", webp.as_slice()),
            ("image/gif", gif.as_slice()),
        ] {
            assert_eq!(signature_type(bytes).unwrap(), media_type);
            assert!(validate_image(media_type, bytes).is_ok());
            for end in 0..=bytes.len() {
                let prefix = &bytes[..end];
                let slice = validate_image(media_type, prefix);
                assert_eq!(
                    slice.is_ok(),
                    end == bytes.len(),
                    "{media_type}, length {end}"
                );
                assert_eq!(
                    validate_image_reader(media_type, Cursor::new(prefix), end as u64)
                        .map_err(|err| err.to_string()),
                    slice.map_err(|err| err.to_string()),
                    "{media_type}, length {end}",
                );
            }
        }
        assert!(signature_type(b"RIFF/not-webp").is_err());
        assert!(validate_image(signature_type(b"GIF89a").unwrap(), b"GIF89a").is_err());
    }

    #[test]
    fn seekable_image_skips_large_body_with_bounded_reads() {
        struct RestrictedReader<'a> {
            data: Cursor<&'a [u8]>,
            bytes_read: usize,
        }

        impl Read for RestrictedReader<'_> {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                assert!(buf.len() <= 8 * 1024);
                let len = buf.len().min(7);
                let read = self.data.read(&mut buf[..len])?;
                self.bytes_read += read;
                Ok(read)
            }
        }

        impl Seek for RestrictedReader<'_> {
            fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
                self.data.seek(pos)
            }
        }

        let prefix = b"prefix outside the image";
        let body_length = 2 * 1024 * 1024 + 1u32;
        let riff_length = 4 + 8 + body_length + 1 + 8 + 6;
        let mut data = prefix.to_vec();
        data.extend_from_slice(b"RIFF");
        data.extend_from_slice(&riff_length.to_le_bytes());
        data.extend_from_slice(b"WEBPJUNK");
        data.extend_from_slice(&body_length.to_le_bytes());
        data.resize(data.len() + body_length as usize + 1, 0);
        data.extend_from_slice(b"VP8L\x05\0\0\0\x2f\x01\x80\0\0\0");
        let byte_length = (data.len() - prefix.len()) as u64;

        let mut reader = RestrictedReader {
            data: Cursor::new(data.as_slice()),
            bytes_read: 0,
        };
        reader.seek(SeekFrom::Start(prefix.len() as u64)).unwrap();
        let metadata = validate_image_reader("image/webp", &mut reader, byte_length).unwrap();
        assert_eq!(
            metadata,
            ImageMetadata {
                width: 2,
                height: 3
            }
        );
        assert_eq!(
            metadata,
            validate_image("image/webp", &data[prefix.len()..]).unwrap()
        );
        assert!(reader.bytes_read < 64);

        for wrong_length in [byte_length - 1, byte_length + 1] {
            reader.seek(SeekFrom::Start(prefix.len() as u64)).unwrap();
            assert!(validate_image_reader("image/webp", &mut reader, wrong_length).is_err());
        }
        // With a consistent RIFF length, the missing padding byte still fails validation.
        data.pop();
        data[prefix.len() + 4..prefix.len() + 8].copy_from_slice(&(riff_length - 1).to_le_bytes());
        let image = &data[prefix.len()..];
        assert!(validate_image_reader("image/webp", Cursor::new(image), byte_length - 1).is_err());
        assert!(validate_image("image/webp", image).is_err());
    }

    fn png_chunk(png: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
        let table: [u32; 256] = std::array::from_fn(|index| {
            let mut value = index as u32;
            for _ in 0..8 {
                value = (value >> 1) ^ (0xedb8_8320 * (value & 1));
            }
            value
        });
        let crc = kind.iter().chain(data).fold(u32::MAX, |crc, byte| {
            table[((crc as u8) ^ byte) as usize] ^ (crc >> 8)
        });
        png.extend_from_slice(&u32::try_from(data.len()).unwrap().to_be_bytes());
        png.extend_from_slice(kind);
        png.extend_from_slice(data);
        png.extend_from_slice(&(!crc).to_be_bytes());
    }

    /// A complete 1-bit grayscale PNG with filter-zero rows and stored Deflate blocks.
    pub(in crate::admission) fn png_raster(width: u32, height: u32, padding: usize) -> Vec<u8> {
        let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
        let mut header = Vec::new();
        header.extend_from_slice(&width.to_be_bytes());
        header.extend_from_slice(&height.to_be_bytes());
        header.extend_from_slice(&[1, 0, 0, 0, 0]);
        png_chunk(&mut png, b"IHDR", &header);
        if padding != 0 {
            png_chunk(&mut png, b"npAd", &vec![0; padding]);
        }
        let raster_len = (width.div_ceil(8) as usize + 1) * height as usize;
        let mut remaining = raster_len;
        let mut compressed = vec![0x78, 0x01];
        while remaining > 0 {
            let len = remaining.min(u16::MAX as usize) as u16;
            remaining -= usize::from(len);
            compressed.push(u8::from(remaining == 0));
            compressed.extend_from_slice(&len.to_le_bytes());
            compressed.extend_from_slice(&(!len).to_le_bytes());
            compressed.resize(compressed.len() + usize::from(len), 0);
        }
        let adler32 = (((raster_len % 65_521) as u32) << 16) | 1;
        compressed.extend_from_slice(&adler32.to_be_bytes());
        png_chunk(&mut png, b"IDAT", &compressed);
        png_chunk(&mut png, b"IEND", &[]);
        png
    }

    #[test]
    fn real_images_cross_former_side_and_pixel_limits() {
        for (width, height) in [(8193, 1), (8001, 8000)] {
            let image = png_raster(width, height, 0);
            assert_eq!(
                validate_image("image/png", &image).unwrap(),
                ImageMetadata { width, height },
            );
        }
        assert!(validate_image("image/png", &png(0, 1)).is_err());
        assert!(validate_image("image/png", b"\x89PNG\r\n\x1a\n").is_err());
        assert!(validate_image("image/jpeg", &png_raster(1, 1, 0)).is_err());
        assert!(validate_image("image/png", &[]).is_err());
    }
}
