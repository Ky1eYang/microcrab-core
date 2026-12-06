//! Format-specific bounded layout inspection without allocating or decoding the raster.
use super::{ImageMetadata, require_positive_dimensions};
use crate::Error;
use std::io::{BufRead, Seek};

fn invalid() -> Error {
    Error::config("invalid or unsupported encoded image metadata")
}

struct ImageReader<R> {
    data: R,
    remaining: u64,
}

impl<R: BufRead + Seek> ImageReader<R> {
    fn require(&self, length: u64) -> Result<(), Error> {
        if length > self.remaining {
            return Err(invalid());
        }
        Ok(())
    }

    fn read<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        self.require(N as u64)?;
        let mut bytes = [0; N];
        self.data.read_exact(&mut bytes)?;
        self.remaining -= N as u64;
        Ok(bytes)
    }

    fn byte(&mut self) -> Result<u8, Error> {
        let [byte] = self.read()?;
        Ok(byte)
    }

    fn skip(&mut self, length: u64) -> Result<(), Error> {
        self.require(length)?;
        self.data
            .seek_relative(i64::try_from(length).map_err(|_| invalid())?)?;
        self.remaining -= length;
        Ok(())
    }
}

fn be32(data: &[u8]) -> Result<u32, Error> {
    Ok(u32::from_be_bytes(data.try_into().map_err(|_| invalid())?))
}
fn le24(data: &[u8]) -> Result<u32, Error> {
    let [a, b, c] = data else {
        return Err(invalid());
    };
    Ok(u32::from(*a) | u32::from(*b) << 8 | u32::from(*c) << 16)
}
fn le16(data: &[u8]) -> Result<u32, Error> {
    Ok(u32::from(u16::from_le_bytes(
        data.try_into().map_err(|_| invalid())?,
    )))
}

pub(super) fn inspect(
    mime: &str,
    data: impl BufRead + Seek,
    byte_length: u64,
) -> Result<ImageMetadata, Error> {
    let mut image = ImageReader {
        data,
        remaining: byte_length,
    };
    match super::image_type(mime) {
        Some("image/png") => png(&mut image),
        Some("image/jpeg") => jpeg(&mut image),
        Some("image/gif") => gif(&mut image),
        Some("image/webp") => webp(&mut image),
        _ => Err(Error::config("unsupported image media type")),
    }
}

fn png(image: &mut ImageReader<impl BufRead + Seek>) -> Result<ImageMetadata, Error> {
    let data = image.read::<33>()?;
    if &data[..8] != b"\x89PNG\r\n\x1a\n" || &data[8..16] != b"\0\0\0\rIHDR" {
        return Err(invalid());
    }
    // Validate the header fields that determine how a decoder interprets sizes.
    let valid_depth = match data[25] {
        0 => matches!(data[24], 1 | 2 | 4 | 8 | 16),
        2 | 4 | 6 => matches!(data[24], 8 | 16),
        3 => matches!(data[24], 1 | 2 | 4 | 8),
        _ => false,
    };
    if !valid_depth || data[26] != 0 || data[27] != 0 || data[28] > 1 {
        return Err(invalid());
    }
    Ok(ImageMetadata {
        width: be32(&data[16..20])?,
        height: be32(&data[20..24])?,
    })
}

fn jpeg(image: &mut ImageReader<impl BufRead + Seek>) -> Result<ImageMetadata, Error> {
    if image.read::<2>()? != [0xff, 0xd8] {
        return Err(invalid());
    }
    while image.remaining > 0 {
        if image.byte()? != 0xff {
            return Err(invalid());
        }
        let mut marker = image.byte()?;
        while marker == 0xff {
            marker = image.byte()?;
        }
        if matches!(marker, 0xd9 | 0xda | 0 | 0xd8) {
            return Err(invalid());
        }
        if marker == 0x01 || (0xd0..=0xd7).contains(&marker) {
            continue;
        }
        let length = u64::from(u16::from_be_bytes(image.read()?));
        let body_length = length.checked_sub(2).ok_or_else(invalid)?;
        if matches!(marker, 0xc0..=0xc3 | 0xc5..=0xc7 | 0xc9..=0xcb | 0xcd..=0xcf) {
            if body_length < 6 {
                return Err(invalid());
            }
            image.require(body_length)?;
            let [_, height_hi, height_lo, width_hi, width_lo, components] = image.read()?;
            if components == 0 || body_length != 6 + 3 * u64::from(components) {
                return Err(invalid());
            }
            return Ok(ImageMetadata {
                height: u32::from(u16::from_be_bytes([height_hi, height_lo])),
                width: u32::from(u16::from_be_bytes([width_hi, width_lo])),
            });
        }
        image.skip(body_length)?;
    }
    Err(invalid())
}

fn gif(image: &mut ImageReader<impl BufRead + Seek>) -> Result<ImageMetadata, Error> {
    let header = image.read::<13>()?;
    if !matches!(&header[..6], b"GIF87a" | b"GIF89a") {
        return Err(invalid());
    }
    let metadata = ImageMetadata {
        width: le16(&header[6..8])?,
        height: le16(&header[8..10])?,
    };
    // Validate dimensions for the logical screen and each image descriptor.
    if header[10] & 0x80 != 0 {
        image.skip(3 * (1 << (u64::from(header[10] & 7) + 1)))?;
    }
    while image.remaining > 0 {
        match image.byte()? {
            0x3b => return Ok(metadata),
            0x21 => image.skip(1)?,
            0x2c => {
                let descriptor = image.read::<9>()?;
                require_positive_dimensions(le16(&descriptor[4..6])?, le16(&descriptor[6..8])?)?;
                if descriptor[8] & 0x80 != 0 {
                    image.skip(3 * (1 << (u64::from(descriptor[8] & 7) + 1)))?;
                }
                // LZW minimum code size precedes the sub-blocks.
                if !(2..=8).contains(&image.byte()?) {
                    return Err(invalid());
                }
            }
            _ => return Err(invalid()),
        }
        loop {
            let length = u64::from(image.byte()?);
            if length == 0 {
                break;
            }
            image.skip(length)?;
        }
    }
    Err(invalid())
}

fn webp(image: &mut ImageReader<impl BufRead + Seek>) -> Result<ImageMetadata, Error> {
    let byte_length = image.remaining;
    image.require(20)?;
    let header = image.read::<12>()?;
    if &header[..4] != b"RIFF" || &header[8..12] != b"WEBP" {
        return Err(invalid());
    }
    let declared = u32::from_le_bytes(header[4..8].try_into().map_err(|_| invalid())?);
    if u64::from(declared) + 8 != byte_length {
        return Err(invalid());
    }
    let mut dimensions = None;
    while image.remaining > 0 {
        let header = image.read::<8>()?;
        let length = u64::from(u32::from_le_bytes(
            header[4..8].try_into().map_err(|_| invalid())?,
        ));
        image.require(length)?;
        let chunk_start = image.remaining;
        let found = match &header[..4] {
            b"VP8X" if length == 10 => {
                let chunk = image.read::<10>()?;
                Some(ImageMetadata {
                    width: le24(&chunk[4..7])? + 1,
                    height: le24(&chunk[7..10])? + 1,
                })
            }
            b"VP8 " if length >= 10 => {
                let chunk = image.read::<10>()?;
                if chunk[0] & 1 != 0 || &chunk[3..6] != b"\x9d\x01\x2a" {
                    return Err(invalid());
                }
                Some(ImageMetadata {
                    width: le16(&chunk[6..8])? & 0x3fff,
                    height: le16(&chunk[8..10])? & 0x3fff,
                })
            }
            b"VP8L" if length >= 5 => {
                let [signature, a, b, c, d] = image.read()?;
                if signature != 0x2f {
                    return Err(invalid());
                }
                let bits = u32::from_le_bytes([a, b, c, d]);
                Some(ImageMetadata {
                    width: (bits & 0x3fff) + 1,
                    height: ((bits >> 14) & 0x3fff) + 1,
                })
            }
            b"ANMF" if length >= 16 => {
                let chunk = image.read::<12>()?;
                Some(ImageMetadata {
                    width: le24(&chunk[6..9])? + 1,
                    height: le24(&chunk[9..12])? + 1,
                })
            }
            b"VP8X" | b"VP8 " | b"VP8L" | b"ANMF" => return Err(invalid()),
            _ => None,
        };
        if let Some(found) = found {
            require_positive_dimensions(found.width, found.height)?;
            dimensions.get_or_insert(found);
        }
        let prefix_length = chunk_start - image.remaining;
        image.skip(length - prefix_length + (length & 1))?;
    }
    dimensions.ok_or_else(invalid)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn inspect_slice(mime: &str, bytes: &[u8]) -> Result<ImageMetadata, Error> {
        inspect(mime, Cursor::new(bytes), bytes.len() as u64)
    }

    #[test]
    fn jpeg_skips_metadata_segments_and_rejects_truncated_lengths() {
        let bytes = [
            0xff, 0xd8, 0xff, 0xe0, 0, 4, 0, 0, 0xff, 0xc0, 0, 11, 8, 0, 2, 0, 3, 1, 1, 0x11, 0,
        ];
        assert_eq!(
            inspect_slice("image/jpeg", &bytes).unwrap(),
            ImageMetadata {
                width: 3,
                height: 2
            }
        );
        for end in 0..bytes.len() {
            assert!(inspect_slice("image/jpeg", &bytes[..end]).is_err());
        }
    }
    #[test]
    fn gif_checks_screen_and_each_frame_metadata() {
        let mut bytes = b"GIF89a\x02\0\x03\0\0\0\0".to_vec();
        bytes.extend_from_slice(&[0x2c, 0, 0, 0, 0, 2, 0, 3, 0, 0, 2, 1, 0, 0, 0x3b]);
        assert_eq!(
            inspect_slice("image/gif", &bytes).unwrap(),
            ImageMetadata {
                width: 2,
                height: 3
            }
        );
        bytes[18..20].copy_from_slice(&0u16.to_le_bytes());
        assert!(inspect_slice("image/gif", &bytes).is_err());
    }
    #[test]
    fn webp_lossless_and_extended_headers_are_bounded() {
        let mut bytes = b"RIFF\x12\0\0\0WEBPVP8L\x05\0\0\0".to_vec();
        bytes.extend_from_slice(&[0x2f, 1, 0x80, 0, 0, 0]);
        assert_eq!(
            inspect_slice("image/webp", &bytes).unwrap(),
            ImageMetadata {
                width: 2,
                height: 3
            }
        );
        bytes[4] = 0xff;
        assert!(inspect_slice("image/webp", &bytes).is_err());
        assert!(inspect_slice("image/png", b"not an image").is_err());
    }
}
