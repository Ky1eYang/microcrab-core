//! A validated, seekable upload carried into the library writer without collecting its bytes.
use super::{
    LibraryLimits, LibraryObjectSummary, LibrarySource, LocalBlobMetadata, LocalBlobOrigin,
    check_blob_quota, check_entry_quota,
};
use microcrab_session::{
    Error,
    admission::image::{ImageMetadata, validate_image_reader},
};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{Read, Seek},
};

pub struct StagedLibraryImage {
    file: File,
    media_type: String,
    byte_length: u64,
    sha256: String,
    metadata: ImageMetadata,
    frame_bytes: usize,
}

impl StagedLibraryImage {
    /// Validate the complete encoded layout. The staged file is private to the
    /// uploader until the caller hands it to the tracked storage operation.
    pub fn new(
        mut file: File,
        media_type: String,
        byte_length: u64,
        digest: [u8; 32],
        max_frame_bytes: usize,
    ) -> Result<Self, Error> {
        if max_frame_bytes == 0 {
            return Err(Error::config("staged image frame size must be positive"));
        }
        file.rewind()?;
        let frame_bytes = max_frame_bytes.min(64 * 1024);
        let metadata = validate_image_reader(&media_type, &mut file, byte_length)?;
        Ok(Self {
            file,
            media_type,
            byte_length,
            sha256: format!("{:x}", sha2::digest::Output::<Sha256>::from(digest)),
            metadata,
            frame_bytes,
        })
    }

    pub fn metadata(&self) -> ImageMetadata {
        self.metadata
    }

    pub(super) fn matches(&self, summary: &LibraryObjectSummary) -> bool {
        matches!(
            summary.source,
            LibrarySource::LocalBlob {
                origin: LocalBlobOrigin::Upload,
                ..
            }
        ) && summary.media_type == self.media_type
            && summary.byte_length == Some(self.byte_length)
            && summary.sha256.as_deref() == Some(&self.sha256)
    }

    pub(super) fn summary(
        &self,
        limits: LibraryLimits,
        used_bytes: u64,
        object_count: u64,
    ) -> Result<LibraryObjectSummary, Error> {
        check_entry_quota(limits, object_count)?;
        check_blob_quota(limits, used_bytes, self.byte_length)?;
        LocalBlobMetadata {
            media_type: self.media_type.clone(),
            byte_length: self.byte_length,
            sha256: self.sha256.clone(),
            width: Some(self.metadata.width),
            height: Some(self.metadata.height),
        }
        .into_summary(
            None,
            &format!("attachment:{}", &self.sha256[..12]),
            LocalBlobOrigin::Upload,
            None,
        )
    }

    pub(super) fn copy_verified(
        &mut self,
        mut write_frame: impl FnMut(&[u8]) -> Result<(), Error>,
    ) -> Result<(), Error> {
        self.file.rewind()?;
        let mut buffer = vec![0; self.frame_bytes];
        let mut hash = Sha256::new();
        let mut remaining = self.byte_length;
        while remaining != 0 {
            let length = remaining.min(buffer.len() as u64) as usize;
            let frame = &mut buffer[..length];
            self.file.read_exact(frame)?;
            hash.update(&*frame);
            write_frame(frame)?;
            remaining -= length as u64;
        }
        if self.file.read(&mut buffer[..1])? != 0 || format!("{:x}", hash.finalize()) != self.sha256
        {
            return Err(Error::config(
                "staged image bytes do not match their identity",
            ));
        }
        Ok(())
    }
}
