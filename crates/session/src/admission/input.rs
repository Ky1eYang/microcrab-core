//! Validate submitted text and encoded attachments before Context admission.
//! Injected owners resolve Host paths and Session attachment IDs.
use super::image::{AttachmentResolver, MAX_IMAGE_BYTES, image_type, validate_image};
use crate::error::Error;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use microcrab_host_api::{ErrorCategory, Host, OpContext, ToolError};
use microcrab_protocol::{ImageSource, InputPart, SessionInput, VariablesChange};
use std::path::Path;
use tokio_util::sync::CancellationToken;

pub(crate) async fn prepare(
    mut input: SessionInput,
    host: Option<&dyn Host>,
    attachments: Option<&dyn AttachmentResolver>,
    principal: &str,
    cancellation: CancellationToken,
) -> Result<SessionInput, Error> {
    if cancellation.is_cancelled() {
        return Err(Error::Cancelled);
    }
    let mut meaningful = false;
    for part in &mut input.parts {
        if cancellation.is_cancelled() {
            return Err(Error::Cancelled);
        }
        if let InputPart::Image { source } = part {
            resolve_image(source, host, attachments, principal, &cancellation).await?;
        }
        meaningful |= validate_part(part, true)?;
    }
    if cancellation.is_cancelled() {
        return Err(Error::Cancelled);
    }
    require_meaningful(meaningful)?;
    Ok(input)
}

async fn resolve_image(
    source: &mut ImageSource,
    host: Option<&dyn Host>,
    attachments: Option<&dyn AttachmentResolver>,
    principal: &str,
    cancellation: &CancellationToken,
) -> Result<(), Error> {
    match source {
        ImageSource::Path { path } => {
            let fs_path = std::path::Path::new(path.as_str());
            validate_path(fs_path)?;
            let media_type = image_media_type(fs_path)?.to_owned();
            let host = host.ok_or_else(|| Error::config("local image input requires a Host"))?;
            let data = if host.supports_file_read() {
                let ctx = OpContext {
                    principal: principal.to_owned(),
                    cancel: cancellation.child_token(),
                    ..Default::default()
                };
                let mut data = Vec::new();
                host.read_file_into(&ctx, fs_path, &mut data)
                    .await
                    .map_err(|error| host_error(ToolError::Host(error)))?;
                data
            } else {
                tokio::select! {
                    biased;
                    _ = cancellation.cancelled() => return Err(Error::Cancelled),
                    result = host.read_file(fs_path.to_path_buf(), MAX_IMAGE_BYTES, cancellation.child_token()) => result.map_err(host_error)?,
                }
            };
            *source = ImageSource::Data { media_type, data };
        }
        ImageSource::Attachment { attachment_id } => {
            let resolver = attachments.ok_or_else(|| {
                Error::config("attachment input requires a Session attachment resolver")
            })?;
            let image = tokio::select! {
                biased;
                _ = cancellation.cancelled() => return Err(Error::Cancelled),
                result = resolver.resolve(attachment_id, cancellation.child_token()) => result?,
            };
            *source = ImageSource::Data {
                media_type: image.media_type,
                data: image.data,
            };
        }
        ImageSource::Data { .. } | ImageSource::Url { .. } => {}
    }
    Ok(())
}

/// Stage a settled content batch on detached candidates. The Session caller owns
/// the variable fence, cancellation, claims and final atomic publication; no real
/// State or Context is mutated when this content decision fails.
pub(crate) fn stage_step(
    context: &crate::context::Context,
    preview: &crate::State,
    prepared: &[(
        SessionInput,
        Option<microcrab_generate_transport::UserSource>,
        Option<crate::ImportantInput>,
    )],
    notices: Option<serde_json::Value>,
    max_output_tokens: u32,
) -> Result<(crate::context::Context, VariablesChange), Error> {
    let mut merged = VariablesChange::default();
    for (input, _, _) in prepared {
        preview.apply_change(input.variables.clone())?;
        merged.overlay(&input.variables);
    }
    let mut values = preview.model_variables()?;
    if let Some(notices) = notices {
        values["notices"] = notices;
    }
    let mut candidate = context.clone();
    // One State suffix precedes all user parts admitted at this boundary.
    candidate.synchronize_state(&values)?;
    for (mut input, source, important) in prepared.iter().cloned() {
        if source.is_none() {
            crate::runtime::vault_projection::normalize_inbound_session_input(preview, &mut input);
        }
        candidate.admit_user_with_source_and_important(input, &values, source, important)?;
    }
    candidate.content(max_output_tokens)?;
    Ok((candidate, merged))
}

/// Direct Context callers supply resolved images.
pub(crate) fn validate_resolved(input: &SessionInput) -> Result<(), Error> {
    validate_parts(input, true)
}

/// Frozen historical Data remains readable under its original validation rules.
/// References were never historical Context content and remain unresolved errors.
pub(crate) fn validate_historical(input: &SessionInput) -> Result<(), Error> {
    validate_parts(input, false)
}

fn validate_parts(input: &SessionInput, inspect_encoded: bool) -> Result<(), Error> {
    let mut meaningful = false;
    for part in &input.parts {
        meaningful |= validate_part(part, inspect_encoded)?;
    }
    require_meaningful(meaningful)
}

fn validate_part(part: &InputPart, inspect_encoded: bool) -> Result<bool, Error> {
    match part {
        InputPart::Text { text } => {
            if text.contains('\0') {
                return Err(Error::config("input text contains NUL"));
            }
            Ok(!text.trim().is_empty())
        }
        InputPart::Image { source } => {
            validate_source(source, inspect_encoded)?;
            Ok(true)
        }
        InputPart::Attachment { .. } => Err(Error::config(
            "typed attachments are only accepted as tool results",
        )),
    }
}

fn require_meaningful(meaningful: bool) -> Result<(), Error> {
    if meaningful {
        Ok(())
    } else {
        Err(Error::config(
            "input must contain meaningful text or an image",
        ))
    }
}

fn validate_source(source: &ImageSource, inspect_encoded: bool) -> Result<(), Error> {
    match source {
        ImageSource::Url { url } => validate_url(url, inspect_encoded),
        ImageSource::Data { media_type, data } => {
            validate_media_type(media_type)?;
            if data.is_empty() {
                return Err(Error::config("image data must be nonempty"));
            }
            if inspect_encoded {
                validate_image(media_type, data)?;
            }
            Ok(())
        }
        ImageSource::Path { .. } => Err(Error::config(
            "image paths must be resolved by a Host before Context admission",
        )),
        ImageSource::Attachment { .. } => Err(Error::config(
            "attachment references must be resolved before Context admission",
        )),
    }
}

fn validate_url(url: &str, inspect_encoded: bool) -> Result<(), Error> {
    if url.contains('\0') || url.chars().any(char::is_whitespace) {
        return Err(Error::config("invalid image URL"));
    }
    if let Some(data_url) = url.strip_prefix("data:") {
        let (header, encoded) = data_url
            .split_once(',')
            .ok_or_else(|| Error::config("invalid image data URL"))?;
        let media_type = header
            .strip_suffix(";base64")
            .ok_or_else(|| Error::config("image data URL requires base64 encoding"))?;
        validate_media_type(media_type)?;
        if encoded.is_empty() {
            return Err(Error::config("empty image data URL"));
        }
        let data = STANDARD
            .decode(encoded)
            .map_err(|_| Error::config("invalid base64 image data URL"))?;
        if inspect_encoded {
            validate_image(media_type, &data)?;
        }
        return Ok(());
    }
    let parsed = url::Url::parse(url).map_err(|_| Error::config("invalid image URL"))?;
    if !matches!(parsed.scheme(), "http" | "https")
        || parsed.host_str().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
    {
        return Err(Error::config(
            "image URL requires HTTP or HTTPS without credentials",
        ));
    }
    // Remote content is provider-owned; no remote fetch is introduced by admission.
    Ok(())
}

fn validate_media_type(media_type: &str) -> Result<(), Error> {
    if image_type(media_type).is_some() {
        Ok(())
    } else {
        Err(Error::config("unsupported image media type"))
    }
}
fn validate_path(path: &Path) -> Result<(), Error> {
    let text = path
        .to_str()
        .ok_or_else(|| Error::config("image path must be valid Unicode"))?;
    if text.is_empty() || text.contains('\0') {
        return Err(Error::config(
            "image path must be nonempty and contain no NUL",
        ));
    }
    #[cfg(windows)]
    if text.starts_with(r"\\.\") || path.components().any(|component| {
        matches!(component, std::path::Component::Normal(value) if value.to_string_lossy().contains(':'))
    }) { return Err(Error::config("unsupported image path encoding")); }
    Ok(())
}
fn image_media_type(path: &Path) -> Result<&'static str, Error> {
    let extension = path
        .extension()
        .and_then(|value| value.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    match extension.as_str() {
        "png" => Ok("image/png"),
        "jpg" | "jpeg" => Ok("image/jpeg"),
        "gif" => Ok("image/gif"),
        "webp" => Ok("image/webp"),
        _ => Err(Error::config("unsupported local image extension")),
    }
}
fn host_error(error: ToolError) -> Error {
    match error {
        ToolError::Cancelled => Error::Cancelled,
        ToolError::Host(error) if error.category == ErrorCategory::Cancelled => Error::Cancelled,
        ToolError::FileLimit => {
            Error::config("local image exceeds the 20 MiB attachment byte limit")
        }
        error => Error::from_host_error(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::admission::image::{ResolvedAttachment, tests::png_raster};
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn data_part(data: Vec<u8>) -> InputPart {
        InputPart::Image {
            source: ImageSource::Data {
                media_type: "image/png".into(),
                data,
            },
        }
    }

    struct Resolver(AtomicUsize);
    #[async_trait::async_trait]
    impl AttachmentResolver for Resolver {
        async fn resolve(
            &self,
            id: &str,
            _: CancellationToken,
        ) -> Result<ResolvedAttachment, Error> {
            self.0.fetch_add(1, Ordering::SeqCst);
            if id != "image" {
                return Err(Error::Config("unavailable".into()));
            }
            Ok(ResolvedAttachment {
                media_type: "image/png".into(),
                data: png_raster(1, 1, 0),
            })
        }
    }

    #[tokio::test]
    async fn resolves_every_attachment_in_order_and_preserves_cancellation() {
        let resolver = Resolver(AtomicUsize::new(0));
        let part = InputPart::Image {
            source: ImageSource::Attachment {
                attachment_id: "image".into(),
            },
        };
        let mut input = SessionInput::text("first");
        input.parts.extend(std::iter::repeat_n(part, 21));
        input.parts.push(InputPart::Text {
            text: "last".into(),
        });
        assert!(validate_resolved(&input).is_err());
        let cancellation = CancellationToken::new();
        cancellation.cancel();
        assert!(matches!(
            prepare(
                input.clone(),
                None,
                Some(&resolver),
                "session",
                cancellation
            )
            .await,
            Err(Error::Cancelled)
        ));
        assert_eq!(resolver.0.load(Ordering::SeqCst), 0);
        assert!(
            prepare(
                input.clone(),
                None,
                None,
                "session",
                CancellationToken::new()
            )
            .await
            .is_err()
        );
        let prepared = prepare(
            input,
            None,
            Some(&resolver),
            "session",
            CancellationToken::new(),
        )
        .await
        .unwrap();
        let mut expected = SessionInput::text("first");
        expected
            .parts
            .extend(std::iter::repeat_n(data_part(png_raster(1, 1, 0)), 21));
        expected.parts.push(InputPart::Text {
            text: "last".into(),
        });
        assert_eq!(prepared, expected);
        assert_eq!(resolver.0.load(Ordering::SeqCst), 21);
    }

    #[test]
    fn complete_images_cross_the_former_individual_and_aggregate_byte_limits() {
        let image = png_raster(1, 1, 20 * 1024 * 1024);
        assert!(image.len() > 20 * 1024 * 1024);
        assert!(10 * image.len() > 200 * 1024 * 1024);
        let input = SessionInput {
            parts: vec![data_part(image); 10],
            variables: Default::default(),
        };
        validate_resolved(&input).unwrap();
    }

    #[tokio::test]
    async fn large_data_url_and_text_are_preserved_byte_for_byte() {
        let image = png_raster(1, 1, 20 * 1024 * 1024);
        let url = format!("data:image/png;base64,{}", STANDARD.encode(image));
        let mut input = SessionInput::text("🦀".repeat(300_000));
        input.parts.push(InputPart::Image {
            source: ImageSource::Url { url },
        });
        let prepared = prepare(
            input.clone(),
            None,
            None,
            "session",
            CancellationToken::new(),
        )
        .await
        .unwrap();
        assert_eq!(prepared, input);
    }

    #[tokio::test]
    async fn local_host_path_delivers_an_image_larger_than_the_legacy_read_bound() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().canonicalize().unwrap();
        let host = microcrab_host_native::NativeHost::new_filesystem(
            &root,
            microcrab_host_native::ResourceLimits::default(),
        )
        .unwrap();
        let image = png_raster(1, 1, MAX_IMAGE_BYTES);
        assert!(image.len() > MAX_IMAGE_BYTES);
        std::fs::write(root.join("picture.PNG"), &image).unwrap();
        let input = SessionInput {
            parts: vec![InputPart::Image {
                source: ImageSource::Path {
                    path: "picture.PNG".into(),
                },
            }],
            variables: Default::default(),
        };
        let prepared = prepare(
            input,
            Some(&host),
            None,
            "session",
            CancellationToken::new(),
        )
        .await
        .unwrap();
        assert_eq!(prepared.parts, vec![data_part(image)]);
    }

    struct FailingFileHost;
    impl microcrab_host_api::ProcessApi for FailingFileHost {}
    impl microcrab_host_api::NetApi for FailingFileHost {}
    impl microcrab_host_api::ShellApi for FailingFileHost {}
    impl microcrab_host_api::HostAPI for FailingFileHost {}
    #[async_trait::async_trait]
    impl microcrab_host_api::FsApi for FailingFileHost {
        fn supports_file_read(&self) -> bool {
            true
        }

        async fn read_file_into(
            &self,
            ctx: &OpContext,
            _: &Path,
            _: &mut (dyn tokio::io::AsyncWrite + Unpin + Send),
        ) -> Result<(), microcrab_host_api::HostError> {
            assert_eq!(ctx.principal, "exact-session");
            Err(microcrab_host_api::HostError::unsupported_known(
                "test file read",
            ))
        }
    }
    #[async_trait::async_trait]
    impl Host for FailingFileHost {
        async fn read_file(
            &self,
            _: std::path::PathBuf,
            _: usize,
            _: CancellationToken,
        ) -> Result<Vec<u8>, ToolError> {
            panic!("advertised bounded read must not invoke the legacy operation");
        }
    }

    #[tokio::test]
    async fn advertised_bounded_read_failure_does_not_use_legacy_read() {
        let mut source = ImageSource::Path {
            path: "picture.png".into(),
        };
        let original = source.clone();
        let result = resolve_image(
            &mut source,
            Some(&FailingFileHost),
            None,
            "exact-session",
            &CancellationToken::new(),
        )
        .await;
        assert!(result.is_err());
        assert_eq!(source, original);
    }

    #[test]
    fn current_images_require_valid_metadata_and_historical_data_stays_readable() {
        let legacy = SessionInput {
            parts: vec![data_part(vec![1])],
            variables: Default::default(),
        };
        assert!(validate_resolved(&legacy).is_err());
        assert!(validate_historical(&legacy).is_ok());
    }
}
