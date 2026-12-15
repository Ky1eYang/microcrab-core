//! Provider and intervention failures, independent of Session ownership.
mod provider;
pub use microcrab_protocol::ErrorReason;
pub use provider::{ProviderFailure, ProviderStatusDetail};

/// A protocol failure keeps private diagnostics separate from a producer-marked,
/// bounded sanitized cause. Producers must exclude bodies from descriptions.
#[derive(Clone, PartialEq, Eq)]
pub struct ProtocolError {
    reason: ErrorReason,
    retryable_decode: bool,
}

impl ProtocolError {
    /// Mark a framework-owned static reason as safe for public diagnostics.
    pub fn known(reason: &'static str) -> Self {
        Self {
            reason: ErrorReason::known(reason),
            retryable_decode: false,
        }
    }

    /// Retain private context while publishing only the safe static cause.
    pub fn with_private_reason(reason: &'static str, private_reason: String) -> Self {
        Self {
            reason: ErrorReason::with_private(reason, private_reason),
            retryable_decode: false,
        }
    }

    pub fn is_retryable_decode(&self) -> bool {
        self.retryable_decode
    }
    pub fn public_reason(&self) -> Option<&str> {
        self.reason.public_reason()
    }
}

impl From<String> for ProtocolError {
    fn from(private_reason: String) -> Self {
        Self {
            reason: private_reason.into(),
            retryable_decode: false,
        }
    }
}

impl From<&str> for ProtocolError {
    fn from(private_reason: &str) -> Self {
        private_reason.to_owned().into()
    }
}

impl std::fmt::Debug for ProtocolError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ProtocolError")
            .field("public_reason", &self.public_reason())
            .finish_non_exhaustive()
    }
}

impl std::fmt::Display for ProtocolError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(&self.reason, formatter)
    }
}
/// Closed provider finish evidence used only for an empty completed response.
/// Unknown means the transport did not observe a supported terminal classification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EmptyCompletionFinish {
    Stop,
    Length,
    Unknown,
}

/// Bounded facts for a provider completion that had no answer or tool calls.
/// These facts never carry provider text, response bodies or model identifiers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EmptyCompletionFacts {
    pub reasoning_present: bool,
    pub finish: EmptyCompletionFinish,
}

/// Provider-reported output exhaustion with the budget used by that request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OutputLimitFacts {
    pub finish_reason: &'static str,
    pub max_output_tokens: u32,
    pub output_tokens: Option<u64>,
}

/// Bounded streaming repetition facts when transport aborts a degenerate loop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DegenerateLoopFacts {
    pub channel: &'static str,
    pub pattern_bytes: usize,
    pub repeats: u32,
    pub aborted_bytes: usize,
}

#[derive(Clone, PartialEq, Eq)]
enum ProviderErrorDetail {
    Protocol(ProtocolError),
    Failure(ProviderFailure),
    EmptyCompletion(EmptyCompletionFacts),
    OutputLimit(OutputLimitFacts),
    DegenerateLoop(DegenerateLoopFacts),
    RemoteImageFetchRejected,
}

/// Provider failures preserve their recovery classification while retaining an
/// optional protocol cause and bounded response facts. Dynamic descriptions use
/// the canonical sanitizer.
#[derive(Clone, PartialEq, Eq)]
pub struct ProviderError {
    private_reason: String,
    detail: Option<Box<ProviderErrorDetail>>,
}

impl ProviderError {
    pub fn protocol(cause: ProtocolError) -> Self {
        Self {
            private_reason: "provider returned an invalid response".into(),
            detail: Some(Box::new(ProviderErrorDetail::Protocol(cause))),
        }
    }

    pub fn empty_completion(facts: EmptyCompletionFacts) -> Self {
        Self {
            private_reason: "provider completed without an assistant answer".into(),
            detail: Some(Box::new(ProviderErrorDetail::EmptyCompletion(facts))),
        }
    }

    pub fn output_limit(facts: OutputLimitFacts) -> Self {
        Self {
            private_reason: "provider reached the model output token limit".into(),
            detail: Some(Box::new(ProviderErrorDetail::OutputLimit(facts))),
        }
    }

    pub fn degenerate_loop(facts: DegenerateLoopFacts) -> Self {
        Self {
            private_reason: format!(
                "provider stream aborted after degenerate {} repetition ({} repeats of {}B)",
                facts.channel, facts.repeats, facts.pattern_bytes
            ),
            detail: Some(Box::new(ProviderErrorDetail::DegenerateLoop(facts))),
        }
    }

    pub fn output_limit_details(&self) -> Option<OutputLimitFacts> {
        match self.detail.as_deref() {
            Some(ProviderErrorDetail::OutputLimit(facts)) => Some(*facts),
            _ => None,
        }
    }

    pub fn empty_completion_details(&self) -> Option<EmptyCompletionFacts> {
        match self.detail.as_deref() {
            Some(ProviderErrorDetail::EmptyCompletion(facts)) => Some(*facts),
            _ => None,
        }
    }

    pub fn degenerate_loop_details(&self) -> Option<DegenerateLoopFacts> {
        match self.detail.as_deref() {
            Some(ProviderErrorDetail::DegenerateLoop(facts)) => Some(*facts),
            _ => None,
        }
    }

    /// True when the failed response happened cleanly at the step boundary due
    /// to model pathology rather than caller/config errors or hard output limits.
    pub fn is_resample_eligible(&self) -> bool {
        matches!(
            self.detail.as_deref(),
            Some(ProviderErrorDetail::DegenerateLoop(_) | ProviderErrorDetail::EmptyCompletion(_))
        )
    }

    pub fn failure(failure: ProviderFailure) -> Self {
        Self {
            private_reason: failure.public_reason().into(),
            detail: Some(Box::new(ProviderErrorDetail::Failure(failure))),
        }
    }

    pub fn failure_details(&self) -> Option<&ProviderFailure> {
        match self.detail.as_deref() {
            Some(ProviderErrorDetail::Failure(failure)) => Some(failure),
            _ => None,
        }
    }

    pub fn public_reason(&self) -> Option<&str> {
        self.public_protocol_reason()
            .or_else(|| self.failure_details().map(ProviderFailure::public_reason))
            .or(Some(self.private_reason.as_str()))
    }

    pub fn protocol_error(&self) -> Option<&ProtocolError> {
        match self.detail.as_deref() {
            Some(ProviderErrorDetail::Protocol(protocol)) => Some(protocol),
            _ => None,
        }
    }

    pub fn public_protocol_reason(&self) -> Option<&str> {
        self.protocol_error().and_then(ProtocolError::public_reason)
    }
}

impl From<String> for ProviderError {
    fn from(private_reason: String) -> Self {
        Self {
            private_reason: microcrab_protocol::diagnostic::sanitize(&private_reason, 2048),
            detail: None,
        }
    }
}

impl From<&str> for ProviderError {
    fn from(private_reason: &str) -> Self {
        private_reason.to_owned().into()
    }
}

impl std::fmt::Debug for ProviderError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ProviderError")
            .field("protocol", &self.protocol_error())
            .field("empty_completion", &self.empty_completion_details())
            .field("output_limit", &self.output_limit_details())
            .field("degenerate_loop", &self.degenerate_loop_details())
            .finish_non_exhaustive()
    }
}

impl std::fmt::Display for ProviderError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.private_reason)
    }
}

/// Bounded measured facts for a transport-owned inactivity expiry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdleTimeout {
    pub timeout_ms: u64,
    pub elapsed_ms: u64,
    pub first_token_ms: Option<u64>,
    pub streamed_bytes: u64,
    pub streamed_chars: u64,
}
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid configuration: {0}")]
    Config(ErrorReason),
    #[error("operation cancelled")]
    Cancelled,
    #[error("execution limit exceeded: {0}")]
    Limit(String),
    #[error(
        "request_too_large: provider request body requires {required} bytes, budget is {budget} bytes (sent={sent})"
    )]
    RequestTooLarge {
        required: u64,
        budget: u64,
        sent: bool,
    },
    #[error("provider HTTP status {status}")]
    ProviderStatus {
        status: u16,
        detail: Option<Box<ProviderStatusDetail>>,
    },
    #[error("provider transport failed")]
    Transport,
    #[error("provider transport failed: {0}")]
    TransportFailure(ErrorReason),
    #[error("provider request timed out")]
    ProviderTimeout,
    #[error("provider network inactivity timed out")]
    ProviderIdleTimeout(IdleTimeout),
    #[error("provider temporarily unavailable")]
    ProviderUnavailable(ProviderFailure),
    #[error("provider error: {0}")]
    Provider(ProviderError),
    #[error("invalid model response: {0}")]
    Protocol(ProtocolError),
    #[error("audit failed: {0}")]
    Audit(ErrorReason),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
}
impl Error {
    /// Framework-owned typed evidence; never construct this from status or message text alone.
    pub(crate) fn remote_image_fetch_rejected() -> Self {
        Self::Provider(ProviderError {
            private_reason: "provider rejected remote image fetch".into(),
            detail: Some(Box::new(ProviderErrorDetail::RemoteImageFetchRejected)),
        })
    }

    pub(crate) fn unsupported_attachment(reason: &'static str) -> Self {
        let mut cause = ProviderError::protocol(ProtocolError::known(reason));
        cause.private_reason = "provider route cannot encode attachment before sending".into();
        Self::Provider(cause)
    }

    pub fn is_remote_image_fetch_rejection(&self) -> bool {
        matches!(
            self,
            Self::Provider(cause)
                if matches!(
                    cause.detail.as_deref(),
                    Some(ProviderErrorDetail::RemoteImageFetchRejected)
                )
        )
    }

    pub fn is_degenerate_loop(&self) -> bool {
        matches!(
            self,
            Self::Provider(cause) if cause.degenerate_loop_details().is_some()
        )
    }

    pub fn is_resample_eligible(&self) -> bool {
        matches!(self, Self::Provider(cause) if cause.is_resample_eligible())
    }

    pub fn diagnostic_reason(&self) -> String {
        use microcrab_protocol::diagnostic::{describe, json_reason};
        match self {
            Self::Config(cause) | Self::Audit(cause) | Self::TransportFailure(cause) => cause
                .public_reason()
                .unwrap_or("failure description omitted")
                .to_owned(),
            Self::Protocol(cause) => cause
                .public_reason()
                .unwrap_or("protocol description omitted")
                .to_owned(),
            Self::Provider(cause) => cause
                .public_reason()
                .unwrap_or("provider description omitted")
                .to_owned(),
            Self::Json(source) => json_reason(source),
            _ => describe(self, 2048),
        }
    }
    pub fn provider_status(status: u16) -> Self {
        Self::ProviderStatus {
            status,
            detail: None,
        }
    }

    pub fn provider_status_with_detail(
        status: u16,
        detail: Option<ProviderStatusDetail>,
    ) -> Self {
        Self::ProviderStatus {
            status,
            detail: detail
                .filter(|detail| !detail.is_empty())
                .map(Box::new),
        }
    }

    pub fn config(reason: &'static str) -> Self {
        Self::Config(ErrorReason::known(reason))
    }
    pub fn config_with_private(reason: &'static str, private: impl Into<String>) -> Self {
        Self::Config(ErrorReason::with_private(reason, private))
    }
    pub fn audit(reason: &'static str) -> Self {
        Self::Audit(ErrorReason::known(reason))
    }

    pub fn public_protocol_reason(&self) -> Option<&str> {
        match self {
            Self::Protocol(cause) => cause.public_reason(),
            Self::Provider(cause) => cause.public_protocol_reason(),
            _ => None,
        }
    }

    pub fn decode(error: serde_json::Error) -> Self {
        Self::decode_reason(microcrab_protocol::diagnostic::json_reason(&error))
    }
    pub(crate) fn decode_reason(reason: impl Into<String>) -> Self {
        let mut cause: ProtocolError = reason.into().into();
        cause.retryable_decode = true;
        Self::Protocol(cause)
    }
    pub fn protocol(reason: &'static str) -> Self {
        Self::Protocol(ProtocolError::known(reason))
    }
}

impl From<microcrab_transport_common::TransportCommonError> for Error {
    fn from(error: microcrab_transport_common::TransportCommonError) -> Self {
        match error {
            microcrab_transport_common::TransportCommonError::Config(reason) => Self::Config(reason),
        }
    }
}

impl From<microcrab_auditor::AuditorError> for Error {
    fn from(error: microcrab_auditor::AuditorError) -> Self {
        Self::Audit(
            format!(
                "model audit intervention failed: {}",
                microcrab_protocol::diagnostic::describe(&error, 1800)
            )
            .into(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_retains_safe_causes_and_redacts_all_private_context() {
        let private = "response_body=private-call-id storage-body secret";
        let opaque = Error::Protocol(private.into());
        let custom_provider = Error::Provider(private.into());
        let protocol =
            ProtocolError::with_private_reason("invalid tool arguments JSON", private.into());
        let known = Error::Protocol(protocol.clone());
        let provider = Error::Provider(ProviderError::protocol(protocol));
        for error in [&opaque, &custom_provider, &known, &provider] {
            assert!(!format!("{error:?}").contains(private));
        }
        assert!(format!("{known:?}").contains("invalid tool arguments JSON"));
        assert!(format!("{provider:?}").contains("invalid tool arguments JSON"));
        assert!(opaque.to_string().contains(private));
    }

    #[test]
    fn arbitrary_strings_remain_opaque_even_when_they_match_a_known_reason() {
        for cause in [
            ProtocolError::from("concrete protocol mismatch; token=private-secret"),
            ProtocolError::from("empty assistant response".to_owned()),
        ] {
            assert!(cause.public_reason().is_some());
            assert!(!cause.public_reason().unwrap().contains("private-secret"));
        }
        let cause = ProtocolError::with_private_reason(
            "invalid tool arguments JSON",
            "invalid tool arguments JSON for call private-call-id".into(),
        );
        assert_eq!(cause.public_reason(), Some("invalid tool arguments JSON"));
        assert!(cause.to_string().contains("private-call-id"));
        let provider = super::super::failure::response_error(Error::Protocol(cause));
        assert!(matches!(&provider, Error::Provider(_)));
        assert_eq!(
            provider.public_protocol_reason(),
            Some("invalid tool arguments JSON")
        );
    }
}
