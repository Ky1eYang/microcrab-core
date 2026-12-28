//! Bounded diagnostic reason separating public safe descriptions from private context.
use alloc::borrow::ToOwned;
use alloc::string::String;

/// Producer-authored public cause beside a private display message.
/// Arbitrary `From<String>` inputs are bounded and sanitized before exposure;
/// internal callers needing silent redaction use `ErrorReason::private_only`.
#[derive(Clone, PartialEq, Eq)]
pub struct ErrorReason {
    private: String,
    public: Option<String>,
}

impl ErrorReason {
    /// Constructs a reason whose static literal is safe for public diagnostics.
    pub fn known(reason: &'static str) -> Self {
        Self::with_private(reason, reason)
    }

    /// Retains full private context while exposing a bounded sanitized public cause.
    pub fn with_private(reason: &str, private: impl Into<String>) -> Self {
        Self {
            private: private.into(),
            public: Some(crate::diagnostic::sanitize(reason, 2048)),
        }
    }

    /// Retains only private context; public diagnostics omit the message.
    pub fn private_only(private: impl Into<String>) -> Self {
        Self {
            private: private.into(),
            public: None,
        }
    }

    /// Overrides the sanitized public description on an existing reason.
    pub fn with_public_reason(mut self, reason: &str) -> Self {
        self.public = Some(crate::diagnostic::sanitize(reason, 2048));
        self
    }

    pub fn public_reason(&self) -> Option<&str> {
        self.public.as_deref()
    }

    pub fn as_str(&self) -> &str {
        &self.private
    }

    pub fn contains(&self, pattern: &str) -> bool {
        self.private.contains(pattern)
    }
}

impl From<String> for ErrorReason {
    fn from(private: String) -> Self {
        Self {
            public: Some(crate::diagnostic::sanitize(&private, 2048)),
            private,
        }
    }
}

impl From<&str> for ErrorReason {
    fn from(private: &str) -> Self {
        private.to_owned().into()
    }
}

impl core::fmt::Debug for ErrorReason {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ErrorReason")
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}

impl core::fmt::Display for ErrorReason {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.private)
    }
}
