//! Bounded text transport for explicitly admitted Project endpoints. Neither
//! a linked import nor one of these data types grants network authority.
pub use microcrab_host_types::web_transport::*;

#[cfg(feature = "std")]
pub(crate) fn unsupported<T>(ctx: &crate::OpContext) -> WebTransportResult<T> {
    ctx.check().map_err(|error| match error.category {
        crate::ErrorCategory::Cancelled => WebTransportError::Cancelled,
        crate::ErrorCategory::Timeout => WebTransportError::Timeout,
        _ => WebTransportError::Io,
    })?;
    Err(WebTransportError::Unsupported)
}
