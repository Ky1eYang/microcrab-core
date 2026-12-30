//! One tool execution identity, bounded output and owned continuation resources.
mod buffer;
pub(crate) mod capture;
mod cleanup;
mod control;
mod handle;
mod invocation;
pub mod job;
mod model;
mod output;
pub mod process;
mod redaction;
pub use redaction::{InvocationRedaction, InvocationRedactionStream};
mod registry;
mod restore;
mod retention;
mod status;
#[cfg(test)]
mod tests;
pub use buffer::{BufferedOutput, OutputWriter, PrivateOutputLease};
pub use control::{CancellationController, ExecutionController};
pub use handle::{ExecutionHandle, ExecutionProgress};
pub use model::{
    DelegateChild, ExecutionCapabilities, ExecutionContentField, ExecutionContentPage,
    ExecutionDelivery, ExecutionId, ExecutionNotice, ExecutionNoticeSink, ExecutionSnapshot,
    ExecutionStatus, FinalOutput, MediaAttachment, OutputAvailability, OutputChunk, OutputMetadata,
    OutputOptions, OutputPage, PrivateOutputKind, PrivateOutputMetadata, ToolFailure,
    ToolFailureKind, ToolOutput,
};
pub(crate) use model::{ModelExecutionMetadata, ResolvedOutput};
pub use registry::ExecutionRegistry;
pub use status::{ExecutionKind, StatusProjection};
