//! Native audit recording, bounded nonblocking observation and read-only
//! projections. Storage persists exact canonical records in the selected backend;
//! Creator owns hashing, retention and ancestry. No derived view is written.
mod diff;
mod query;
#[cfg(test)]
mod query_tests;
mod recorder;
pub use query::{
    AuditAttempt, AuditCommit, AuditQuery, AuditQueryResult, AuditStatus, CommitObserver,
    LegacyUnlinkedAttempt, query, query_attempt_metadata, query_internal, query_internal_selected,
    query_internal_selected_with_ancestry, query_selected, query_selected_attempt_metadata,
    query_selected_turn_metadata, query_selected_turn_metadata_with_heads,
    query_selected_with_ancestry,
};
mod worker;

#[cfg(test)]
pub(crate) use query_tests::test_source;
pub use recorder::{EffectiveRequest, Recorder, RecorderOptions, Retention};
pub use worker::NativeAuditor;
