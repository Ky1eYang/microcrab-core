//! Dynamic `Ask` permission reviewer bridge with cooperative cancellation.

use crate::error::EmbedError;
use crate::types::{Action, BoxFuture, CancellationToken, PermissionRequest, PolicySnapshot};
use async_trait::async_trait;
use microcrab_permission::{
    Decision, MAX_USER_REASON_BYTES, PermissionFeatures, validate_user_reason,
};
use microcrab_session::policy::{
    AskAttribution, AskReply, PermissionError, PermissionInteraction, ReviewResult,
    SessionPermission,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::Arc;
use tokio::time::{Duration, Instant};

/// Owned permission review request passed to [`EmbedPermissionReviewer::review`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PermissionReviewRequest {
    pub session_id: String,
    pub call_id: String,
    pub agent: String,
    pub mode: String,
    pub tool: String,
    pub arguments: Value,
    pub revision: u64,
}

impl From<&PermissionRequest> for PermissionReviewRequest {
    fn from(req: &PermissionRequest) -> Self {
        Self {
            session_id: req.session_id.clone(),
            call_id: req.call_id.clone(),
            agent: req.agent.clone(),
            mode: req.mode.clone(),
            tool: req.tool.clone(),
            arguments: req.arguments.clone(),
            revision: req.revision,
        }
    }
}

/// Interactive decision returned by [`EmbedPermissionReviewer`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum PermissionDecision {
    Allow {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    Deny {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
}

/// Object-safe, `'static` interactive reviewer invoked when declarative policy resolves `Ask`.
pub trait EmbedPermissionReviewer: Send + Sync + 'static {
    fn review(
        &self,
        request: PermissionReviewRequest,
        cancel: CancellationToken,
    ) -> BoxFuture<Result<PermissionDecision, EmbedError>>;
}

pub(crate) struct EmbedPermissionAdapter {
    reviewer: Option<Arc<dyn EmbedPermissionReviewer>>,
    review_timeout: Duration,
}

impl EmbedPermissionAdapter {
    pub(crate) fn new(
        reviewer: Option<Arc<dyn EmbedPermissionReviewer>>,
        review_timeout: Duration,
    ) -> Self {
        Self {
            reviewer,
            review_timeout,
        }
    }
}

#[async_trait]
impl SessionPermission for EmbedPermissionAdapter {
    fn declarative_policy(&self) -> bool {
        true
    }

    async fn evaluate(
        &self,
        policy: &PolicySnapshot,
        request: &PermissionRequest,
    ) -> Result<Decision, PermissionError> {
        microcrab_permission::evaluate(policy, request)
            .map_err(|error| PermissionError::InvalidConfiguration(error.to_string()))
    }

    fn features(&self) -> PermissionFeatures {
        PermissionFeatures {
            interactive_ask: self.reviewer.is_some(),
            remembered_grants: false,
            live_edit: true,
        }
    }

    async fn open_interaction(
        &self,
        request: &PermissionRequest,
        _attribution: &AskAttribution,
    ) -> Result<Option<Arc<dyn PermissionInteraction>>, PermissionError> {
        let Some(reviewer) = &self.reviewer else {
            return Ok(None);
        };
        Ok(Some(Arc::new(EmbedPermissionInteraction {
            reviewer: Arc::clone(reviewer),
            request: PermissionReviewRequest::from(request),
            deadline: Instant::now() + self.review_timeout,
        })))
    }
}

struct EmbedPermissionInteraction {
    reviewer: Arc<dyn EmbedPermissionReviewer>,
    request: PermissionReviewRequest,
    deadline: Instant,
}

struct CancelOnDrop(CancellationToken);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

#[async_trait]
impl PermissionInteraction for EmbedPermissionInteraction {
    fn deadline(&self) -> Instant {
        self.deadline
    }

    async fn user_reply(&self) -> Result<AskReply, PermissionError> {
        let cancel = CancellationToken::new();
        let _guard = CancelOnDrop(cancel.clone());
        match self.reviewer.review(self.request.clone(), cancel).await {
            Ok(PermissionDecision::Allow { reason }) => {
                let reason = bounded_reason(reason.as_deref(), 512)
                    .unwrap_or_else(|| "user_once".to_owned());
                Ok(AskReply {
                    action: Action::Allow,
                    reason,
                    user_reason: None,
                })
            }
            Ok(PermissionDecision::Deny { reason }) => {
                let user_reason = bounded_reason(reason.as_deref(), MAX_USER_REASON_BYTES)
                    .filter(|r| validate_user_reason(r).is_ok());
                Ok(AskReply {
                    action: Action::Deny,
                    reason: "user_once".into(),
                    user_reason,
                })
            }
            Err(EmbedError::Cancelled) => Err(PermissionError::Cancelled),
            Err(_) => Err(PermissionError::Review),
        }
    }

    async fn review(&self, _: &ReviewResult, _: Instant) -> Result<Instant, PermissionError> {
        Ok(self.deadline)
    }

    async fn settle(&self, decision: &Decision) -> Result<AskReply, PermissionError> {
        Ok(AskReply {
            action: decision.action,
            reason: decision.reason.clone(),
            user_reason: None,
        })
    }
}

fn bounded_reason(raw: Option<&str>, max_bytes: usize) -> Option<String> {
    let trimmed = raw?.trim();
    if trimmed.is_empty() {
        return None;
    }
    let clean: String = trimmed.chars().filter(|c| *c != '\0').collect();
    let trimmed = clean.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.len() <= max_bytes {
        return Some(trimmed.to_owned());
    }
    let mut end = max_bytes;
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    let prefix = trimmed[..end].trim();
    (!prefix.is_empty()).then(|| prefix.to_owned())
}
