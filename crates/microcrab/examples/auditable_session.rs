//! Auditable session with nonblocking observation, bounded intervention, and FileJournal durability.

use async_trait::async_trait;
use microcrab::auditor::{
    AuditBody, Auditor, AuditorError, BoxFuture, HookContext, Injection, Moment, VariableView,
};
use microcrab::protocol::{Response, Usage, VariablesChange};
use microcrab::transport::{Content, Error as TransportError};
use microcrab::{
    Client, CreatorJournal, DeclarativePermission, FileJournal, NativeHost, ResourceLimits,
    Runtime, Session, SessionEvent, assemble, builtin_tools,
};
use std::sync::{Arc, Mutex};
use tokio_util::sync::CancellationToken;

struct RecordingAuditor {
    moments: Mutex<Vec<Moment>>,
}

impl RecordingAuditor {
    fn new() -> Self {
        Self {
            moments: Mutex::new(Vec::new()),
        }
    }

    fn snapshot(&self) -> Vec<Moment> {
        self.moments.lock().expect("auditor mutex").clone()
    }
}

impl Auditor for RecordingAuditor {
    fn is_enabled(&self) -> bool {
        true
    }

    fn publish(&self, moment: Moment, _body: AuditBody) {
        self.moments.lock().expect("auditor mutex").push(moment);
    }

    fn intervene<'a>(
        &'a self,
        moment: Moment,
        _context: HookContext<'a>,
    ) -> BoxFuture<'a, Result<Injection, AuditorError>> {
        Box::pin(async move {
            if moment == Moment::RequestPrepared {
                let mut vars = VariablesChange::default();
                vars.set
                    .insert("audit_checked".into(), serde_json::json!(true));
                Ok(Injection {
                    variables: vars,
                    ..Injection::default()
                })
            } else {
                Ok(Injection::default())
            }
        })
    }
}

struct EchoClient;

#[async_trait]
impl Client for EchoClient {
    async fn complete(
        &self,
        _content: &Content,
        _auditor: &dyn Auditor,
        variables: &dyn VariableView,
        _cancellation: CancellationToken,
    ) -> Result<Response, TransportError> {
        let checked = variables
            .get("audit_checked")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        Ok(Response {
            provider_metadata: None,
            content: format!("Audited turn completed (audit_checked={checked})."),
            tool_calls: Vec::new(),
            usage: Usage::default(),
        })
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let journal_dir = dir.path().to_string_lossy().into_owned();
    let session_id = "auditable-example".to_owned();

    let host = Arc::new(NativeHost::new(dir.path(), ResourceLimits::default())?);
    let (journal, recover) =
        CreatorJournal::open(&journal_dir, session_id.clone(), true, false).await?;
    let auditor = Arc::new(RecordingAuditor::new());

    let runtime = Runtime::new(
        builtin_tools().into_iter().collect(),
        Arc::new(DeclarativePermission),
    )?;
    let session = assemble(
        Session::builder(EchoClient, runtime)
            .session_id(session_id)
            .host(host)
            .journal(journal)
            .auditor(auditor.clone()),
        recover,
        None,
    )
    .await?;

    let mut stream = session
        .stream("Verify durable journal and auditor hooks.")
        .await?;
    while let Some(event) = stream.recv().await {
        if let SessionEvent::Finished { outcome } = event? {
            println!("Finished: {:?}", outcome.stop_reason);
        }
    }
    session.close().await?;

    let cursor = FileJournal::inspect_cursor(dir.path()).await?;
    println!("Observed audit moments: {:?}", auditor.snapshot());
    println!("Durable FileJournal cursor present: {}", cursor.is_some());
    Ok(())
}
