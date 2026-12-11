//! Minimal embeddable session loop with custom permissions and `NativeHost`.

use async_trait::async_trait;
use microcrab::auditor::{Auditor, VariableView};
use microcrab::protocol::{Response, Usage};
use microcrab::transport::{Content, Error as TransportError};
use microcrab::{
    Action, Client, DeclarativePermission, Matcher, NativeHost, Permission, PermissionConfig,
    ResourceLimits, Runtime, Session, SessionEvent, assemble, builtin_tools,
};
use std::sync::Arc;
use tokio_util::sync::CancellationToken;

struct DemoModelClient;

#[async_trait]
impl Client for DemoModelClient {
    async fn complete(
        &self,
        _content: &Content,
        _auditor: &dyn Auditor,
        _variables: &dyn VariableView,
        _cancellation: CancellationToken,
    ) -> Result<Response, TransportError> {
        Ok(Response {
            provider_metadata: None,
            content: "Workspace inspected under explicit Allow/Ask/Deny policy.".into(),
            tool_calls: Vec::new(),
            usage: Usage::default(),
        })
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let workspace = tempfile::tempdir()?;
    let host = Arc::new(NativeHost::new(
        workspace.path(),
        ResourceLimits::default(),
    )?);

    let policy = PermissionConfig {
        defaults: vec![
            Permission {
                agent: None,
                mode: None,
                tool: Some(Matcher::Exact("sleep".into())),
                args: Vec::new(),
                action: Action::Allow,
            },
            Permission {
                agent: None,
                mode: None,
                tool: Some(Matcher::Glob("*".into())),
                args: Vec::new(),
                action: Action::Deny,
            },
        ],
        ..PermissionConfig::default()
    };

    let runtime = Runtime::new(
        builtin_tools().into_iter().collect(),
        Arc::new(DeclarativePermission),
    )?;
    let session = assemble(
        Session::builder(DemoModelClient, runtime)
            .host(host)
            .permissions(policy),
        None,
        None,
    )
    .await?;

    let mut stream = session.stream("Report session status.").await?;
    while let Some(event) = stream.recv().await {
        match event? {
            SessionEvent::Model { event } => println!("[model] {event:?}"),
            SessionEvent::Finished { outcome } => {
                println!(
                    "[finished] stop_reason={:?}, messages={}",
                    outcome.stop_reason,
                    session.messages().len()
                );
            }
        }
    }
    session.close().await?;
    Ok(())
}
