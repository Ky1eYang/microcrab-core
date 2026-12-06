//! ProcessControl trait adapters, descendant hierarchy registration and UI projections.
use super::{
    ProcessControl,
    launch::Launch,
    registry::{HIERARCHY, ProcessRegistry},
};
use crate::Error;
use async_trait::async_trait;
use microcrab_host_api::{
    PrivateShellRequest, ShellRequest,
    process::{ProcessHandle, ProcessSpec},
};
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    sync::{Arc, Mutex, atomic::Ordering},
};
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

#[async_trait]
impl ProcessControl for ProcessRegistry {
    fn session_id(&self) -> &str {
        &self.owner
    }

    fn wakeup(&self) -> Arc<Notify> {
        self.changed.clone()
    }

    fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    fn has_running(&self) -> bool {
        self.has_running_scoped(None, true)
    }

    fn has_unclosed(&self) -> bool {
        self.has_unclosed_scoped(None, true)
    }

    fn projection(&self) -> Option<Value> {
        self.projection_scoped(None, true)
    }

    fn register_child(&self, child: Arc<ProcessRegistry>) -> Result<(), Error> {
        let _hierarchy = HIERARCHY.lock().unwrap_or_else(|e| e.into_inner());
        if self.sealed.load(Ordering::Acquire) || child.sealed.load(Ordering::Acquire) {
            return Err(Error::Closed);
        }
        if child.limits.output_buffer_bytes > self.limits.output_buffer_bytes {
            return Err(Error::config(
                "child process capture budget exceeds parent capture budget",
            ));
        }
        if child
            .parent
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some()
        {
            return Err(Error::config("child process registry already has a parent"));
        }
        let root = self.hierarchy_root();
        if root.sealed.load(Ordering::Acquire) {
            return Err(Error::Closed);
        }
        let mut existing = BTreeSet::new();
        let mut incoming = BTreeSet::new();
        if !root.owners(&mut existing)
            || !child.owners(&mut incoming)
            || !existing.is_disjoint(&incoming)
        {
            return Err(Error::config(
                "child process ownership must be acyclic with distinct session ids",
            ));
        }
        let mut contents = self.contents.lock().unwrap_or_else(|e| e.into_inner());
        if self.sealed.load(Ordering::Acquire) {
            return Err(Error::Closed);
        }
        *child.parent.lock().unwrap_or_else(|e| e.into_inner()) = Some(self.self_ref.clone());
        let mut observed_generation = child.generation();
        let child_wakeup = child.wakeup();
        let child_ref = Arc::downgrade(&child);
        contents.children.insert(child.owner.clone(), child);
        drop(contents);
        self.signal();
        let parent_ref = self.self_ref.clone();
        tokio::spawn(async move {
            loop {
                let next = child_wakeup.notified();
                tokio::pin!(next);
                next.as_mut().enable();
                let Some(child) = child_ref.upgrade() else {
                    break;
                };
                let current_generation = child.generation();
                drop(child);
                if current_generation == observed_generation {
                    next.await;
                }
                if let Some(child) = child_ref.upgrade() {
                    observed_generation = child.generation();
                }
                let Some(parent) = parent_ref.upgrade() else {
                    break;
                };
                parent.signal();
                if parent.sealed.load(Ordering::Acquire) {
                    break;
                }
            }
        });
        Ok(())
    }

    fn registry(&self) -> Arc<ProcessRegistry> {
        self.self_ref
            .upgrade()
            .expect("a live registry has an Arc owner")
    }

    fn for_invocation(
        &self,
        redaction: super::super::InvocationRedaction,
    ) -> Option<Arc<dyn ProcessControl>> {
        let mut scoped = ScopedProcessControl::new(
            self.registry(),
            self.owner.clone(),
            self.owner.clone(),
            true,
        );
        scoped.redaction = redaction;
        Some(Arc::new(scoped))
    }

    fn scoped(&self, session_id: String, agent: String, is_main: bool) -> Arc<dyn ProcessControl> {
        let root = self
            .self_ref
            .upgrade()
            .expect("a live registry has an Arc owner");
        Arc::new(ScopedProcessControl::new(root, session_id, agent, is_main))
    }

    async fn launch_shell(
        &self,
        tool: &str,
        call_id: &str,
        request: ShellRequest,
        cancellation: CancellationToken,
    ) -> Result<ProcessHandle, Error> {
        self.launch_scoped(
            &self.owner,
            &self.owner,
            tool,
            call_id,
            Launch::Shell(request),
            cancellation,
            super::super::InvocationRedaction::default(),
        )
        .await
    }

    async fn launch_private_shell(
        &self,
        tool: &str,
        call_id: &str,
        request: PrivateShellRequest,
        cancellation: CancellationToken,
    ) -> Result<ProcessHandle, Error> {
        self.launch_scoped(
            &self.owner,
            &self.owner,
            tool,
            call_id,
            Launch::PrivateShell(request),
            cancellation,
            Default::default(),
        )
        .await
    }

    async fn launch_process(
        &self,
        tool: &str,
        call_id: &str,
        spec: ProcessSpec,
        cancellation: CancellationToken,
    ) -> Result<ProcessHandle, Error> {
        self.launch_scoped(
            &self.owner,
            &self.owner,
            tool,
            call_id,
            Launch::Process(spec),
            cancellation,
            super::super::InvocationRedaction::default(),
        )
        .await
    }

    async fn launch_private_process(
        &self,
        tool: &str,
        call_id: &str,
        spec: ProcessSpec,
        cancellation: CancellationToken,
    ) -> Result<ProcessHandle, Error> {
        self.launch_scoped(
            &self.owner,
            &self.owner,
            tool,
            call_id,
            Launch::PrivateProcess(spec),
            cancellation,
            super::super::InvocationRedaction::default(),
        )
        .await
    }

    fn owns_process(&self, handle: ProcessHandle) -> bool {
        self.owned_process(&self.owner, handle)
            .is_some_and(|process| !process.private)
    }

    fn owns_private_process(&self, handle: ProcessHandle) -> bool {
        self.owned_process(&self.owner, handle)
            .is_some_and(|process| process.private)
    }

    fn process_pid(&self, handle: ProcessHandle) -> Option<Option<u32>> {
        self.owned_process(&self.owner, handle)
            .filter(|process| !process.private)
            .map(|process| process.pid)
    }

    async fn release_process(
        &self,
        handle: ProcessHandle,
        cancellation: CancellationToken,
    ) -> Result<(), Error> {
        self.release_process_scoped(&self.owner, handle, cancellation)
            .await
    }

    async fn read_process_pipe(
        &self,
        handle: ProcessHandle,
        stderr: bool,
        max: usize,
        cancellation: CancellationToken,
    ) -> Result<Option<Vec<u8>>, Error> {
        if self
            .owned_process(&self.owner, handle)
            .is_some_and(|process| process.private)
        {
            return Err(Error::denied("private process pipe is not accessible"));
        }
        self.read_pipe_scoped(&self.owner, handle, stderr, max, cancellation)
            .await
            .map(|chunk| chunk.map(|chunk| chunk.to_vec()))
    }
}

impl ProcessRegistry {
    pub fn has_running(&self) -> bool {
        self.has_running_scoped(None, true)
    }

    pub fn has_unclosed(&self) -> bool {
        self.has_unclosed_scoped(None, true)
    }

    pub(crate) fn has_running_scoped(&self, target_session: Option<&str>, is_main: bool) -> bool {
        if is_main {
            self.candidates().iter().any(|(_, j)| {
                j.status
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .status_projection()
                    .is_pending()
            })
        } else {
            let session = target_session.unwrap_or(&self.owner);
            self.candidates().iter().any(|(_, j)| {
                j.session_id == session
                    && j.status
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .status_projection()
                        .is_pending()
            })
        }
    }

    pub(crate) fn has_unclosed_scoped(&self, target_session: Option<&str>, is_main: bool) -> bool {
        if is_main {
            self.candidates().iter().any(|(_, j)| {
                !j.status
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .status_projection()
                    .output_closed
            })
        } else {
            let session = target_session.unwrap_or(&self.owner);
            self.candidates().iter().any(|(_, j)| {
                j.session_id == session
                    && !j
                        .status
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .status_projection()
                        .output_closed
            })
        }
    }

    pub(crate) fn projection_scoped(
        &self,
        caller_session: Option<&str>,
        is_main: bool,
    ) -> Option<Value> {
        let mut values = serde_json::Map::new();
        for (_owner, process) in self.candidates() {
            if process.private {
                continue;
            }
            if !is_main
                && let Some(target) = caller_session
                && process.session_id != target
            {
                continue;
            }
            let status = process
                .status
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            let mut value = serde_json::to_value(status).unwrap_or(Value::Null);
            if let Some(obj) = value.as_object_mut() {
                obj.insert("tool_name".into(), json!(process.tool_name));
                obj.insert("session_id".into(), json!(process.session_id));
                obj.insert("agent".into(), json!(process.agent));
                obj.insert("process_id".into(), json!(process.process_id));
                obj.insert("call_id".into(), json!(process.call_id));
                obj.insert(
                    "registered_at_unix_ms".into(),
                    json!(process.registered_at_unix_ms),
                );
            }
            let key = if is_main && process.session_id != self.owner {
                format!("{}/{}", process.session_id, process.process_id.0)
            } else {
                process.process_id.0.to_string()
            };
            values.insert(key, value);
        }
        if values.is_empty() {
            None
        } else {
            Some(Value::Object(values))
        }
    }
}

#[derive(Clone)]
pub(crate) struct ScopedProcessControl {
    redaction: super::super::InvocationRedaction,
    registry: Arc<ProcessRegistry>,
    session_id: String,
    agent: Arc<Mutex<String>>,
    is_main: bool,
}

impl ScopedProcessControl {
    pub fn new(
        registry: Arc<ProcessRegistry>,
        session_id: String,
        agent: String,
        is_main: bool,
    ) -> Self {
        Self {
            redaction: super::super::InvocationRedaction::default(),
            registry,
            session_id,
            agent: Arc::new(Mutex::new(agent)),
            is_main,
        }
    }
}

#[async_trait]
impl ProcessControl for ScopedProcessControl {
    fn session_id(&self) -> &str {
        &self.session_id
    }

    fn wakeup(&self) -> Arc<Notify> {
        self.registry.wakeup()
    }

    fn generation(&self) -> u64 {
        self.registry.generation()
    }

    fn has_running(&self) -> bool {
        self.registry
            .has_running_scoped(Some(&self.session_id), self.is_main)
    }

    fn has_unclosed(&self) -> bool {
        self.registry
            .has_unclosed_scoped(Some(&self.session_id), self.is_main)
    }

    fn projection(&self) -> Option<Value> {
        self.registry
            .projection_scoped(Some(&self.session_id), self.is_main)
    }

    fn register_child(&self, child: Arc<ProcessRegistry>) -> Result<(), Error> {
        self.registry.register_child(child)
    }

    fn registry(&self) -> Arc<ProcessRegistry> {
        self.registry.clone()
    }

    fn for_invocation(
        &self,
        redaction: super::super::InvocationRedaction,
    ) -> Option<Arc<dyn ProcessControl>> {
        let mut scoped = self.clone();
        scoped.redaction = redaction;
        Some(Arc::new(scoped))
    }

    fn scoped(&self, session_id: String, agent: String, is_main: bool) -> Arc<dyn ProcessControl> {
        Arc::new(ScopedProcessControl::new(
            self.registry.clone(),
            session_id,
            agent,
            is_main,
        ))
    }

    async fn launch_shell(
        &self,
        tool: &str,
        call_id: &str,
        request: ShellRequest,
        cancellation: CancellationToken,
    ) -> Result<ProcessHandle, Error> {
        let agent = self.agent.lock().unwrap_or_else(|e| e.into_inner()).clone();
        self.registry
            .launch_scoped(
                &self.session_id,
                &agent,
                tool,
                call_id,
                Launch::Shell(request),
                cancellation,
                self.redaction.clone(),
            )
            .await
    }

    async fn launch_private_shell(
        &self,
        tool: &str,
        call_id: &str,
        request: PrivateShellRequest,
        cancellation: CancellationToken,
    ) -> Result<ProcessHandle, Error> {
        let agent = self
            .agent
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone();
        self.registry
            .launch_scoped(
                &self.session_id,
                &agent,
                tool,
                call_id,
                Launch::PrivateShell(request),
                cancellation,
                self.redaction.clone(),
            )
            .await
    }

    async fn launch_process(
        &self,
        tool: &str,
        call_id: &str,
        spec: ProcessSpec,
        cancellation: CancellationToken,
    ) -> Result<ProcessHandle, Error> {
        let agent = self.agent.lock().unwrap_or_else(|e| e.into_inner()).clone();
        self.registry
            .launch_scoped(
                &self.session_id,
                &agent,
                tool,
                call_id,
                Launch::Process(spec),
                cancellation,
                self.redaction.clone(),
            )
            .await
    }

    async fn launch_private_process(
        &self,
        tool: &str,
        call_id: &str,
        spec: ProcessSpec,
        cancellation: CancellationToken,
    ) -> Result<ProcessHandle, Error> {
        let agent = self.agent.lock().unwrap_or_else(|e| e.into_inner()).clone();
        self.registry
            .launch_scoped(
                &self.session_id,
                &agent,
                tool,
                call_id,
                Launch::PrivateProcess(spec),
                cancellation,
                self.redaction.clone(),
            )
            .await
    }

    fn owns_process(&self, handle: ProcessHandle) -> bool {
        self.registry
            .owned_process(&self.session_id, handle)
            .is_some_and(|process| !process.private)
    }

    fn owns_private_process(&self, handle: ProcessHandle) -> bool {
        self.registry
            .owned_process(&self.session_id, handle)
            .is_some_and(|process| process.private)
    }

    fn process_pid(&self, handle: ProcessHandle) -> Option<Option<u32>> {
        self.registry
            .owned_process(&self.session_id, handle)
            .filter(|process| !process.private)
            .map(|process| process.pid)
    }

    async fn release_process(
        &self,
        handle: ProcessHandle,
        cancellation: CancellationToken,
    ) -> Result<(), Error> {
        self.registry
            .release_process_scoped(&self.session_id, handle, cancellation)
            .await
    }

    async fn read_process_pipe(
        &self,
        handle: ProcessHandle,
        stderr: bool,
        max: usize,
        cancellation: CancellationToken,
    ) -> Result<Option<Vec<u8>>, Error> {
        if self
            .registry
            .owned_process(&self.session_id, handle)
            .is_some_and(|process| process.private)
        {
            return Err(Error::denied("private process pipe is not accessible"));
        }
        self.registry
            .read_pipe_scoped(&self.session_id, handle, stderr, max, cancellation)
            .await
            .map(|chunk| chunk.map(|chunk| chunk.to_vec()))
    }
}
