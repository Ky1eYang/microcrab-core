//! WASM stdio child-process transport backed by `microcrab:host/process@0.2.0`.
use crate::component::microcrab::host::process::{
    self, CaptureMode, ProcessHandle, ProcessSignal, ProcessSpec, ProcessState,
};
use crate::error::McpError;
use crate::protocol::StdioConfig;
use crate::stdio::StdioTransport;
use crate::wasm_net::map_host_error;

pub(crate) struct WasmStdioTransport {
    handle: ProcessHandle,
    released: bool,
}

impl WasmStdioTransport {
    pub(crate) async fn spawn(cfg: &StdioConfig) -> Result<Self, McpError> {
        if cfg.program.trim().is_empty() {
            return Err(McpError::invalid_request("stdio program must not be empty"));
        }
        let spec = ProcessSpec {
            program: cfg.program.clone(),
            args: cfg.args.clone(),
            cwd: cfg.cwd.clone(),
            env: cfg.env.clone(),
            pty: None,
            capture: CaptureMode::Pipes,
            detach_descendants: false,
        };
        let handle = process::spawn(spec).await.map_err(map_host_error)?;
        Ok(Self {
            handle,
            released: false,
        })
    }
}

impl StdioTransport for WasmStdioTransport {
    async fn write_all(&mut self, mut data: &[u8]) -> Result<(), McpError> {
        if self.released {
            return Err(McpError::closed("stdio process already released"));
        }
        while !data.is_empty() {
            let chunk = &data[..data.len().min(65_536)];
            let written = process::write_stdin(self.handle, chunk.to_vec())
                .await
                .map_err(map_host_error)? as usize;
            if written == 0 {
                return Err(McpError::closed("stdio child stdin closed"));
            }
            data = &data[written.min(chunk.len())..];
        }
        Ok(())
    }

    async fn read_stdout_chunk(&mut self, max: u32) -> Result<Option<Vec<u8>>, McpError> {
        if self.released {
            return Err(McpError::closed("stdio process already released"));
        }
        process::read_stdout(self.handle, max)
            .await
            .map_err(map_host_error)
    }

    async fn read_stderr_summary(&mut self, max_bytes: usize) -> String {
        if self.released || max_bytes == 0 {
            return String::new();
        }
        let mut buf = Vec::new();
        while buf.len() < max_bytes {
            let cap = u32::try_from(max_bytes - buf.len()).unwrap_or(1024);
            match process::read_stderr(self.handle, cap).await {
                Ok(Some(chunk)) if !chunk.is_empty() => buf.extend_from_slice(&chunk),
                _ => break,
            }
        }
        String::from_utf8_lossy(&buf).trim().to_owned()
    }

    async fn close(&mut self) -> Result<(), McpError> {
        if self.released {
            return Ok(());
        }
        let _ = process::close_stdin(self.handle).await;
        let running = match process::wait_for_state(self.handle, 200).await {
            Ok(st) => matches!(st.state, ProcessState::Running),
            Err(_) => true,
        };
        if running {
            let _ = process::signal(self.handle, ProcessSignal::Term).await;
            let still_running = match process::wait_for_state(self.handle, 200).await {
                Ok(st) => matches!(st.state, ProcessState::Running),
                Err(_) => true,
            };
            if still_running {
                let _ = process::kill_tree(self.handle, true).await;
            }
            let _ = process::wait(self.handle).await;
        }
        self.released = true;
        process::release(self.handle).await.map_err(map_host_error)
    }
}
