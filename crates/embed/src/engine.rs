//! Shared Tokio runtime ownership, global logging setup, and session factory.

use crate::client::EmbedDecisionClient;
use crate::error::EmbedError;
use crate::log::{EmbedLogBridge, EmbedLogFilter, EmbedLogSink};
use crate::session::{EmbedModelSource, EmbedSession, EmbedSessionConfig};
#[cfg(feature = "native-host")]
use crate::types::ResourceLimits;
use crate::types::{DecisionConfig, EmbedStorageConfig, WasmLimits, WasmProbeReport};
#[cfg(feature = "native-host")]
use microcrab_host_native::NativeHost;
use microcrab_session::runtime::wasm::WasmAgent;
#[cfg(feature = "native-host")]
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tokio::runtime::{Builder, Handle, Runtime};

/// Engine-level configuration controlling runtime ownership and structured log bridging.
#[derive(Default)]
pub struct EngineConfig {
    /// Optional existing Tokio runtime handle. If `None`, [`EmbedEngine`] creates its own runtime.
    pub runtime_handle: Option<Handle>,
    pub log_filter: Option<EmbedLogFilter>,
    pub log_sink: Option<Arc<dyn EmbedLogSink>>,
    pub install_global_logger: bool,
    pub default_storage: EmbedStorageConfig,
}

/// Long-lived FFI embedder entry point managing async execution, logging, and sessions.
pub struct EmbedEngine {
    owned_runtime: Mutex<Option<Runtime>>,
    handle: Handle,
    log_bridge: Option<EmbedLogBridge>,
    default_storage: EmbedStorageConfig,
}

impl EmbedEngine {
    /// Create a new [`EmbedEngine`], optionally creating a Tokio multi-thread runtime and log worker.
    pub fn new(config: EngineConfig) -> Result<Self, EmbedError> {
        let (owned_runtime, handle) = match config.runtime_handle {
            Some(handle) => (None, handle),
            None => {
                let runtime = Builder::new_multi_thread()
                    .enable_all()
                    .thread_name("microcrab-embed")
                    .build()
                    .map_err(|err| EmbedError::Runtime(err.to_string()))?;
                let handle = runtime.handle().clone();
                (Some(runtime), handle)
            }
        };

        let log_bridge = match config.log_sink {
            Some(sink) => Some(EmbedLogBridge::new(
                config.log_filter.unwrap_or_default(),
                sink,
                handle.clone(),
            )?),
            None => None,
        };

        if config.install_global_logger
            && let Some(bridge) = &log_bridge
        {
            bridge.install_global()?;
        }

        Ok(Self {
            owned_runtime: Mutex::new(owned_runtime),
            handle,
            log_bridge,
            default_storage: config.default_storage,
        })
    }

    /// Return a cloned handle to the underlying Tokio runtime.
    pub fn runtime_handle(&self) -> Handle {
        self.handle.clone()
    }

    /// Return a cloned [`EmbedLogBridge`] if logging was configured.
    pub fn log_bridge(&self) -> Option<EmbedLogBridge> {
        self.log_bridge.clone()
    }

    /// Default storage configuration stored on this engine.
    pub fn default_storage(&self) -> EmbedStorageConfig {
        self.default_storage.clone()
    }

    /// Construct an [`EmbedSessionConfig`] with an injected diskless [`microcrab_host_api::Host`].
    pub fn session_config_with_host(
        &self,
        host: Arc<dyn microcrab_host_api::Host>,
        model: EmbedModelSource,
    ) -> EmbedSessionConfig {
        let mut cfg = EmbedSessionConfig::with_host(host, model);
        cfg.storage = self.default_storage.clone();
        cfg
    }

    /// Construct an [`EmbedSessionConfig`] pre-populated with this engine's `default_storage`.
    #[cfg(feature = "native-host")]
    pub fn session_config(
        &self,
        workspace_root: PathBuf,
        model: EmbedModelSource,
    ) -> EmbedSessionConfig {
        let mut cfg = EmbedSessionConfig::new(workspace_root, model);
        cfg.storage = self.default_storage.clone();
        cfg
    }

    /// Construct a System 1 decision transport client from owned configuration.
    pub fn create_decision_client(
        &self,
        config: DecisionConfig,
    ) -> Result<EmbedDecisionClient, EmbedError> {
        EmbedDecisionClient::new(config)
    }

    /// Read-only probe of a Component Model WASM agent using an injected Host without calling `init()`.
    pub fn probe_wasm_agent_with_host(
        &self,
        bytes: &[u8],
        limits: WasmLimits,
        host: Arc<dyn microcrab_host_api::Host>,
    ) -> WasmProbeReport {
        WasmAgent::probe(bytes, limits, host)
    }

    /// Read-only probe of a Component Model WASM agent without calling `init()`.
    #[cfg(feature = "native-host")]
    pub fn probe_wasm_agent(
        &self,
        bytes: Vec<u8>,
        limits: WasmLimits,
        workspace_root: PathBuf,
        host_limits: ResourceLimits,
    ) -> Result<WasmProbeReport, EmbedError> {
        let host = Arc::new(
            NativeHost::new(&workspace_root, host_limits)
                .map_err(|err| EmbedError::Config(err.to_string()))?,
        );
        Ok(WasmAgent::probe(&bytes, limits, host))
    }

    /// Open and configure an [`EmbedSession`] asynchronously.
    pub async fn open_session(
        &self,
        config: EmbedSessionConfig,
    ) -> Result<EmbedSession, EmbedError> {
        EmbedSession::open(config, self.handle.clone()).await
    }

    /// Synchronously open an [`EmbedSession`] for non-async hosts (e.g. sync Python wrappers).
    pub fn open_session_blocking(
        &self,
        config: EmbedSessionConfig,
    ) -> Result<EmbedSession, EmbedError> {
        if Handle::try_current().is_ok() {
            return Err(EmbedError::Runtime(
                "open_session_blocking cannot be called inside a Tokio runtime thread; use open_session().await".into(),
            ));
        }
        let handle = self.handle.clone();
        handle.block_on(EmbedSession::open(config, self.handle.clone()))
    }

    /// Flush/stop the log worker and shut down any owned Tokio runtime outside async context.
    pub async fn shutdown(&self) -> Result<(), EmbedError> {
        if let Some(bridge) = &self.log_bridge {
            bridge.shutdown().await?;
        }
        Ok(())
    }

    /// Drop any runtime owned directly by this engine cleanly from a synchronous context.
    pub fn shutdown_blocking(&self) -> Result<(), EmbedError> {
        if Handle::try_current().is_ok() {
            return Err(EmbedError::Runtime(
                "shutdown_blocking cannot be called inside a Tokio runtime thread; use shutdown().await".into(),
            ));
        }
        if let Some(bridge) = &self.log_bridge {
            self.handle.block_on(bridge.shutdown())?;
        }
        let runtime = self
            .owned_runtime
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(runtime) = runtime {
            runtime.shutdown_timeout(std::time::Duration::from_secs(5));
        }
        Ok(())
    }
}

impl Drop for EmbedEngine {
    fn drop(&mut self) {
        if let Some(runtime) = self
            .owned_runtime
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            runtime.shutdown_background();
        }
    }
}
