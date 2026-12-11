#![cfg_attr(not(target_arch = "wasm32"), forbid(unsafe_code))]
#![doc = include_str!("../README.md")]

mod agent;
mod types;

#[cfg(test)]
mod tests;

pub use agent::{MicroCrabAgent, dispatch_describe, dispatch_invoke};
pub use types::{
    Action, AgentInfo, AgentInitError, AgentMode, AgentPromptOverrides, AgentRole, AgentToolError,
    AgentToolOutput, ArgumentPredicate, AttachmentType, Hint, HostFeatures, HostInfo,
    HostResources, LifecycleEventKind, Matcher, OsFamily, Permission, PythonInfo, Rule,
    ToolCallContext, ToolDefinition, Value, Variable, VirtualShellInfo, json,
};

#[cfg(target_arch = "wasm32")]
#[doc(hidden)]
pub use wit_bindgen;

#[cfg(target_arch = "wasm32")]
#[doc(hidden)]
pub mod bindings {
    include!(concat!(env!("OUT_DIR"), "/sdk-bindings.rs"));

    pub fn map_failure(error: crate::AgentToolError) -> microcrab::session::types::ToolFailure {
        let kind = if error.cancelled {
            microcrab::session::types::FailureKind::Cancelled
        } else {
            microcrab::session::types::FailureKind::Failed
        };
        microcrab::session::types::ToolFailure {
            kind,
            code: error.code,
            message: error.message,
            retryable: error.retryable,
        }
    }
}

/// Export a [`MicroCrabAgent`] implementation as a MicroCrab Component Model guest.
///
/// On `wasm32` targets this generates the canonical `microcrab:agent/essential@0.12.0` component
/// exports (`init`, `describe`, `invoke`). On non-`wasm32` targets (e.g. `cargo test`) it expands
/// to nothing so host unit tests compile without `wasm32` linker glue.
#[cfg(target_arch = "wasm32")]
#[macro_export]
macro_rules! export_agent {
    ($agent_ty:ty) => {
        struct __MicroCrabSdkComponent;

        fn __microcrab_sdk_instance() -> &'static $agent_ty {
            static INSTANCE: ::std::sync::OnceLock<$agent_ty> = ::std::sync::OnceLock::new();
            INSTANCE.get_or_init(<$agent_ty as ::std::default::Default>::default)
        }

        impl $crate::bindings::Guest for __MicroCrabSdkComponent {
            async fn init() -> $crate::bindings::InitResult {
                match <$agent_ty as $crate::MicroCrabAgent>::init(__microcrab_sdk_instance()).await {
                    ::std::result::Result::Ok(()) => $crate::bindings::InitResult::Ready,
                    ::std::result::Result::Err(error) => {
                        $crate::bindings::InitResult::Failed($crate::bindings::InitError {
                            code: error.code,
                            message: error.message,
                        })
                    }
                }
            }

            fn describe() -> ::std::result::Result<::std::string::String, ::std::string::String> {
                let host_json = $crate::bindings::microcrab::host::host_info::host_info()
                    .map_err(|error| error.message)?;
                $crate::dispatch_describe(__microcrab_sdk_instance(), &host_json)
            }

            async fn invoke(
                name: ::std::string::String,
                arguments: ::std::string::String,
            ) -> ::std::result::Result<
                $crate::bindings::microcrab::session::types::ToolOutput,
                $crate::bindings::microcrab::session::types::ToolFailure,
            > {
                let output = $crate::dispatch_invoke(__microcrab_sdk_instance(), &name, &arguments)
                    .await
                    .map_err($crate::bindings::map_failure)?;
                ::std::result::Result::Ok(
                    $crate::bindings::microcrab::session::types::ToolOutput::Final(
                        $crate::bindings::microcrab::session::types::FinalOutput {
                            content: output.content,
                            failure: output.failure.map($crate::bindings::map_failure),
                            attachments: ::std::vec::Vec::new(),
                        },
                    ),
                )
            }
        }

        $crate::bindings::__export_sdk_guest!(__MicroCrabSdkComponent with_types_in $crate::bindings);
    };
}

/// Export a [`MicroCrabAgent`] implementation as a MicroCrab Component Model guest.
///
/// On non-`wasm32` host targets this macro is a no-op so guest crates can run `cargo test` natively.
#[cfg(not(target_arch = "wasm32"))]
#[macro_export]
macro_rules! export_agent {
    ($agent_ty:ty) => {};
}
