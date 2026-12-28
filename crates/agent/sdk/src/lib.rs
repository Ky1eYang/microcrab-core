#![cfg_attr(not(target_arch = "wasm32"), forbid(unsafe_code))]
#![cfg_attr(not(feature = "std"), no_std)]
#![doc = include_str!("../README.md")]

extern crate alloc;
#[doc(hidden)]
pub extern crate alloc as __alloc;

#[cfg(target_arch = "wasm32")]
#[doc(hidden)]
pub use spin as __spin;

mod agent;
mod types;

#[cfg(test)]
mod tests;

pub use agent::{
    AgentCollaborationHooks, AgentRoundHooks, AgentSlashCommands, AgentTools, MicroCrabAgent,
    dispatch_collaboration, dispatch_execute_slash, dispatch_invoke, dispatch_list_commands,
    dispatch_resolve, dispatch_round,
};
#[cfg(target_arch = "wasm32")]
pub use bindings::CreationOrigin;
/// Native counterpart of the generated Guest creation-origin enum for host tests.
#[cfg(not(target_arch = "wasm32"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CreationOrigin {
    New,
    Fork,
    Delegate,
}
pub use microcrab_agent_types::{
    catalog::StaticCatalog,
    resolution::{Availability, Resolution, ResolvedAgent, ToolProjection},
};
pub use types::{
    Action, AgentCollaborationError, AgentInfo, AgentInitError, AgentMode, AgentPromptOverrides,
    AgentRole, AgentRoundError, AgentToolError, AgentToolOutput, ArgumentPredicate, AttachmentType,
    ChildTurnOutcome, CollaborationEvent, CollaborationEventKind, Hint, HostFeatures, HostInfo,
    HostResources, LifecycleEventKind, Matcher, OsFamily, Permission, PythonInfo, RoundEdge,
    RoundEvent, Rule, SlashArgSpec, SlashCommandSpec, SlashExecution, SlashRequest,
    SlashVisibility, ToolCallContext, ToolDefinition, Value, Variable, VirtualShellInfo, json,
};

#[cfg(target_arch = "wasm32")]
#[doc(hidden)]
pub use wit_bindgen;

#[cfg(target_arch = "wasm32")]
#[doc(hidden)]
pub mod bindings {
    include!(concat!(env!("OUT_DIR"), "/sdk-bindings.rs"));

    // Single-threaded wasm32 invariant: never `.await` or re-enter `resolve` while locked.
    pub static PROJECTION: spin::Mutex<
        Option<microcrab_agent_types::resolution::PendingProjection>,
    > = spin::Mutex::new(None);

    pub fn resolve<A: crate::MicroCrabAgent>(
        agent: &A,
        name: &str,
        mode: &str,
        bootstrap: &str,
    ) -> Result<alloc::string::String, alloc::string::String> {
        let mut slot = PROJECTION.lock();
        let pending = slot.get_or_insert_with(Default::default);
        pending.prepare(bootstrap, cfg!(feature = "tools"), |view| {
            let json = microcrab::host::host_info::host_info().map_err(|error| error.message)?;
            let host = serde_json::from_str(&json)
                .map_err(|error| alloc::string::ToString::to_string(&error))?;
            crate::dispatch_resolve(agent, &host, name, mode, view)
        })
    }

    #[cfg(feature = "tools")]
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
/// Enable the SDK's `tools` feature to also export [`AgentTools::invoke`].
#[cfg(target_arch = "wasm32")]
#[macro_export]
macro_rules! export_agent {
    ($agent_ty:ty) => {
        struct __MicroCrabSdkComponent;

        fn __microcrab_sdk_instance() -> &'static $agent_ty {
            static INSTANCE: $crate::__spin::Once<$agent_ty> = $crate::__spin::Once::new();
            INSTANCE.call_once(<$agent_ty as ::core::default::Default>::default)
        }

        impl $crate::bindings::Guest for __MicroCrabSdkComponent {
            async fn on_session_created(origin: $crate::CreationOrigin) -> $crate::bindings::InitResult {
                match <$agent_ty as $crate::MicroCrabAgent>::on_session_created(
                    __microcrab_sdk_instance(), origin,
                ).await {
                    ::core::result::Result::Ok(()) => $crate::bindings::InitResult::Ready,
                    ::core::result::Result::Err(error) => {
                        $crate::bindings::InitResult::Failed($crate::bindings::InitError {
                            code: error.code,
                            message: error.message,
                        })
                    }
                }
            }

            async fn resolve(agent: $crate::__alloc::string::String, mode: $crate::__alloc::string::String, bootstrap: $crate::__alloc::string::String) -> ::core::result::Result<$crate::__alloc::string::String, $crate::__alloc::string::String> {
                $crate::bindings::resolve(__microcrab_sdk_instance(), &agent, &mode, &bootstrap)
            }

            $crate::__microcrab_tools!();
        }

        $crate::__microcrab_round_hooks!($agent_ty);
        $crate::__microcrab_collaboration_hooks!($agent_ty);
        $crate::__microcrab_slash_commands!($agent_ty);

        $crate::bindings::__export_sdk_guest!(__MicroCrabSdkComponent with_types_in $crate::bindings);
    };
}

#[cfg(all(target_arch = "wasm32", not(feature = "round-hooks")))]
#[doc(hidden)]
#[macro_export]
macro_rules! __microcrab_round_hooks {
    ($agent_ty:ty) => {};
}

#[cfg(all(target_arch = "wasm32", feature = "round-hooks"))]
#[doc(hidden)]
#[macro_export]
macro_rules! __microcrab_round_hooks {
    ($agent_ty:ty) => {
        impl $crate::bindings::exports::microcrab::agent::round::Guest for __MicroCrabSdkComponent {
            async fn on_round(
                event: $crate::bindings::exports::microcrab::agent::round::RoundEvent,
            ) -> ::core::result::Result<
                (),
                $crate::bindings::exports::microcrab::agent::round::Failure,
            > {
                let edge = match event.edge {
                    $crate::bindings::exports::microcrab::agent::round::RoundEdge::BeforeRound => {
                        $crate::RoundEdge::BeforeRound
                    }
                    $crate::bindings::exports::microcrab::agent::round::RoundEdge::AfterRound => {
                        $crate::RoundEdge::AfterRound
                    }
                };
                $crate::dispatch_round(
                    __microcrab_sdk_instance(),
                    $crate::RoundEvent {
                        session_id: event.session_id,
                        epoch_id: event.epoch_id,
                        turn_id: event.turn_id,
                        round_id: event.round_id,
                        edge,
                        revision: event.revision,
                    },
                )
                .await
                .map_err(|error| {
                    $crate::bindings::exports::microcrab::agent::round::Failure {
                        code: error.code,
                        message: error.message,
                    }
                })
            }
        }
    };
}

#[cfg(all(target_arch = "wasm32", not(feature = "collaboration-hooks")))]
#[doc(hidden)]
#[macro_export]
macro_rules! __microcrab_collaboration_hooks {
    ($agent_ty:ty) => {};
}

#[cfg(all(target_arch = "wasm32", feature = "collaboration-hooks"))]
#[doc(hidden)]
#[macro_export]
macro_rules! __microcrab_collaboration_hooks {
    ($agent_ty:ty) => {
        impl $crate::bindings::exports::microcrab::agent::collaboration::Guest
            for __MicroCrabSdkComponent
        {
            async fn on_collaboration(
                event: $crate::bindings::exports::microcrab::agent::collaboration::CollaborationEvent,
            ) -> ::core::result::Result<
                (),
                $crate::bindings::exports::microcrab::agent::collaboration::Failure,
            > {
                use $crate::bindings::exports::microcrab::agent::collaboration as wit;
                let mapped = match event {
                    wit::CollaborationEvent::ChildCreated(ev) => $crate::CollaborationEvent::ChildCreated {
                        operation_id: ev.operation_id,
                        child_session_id: ev.child_session_id,
                        child_agent_id: ev.child_agent_id,
                        target_agent: ev.target_agent,
                        mode: ev.mode,
                        interaction: ev.interaction,
                    },
                    wit::CollaborationEvent::ChildTurnSettled(ev) => $crate::CollaborationEvent::ChildTurnSettled {
                        operation_id: ev.operation_id,
                        child_session_id: ev.child_session_id,
                        child_agent_id: ev.child_agent_id,
                        target_agent: ev.target_agent,
                        execution_id: ev.execution_id,
                        turn_id: ev.turn_id,
                        outcome: match ev.outcome {
                            wit::ChildTurnOutcome::Completed => $crate::ChildTurnOutcome::Completed,
                            wit::ChildTurnOutcome::Cancelled => $crate::ChildTurnOutcome::Cancelled,
                            wit::ChildTurnOutcome::Failed => $crate::ChildTurnOutcome::Failed,
                        },
                    },
                    wit::CollaborationEvent::ChildClosed(ev) => $crate::CollaborationEvent::ChildClosed {
                        operation_id: ev.operation_id,
                        child_session_id: ev.child_session_id,
                        child_agent_id: ev.child_agent_id,
                        target_agent: ev.target_agent,
                        cleanup_ok: ev.cleanup_ok,
                    },
                    wit::CollaborationEvent::PeerEdgeChanged(ev) => $crate::CollaborationEvent::PeerEdgeChanged {
                        operation_id: ev.operation_id,
                        source_agent_id: ev.source_agent_id,
                        peer_agent_id: ev.peer_agent_id,
                        connected: ev.connected,
                        bidirectional: ev.bidirectional,
                    },
                    wit::CollaborationEvent::MessageReceived(ev) => $crate::CollaborationEvent::MessageReceived {
                        operation_id: ev.operation_id,
                        sender_agent_id: ev.sender_agent_id,
                        relation: ev.relation,
                        ordinal: ev.ordinal,
                    },
                };
                $crate::dispatch_collaboration(__microcrab_sdk_instance(), mapped)
                    .await
                    .map_err(|error| wit::Failure {
                        code: error.code,
                        message: error.message,
                    })
            }
        }
    };
}

#[cfg(all(target_arch = "wasm32", not(feature = "slash-commands")))]
#[doc(hidden)]
#[macro_export]
macro_rules! __microcrab_slash_commands {
    ($agent_ty:ty) => {};
}

#[cfg(all(target_arch = "wasm32", feature = "slash-commands"))]
#[doc(hidden)]
#[macro_export]
macro_rules! __microcrab_slash_commands {
    ($agent_ty:ty) => {
        impl $crate::bindings::exports::microcrab::agent::slash::Guest for __MicroCrabSdkComponent {
            async fn list_commands() -> ::core::result::Result<
                $crate::__alloc::vec::Vec<
                    $crate::bindings::exports::microcrab::agent::slash::SlashCommandSpec,
                >,
                $crate::__alloc::string::String,
            > {
                use $crate::bindings::exports::microcrab::agent::slash as wit;
                $crate::dispatch_list_commands(__microcrab_sdk_instance())
                    .await
                    .map(|items| {
                        items
                            .into_iter()
                            .map(|spec| wit::SlashCommandSpec {
                                name: spec.name,
                                description: spec.description,
                                usage: spec.usage,
                                args: spec
                                    .args
                                    .into_iter()
                                    .map(|arg| wit::SlashArgSpec {
                                        name: arg.name,
                                        description: arg.description,
                                        required: arg.required,
                                    })
                                    .collect(),
                                allow_while_busy: spec.allow_while_busy,
                            })
                            .collect()
                    })
            }

            async fn execute_slash(
                req: $crate::bindings::exports::microcrab::agent::slash::SlashRequest,
            ) -> ::core::result::Result<
                $crate::bindings::exports::microcrab::agent::slash::SlashExecution,
                $crate::__alloc::string::String,
            > {
                use $crate::bindings::exports::microcrab::agent::slash as wit;
                let mapped = $crate::SlashRequest {
                    name: req.name,
                    raw_args: req.raw_args,
                    epoch_id: req.epoch_id,
                    turn_id: req.turn_id,
                    session_busy: req.session_busy,
                    has_user_input: req.has_user_input,
                    batch_index: req.batch_index,
                    batch_len: req.batch_len,
                };
                $crate::dispatch_execute_slash(__microcrab_sdk_instance(), mapped)
                    .await
                    .map(|exec| match exec {
                        $crate::SlashExecution::DirectOutput {
                            content,
                            visibility,
                        } => wit::SlashExecution::DirectOutput(wit::SlashDirectOutput {
                            content,
                            visibility: match visibility {
                                $crate::SlashVisibility::Ephemeral => {
                                    wit::SlashVisibility::Ephemeral
                                }
                                $crate::SlashVisibility::Recorded => wit::SlashVisibility::Recorded,
                            },
                        }),
                        $crate::SlashExecution::ContinueWithLlm { prompt, preamble } => {
                            wit::SlashExecution::ContinueWithLlm(wit::SlashContinueLlm {
                                prompt,
                                preamble,
                            })
                        }
                        $crate::SlashExecution::Rejected(reason) => {
                            wit::SlashExecution::Rejected(reason)
                        }
                    })
            }
        }
    };
}

// Select the world in the SDK, not against the downstream crate's features.
#[cfg(all(target_arch = "wasm32", not(feature = "tools")))]
#[doc(hidden)]
#[macro_export]
macro_rules! __microcrab_tools {
    () => {};
}

#[cfg(all(target_arch = "wasm32", feature = "tools"))]
#[doc(hidden)]
#[macro_export]
macro_rules! __microcrab_tools {
    () => {
        fn project_tools()
        -> ::core::result::Result<$crate::__alloc::string::String, $crate::__alloc::string::String>
        {
            $crate::bindings::PROJECTION
                .lock()
                .get_or_insert_with(::core::default::Default::default)
                .take()
        }

        async fn invoke(
            name: $crate::__alloc::string::String,
            arguments: $crate::__alloc::string::String,
        ) -> ::core::result::Result<
            $crate::bindings::microcrab::session::types::ToolOutput,
            $crate::bindings::microcrab::session::types::ToolFailure,
        > {
            let output = $crate::dispatch_invoke(__microcrab_sdk_instance(), &name, &arguments)
                .await
                .map_err($crate::bindings::map_failure)?;
            ::core::result::Result::Ok(
                $crate::bindings::microcrab::session::types::ToolOutput::Final(
                    $crate::bindings::microcrab::session::types::FinalOutput {
                        content: output.content,
                        failure: output.failure.map($crate::bindings::map_failure),
                        attachments: $crate::__alloc::vec::Vec::new(),
                    },
                ),
            )
        }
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
