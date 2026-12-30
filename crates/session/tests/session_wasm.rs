//! Guest execution and inline component cases share one integration binary.
//! Original feature gates and fixture ownership stay inside each private case module.
//! Acceptance runs serialize tests with --test-threads=1 and report individual failures.

#[cfg(feature = "wasm")]
#[path = "support/typed_agent_fixture.rs"]
mod typed_agent_fixture;

#[path = "coding_goal_wasm.rs"]
mod coding_goal_wasm;
#[path = "generic_guest_execution.rs"]
mod generic_guest_execution;
#[path = "generic_guest_read.rs"]
mod generic_guest_read;
#[path = "slash_wasm.rs"]
mod slash_wasm;
#[path = "tool_diagnostics.rs"]
mod tool_diagnostics;
#[path = "wasm.rs"]
mod wasm;
#[path = "wasm_agent_wake.rs"]
mod wasm_agent_wake;
#[path = "wasm_coding.rs"]
mod wasm_coding;
#[path = "wasm_coding_media.rs"]
mod wasm_coding_media;
#[path = "wasm_collaboration_lifecycle.rs"]
mod wasm_collaboration_lifecycle;
#[path = "wasm_communication.rs"]
mod wasm_communication;
#[path = "wasm_epoch.rs"]
mod wasm_epoch;
#[path = "wasm_hostless.rs"]
mod wasm_hostless;
#[path = "wasm_init.rs"]
mod wasm_init;
#[path = "wasm_lifecycle_hooks.rs"]
mod wasm_lifecycle_hooks;
#[path = "wasm_lifecycle_observation.rs"]
mod wasm_lifecycle_observation;
#[path = "wasm_mutation_travel.rs"]
mod wasm_mutation_travel;
#[path = "wasm_orchestrator.rs"]
mod wasm_orchestrator;
#[path = "wasm_resources.rs"]
mod wasm_resources;
#[path = "wasm_round_hooks.rs"]
mod wasm_round_hooks;
#[path = "wasm_self_compact.rs"]
mod wasm_self_compact;
#[path = "wasm_universal_vault.rs"]
mod wasm_universal_vault;
#[path = "wasm_web_transport.rs"]
mod wasm_web_transport;
