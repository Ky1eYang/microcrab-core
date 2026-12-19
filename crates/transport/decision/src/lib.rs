//! System 1 probability-calibrated decision model transport for MicroCrab.
#![forbid(unsafe_code)]

pub mod client;
pub mod config;
pub mod dispatcher;
pub mod error;
pub mod generated;
pub mod google;
pub mod openai;
pub mod protocol;
pub mod systemone;
pub mod types;

#[cfg(test)]
mod tests;

pub use client::DecisionClient;
pub use config::DecisionConfig;
pub use dispatcher::{DecisionTransportClient, create_decision_client};
pub use error::DecisionError;
pub use google::GoogleDecisionClient;
pub use microcrab_transport_common::AuthMode;
pub use openai::OpenAiDecisionClient;
pub use protocol::DecisionProtocol;
pub use systemone::SystemOneDecisionClient;
pub use types::{
    ChoiceOption, DecisionAnswer, DecisionBackendKind, DecisionInput, DecisionMessage,
    DecisionQuestion, DecisionRequest, DecisionResponse, DecisionUsage, ScoreLevel,
};
