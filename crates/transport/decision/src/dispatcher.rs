//! Dynamic System 1 decision transport dispatch.
use crate::client::DecisionClient;
use crate::config::DecisionConfig;
use crate::error::DecisionError;
use crate::google::GoogleDecisionClient;
use crate::openai::OpenAiDecisionClient;
use crate::protocol::DecisionProtocol;
use crate::systemone::SystemOneDecisionClient;
use crate::types::{DecisionRequest, DecisionResponse};
use async_trait::async_trait;
use std::sync::Arc;
use tokio_util::sync::CancellationToken;

#[derive(Clone, Debug)]
pub enum DecisionTransportClient {
    OpenAi(OpenAiDecisionClient),
    Google(GoogleDecisionClient),
    SystemOne(SystemOneDecisionClient),
}

impl DecisionTransportClient {
    pub fn new(config: DecisionConfig) -> Result<Self, DecisionError> {
        match config.protocol {
            DecisionProtocol::Openai => Ok(Self::OpenAi(OpenAiDecisionClient::new(config)?)),
            DecisionProtocol::Google => Ok(Self::Google(GoogleDecisionClient::new(config)?)),
            DecisionProtocol::SystemOne => {
                Ok(Self::SystemOne(SystemOneDecisionClient::new(config)?))
            }
        }
    }
}

#[async_trait]
impl DecisionClient for DecisionTransportClient {
    async fn evaluate(
        &self,
        request: &DecisionRequest,
        cancellation: CancellationToken,
    ) -> Result<DecisionResponse, DecisionError> {
        self.evaluate_observed(request, cancellation, None).await
    }

    async fn evaluate_observed(
        &self,
        request: &DecisionRequest,
        cancellation: CancellationToken,
        observer: Option<&mut dyn crate::client::DecisionObserver>,
    ) -> Result<DecisionResponse, DecisionError> {
        match self {
            Self::OpenAi(client) => {
                client
                    .evaluate_observed(request, cancellation, observer)
                    .await
            }
            Self::Google(client) => {
                client
                    .evaluate_observed(request, cancellation, observer)
                    .await
            }
            Self::SystemOne(client) => {
                client
                    .evaluate_observed(request, cancellation, observer)
                    .await
            }
        }
    }
}

pub fn create_decision_client(
    config: DecisionConfig,
) -> Result<Arc<dyn DecisionClient>, DecisionError> {
    Ok(Arc::new(DecisionTransportClient::new(config)?))
}
