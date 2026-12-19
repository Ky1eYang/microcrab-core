//! A shareable execution handle, assembled after owner-specific catalog lookup.
//! HTTP endpoints, credentials and headers live solely inside the validated transport.
use microcrab_decision_transport::{
    DecisionClient, DecisionConfig, DecisionError, create_decision_client,
};
use microcrab_generate_transport::{
    Client, Error, OpenAiCompatibleRequestOptions, TransportClient, TransportConfig,
};
use std::sync::Arc;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModelProtocol {
    Generate(microcrab_generate_transport::Protocol),
    Decision(microcrab_decision_transport::DecisionProtocol),
}

/// A display summary, never an authorization, routing or cache key. Custom clients can be opaque.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModelIdentity {
    pub protocol: ModelProtocol,
    pub model: String,
    pub variant: Option<String>,
}

/// Cloning shares the same configured transport. Never serialize this capability.
pub struct Model<C: ?Sized> {
    identity: Option<Arc<ModelIdentity>>,
    max_output_tokens: Option<u32>,
    client: Arc<C>,
}

impl<C: ?Sized> Clone for Model<C> {
    fn clone(&self) -> Self {
        Self {
            identity: self.identity.clone(),
            max_output_tokens: self.max_output_tokens,
            client: self.client.clone(),
        }
    }
}

impl<C: ?Sized> std::fmt::Debug for Model<C> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Model")
            .field("identity", &self.identity)
            .field("max_output_tokens", &self.max_output_tokens)
            .finish_non_exhaustive()
    }
}

impl<C: ?Sized> Model<C> {
    fn injected(client: Arc<C>) -> Self {
        Self {
            identity: None,
            max_output_tokens: None,
            client,
        }
    }

    pub fn with_max_output_tokens(mut self, max_output_tokens: Option<u32>) -> Self {
        self.max_output_tokens = max_output_tokens;
        self
    }

    pub fn max_output_tokens(&self) -> Option<u32> {
        self.max_output_tokens
    }

    pub fn identity(&self) -> Option<&ModelIdentity> {
        self.identity.as_deref()
    }

    pub fn client(&self) -> Arc<C> {
        self.client.clone()
    }
}

impl Model<dyn Client> {
    pub fn from_client(client: Arc<dyn Client>) -> Self {
        Self::injected(client)
    }

    pub fn from_client_with_identity(client: Arc<dyn Client>, identity: ModelIdentity) -> Self {
        Self {
            identity: Some(Arc::new(identity)),
            max_output_tokens: None,
            client,
        }
    }
}

impl Model<TransportClient> {
    pub fn generate(
        config: TransportConfig,
        options: OpenAiCompatibleRequestOptions,
    ) -> Result<Self, Error> {
        let identity = ModelIdentity {
            protocol: ModelProtocol::Generate(config.protocol),
            model: config.model.clone(),
            variant: options.reasoning_effort.clone(),
        };
        let client = TransportClient::new(config)?.with_request_options(options)?;
        Ok(Self {
            identity: Some(Arc::new(identity)),
            max_output_tokens: None,
            client: Arc::new(client),
        })
    }

    pub fn into_generate(self) -> Model<dyn Client> {
        Model {
            identity: self.identity,
            max_output_tokens: self.max_output_tokens,
            client: self.client,
        }
    }
}

impl Model<dyn DecisionClient> {
    pub fn from_decision_client(client: Arc<dyn DecisionClient>) -> Self {
        Self::injected(client)
    }

    pub fn from_decision_client_with_identity(
        client: Arc<dyn DecisionClient>,
        identity: ModelIdentity,
    ) -> Self {
        Self {
            identity: Some(Arc::new(identity)),
            max_output_tokens: None,
            client,
        }
    }

    pub fn decision(config: DecisionConfig) -> Result<Self, DecisionError> {
        let identity = ModelIdentity {
            protocol: ModelProtocol::Decision(config.protocol),
            model: config.model.clone(),
            variant: None,
        };
        Ok(Self {
            identity: Some(Arc::new(identity)),
            max_output_tokens: None,
            client: create_decision_client(config)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn model_assembly_preserves_identity_without_exposing_transport_material() {
        let config = serde_json::json!({
            "endpoint": "https://example.invalid/private",
            "model": "test",
            "api_key": "sentinel-secret",
            "headers": {"x-test": "sentinel-header"}
        });
        let model = Model::generate(
            serde_json::from_value(config.clone()).unwrap(),
            Default::default(),
        )
        .unwrap()
        .into_generate();
        let decision = Model::decision(serde_json::from_value(config.clone()).unwrap()).unwrap();
        assert!(Arc::ptr_eq(&model.client(), &model.clone().client()));
        assert!(Arc::ptr_eq(&decision.client(), &decision.clone().client()));
        assert_eq!(model.identity().unwrap().model, "test");
        let debug = format!("{model:?} {decision:?}");
        assert!(!debug.contains("private") && !debug.contains("sentinel"));
        let mut invalid = config;
        invalid["headers"]["x-test"] = "bad\nheader".into();
        assert!(
            Model::generate(
                serde_json::from_value(invalid.clone()).unwrap(),
                Default::default()
            )
            .is_err()
        );
        assert!(Model::decision(serde_json::from_value(invalid).unwrap()).is_err());
    }
}

/// Main is required. Empty overrides resolve at issue time against the issuing epoch.
#[derive(Clone)]
pub struct SessionModels {
    pub main: Model<dyn Client>,
    pub roles: ModelRoles,
}

#[derive(Clone)]
pub enum DecisionModel {
    Native(Model<dyn DecisionClient>),
    Generate(Model<dyn Client>),
}

#[derive(Default, Clone)]
pub struct ModelRoles {
    pub functional_generate: Option<Model<dyn Client>>,
    pub delegate_generate: Option<Model<dyn Client>>,
    pub functional_decision: Option<DecisionModel>,
}

impl SessionModels {
    pub fn new(main: Model<dyn Client>) -> Self {
        Self {
            main,
            roles: ModelRoles::default(),
        }
    }
}

impl ModelRoles {
    pub fn functional(&self, main: impl FnOnce() -> Arc<dyn Client>) -> Arc<dyn Client> {
        self.functional_generate
            .as_ref()
            .map(Model::client)
            .unwrap_or_else(main)
    }

    pub fn delegate(&self, main: impl FnOnce() -> Arc<dyn Client>) -> Arc<dyn Client> {
        self.delegate_generate
            .as_ref()
            .map(Model::client)
            .unwrap_or_else(main)
    }
}
