use futures_util::stream;
use microcrab_embed::{
    BoxFuture, BoxStream, CancellationToken, EmbedEngine, EmbedError, EmbedModelClient,
    EmbedModelRequest, EngineConfig, ModelEvent, Usage,
};
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

pub struct ScriptedModel {
    pub turns: Mutex<VecDeque<Vec<ModelEvent>>>,
    #[allow(dead_code)]
    pub seen_requests: Arc<Mutex<Vec<EmbedModelRequest>>>,
}

impl ScriptedModel {
    pub fn new(turns: Vec<Vec<ModelEvent>>) -> Self {
        Self {
            turns: Mutex::new(turns.into_iter().collect()),
            seen_requests: Arc::new(Mutex::new(Vec::new())),
        }
    }
}

impl EmbedModelClient for ScriptedModel {
    fn stream(
        &self,
        request: EmbedModelRequest,
        _cancel: CancellationToken,
    ) -> BoxFuture<Result<BoxStream<Result<ModelEvent, EmbedError>>, EmbedError>> {
        self.seen_requests.lock().unwrap().push(request);
        let events = self.turns.lock().unwrap().pop_front().unwrap_or_else(|| {
            vec![
                ModelEvent::TextDelta {
                    text: "fallback".into(),
                },
                ModelEvent::Finished {
                    usage: Usage::default(),
                },
            ]
        });
        Box::pin(async move {
            let items: Vec<Result<ModelEvent, EmbedError>> = events.into_iter().map(Ok).collect();
            Ok(Box::pin(stream::iter(items)) as BoxStream<Result<ModelEvent, EmbedError>>)
        })
    }
}

pub fn engine_with_current_runtime() -> EmbedEngine {
    EmbedEngine::new(EngineConfig {
        runtime_handle: Some(tokio::runtime::Handle::current()),
        ..EngineConfig::default()
    })
    .expect("create EmbedEngine")
}
