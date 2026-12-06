use super::*;
use microcrab_protocol::AttachmentType;

struct Declared(ToolDefinition);
#[async_trait]
impl Tool for Declared {
    fn definition(&self) -> ToolDefinition {
        self.0.clone()
    }

    async fn execute(&self, _: Value, _: ToolContext) -> Result<ToolOutput, Error> {
        Ok(ToolOutput::text("done"))
    }
}

#[test]
fn attachment_capabilities_stay_with_exact_tool_definitions() {
    let external = ToolDefinition {
        name: "external_fixture".into(),
        description: "fixture".into(),
        parameters: serde_json::json!({"type":"object"}),
        attachment_types: vec![AttachmentType::Audio, AttachmentType::Binary],
    };
    let registry = ToolRegistry::new(vec![
        ToolRegistration::External(Arc::new(Declared(external.clone()))),
        ToolRegistration::Builtin(BuiltinTool::Reference),
    ])
    .unwrap();
    let tools = registry.definitions();
    assert!(tools.contains(&external));
    let reference = tools.iter().find(|tool| tool.name == "reference").unwrap();
    assert_eq!(reference.attachment_types, [AttachmentType::Image]);
}
