use super::*;
fn agent() -> AgentInfo {
    serde_json::from_value(serde_json::json!({
        "name":"fixture", "modes":[{"name":"work","role":"both","permissions":[]}],
        "tools":[{"name":"opaque_tool","description":"fixture","parameters":{"type":"object"}}],
        "variables":{}
    }))
    .unwrap()
}
#[test]
fn guest_catalog_carries_media_capabilities_on_the_tool_definition() {
    use microcrab_protocol::AttachmentType;

    let mut info = agent();
    assert!(info.tools[0].attachment_types.is_empty());
    info.tools[0].attachment_types = vec![AttachmentType::Video];
    let encoded = serde_json::to_string(&info).unwrap();
    let decoded: AgentInfo = serde_json::from_str(&encoded).unwrap();
    assert_eq!(decoded, info);
    validate_agents(&[decoded], false, false, false).unwrap();
}
