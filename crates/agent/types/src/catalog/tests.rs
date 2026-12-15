use super::*;
use serde_json::json;

fn fixture() -> serde_json::Value {
    json!([
        {"name":"mixed","modes":[
            {"name":"lead","role":"main_agent","description":"","prompt":""},
            {"name":"any","role":"both","description":"","prompt":""},
            {"name":"child","role":"sub_agent","description":"","prompt":""}
        ]},
        {"name":"helper","modes":[{"name":"assist","role":"sub_agent","description":"","prompt":""}]}
    ])
}

#[test]
fn selection_filters_modes_not_components() {
    let catalog = StaticCatalog::from_json(fixture().to_string().as_bytes()).unwrap();
    assert_eq!(catalog.agents()[0].modes.len(), 3);
    let main = catalog.clone().into_main_agents();
    assert_eq!(main.len(), 1);
    assert_eq!(
        main[0]
            .modes
            .iter()
            .map(|m| m.name.as_str())
            .collect::<Vec<_>>(),
        ["lead", "any"]
    );
    let delegates = catalog.into_delegates();
    assert_eq!(
        delegates[0]
            .modes
            .iter()
            .map(|m| m.name.as_str())
            .collect::<Vec<_>>(),
        ["any", "child"]
    );
    assert_eq!(delegates[1].name, "helper");
}

#[test]
fn static_names_and_counts_respect_execution_limits() {
    let mut data = fixture();
    for bad in ["", "a b", "a.b", "a/b", &"a".repeat(65)] {
        data[0]["name"] = json!(bad);
        assert!(StaticCatalog::from_json(data.to_string().as_bytes()).is_err());
        data[0]["name"] = json!("ok");
        data[0]["modes"][0]["name"] = json!(bad);
        assert!(StaticCatalog::from_json(data.to_string().as_bytes()).is_err());
        data[0]["modes"][0]["name"] = json!("a".repeat(64));
    }
    let mut modes: Vec<_> = (0..32)
        .map(|i| {
            let mut mode = data[0]["modes"][0].clone();
            mode["name"] = json!(format!("mode_{i}"));
            mode
        })
        .collect();
    data[0]["modes"] = json!(modes);
    let mut agents: Vec<_> = (0..32)
        .map(|i| {
            let mut agent = data[0].clone();
            agent["name"] = json!(format!("agent-{i}"));
            agent
        })
        .collect();
    assert!(StaticCatalog::from_json(&serde_json::to_vec(&agents).unwrap()).is_ok());
    agents.push(data[1].clone());
    assert!(StaticCatalog::from_json(&serde_json::to_vec(&agents).unwrap()).is_err());
    modes.push(data[1]["modes"][0].clone());
    data[0]["modes"] = json!(modes);
    assert!(StaticCatalog::from_json(data.to_string().as_bytes()).is_err());
}

#[test]
fn strict_identity_only() {
    for key in ["tools", "permissions", "rules", "hints"] {
        let mut data = fixture();
        data[0]["modes"][0][key] = json!([]);
        assert!(StaticCatalog::from_json(data.to_string().as_bytes()).is_err());
    }
    let mut missing = fixture();
    missing[0]["modes"][0]
        .as_object_mut()
        .unwrap()
        .remove("role");
    assert!(StaticCatalog::from_json(missing.to_string().as_bytes()).is_err());
    let mut duplicate = fixture();
    duplicate[0]["modes"][1]["name"] = json!("lead");
    assert!(StaticCatalog::from_json(duplicate.to_string().as_bytes()).is_err());
    assert!(StaticCatalog::from_json(&vec![0; MAX_BYTES + 1]).is_err());
}

#[test]
fn loaded_identity_must_match_even_for_a_zero_tool_sub_agent() {
    let mut data = fixture();
    data.as_array_mut().unwrap().remove(0);
    let catalog = StaticCatalog::from_json(data.to_string().as_bytes()).unwrap();
    let mut loaded = [AgentInfo {
        name: "helper".into(),
        modes: vec![crate::AgentMode {
            name: "assist".into(),
            role: AgentRole::SubAgent,
            description: String::new(),
            prompt: String::new(),
            permissions: vec![],
        }],
        tools: vec![],
        variables: crate::Variable::default(),
        prompt_overrides: None,
        lifecycle_events: vec![],
        round_hooks: vec![],
        collaboration_events: vec![],
    }];
    catalog.verify_loaded(&loaded).unwrap();
    assert!(catalog.clone().into_main_agents().is_empty());
    loaded[0].modes[0].role = AgentRole::Both;
    assert!(catalog.verify_loaded(&loaded).unwrap_err().contains("role"));
    loaded[0].modes[0].role = AgentRole::SubAgent;
    loaded[0].modes[0].name = "other".into();
    assert!(
        catalog
            .verify_loaded(&loaded)
            .unwrap_err()
            .contains("absent")
    );
}

#[cfg(feature = "component-catalog")]
#[test]
fn only_one_complete_outer_section_can_identify_a_component() {
    use wasm_encoder::{Component, RawSection};
    let catalog = StaticCatalog::from_json(fixture().to_string().as_bytes()).unwrap();
    let mut inner = Component::new().finish();
    catalog.append_to(&mut inner).unwrap();
    let mut outer = Component::new();
    outer.section(&RawSection {
        id: 4,
        data: &inner,
    });
    let mut bytes = outer.finish();
    assert!(StaticCatalog::from_component(&bytes).is_err());
    catalog.append_to(&mut bytes).unwrap();
    assert_eq!(StaticCatalog::from_component(&bytes).unwrap(), catalog);
    let saved = bytes.clone();
    assert!(catalog.append_to(&mut bytes).is_err());
    assert_eq!(bytes, saved);
    assert!(StaticCatalog::from_component(&bytes[..bytes.len() - 1]).is_err());
    bytes.extend_from_slice(&inner[8..]);
    assert!(StaticCatalog::from_component(&bytes).is_err());
}
