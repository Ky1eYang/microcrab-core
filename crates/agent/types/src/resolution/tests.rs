use super::*;
use crate::catalog::StaticCatalog;
use serde_json::json;

fn catalog() -> StaticCatalog {
    StaticCatalog::from_json(
        br#"[{"name":"editor","modes":[
        {"name":"plan","description":"Plan","prompt":"Plan.","role":"main_agent"},
        {"name":"act","description":"Act","prompt":"Act.","role":"both"}
    ]}]"#,
    )
    .unwrap()
}

#[test]
fn resolve_and_project_round_trip_without_repeating_preparation() {
    let catalog = catalog();
    let mut calls = 0;
    let mut original = None;
    let result = catalog.resolve("editor", "act", |mut agent| {
        calls += 1;
        agent
            .variables
            .inject("hints", json!([{"name":"scope","description":"Local"}]))
            .unwrap();
        agent.tools.push(
            serde_json::from_value(json!({
                "name":"run", "description":"Run", "parameters":{"type":"object"}
            }))
            .unwrap(),
        );
        agent.modes[1].permissions = serde_json::from_value(json!([
            {"tool":{"kind":"exact","value":"run"},"args":[],"action":"allow"},
            {"tool":{"kind":"exact","value":"run"},"args":[],"action":"ask"}
        ]))
        .unwrap();
        original = Some(agent.clone());
        Resolution::Degraded(agent)
    });
    let (resolved, projection) = result.unwrap();
    assert_eq!(resolved.availability, Availability::Degraded);
    let metadata = serde_json::to_value(&resolved).unwrap();
    assert!(metadata.get("tools").is_none());
    assert!(
        metadata["identity"]["modes"][1]
            .get("permissions")
            .is_none()
    );
    let mut injected = metadata.clone();
    injected["tools"] = json!([]);
    assert!(serde_json::from_value::<ResolvedAgent>(injected).is_err());
    let resolved: ResolvedAgent = serde_json::from_value(metadata).unwrap();
    let tools = serde_json::to_vec(&projection).unwrap();
    let bound = resolved
        .bind(
            &catalog.agents()[0],
            "act",
            Some(serde_json::from_slice(&tools).unwrap()),
        )
        .unwrap();
    assert_eq!(Some(bound), original);
    assert_eq!(calls, 1);
}

#[test]
fn absent_tools_and_failed_selection_grant_nothing() {
    let catalog = catalog();
    let (resolved, _) = catalog
        .resolve("editor", "plan", Resolution::Ready)
        .unwrap();
    let agent = resolved.bind(&catalog.agents()[0], "plan", None).unwrap();
    assert!(agent.tools.is_empty());
    assert!(agent.modes.iter().all(|mode| mode.permissions.is_empty()));
    let rejection = catalog.resolve("editor", "missing", |_| panic!("unexpected probe"));
    assert!(rejection.is_err());
    assert_eq!(
        catalog
            .resolve("editor", "plan", |_| Resolution::Incompatible(
                "unsupported host".into()
            ))
            .unwrap_err(),
        "unsupported host"
    );
}

#[test]
fn mismatched_selections_and_ambiguous_permissions_are_rejected() {
    let catalog = catalog();
    let expected = &catalog.agents()[0];
    let prepare = || {
        catalog
            .resolve("editor", "plan", Resolution::Ready)
            .unwrap()
    };
    let (mut resolved, projection) = prepare();
    resolved.identity.modes[1].prompt.clear();
    assert!(resolved.bind(expected, "plan", Some(projection)).is_err());
    let (resolved, projection) = prepare();
    assert!(resolved.bind(expected, "act", Some(projection)).is_err());
    for (agent, mode) in [("other", "plan"), ("editor", "act")] {
        let (resolved, mut projection) = prepare();
        projection.agent = agent.into();
        projection.mode = mode.into();
        assert!(resolved.bind(expected, "plan", Some(projection)).is_err());
    }
    for names in [vec!["missing"], vec!["act", "act"]] {
        let (resolved, mut projection) = prepare();
        projection.permissions = names
            .into_iter()
            .map(|mode| ModePermissions {
                mode: mode.into(),
                permissions: Vec::new(),
            })
            .collect();
        assert!(resolved.bind(expected, "plan", Some(projection)).is_err());
    }
}
