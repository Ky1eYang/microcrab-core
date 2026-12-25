use super::*;
use serde_json::json;

fn proven(binding: Option<&ExternalInputBinding>) -> OperationReceipt {
    let mut queue = queued();
    let carrier = queue.pending.pop().unwrap();
    OperationReceipt::new(
        &ReceiptIndex::default(),
        &carrier,
        DurableInbox::digest(&carrier).unwrap(),
        Some(&ExternalCredentialIncarnation::new([9; 32])),
        binding,
    )
    .unwrap()
}

#[test]
fn bound_admission_proves_the_exact_input_after_carrier_removal() {
    let proof = ExternalCredentialIncarnation::new([9; 32]);
    let binding =
        ExternalInputBinding::new(ExternalOperationMode::Derived, "same body".into(), [3; 32])
            .unwrap();
    let mut row = proven(Some(&binding));
    assert_eq!(row.digest, queued().receipts[0].digest);
    let original = row
        .authenticated_external_operation("speaker", &proof)
        .unwrap()
        .unwrap();
    assert_eq!(original.binding.as_ref(), Some(&binding));
    assert!(original.dialogue.is_some());
    row.receipt.status = DeliveryStatus::Consumed;
    let bytes = serde_json::to_string(&row).unwrap();
    assert!(!bytes.contains("accepted"));
    assert!(!bytes.contains(&"09".repeat(32)));
    assert!(!format!("{row:?}").contains("same body"));
    let restored: OperationReceipt = serde_json::from_str(&bytes).unwrap();
    let authorized = restored
        .authenticated_external_operation("speaker", &proof)
        .unwrap()
        .unwrap();
    assert_eq!(authorized.dialogue, original.dialogue);
    assert_eq!(authorized.receipt.status, DeliveryStatus::Consumed);
    assert!(
        restored
            .matches_external_input("speaker", "accepted", &binding)
            .unwrap()
    );
    assert!(
        !restored
            .matches_external_input("speaker", "accepted ", &binding)
            .unwrap()
    );
    assert!(
        !restored
            .matches_unbound_external_input("speaker", "accepted")
            .unwrap()
    );
    for change in [
        ExternalInputBinding::new(ExternalOperationMode::Derived, "same body".into(), [4; 32]),
        ExternalInputBinding::new(ExternalOperationMode::Derived, "other id".into(), [3; 32]),
        ExternalInputBinding::new(ExternalOperationMode::Explicit, "same body".into(), [3; 32]),
    ] {
        assert!(
            !restored
                .matches_external_input("speaker", "accepted", &change.unwrap())
                .unwrap()
        );
    }
    assert!(
        restored
            .authenticated_external_operation("other", &proof)
            .unwrap()
            .is_none()
    );
    assert!(
        restored
            .authenticated_external_operation(
                "speaker",
                &ExternalCredentialIncarnation::new([10; 32])
            )
            .unwrap()
            .is_none()
    );

    // A damaged row cannot be reinterpreted as an older authenticated proof.
    let original = serde_json::to_value(&restored).unwrap();
    for (path, value) in [
        ("/receipt/ordinal", json!(2)),
        ("/receipt/operation_id", json!("changed")),
        ("/digest", json!("0".repeat(64))),
        ("/dialogue/binding/mode", json!("explicit")),
        ("/dialogue/binding/correlation", json!("replacement")),
        ("/dialogue/binding/digest/0", json!(9)),
    ] {
        let mut altered = original.clone();
        *altered.pointer_mut(path).unwrap() = value;
        let row: OperationReceipt = serde_json::from_value(altered).unwrap();
        assert!(
            row.authenticated_external_operation("speaker", &proof)
                .unwrap()
                .is_none()
        );
    }
    let mut aliasless = original.clone();
    aliasless["dialogue"]
        .as_object_mut()
        .unwrap()
        .remove("alias");
    let aliasless: OperationReceipt = serde_json::from_value(aliasless).unwrap();
    assert!(
        aliasless
            .authenticated_external_operation("speaker", &proof)
            .is_err()
    );
    let mut stripped = original.clone();
    stripped["dialogue"]
        .as_object_mut()
        .unwrap()
        .remove("binding");
    let stripped: OperationReceipt = serde_json::from_value(stripped).unwrap();
    assert!(
        stripped
            .authenticated_external_operation("speaker", &proof)
            .unwrap()
            .is_none()
    );
    for (path, value) in [
        ("/dialogue/binding", json!(null)),
        ("/dialogue/binding/version", json!(2)),
        ("/dialogue/binding/mode", json!("unknown")),
        ("/dialogue/binding/correlation", json!("")),
        ("/dialogue/binding/digest", json!([7])),
        ("/dialogue/alias", json!("")),
        ("/dialogue/alias", json!(null)),
    ] {
        let mut altered = original.clone();
        *altered.pointer_mut(path).unwrap() = value;
        assert!(serde_json::from_value::<OperationReceipt>(altered).is_err());
    }
}

#[test]
fn legacy_aliasless_observation_requires_independent_original_credential_evidence() {
    let proof = ExternalCredentialIncarnation::new([9; 32]);
    assert!(
        queued().receipts[0]
            .authenticated_external_operation("speaker", &proof)
            .unwrap()
            .is_none()
    );
    let legacy = proven(None);
    assert!(
        legacy
            .matches_unbound_external_input("speaker", "accepted")
            .unwrap()
    );
    let original = legacy
        .authenticated_external_operation("speaker", &proof)
        .unwrap()
        .unwrap();
    assert!(original.dialogue.is_some() && original.binding.is_none());
    let mut wire = serde_json::to_value(&legacy).unwrap();
    assert!(wire["dialogue"].get("binding").is_none());
    wire["dialogue"].as_object_mut().unwrap().remove("alias");
    let retained: OperationReceipt = serde_json::from_value(wire.clone()).unwrap();
    let observation = retained
        .authenticated_external_operation("speaker", &proof)
        .unwrap()
        .unwrap();
    assert!(observation.dialogue.is_none() && observation.binding.is_none());
    assert_eq!(observation.receipt, legacy.receipt);
    assert!(
        retained
            .authenticated_external_operation(
                "speaker",
                &ExternalCredentialIncarnation::new([10; 32])
            )
            .unwrap()
            .is_none()
    );
    assert!(
        !retained
            .matches_unbound_external_input("speaker", "accepted")
            .unwrap()
    );
    assert_eq!(serde_json::to_value(&retained).unwrap(), wire);
}

#[test]
fn external_correlation_is_exact_and_bounded_in_bytes() {
    let make = |correlation| {
        ExternalInputBinding::new(ExternalOperationMode::Explicit, correlation, [1; 32])
    };
    for invalid in [
        String::new(),
        "   ".into(),
        "x\n".into(),
        "a".repeat(257),
        "\u{00e9}".repeat(129),
    ] {
        assert!(make(invalid).is_err());
    }
    assert_eq!(
        make("\u{00e9}".repeat(128)).unwrap().correlation().len(),
        256
    );
    assert_eq!(make(" x ".into()).unwrap().correlation(), " x ");
}
