//! Discover and invoke the optional travel export from the Component's actual WIT shape.
use super::RuntimeState;
use crate::Error;
use crate::runtime::journal::MutationDirection;
use wasmtime::Engine;
use wasmtime::Store;
use wasmtime::component::types::{Component, ComponentFunc, ComponentItem, Record, Type};
use wasmtime::component::{ComponentType, Instance as ComponentInstance, Lift, Lower};

#[derive(Clone, Copy, Debug, PartialEq, Eq, ComponentType, Lower, Lift)]
#[repr(u8)]
#[component(enum)]
pub(crate) enum TravelDirection {
    #[component(name = "undo")]
    Undo,
    #[component(name = "redo")]
    Redo,
}

impl From<MutationDirection> for TravelDirection {
    fn from(value: MutationDirection) -> Self {
        match value {
            MutationDirection::Undo => Self::Undo,
            MutationDirection::Redo => Self::Redo,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, ComponentType, Lower, Lift)]
#[component(record)]
pub(crate) struct TravelInvocation {
    #[component(name = "epoch-id")]
    pub(crate) epoch_id: u64,
    #[component(name = "turn-id")]
    pub(crate) turn_id: u64,
    #[component(name = "round-id")]
    pub(crate) round_id: u64,
    #[component(name = "call-id")]
    pub(crate) call_id: String,
    #[component(name = "tool-name")]
    pub(crate) tool_name: String,
}

#[derive(Clone, Debug, PartialEq, Eq, ComponentType, Lower, Lift)]
#[component(record)]
pub(crate) struct TravelEvidenceRef {
    pub(crate) sha256: String,
    pub(crate) length: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, ComponentType, Lower, Lift)]
#[component(record)]
pub(crate) struct TravelRequest {
    pub(crate) direction: TravelDirection,
    pub(crate) invocation: TravelInvocation,
    #[component(name = "arguments-json")]
    pub(crate) arguments_json: String,
    #[component(name = "result-json")]
    pub(crate) result_json: String,
    #[component(name = "before-sha256")]
    pub(crate) before_sha256: String,
    #[component(name = "after-sha256")]
    pub(crate) after_sha256: String,
    pub(crate) evidence: Vec<TravelEvidenceRef>,
}

#[derive(Clone, Debug, PartialEq, Eq, ComponentType, Lower, Lift)]
#[component(record)]
pub(crate) struct TravelFailure {
    pub(crate) code: String,
    pub(crate) message: String,
}

pub(super) fn call_travel_mutation(
    component_instance: &ComponentInstance,
    store: &mut Store<RuntimeState>,
    interface: &str,
    request: TravelRequest,
) -> wasmtime::Result<Result<(), TravelFailure>> {
    let export_idx = component_instance
        .get_export_index(&mut *store, None, interface)
        .ok_or_else(|| {
            wasmtime::Error::msg(format!("Agent component does not export {interface}"))
        })?;
    let func_idx = component_instance
        .get_export_index(&mut *store, Some(&export_idx), "travel-mutation")
        .ok_or_else(|| {
            wasmtime::Error::msg(format!(
                "Agent {interface} export is missing travel-mutation"
            ))
        })?;
    let func = component_instance
        .get_typed_func::<(TravelRequest,), (Result<(), TravelFailure>,)>(&mut *store, func_idx)?;
    let runtime = store.data().runtime.clone();
    let (result,) = super::run_async(runtime.as_ref(), async {
        store
            .run_concurrent(async |accessor| func.call_concurrent(accessor, (request,)).await)
            .await
    })??;
    Ok(result)
}

pub(super) fn discover(component: &Component, engine: &Engine) -> Result<Option<String>, Error> {
    let Some(matched) = super::find_unique_agent_interface(
        component.exports(engine).map(|(name, _)| name),
        microcrab_agent_wit::MUTATION_INTERFACE_NAME,
        "export",
    )?
    else {
        return Ok(None);
    };
    let Some(export) = component.get_export(engine, &matched) else {
        return Ok(None);
    };
    let ComponentItem::ComponentInstance(interface) = export.ty else {
        return Err(invalid());
    };
    match interface
        .get_export(engine, "travel-mutation")
        .map(|item| item.ty)
    {
        Some(ComponentItem::ComponentFunc(function)) if matches_signature(&function) => {
            Ok(Some(matched))
        }
        _ => Err(invalid()),
    }
}

fn invalid() -> Error {
    Error::wasm("Agent mutation export does not match the selected Agent ABI")
}

fn matches_signature(function: &ComponentFunc) -> bool {
    if !function.async_() || function.params().len() != 1 || function.results().len() != 1 {
        return false;
    }
    let Some(("request", Type::Record(request))) = function.params().next() else {
        return false;
    };
    let Some(Type::Result(result)) = function.results().next() else {
        return false;
    };
    let Some(Type::Record(failure)) = result.err() else {
        return false;
    };
    result.ok().is_none()
        && fields(
            &failure,
            &[("code", Type::String), ("message", Type::String)],
        )
        && matches_request(&request)
}

fn matches_request(request: &Record) -> bool {
    let mut fields = request.fields();
    let Some(direction) = fields.next() else {
        return false;
    };
    let Some(invocation) = fields.next() else {
        return false;
    };
    if direction.name != "direction"
        || !matches!(direction.ty, Type::Enum(ref choices) if choices.names().eq(["undo", "redo"]))
        || invocation.name != "invocation"
        || !matches!(invocation.ty, Type::Record(ref identity) if matches_identity(identity))
    {
        return false;
    }
    for name in [
        "arguments-json",
        "result-json",
        "before-sha256",
        "after-sha256",
    ] {
        if !fields
            .next()
            .is_some_and(|field| field.name == name && field.ty == Type::String)
        {
            return false;
        }
    }
    let Some(evidence) = fields.next() else {
        return false;
    };
    evidence.name == "evidence"
        && fields.next().is_none()
        && matches!(evidence.ty, Type::List(ref references) if matches!(references.ty(), Type::Record(ref reference)
            if self::fields(reference, &[("sha256", Type::String), ("length", Type::U64)])))
}

fn matches_identity(identity: &Record) -> bool {
    fields(
        identity,
        &[
            ("epoch-id", Type::U64),
            ("turn-id", Type::U64),
            ("round-id", Type::U64),
            ("call-id", Type::String),
            ("tool-name", Type::String),
        ],
    )
}

fn fields(record: &Record, expected: &[(&str, Type)]) -> bool {
    record
        .fields()
        .map(|field| (field.name, field.ty))
        .eq(expected.iter().cloned())
}

#[cfg(test)]
mod tests {
    #[test]
    fn discovery_validates_dynamically_compatible_mutation_versions_only() {
        let engine = wasmtime::Engine::default();
        for (interface, invalid) in [
            ("microcrab:agent/mutation@0.9.0", false),
            ("microcrab:agent/mutation@0.10.1", false),
            ("microcrab:agent/mutation@0.11.0", false),
            (microcrab_agent_wit::MUTATION_INTERFACE, true),
        ] {
            let wat = format!(
                r#"(component (instance $export) (export "{interface}" (instance $export)))"#
            );
            let bytes = wat::parse_str(wat).unwrap();
            let component = wasmtime::component::Component::new(&engine, bytes).unwrap();
            let result = super::discover(&component.component_type(), &engine);
            if invalid {
                assert!(result.is_err());
            } else {
                assert!(result.unwrap().is_none());
            }
        }
    }
}
