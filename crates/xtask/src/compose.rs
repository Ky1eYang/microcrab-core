//! Build-time WebAssembly Component static composer for Core Agents (such as `universal` + `process`).
//! Consumes `outer_shell` (component defining external imports & exported world shape),
//! `auxiliary` (component exporting the helper interface), and `guest` (component importing the helper),
//! producing a single flat composed component matching `outer_shell` with zero dynamic linking.

use std::{collections::BTreeMap, error::Error};
use wasm_encoder::{
    Component, ComponentAliasSection, ComponentExportKind, ComponentExportSection,
    ComponentInstanceSection, ComponentSectionId, RawSection,
};
use wasmparser::{ComponentExternalKind, Parser, Payload};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum KindKey {
    Module,
    Func,
    Value,
    Type,
    Instance,
    Component,
}

fn kind_key(kind: ComponentExternalKind) -> KindKey {
    match kind {
        ComponentExternalKind::Module => KindKey::Module,
        ComponentExternalKind::Func => KindKey::Func,
        ComponentExternalKind::Value => KindKey::Value,
        ComponentExternalKind::Type => KindKey::Type,
        ComponentExternalKind::Instance => KindKey::Instance,
        ComponentExternalKind::Component => KindKey::Component,
    }
}

enum PrefixEvent {
    Import(String, ComponentExternalKind),
    Alias(ComponentExternalKind),
    Types(u32),
}

struct ScannedComponent {
    prefix_sections: Vec<(u8, std::ops::Range<usize>)>,
    prefix_events: Vec<PrefixEvent>,
    imports: Vec<(String, ComponentExternalKind)>,
    exports: Vec<(String, ComponentExternalKind)>,
}

fn scan(bytes: &[u8]) -> Result<ScannedComponent, Box<dyn Error>> {
    let mut prefix_sections = Vec::new();
    let mut prefix_events = Vec::new();
    let mut imports = Vec::new();
    let mut exports = Vec::new();
    let mut depth = 0usize;
    let mut ended_prefix = false;

    for payload in Parser::new(0).parse_all(bytes) {
        let payload = payload?;
        match payload {
            Payload::Version { encoding, .. } => {
                if depth == 0 && encoding != wasmparser::Encoding::Component {
                    return Err("expected WebAssembly Component binary".into());
                }
            }
            Payload::ModuleSection { .. } | Payload::ComponentSection { .. } => {
                if depth == 0 {
                    ended_prefix = true;
                }
                depth += 1;
            }
            Payload::End(_) => {
                depth = depth.saturating_sub(1);
            }
            Payload::ComponentTypeSection(reader) if depth == 0 && !ended_prefix => {
                prefix_sections.push((ComponentSectionId::Type.into(), reader.range()));
                prefix_events.push(PrefixEvent::Types(reader.count()));
            }
            Payload::ComponentAliasSection(reader) if depth == 0 && !ended_prefix => {
                prefix_sections.push((ComponentSectionId::Alias.into(), reader.range()));
                for alias in reader {
                    match alias? {
                        wasmparser::ComponentAlias::InstanceExport { kind, .. } => {
                            prefix_events.push(PrefixEvent::Alias(kind));
                        }
                        wasmparser::ComponentAlias::CoreInstanceExport { .. } => {}
                        wasmparser::ComponentAlias::Outer { kind, .. } => {
                            if let wasmparser::ComponentOuterAliasKind::Type = kind {
                                prefix_events.push(PrefixEvent::Alias(ComponentExternalKind::Type));
                            }
                        }
                    }
                }
            }
            Payload::ComponentImportSection(reader) if depth == 0 => {
                if ended_prefix {
                    return Err("component import section appeared after body".into());
                }
                prefix_sections.push((ComponentSectionId::Import.into(), reader.range()));
                for import in reader {
                    let import = import?;
                    let kind = import.ty.kind();
                    let name = import.name.0.to_owned();
                    prefix_events.push(PrefixEvent::Import(name.clone(), kind));
                    imports.push((name, kind));
                }
            }
            Payload::ComponentExportSection(reader) if depth == 0 => {
                ended_prefix = true;
                for export in reader {
                    let export = export?;
                    exports.push((export.name.0.to_owned(), export.kind));
                }
            }
            Payload::CustomSection(_) => {}
            _ if depth == 0 => {
                ended_prefix = true;
            }
            _ => {}
        }
    }

    Ok(ScannedComponent {
        prefix_sections,
        prefix_events,
        imports,
        exports,
    })
}

fn to_enc_kind(kind: ComponentExternalKind) -> ComponentExportKind {
    match kind {
        ComponentExternalKind::Module => ComponentExportKind::Module,
        ComponentExternalKind::Func => ComponentExportKind::Func,
        ComponentExternalKind::Value => ComponentExportKind::Value,
        ComponentExternalKind::Type => ComponentExportKind::Type,
        ComponentExternalKind::Instance => ComponentExportKind::Instance,
        ComponentExternalKind::Component => ComponentExportKind::Component,
    }
}

pub(crate) fn compose(
    outer_shell: &[u8],
    auxiliary: &[u8],
    guest: &[u8],
) -> Result<Vec<u8>, Box<dyn Error>> {
    let outer_scan = scan(outer_shell)?;
    let aux_scan = scan(auxiliary)?;
    let guest_scan = scan(guest)?;

    let mut out = Component::new();

    // 1. Preserve outer_shell type + import definitions intact.
    for (id, range) in &outer_scan.prefix_sections {
        out.section(&RawSection {
            id: *id,
            data: &outer_shell[range.clone()],
        });
    }

    // Track outer import indices per external kind.
    let mut outer_imports: BTreeMap<(KindKey, String), u32> = BTreeMap::new();
    let mut next_func = 0u32;
    let mut next_instance = 0u32;
    let mut next_type = 0u32;
    let mut next_module = 0u32;
    let mut next_component = 0u32;
    let mut next_value = 0u32;
    let alloc_idx = |kind: ComponentExternalKind,
                     f: &mut u32,
                     i: &mut u32,
                     t: &mut u32,
                     m: &mut u32,
                     c: &mut u32,
                     v: &mut u32|
     -> u32 {
        let slot = match kind {
            ComponentExternalKind::Func => f,
            ComponentExternalKind::Instance => i,
            ComponentExternalKind::Type => t,
            ComponentExternalKind::Module => m,
            ComponentExternalKind::Component => c,
            ComponentExternalKind::Value => v,
        };
        let idx = *slot;
        *slot += 1;
        idx
    };

    for event in &outer_scan.prefix_events {
        match event {
            PrefixEvent::Types(count) => next_type += *count,
            PrefixEvent::Alias(kind) => {
                let _ = alloc_idx(
                    *kind,
                    &mut next_func,
                    &mut next_instance,
                    &mut next_type,
                    &mut next_module,
                    &mut next_component,
                    &mut next_value,
                );
            }
            PrefixEvent::Import(name, kind) => {
                let idx = alloc_idx(
                    *kind,
                    &mut next_func,
                    &mut next_instance,
                    &mut next_type,
                    &mut next_module,
                    &mut next_component,
                    &mut next_value,
                );
                outer_imports.insert((kind_key(*kind), name.clone()), idx);
            }
        }
    }

    // 2. Embed nested auxiliary (comp 0) and guest (comp 1).
    let aux_comp_idx = next_component;
    next_component += 1;
    out.section(&RawSection {
        id: ComponentSectionId::Component.into(),
        data: auxiliary,
    });

    let guest_comp_idx = next_component;
    next_component += 1;
    out.section(&RawSection {
        id: ComponentSectionId::Component.into(),
        data: guest,
    });

    // 3. Instantiate auxiliary using matching outer imports.
    let aux_inst_idx = next_instance;
    next_instance += 1;
    let mut aux_args: Vec<(String, ComponentExportKind, u32)> =
        Vec::with_capacity(aux_scan.imports.len());
    for (name, kind) in &aux_scan.imports {
        let idx = outer_imports
            .get(&(kind_key(*kind), name.clone()))
            .copied()
            .ok_or_else(|| format!("missing outer import `{name}` ({kind:?}) for auxiliary"))?;
        aux_args.push((name.clone(), to_enc_kind(*kind), idx));
    }
    let mut inst_sec = ComponentInstanceSection::new();
    inst_sec.instantiate(
        aux_comp_idx,
        aux_args
            .iter()
            .map(|(n, k, i)| (n.as_str(), *k, *i)),
    );
    out.section(&inst_sec);

    // 4. Alias auxiliary exports so guest can consume them alongside outer imports.
    let mut aux_exports: BTreeMap<(KindKey, String), u32> = BTreeMap::new();
    let mut alias_sec = ComponentAliasSection::new();
    for (name, kind) in &aux_scan.exports {
        let aliased_idx = alloc_idx(
            *kind,
            &mut next_func,
            &mut next_instance,
            &mut next_type,
            &mut next_module,
            &mut next_component,
            &mut next_value,
        );
        alias_sec.alias(wasm_encoder::Alias::InstanceExport {
            instance: aux_inst_idx,
            kind: to_enc_kind(*kind),
            name: name.as_str(),
        });
        aux_exports.insert((kind_key(*kind), name.clone()), aliased_idx);
    }
    if !aux_scan.exports.is_empty() {
        out.section(&alias_sec);
    }

    // 5. Instantiate guest using outer imports or aliased auxiliary exports.
    let guest_inst_idx = next_instance;
    next_instance += 1;
    let mut guest_args: Vec<(String, ComponentExportKind, u32)> =
        Vec::with_capacity(guest_scan.imports.len());
    for (name, kind) in &guest_scan.imports {
        let idx = aux_exports
            .get(&(kind_key(*kind), name.clone()))
            .or_else(|| outer_imports.get(&(kind_key(*kind), name.clone())))
            .copied()
            .ok_or_else(|| format!("missing import `{name}` ({kind:?}) for guest"))?;
        guest_args.push((name.clone(), to_enc_kind(*kind), idx));
    }
    let mut guest_inst_sec = ComponentInstanceSection::new();
    guest_inst_sec.instantiate(
        guest_comp_idx,
        guest_args
            .iter()
            .map(|(n, k, i)| (n.as_str(), *k, *i)),
    );
    out.section(&guest_inst_sec);

    // 6. Alias & re-export all guest exports (preserving outer_shell's Func + Instance contract).
    let mut exp_alias_sec = ComponentAliasSection::new();
    let mut exp_sec = ComponentExportSection::new();
    let mut export_count = 0usize;
    for (name, kind) in &guest_scan.exports {
        if !outer_scan
            .exports
            .iter()
            .any(|(en, ek)| en == name && ek == kind)
        {
            continue;
        }
        let enc_kind = to_enc_kind(*kind);
        let idx = alloc_idx(
            *kind,
            &mut next_func,
            &mut next_instance,
            &mut next_type,
            &mut next_module,
            &mut next_component,
            &mut next_value,
        );
        exp_alias_sec.alias(wasm_encoder::Alias::InstanceExport {
            instance: guest_inst_idx,
            kind: enc_kind,
            name: name.as_str(),
        });
        exp_sec.export(name.as_str(), enc_kind, idx, None);
        export_count += 1;
    }
    if export_count == 0 {
        return Err("composed component has zero matching exports".into());
    }
    out.section(&exp_alias_sec);
    out.section(&exp_sec);

    Ok(out.finish())
}
