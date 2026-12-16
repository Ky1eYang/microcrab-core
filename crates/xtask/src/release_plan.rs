//! Per-crate SemVer policy validation and incremental topological crates.io release planning.
use crate::workspace;
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    error::Error,
    fs,
    path::{Path, PathBuf},
    process::Command,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct SemVer {
    major: u64,
    minor: u64,
    patch: u64,
}

impl SemVer {
    fn parse(raw: &str) -> Result<Self, String> {
        let core = raw.split(['-', '+']).next().unwrap_or(raw);
        let mut parts = core.split('.');
        let major = parts
            .next()
            .ok_or_else(|| format!("invalid SemVer {raw:?}"))?
            .parse::<u64>()
            .map_err(|_| format!("invalid SemVer major in {raw:?}"))?;
        let minor = parts
            .next()
            .ok_or_else(|| format!("invalid SemVer {raw:?}"))?
            .parse::<u64>()
            .map_err(|_| format!("invalid SemVer minor in {raw:?}"))?;
        let patch = parts
            .next()
            .ok_or_else(|| format!("invalid SemVer {raw:?}"))?
            .parse::<u64>()
            .map_err(|_| format!("invalid SemVer patch in {raw:?}"))?;
        if parts.next().is_some() {
            return Err(format!("invalid SemVer {raw:?}"));
        }
        Ok(Self {
            major,
            minor,
            patch,
        })
    }

    fn caret_matches(floor: Self, candidate: Self) -> bool {
        if candidate < floor {
            return false;
        }
        if floor.major > 0 {
            candidate.major == floor.major
        } else if floor.minor > 0 {
            candidate.major == 0 && candidate.minor == floor.minor
        } else {
            candidate.major == 0 && candidate.minor == 0 && candidate.patch == floor.patch
        }
    }
}

#[derive(Clone, Debug)]
struct InternalDep {
    name: String,
    req: String,
    kind: Option<String>,
}

#[derive(Clone, Debug)]
struct CrateInfo {
    name: String,
    version: String,
    semver: SemVer,
    publishable: bool,
    manifest_dir: PathBuf,
    internal_deps: Vec<InternalDep>,
}

pub(crate) fn help() {
    println!(
        "cargo xtask release-plan [--check-only] [--all] [--base REF] [--crates A,B] [--emit-names]"
    );
}

pub(crate) fn run(mut args: impl Iterator<Item = String>) -> Result<(), Box<dyn Error>> {
    let mut check_only = false;
    let mut include_all = false;
    let mut emit_names = false;
    let mut base_ref: Option<String> = None;
    let mut selected_crates: Option<BTreeSet<String>> = None;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--check-only" => check_only = true,
            "--all" => include_all = true,
            "--emit-names" => emit_names = true,
            "--base" => {
                base_ref = Some(args.next().ok_or("missing REF after --base")?);
            }
            "--crates" => {
                let raw = args.next().ok_or("missing CSV after --crates")?;
                let set: BTreeSet<String> = raw
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .collect();
                if set.is_empty() {
                    return Err("--crates must list at least one crate name".into());
                }
                selected_crates = Some(set);
            }
            "--help" | "-h" => {
                help();
                return Ok(());
            }
            other => return Err(format!("unknown release-plan option {other:?}").into()),
        }
    }

    let root = workspace::root()?;
    check_workspace_manifest(&root)?;
    let crates = load_workspace_crates(&root)?;
    validate_policy(&crates)?;
    let stages = topological_stages(&crates)?;

    if let Some(ref wanted) = selected_crates {
        validate_selected_crates(&crates, wanted)?;
    }

    if check_only {
        let count: usize = stages.iter().map(Vec::len).sum();
        println!(
            "release-plan: verified {count} publishable crates across {} stages",
            stages.len()
        );
        return Ok(());
    }

    let mut publish_queue = Vec::new();
    if !emit_names {
        println!(
            "{:<6} {:<30} {:<10} {:<34} {}",
            "STAGE", "CRATE", "VERSION", "BASELINE", "STATUS"
        );
    }
    for (idx, stage) in stages.iter().enumerate() {
        let stage_no = idx + 1;
        for name in stage {
            if let Some(ref wanted) = selected_crates
                && !wanted.contains(name)
            {
                continue;
            }
            let info = &crates[name];
            let (baseline, status, should_publish) = if selected_crates.is_some() {
                ("(selected)".into(), "selected".into(), true)
            } else {
                inspect_crate_status(&root, info, base_ref.as_deref())?
            };
            if !emit_names {
                println!(
                    "{:<6} {:<30} {:<10} {:<34} {}",
                    stage_no, info.name, info.version, baseline, status
                );
            }
            if include_all || should_publish {
                publish_queue.push((info.name.clone(), info.version.clone()));
            }
        }
    }

    if emit_names {
        for (name, version) in publish_queue {
            println!("{name} {version}");
        }
        return Ok(());
    }

    if publish_queue.is_empty() {
        println!(
            "\nNo crates require publishing (pass --all to print the full topological order)."
        );
    } else {
        println!(
            "\nSuggested topological publish commands ({} crates):",
            publish_queue.len()
        );
        for (name, _) in publish_queue {
            println!("  cargo publish -p {name} --locked");
        }
    }
    Ok(())
}

fn validate_selected_crates(
    crates: &BTreeMap<String, CrateInfo>,
    wanted: &BTreeSet<String>,
) -> Result<(), Box<dyn Error>> {
    for name in wanted {
        match crates.get(name) {
            None => return Err(format!("unknown workspace crate {name:?}").into()),
            Some(info) if !info.publishable => {
                return Err(format!("crate {name:?} has publish = false").into());
            }
            Some(_) => {}
        }
    }
    Ok(())
}

fn check_workspace_manifest(root: &Path) -> Result<(), Box<dyn Error>> {
    let manifest_path = root.join("Cargo.toml");
    let content = fs::read_to_string(&manifest_path)?;
    if workspace_package_defines_version(&content) {
        return Err(
            "root Cargo.toml [workspace.package] must not define `version`; publishable crates own independent SemVer versions"
                .into(),
        );
    }
    Ok(())
}

fn workspace_package_defines_version(toml_text: &str) -> bool {
    let mut in_workspace_package = false;
    for raw_line in toml_text.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') {
            in_workspace_package = line == "[workspace.package]";
            continue;
        }
        if in_workspace_package
            && let Some((key, _)) = line.split_once('=')
            && key.trim() == "version"
        {
            return true;
        }
    }
    false
}

fn load_workspace_crates(root: &Path) -> Result<BTreeMap<String, CrateInfo>, Box<dyn Error>> {
    let output = Command::new("cargo")
        .args([
            "metadata",
            "--no-deps",
            "--format-version",
            "1",
            "--offline",
        ])
        .current_dir(root)
        .output()?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("cargo metadata failed: {stderr}").into());
    }
    let meta: Value = serde_json::from_slice(&output.stdout)?;
    let packages = meta["packages"]
        .as_array()
        .ok_or("cargo metadata missing packages array")?;

    let mut member_names = BTreeSet::new();
    for pkg in packages {
        if let Some(name) = pkg["name"].as_str() {
            member_names.insert(name.to_owned());
        }
    }

    let mut result = BTreeMap::new();
    for pkg in packages {
        let name = pkg["name"]
            .as_str()
            .ok_or("package missing name")?
            .to_owned();
        let version = pkg["version"]
            .as_str()
            .ok_or("package missing version")?
            .to_owned();
        let semver = SemVer::parse(&version)?;
        let publishable = match &pkg["publish"] {
            Value::Null => true,
            Value::Array(registries) => !registries.is_empty(),
            _ => true,
        };
        let manifest_path = PathBuf::from(
            pkg["manifest_path"]
                .as_str()
                .ok_or("package missing manifest_path")?,
        );
        let manifest_dir = manifest_path
            .parent()
            .ok_or("manifest_path missing parent")?
            .to_path_buf();

        let mut internal_deps = Vec::new();
        if let Some(deps) = pkg["dependencies"].as_array() {
            for dep in deps {
                let dep_name = dep["name"].as_str().unwrap_or("");
                if !member_names.contains(dep_name) {
                    continue;
                }
                let req = dep["req"].as_str().unwrap_or("").to_owned();
                let kind = dep["kind"].as_str().map(str::to_owned);
                internal_deps.push(InternalDep {
                    name: dep_name.to_owned(),
                    req,
                    kind,
                });
            }
        }

        result.insert(
            name.clone(),
            CrateInfo {
                name,
                version,
                semver,
                publishable,
                manifest_dir,
                internal_deps,
            },
        );
    }

    Ok(result)
}

fn validate_policy(crates: &BTreeMap<String, CrateInfo>) -> Result<(), Box<dyn Error>> {
    let mut errors = Vec::new();

    for info in crates.values().filter(|c| c.publishable) {
        for dep in &info.internal_deps {
            let is_dev = dep.kind.as_deref() == Some("dev");
            let Some(target) = crates.get(&dep.name) else {
                continue;
            };
            if !is_dev && !target.publishable {
                errors.push(format!(
                    "{} depends on non-publishable workspace crate {}",
                    info.name, target.name
                ));
                continue;
            }
            if is_dev {
                continue;
            }
            if let Err(msg) = validate_caret_req(&dep.req, target.semver) {
                errors.push(format!(
                    "{} -> {} (req {:?}, workspace {}): {msg}",
                    info.name, target.name, dep.req, target.version
                ));
            }
        }
    }

    if !errors.is_empty() {
        return Err(format!("version policy violations:\n  - {}", errors.join("\n  - ")).into());
    }
    Ok(())
}

fn validate_caret_req(req: &str, target_version: SemVer) -> Result<(), String> {
    let trimmed = req.trim();
    if trimmed.is_empty() || trimmed == "*" {
        return Err("wildcard or empty internal dependency version is forbidden".into());
    }
    if trimmed.starts_with('=') {
        return Err(
            "exact `=` internal dependency pins forbid patch upgrades; use caret floors".into(),
        );
    }
    let bare = trimmed.strip_prefix('^').unwrap_or(trimmed);
    let floor = SemVer::parse(bare)?;
    if !SemVer::caret_matches(floor, target_version) {
        return Err(format!(
            "requirement {trimmed:?} is incompatible with current workspace version {}.{}.{}",
            target_version.major, target_version.minor, target_version.patch
        ));
    }
    Ok(())
}

fn topological_stages(
    crates: &BTreeMap<String, CrateInfo>,
) -> Result<Vec<Vec<String>>, Box<dyn Error>> {
    let publishable: BTreeSet<String> = crates
        .values()
        .filter(|c| c.publishable)
        .map(|c| c.name.clone())
        .collect();

    let mut remaining: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for name in &publishable {
        let mut deps = BTreeSet::new();
        for dep in &crates[name].internal_deps {
            if dep.kind.as_deref() != Some("dev") && publishable.contains(&dep.name) {
                deps.insert(dep.name.clone());
            }
        }
        remaining.insert(name.clone(), deps);
    }

    let mut stages = Vec::new();
    while !remaining.is_empty() {
        let ready: Vec<String> = remaining
            .iter()
            .filter(|(_, deps)| deps.is_empty())
            .map(|(name, _)| name.clone())
            .collect();
        if ready.is_empty() {
            let stuck: Vec<String> = remaining.keys().cloned().collect();
            return Err(format!("cyclic publishable crate dependencies: {stuck:?}").into());
        }
        for name in &ready {
            remaining.remove(name);
        }
        for deps in remaining.values_mut() {
            for name in &ready {
                deps.remove(name);
            }
        }
        stages.push(ready);
    }
    Ok(stages)
}

fn inspect_crate_status(
    root: &Path,
    info: &CrateInfo,
    base_ref: Option<&str>,
) -> Result<(String, String, bool), Box<dyn Error>> {
    let rel_dir = info
        .manifest_dir
        .strip_prefix(root)
        .unwrap_or(&info.manifest_dir);
    let rel_str = rel_dir.to_string_lossy().replace('\\', "/");

    if let Some(tag) = latest_crate_tag(root, &info.name)? {
        let tag_ver = tag
            .strip_prefix(&format!("{}-v", info.name))
            .unwrap_or(&tag);
        let changed = git_path_changed(root, &tag, &rel_str)?;
        if !changed && tag_ver == info.version {
            return Ok((tag, "unchanged".into(), false));
        }
        if tag_ver != info.version {
            let status = format!("ready ({tag_ver} -> {})", info.version);
            return Ok((tag, status, true));
        }
        return Ok((tag, "changed (needs version bump)".into(), true));
    }

    if let Some(base) = base_ref {
        let changed = git_path_changed(root, base, &rel_str)?;
        let status = if changed {
            "changed since --base".to_owned()
        } else {
            "unchanged since --base".to_owned()
        };
        return Ok((base.to_owned(), status, changed));
    }

    Ok(("(no crate tag)".into(), "untagged".into(), false))
}

fn latest_crate_tag(root: &Path, crate_name: &str) -> Result<Option<String>, Box<dyn Error>> {
    let pattern = format!("{crate_name}-v*");
    let output = Command::new("git")
        .args(["tag", "--list", &pattern, "--sort=-v:refname"])
        .current_dir(root)
        .output()?;
    if !output.status.success() {
        return Ok(None);
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    Ok(stdout
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .map(str::to_owned))
}

fn git_path_changed(root: &Path, base_ref: &str, rel_path: &str) -> Result<bool, Box<dyn Error>> {
    let diff = Command::new("git")
        .args([
            "diff",
            "--name-only",
            &format!("{base_ref}..HEAD"),
            "--",
            rel_path,
        ])
        .current_dir(root)
        .output()?;
    if diff.status.success() && !String::from_utf8_lossy(&diff.stdout).trim().is_empty() {
        return Ok(true);
    }
    let status = Command::new("git")
        .args(["status", "--porcelain", "--", rel_path])
        .current_dir(root)
        .output()?;
    Ok(status.status.success() && !String::from_utf8_lossy(&status.stdout).trim().is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn caret_policy_enforces_pre_1_0_semver_and_rejects_exact_pins() {
        let v0619 = SemVer::parse("0.6.19").unwrap();
        let v0620 = SemVer::parse("0.6.20").unwrap();
        let v0700 = SemVer::parse("0.7.0").unwrap();

        assert!(validate_caret_req("^0.6.19", v0619).is_ok());
        assert!(validate_caret_req("0.6.19", v0620).is_ok());
        assert!(validate_caret_req("^0.6.19", v0700).is_err());
        assert!(validate_caret_req("=0.6.19", v0619).is_err());
        assert!(validate_caret_req("*", v0619).is_err());
    }

    #[test]
    fn workspace_manifest_guard_rejects_shared_version() {
        assert!(workspace_package_defines_version(
            "[workspace.package]\nversion = \"0.6.19\"\nedition = \"2024\"\n"
        ));
        assert!(!workspace_package_defines_version(
            "[workspace.package]\n# version = \"0.6.19\"\nedition = \"2024\"\n[workspace.dependencies]\nfoo = { version = \"1\" }\n"
        ));
    }

    #[test]
    fn topological_stages_orders_dependencies_before_dependents() {
        let mut crates = BTreeMap::new();
        for (name, deps) in [
            ("b", vec!["a"]),
            ("a", vec![]),
            ("c", vec!["b", "a"]),
            ("internal", vec!["c"]),
        ] {
            crates.insert(
                name.to_owned(),
                CrateInfo {
                    name: name.to_owned(),
                    version: "0.6.19".into(),
                    semver: SemVer::parse("0.6.19").unwrap(),
                    publishable: name != "internal",
                    manifest_dir: PathBuf::from(name),
                    internal_deps: deps
                        .into_iter()
                        .map(|d| InternalDep {
                            name: d.to_owned(),
                            req: "^0.6.19".into(),
                            kind: None,
                        })
                        .collect(),
                },
            );
        }
        let stages = topological_stages(&crates).unwrap();
        assert_eq!(stages, vec![vec!["a"], vec!["b"], vec!["c"]]);
    }
}
