//! Creation-time prompt configuration, retained independently of mutable defaults.
use super::*;
use serde::{Deserialize, Serialize};

pub const DEFAULT_COMPACT: &str = include_str!("../../../templates/subagents/COMPACT.tmpl");
pub const DEFAULT_AUTO_COMPACT: &str =
    include_str!("../../../templates/subagents/AUTO_COMPACT.tmpl");
pub const DEFAULT_RENAME: &str = include_str!("../../../templates/subagents/RENAME.tmpl");
pub const DEFAULT_ACTION_REVIEW: &str =
    include_str!("../../../templates/subagents/ACTION_REVIEW.tmpl");
pub const MAX_PROMPT_BYTES: usize = 256 * 1024;
pub const MAX_PROMPT_CONFIG_BYTES: usize = 1024 * 1024;
pub const MAX_AGENT_PROMPT_OVERRIDE_BYTES: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PromptTemplateSource {
    #[default]
    Default,
    Agent,
    Session,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PromptProvenance {
    pub compact: PromptTemplateSource,
    pub auto_compact: PromptTemplateSource,
    pub rename: PromptTemplateSource,
    pub action_review: PromptTemplateSource,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct ExplicitPromptSlots<'a> {
    pub compact: Option<&'a str>,
    pub auto_compact: Option<&'a str>,
    pub rename: Option<&'a str>,
    pub action_review: Option<&'a str>,
}

pub fn validate_agent_prompt_overrides(
    overrides: &microcrab_agent_types::AgentPromptOverrides,
) -> Result<(), Error> {
    for (slot, template, bindings) in [
        ("compact", overrides.compact.as_deref(), &["user_input"][..]),
        ("auto_compact", overrides.auto_compact.as_deref(), &[][..]),
        ("rename", overrides.rename.as_deref(), &["user_input"][..]),
        (
            "action_review",
            overrides.action_review.as_deref(),
            crate::runtime::subagents::action_review::BINDINGS,
        ),
    ] {
        let Some(template) = template else {
            continue;
        };
        if template.trim().is_empty() {
            return Err(Error::config_with_private(
                "agent prompt override must be nonempty",
                format!("agent prompt_overrides.{slot} must be nonempty"),
            ));
        }
        if template.len() > MAX_AGENT_PROMPT_OVERRIDE_BYTES {
            return Err(Error::config_with_private(
                "agent prompt override byte limit exceeded",
                format!(
                    "agent prompt_overrides.{slot} exceeds {MAX_AGENT_PROMPT_OVERRIDE_BYTES} bytes"
                ),
            ));
        }
        crate::runtime::subagents::validate_template(template, bindings, MAX_PROMPT_CONFIG_BYTES)?;
        if slot == "action_review" {
            crate::runtime::subagents::action_review::validate_criteria_template(template)?;
        }
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PromptConfig {
    pub system_template: String,
    pub compact_template: String,
    pub auto_compact_template: String,
    pub rename_template: String,
    pub action_review_template: String,
    pub client_prompt: String,
}
impl Default for PromptConfig {
    fn default() -> Self {
        Self {
            system_template: DEFAULT_SYSTEM.into(),
            compact_template: DEFAULT_COMPACT.into(),
            auto_compact_template: DEFAULT_AUTO_COMPACT.into(),
            rename_template: DEFAULT_RENAME.into(),
            action_review_template: DEFAULT_ACTION_REVIEW.into(),
            client_prompt: String::new(),
        }
    }
}
impl PromptConfig {
    /// Empty template slots explicitly select the embedded baseline. Client text
    /// stays byte-for-byte intact; empty client text deliberately disables it.
    pub fn resolved(mut self) -> Self {
        for (slot, baseline) in [
            (&mut self.system_template, DEFAULT_SYSTEM),
            (&mut self.compact_template, DEFAULT_COMPACT),
            (&mut self.auto_compact_template, DEFAULT_AUTO_COMPACT),
            (&mut self.rename_template, DEFAULT_RENAME),
            (&mut self.action_review_template, DEFAULT_ACTION_REVIEW),
        ] {
            if slot.is_empty() {
                *slot = baseline.into();
            }
        }
        self
    }
    fn validate_bounds(&self) -> Result<(), Error> {
        let fields = [
            &self.system_template,
            &self.compact_template,
            &self.auto_compact_template,
            &self.rename_template,
            &self.action_review_template,
            &self.client_prompt,
        ];
        if fields.iter().any(|field| field.len() > MAX_PROMPT_BYTES)
            || fields.iter().map(|field| field.len()).sum::<usize>() > MAX_PROMPT_CONFIG_BYTES
        {
            return Err(Error::config("prompt configuration byte limit exceeded"));
        }
        Ok(())
    }
    /// Syntax-only validation is safe before Agent selection or durable effects.
    pub fn validate(&self) -> Result<(), Error> {
        self.validate_bounds()?;
        let config = self.clone().resolved();
        config.validate_bounds()?;
        if config.system_template.trim().is_empty() {
            return Err(Error::config("SYSTEM template must be nonempty"));
        }
        super::syntax::validate(&config.system_template)?;
        let mut engine = tera::Tera::new();
        engine.register_filter("json_encode", super::json_encode);
        engine
            .add_raw_template("SYSTEM", &config.system_template)
            .map_err(|error| {
                Error::config_with_private(
                    "SYSTEM template syntax failed",
                    format!("SYSTEM template syntax failed: {error}"),
                )
            })?;
        for (slot, template, bindings) in [
            (
                "compact",
                config.compact_template.as_str(),
                &["user_input"][..],
            ),
            (
                "auto_compact",
                config.auto_compact_template.as_str(),
                &[][..],
            ),
            (
                "rename",
                config.rename_template.as_str(),
                &["user_input"][..],
            ),
            (
                "action_review",
                config.action_review_template.as_str(),
                crate::runtime::subagents::action_review::BINDINGS,
            ),
        ] {
            crate::runtime::subagents::validate_template(
                template,
                bindings,
                MAX_PROMPT_CONFIG_BYTES,
            )?;
            if slot == "action_review" {
                crate::runtime::subagents::action_review::validate_criteria_template(template)?;
            }
        }
        Ok(())
    }
    pub fn render_system(&self, agent: Option<&AgentInfo>) -> Result<String, Error> {
        self.validate()?;
        let config = self.clone().resolved();
        super::render_with_client(&config.system_template, agent, Some(&config.client_prompt))
    }

    /// Merge Agent-declared auxiliary template overrides beneath caller-specified
    /// non-default slots (`Session > Agent > Default`). Never touches `system_template`
    /// or `client_prompt`.
    pub fn merge_agent_overrides(
        self,
        agent: Option<&AgentInfo>,
    ) -> Result<(Self, PromptProvenance), Error> {
        if let Some(overrides) = agent.and_then(|a| a.prompt_overrides.as_ref()) {
            validate_agent_prompt_overrides(overrides)?;
        }
        let mut config = self.resolved();
        let overrides = agent.and_then(|a| a.prompt_overrides.as_ref());
        let mut provenance = PromptProvenance::default();
        for (slot, baseline, agent_override, source_out) in [
            (
                &mut config.compact_template,
                DEFAULT_COMPACT,
                overrides.and_then(|o| o.compact.as_deref()),
                &mut provenance.compact,
            ),
            (
                &mut config.auto_compact_template,
                DEFAULT_AUTO_COMPACT,
                overrides.and_then(|o| o.auto_compact.as_deref()),
                &mut provenance.auto_compact,
            ),
            (
                &mut config.rename_template,
                DEFAULT_RENAME,
                overrides.and_then(|o| o.rename.as_deref()),
                &mut provenance.rename,
            ),
            (
                &mut config.action_review_template,
                DEFAULT_ACTION_REVIEW,
                overrides.and_then(|o| o.action_review.as_deref()),
                &mut provenance.action_review,
            ),
        ] {
            if *slot != baseline {
                *source_out = PromptTemplateSource::Session;
            } else if let Some(agent_tpl) = agent_override {
                *slot = agent_tpl.to_owned();
                *source_out = PromptTemplateSource::Agent;
            } else {
                *source_out = PromptTemplateSource::Default;
            }
        }
        config.validate()?;
        Ok((config, provenance))
    }

    /// Resolve auxiliary slots when explicit caller overrides distinguish `None`
    /// (inherit from Agent or Default), `Some("")` (explicit reset to Default),
    /// and `Some(nonempty)` (Session override).
    pub fn resolve_with_agent(
        mut self,
        explicit: ExplicitPromptSlots<'_>,
        agent: Option<&AgentInfo>,
    ) -> Result<(Self, PromptProvenance), Error> {
        if let Some(overrides) = agent.and_then(|a| a.prompt_overrides.as_ref()) {
            validate_agent_prompt_overrides(overrides)?;
        }
        let overrides = agent.and_then(|a| a.prompt_overrides.as_ref());
        let mut provenance = PromptProvenance::default();
        for (slot, baseline, explicit_val, agent_override, source_out) in [
            (
                &mut self.compact_template,
                DEFAULT_COMPACT,
                explicit.compact,
                overrides.and_then(|o| o.compact.as_deref()),
                &mut provenance.compact,
            ),
            (
                &mut self.auto_compact_template,
                DEFAULT_AUTO_COMPACT,
                explicit.auto_compact,
                overrides.and_then(|o| o.auto_compact.as_deref()),
                &mut provenance.auto_compact,
            ),
            (
                &mut self.rename_template,
                DEFAULT_RENAME,
                explicit.rename,
                overrides.and_then(|o| o.rename.as_deref()),
                &mut provenance.rename,
            ),
            (
                &mut self.action_review_template,
                DEFAULT_ACTION_REVIEW,
                explicit.action_review,
                overrides.and_then(|o| o.action_review.as_deref()),
                &mut provenance.action_review,
            ),
        ] {
            match explicit_val {
                Some("") => {
                    *slot = baseline.to_owned();
                    *source_out = PromptTemplateSource::Default;
                }
                Some(raw) => {
                    *slot = raw.to_owned();
                    *source_out = PromptTemplateSource::Session;
                }
                None => {
                    if let Some(agent_tpl) = agent_override {
                        *slot = agent_tpl.to_owned();
                        *source_out = PromptTemplateSource::Agent;
                    } else {
                        *slot = baseline.to_owned();
                        *source_out = PromptTemplateSource::Default;
                    }
                }
            }
        }
        let resolved = self.resolved();
        resolved.validate()?;
        Ok((resolved, provenance))
    }

    pub fn infer_provenance(&self, agent: Option<&AgentInfo>) -> PromptProvenance {
        let resolved = self.clone().resolved();
        let overrides = agent.and_then(|a| a.prompt_overrides.as_ref());
        let classify = |value: &str, baseline: &str, agent_tpl: Option<&str>| {
            if value == baseline {
                PromptTemplateSource::Default
            } else if agent_tpl == Some(value) {
                PromptTemplateSource::Agent
            } else {
                PromptTemplateSource::Session
            }
        };
        PromptProvenance {
            compact: classify(
                &resolved.compact_template,
                DEFAULT_COMPACT,
                overrides.and_then(|o| o.compact.as_deref()),
            ),
            auto_compact: classify(
                &resolved.auto_compact_template,
                DEFAULT_AUTO_COMPACT,
                overrides.and_then(|o| o.auto_compact.as_deref()),
            ),
            rename: classify(
                &resolved.rename_template,
                DEFAULT_RENAME,
                overrides.and_then(|o| o.rename.as_deref()),
            ),
            action_review: classify(
                &resolved.action_review_template,
                DEFAULT_ACTION_REVIEW,
                overrides.and_then(|o| o.action_review.as_deref()),
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn validates_all_slots_before_agent_render() {
        let mut config = PromptConfig {
            system_template: "{{ agent.required }}".into(),
            ..Default::default()
        };
        assert!(config.validate().is_ok());
        assert!(config.render_system(None).is_err());
        config.system_template = "{% if broken".into();
        assert!(config.validate().is_err());
        for slot in ["compact", "auto_compact", "rename", "action_review"] {
            let mut config = PromptConfig::default();
            match slot {
                "compact" => config.compact_template = "{{ unexpected }}".into(),
                "auto_compact" => config.auto_compact_template = "{{ user_input }}".into(),
                "rename" => config.rename_template = "{{ user_input | safe }}".into(),
                _ => config.action_review_template = "{% if tool %}unsafe{% endif %}".into(),
            }
            assert!(config.validate().is_err(), "{slot}");
        }
    }
    #[test]
    fn empty_templates_reset_and_client_bytes_are_literal() {
        let config = PromptConfig {
            system_template: String::new(),
            compact_template: String::new(),
            auto_compact_template: String::new(),
            rename_template: String::new(),
            action_review_template: String::new(),
            client_prompt: "  {{ 1 + 1 }}\n ".into(),
        }
        .resolved();
        config.validate().unwrap();
        assert_eq!(config.compact_template, DEFAULT_COMPACT);
        assert!(
            config
                .render_system(None)
                .unwrap()
                .contains("  {{ 1 + 1 }}\n ")
        );
        let empty = PromptConfig::default().render_system(None).unwrap();
        assert!(!empty.contains("# Client Instructions"));
        assert!(
            config
                .render_system(None)
                .unwrap()
                .contains("# Client Instructions")
        );
    }
    #[test]
    fn configured_review_and_auto_compact_use_original_literal_bindings() {
        use crate::runtime::subagents::{Source, prepare_configured};
        let config = PromptConfig {
            auto_compact_template: "CUSTOM AUTO".into(),
            action_review_template:
                "REVIEW {{ tool }}|{{ tool_name }}|{{ tool_description }}|{{ tool_args }}|{{ user_input }}".into(),
            ..Default::default()
        };
        config.validate().unwrap();
        let issuer = crate::context::Context::new("FROZEN".into(), vec![], 65536)
            .unwrap()
            .content(512)
            .unwrap();
        let auto =
            prepare_configured("auto_compact", Source::System, &issuer, &[], &config).unwrap();
        assert_eq!(auto.system, "FROZEN");
        assert!(
            serde_json::to_string(&auto.items)
                .unwrap()
                .contains("CUSTOM AUTO")
        );
        let criteria = crate::runtime::subagents::action_review::render_criteria(
            &config.action_review_template,
            &[
                ("tool", "read"),
                ("tool_name", "read"),
                ("tool_description", "Read bounded UTF-8 file."),
                ("tool_args", "{{ literal }}"),
                ("user_input", "{% literal %}"),
            ],
            crate::context::system::MAX_PROMPT_CONFIG_BYTES,
        )
        .unwrap();
        assert_eq!(
            criteria,
            vec!["REVIEW read|read|Read bounded UTF-8 file.|{{ literal }}|{% literal %}"]
        );
        assert_eq!(issuer.system, "FROZEN");
        assert!(
            prepare_configured("action_review", Source::System, &issuer, &[], &config).is_err()
        );
        assert!(prepare_configured("action_review", Source::User, &issuer, &[], &config).is_err());
    }
    #[test]
    fn rejects_bounds_and_blank_helpers() {
        let mut config = PromptConfig {
            client_prompt: "x".repeat(MAX_PROMPT_BYTES + 1),
            ..Default::default()
        };
        assert!(config.validate().is_err());
        config.client_prompt.clear();
        config.system_template = "  \n\t".into();
        assert!(config.validate().is_err());
        config.system_template = DEFAULT_SYSTEM.into();
        config.rename_template = "  \n".into();
        assert!(config.validate().is_err());
        let mut config = PromptConfig {
            system_template: "{% for i in range(end=100000) %}01234567890123456789{% endfor %}"
                .into(),
            ..Default::default()
        };
        assert!(config.validate().is_err());
        assert!(config.render_system(None).is_err());
        config.system_template = "x".repeat(MAX_PROMPT_BYTES);
        config.compact_template = "x".repeat(MAX_PROMPT_BYTES);
        config.auto_compact_template = "x".repeat(MAX_PROMPT_BYTES);
        config.rename_template = "x".repeat(MAX_PROMPT_BYTES);
        config.client_prompt = "x".into();
        assert!(config.validate().is_err());
    }

    #[test]
    fn agent_prompt_overrides_merge_precedence_and_validation() {
        use microcrab_agent_types::{AgentInfo, AgentPromptOverrides, Variable};

        let mut agent = AgentInfo {
            name: "memory-agent".into(),
            modes: vec![],
            tools: vec![],
            variables: Variable::default(),
            prompt_overrides: Some(AgentPromptOverrides {
                compact: Some("AGENT COMPACT {{ user_input }}".into()),
                auto_compact: Some("AGENT AUTO".into()),
                rename: None,
                action_review: Some("AGENT REVIEW {{ tool }}".into()),
            }),
            lifecycle_events: vec![],
            round_hooks: vec![],
            collaboration_events: vec![],
        };

        let (merged, prov) = PromptConfig::default()
            .merge_agent_overrides(Some(&agent))
            .unwrap();
        assert_eq!(merged.compact_template, "AGENT COMPACT {{ user_input }}");
        assert_eq!(merged.auto_compact_template, "AGENT AUTO");
        assert_eq!(merged.rename_template, DEFAULT_RENAME);
        assert_eq!(merged.action_review_template, "AGENT REVIEW {{ tool }}");
        assert_eq!(merged.system_template, DEFAULT_SYSTEM);
        assert_eq!(prov.compact, PromptTemplateSource::Agent);
        assert_eq!(prov.auto_compact, PromptTemplateSource::Agent);
        assert_eq!(prov.rename, PromptTemplateSource::Default);
        assert_eq!(prov.action_review, PromptTemplateSource::Agent);

        let session_config = PromptConfig {
            compact_template: "SESSION COMPACT {{ user_input }}".into(),
            ..Default::default()
        };
        let (merged, prov) = session_config.merge_agent_overrides(Some(&agent)).unwrap();
        assert_eq!(merged.compact_template, "SESSION COMPACT {{ user_input }}");
        assert_eq!(merged.auto_compact_template, "AGENT AUTO");
        assert_eq!(prov.compact, PromptTemplateSource::Session);
        assert_eq!(prov.auto_compact, PromptTemplateSource::Agent);

        let explicit_reset = ExplicitPromptSlots {
            compact: Some(""),
            auto_compact: None,
            rename: Some("SESSION RENAME {{ user_input }}"),
            action_review: None,
        };
        let (resolved, prov) = PromptConfig::default()
            .resolve_with_agent(explicit_reset, Some(&agent))
            .unwrap();
        assert_eq!(resolved.compact_template, DEFAULT_COMPACT);
        assert_eq!(resolved.auto_compact_template, "AGENT AUTO");
        assert_eq!(resolved.rename_template, "SESSION RENAME {{ user_input }}");
        assert_eq!(resolved.action_review_template, "AGENT REVIEW {{ tool }}");
        assert_eq!(prov.compact, PromptTemplateSource::Default);
        assert_eq!(prov.auto_compact, PromptTemplateSource::Agent);
        assert_eq!(prov.rename, PromptTemplateSource::Session);
        assert_eq!(prov.action_review, PromptTemplateSource::Agent);

        // Reject blank, oversized, or invalid-binding overrides.
        agent.prompt_overrides = Some(AgentPromptOverrides {
            compact: Some("   \n".into()),
            ..Default::default()
        });
        assert!(validate_agent_prompt_overrides(agent.prompt_overrides.as_ref().unwrap()).is_err());

        agent.prompt_overrides = Some(AgentPromptOverrides {
            auto_compact: Some("x".repeat(MAX_AGENT_PROMPT_OVERRIDE_BYTES + 1)),
            ..Default::default()
        });
        assert!(validate_agent_prompt_overrides(agent.prompt_overrides.as_ref().unwrap()).is_err());

        agent.prompt_overrides = Some(AgentPromptOverrides {
            auto_compact: Some("{{ user_input }}".into()),
            ..Default::default()
        });
        assert!(validate_agent_prompt_overrides(agent.prompt_overrides.as_ref().unwrap()).is_err());
    }
}
