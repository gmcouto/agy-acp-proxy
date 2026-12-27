//! Cached `initialize` capability construction, union model catalog resolution, and deferred
//! `session/set_config_option` / legacy `set_model` / `set_mode` rewriting.

use std::collections::HashSet;
use std::path::PathBuf;

use agy_proxy_acp_protocol::{
    AcpGeneration, Implementation, InitializeRequest, InitializeResponse, SelectOptionItem,
    SessionConfigOption, SetConfigOptionRequest, SetConfigOptionResponse, find_config_option,
    find_model_config_option, find_thought_level_config_option, rewrite_model_and_thought_options,
};
use agy_proxy_core::{
    DaemonSettings, MergedModelEntry, ProxyRuntimeConfig, ThoughtLevelOption, UnionModelCatalog,
};
use serde_json::{Map, Value, json};

use crate::error::ProxySessionError;
use crate::ipc_bridge::DaemonBridge;

/// Default fallback upstream `agy` version string advertised when no cached probe or local
/// binary version is known yet (`>= 1.5.1` satisfies `antigravityServesT3Code`).
pub const FALLBACK_ADVERTISED_AGY_VERSION: &str = "1.5.22";

/// Result of resolving a requested model slug against the merged union catalog, custom model list,
/// and Antigravity legacy family slugs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedModelSelection {
    /// Exact model ID returned to the ACP client in `model.currentValue`.
    pub display_model: String,
    /// Catalog base model ID used for router entitlement checks (`None` for unlisted custom models).
    pub routing_model: Option<String>,
    /// Reasoning effort inferred from a legacy suffix (e.g. `gemini-3.8-flash-high` -> `"high"`).
    pub inferred_thought_level: Option<String>,
    /// Matching `thought_level` option descriptor, if the resolved model supports thinking levels.
    pub thought_level_descriptor: Option<ThoughtLevelOption>,
    /// `true` when matched against [`DaemonSettings::custom_models`].
    pub is_custom_model: bool,
}

/// Snapshot of daemon-cached `initialize` capabilities, settings, and merged union model catalog.
#[derive(Debug, Clone)]
pub struct CachedRuntimeConfig {
    /// Raw cached upstream `InitializeResponse` JSON, if probed.
    pub cached_initialize_json: Option<Value>,
    /// Cached `agy --version`, if known.
    pub agy_version: Option<String>,
    /// Number of enabled authenticated accounts currently in the pool.
    pub authenticated_accounts: usize,
    /// Current persisted daemon settings.
    pub settings: DaemonSettings,
    /// Full runtime proxy configuration (secrets redacted by `ProxyRuntimeConfig`'s `Debug`).
    pub runtime_proxy: ProxyRuntimeConfig,
    /// Deterministic SHA-256 fingerprint of the effective runtime proxy configuration.
    pub proxy_fingerprint: String,
    /// Merged union model catalog across all entitled authenticated accounts.
    pub catalog: UnionModelCatalog,
    /// Loopback Web UI URL (never containing `#token=`).
    pub web_ui_url: Option<String>,
}

impl CachedRuntimeConfig {
    /// Fetches initial settings, runtime proxy config, cached `initialize`, and union model
    /// catalog from the daemon, failing closed if any RPC fails.
    pub async fn fetch(
        bridge: &DaemonBridge,
        agy_binary: Option<PathBuf>,
    ) -> Result<Self, ProxySessionError> {
        let (settings, runtime_proxy, init_snap, catalog) = tokio::try_join!(
            bridge.get_settings(),
            bridge.get_runtime_proxy_config(),
            bridge.get_cached_initialize(agy_binary),
            bridge.get_union_model_catalog(),
        )?;
        let proxy_fingerprint = runtime_proxy.fingerprint();

        Ok(Self {
            cached_initialize_json: init_snap.initialize_json,
            agy_version: init_snap.agy_version,
            authenticated_accounts: init_snap.authenticated_accounts,
            settings,
            runtime_proxy,
            proxy_fingerprint,
            catalog,
            web_ui_url: bridge.web_ui_url(),
        })
    }

    /// Refreshes settings, runtime proxy config, auth count, cached `initialize`, and union
    /// catalog after a push event.
    pub async fn refresh(&mut self, bridge: &DaemonBridge) -> Result<(), ProxySessionError> {
        let refreshed = Self::fetch(bridge, None).await?;
        *self = refreshed;
        Ok(())
    }

    /// Builds the proxy's instant `InitializeResponse` from daemon cache without spawning a child.
    ///
    /// - Enforces Gen 1 vs Gen 2 alignment (`detect_generation` / `"info"` field).
    /// - Mirrors upstream `agentInfo.version` (`>= 1.5.1`).
    /// - Preserves `_meta.antigravity`.
    /// - Strips `auth.logout`.
    /// - Advertises `mcpCapabilities.http: true` and `sessionCapabilities.delete: {}`.
    /// - Advertises `oauth-personal-terminal` (`type: "terminal"`, `args: ["--login"]`) ONLY when
    ///   `req.supports_terminal_auth()` is true; otherwise advertises `oauth-personal` (`agent`).
    pub fn build_client_initialize_response(
        &self,
        req: &InitializeRequest,
        local_agy_version: Option<&str>,
    ) -> InitializeResponse {
        let preferred_version = self
            .agy_version
            .as_deref()
            .or(local_agy_version)
            .unwrap_or(FALLBACK_ADVERTISED_AGY_VERSION);

        let mut resp = self
            .cached_initialize_json
            .as_ref()
            .and_then(|val| serde_json::from_value::<InitializeResponse>(val.clone()).ok())
            .unwrap_or_else(|| synthesized_initialize_response(req, preferred_version));

        // Ensure `agentInfo.version` / `info.version` stays populated (`>= 1.5.1` when known).
        let needs_version = resp
            .agent_version()
            .is_none_or(|v| v.trim().is_empty() || v.trim() == "0.0.0");
        if needs_version {
            resp.set_agent_version(preferred_version);
        } else if let Some(cached_ver) = self.agy_version.as_deref().or(local_agy_version) {
            // Prefer the freshest discovered `agy --version` when cached JSON omitted patch updates.
            if resp.agent_version() != Some(cached_ver) && is_at_least_1_5_1(cached_ver) {
                resp.set_agent_version(cached_ver);
            }
        }

        resp.strip_auth_logout();
        resp.set_mcp_http_capability(true);
        resp.set_session_delete_capability(true);
        resp.configure_auth_methods(req.supports_terminal_auth());
        resp
    }

    /// Returns the union model select choices merged with [`DaemonSettings::custom_models`],
    /// falling back to `fallback_options` if the daemon union catalog is currently empty.
    pub fn merged_model_select_items(
        &self,
        fallback_options: &[SessionConfigOption],
    ) -> Vec<SelectOptionItem> {
        let mut items = Vec::new();
        let mut seen = HashSet::new();

        for entry in &self.catalog.models {
            if seen.insert(entry.model_id.clone()) {
                items.push(merged_entry_to_select_item(entry));
            }
        }

        // Also union any unseen models advertised by the live session's `fallback_options` so
        // newly released upstream models are immediately visible without waiting for a manual
        // `refresh-models` (`t3code/AntigravityProvider.ts`).
        if let Some(model_opt) = find_model_config_option(fallback_options) {
            for item in model_opt.select_items() {
                if seen.insert(item.value.clone()) {
                    items.push(item.clone());
                }
            }
        }

        for custom in &self.settings.custom_models {
            let trimmed = custom.trim();
            if !trimmed.is_empty() && seen.insert(trimmed.to_owned()) {
                items.push(SelectOptionItem {
                    value: trimmed.to_owned(),
                    name: trimmed.to_owned(),
                    description: Some("Custom model".to_owned()),
                    meta: None,
                    extra: Map::new(),
                });
            }
        }

        items
    }

    /// Resolves a model ID against exact union catalog entries, `custom_models`, fallback options,
    /// or Antigravity legacy family slugs (longest matching family prefix).
    pub fn resolve_model_selection(
        &self,
        requested: &str,
        fallback_options: &[SessionConfigOption],
    ) -> Result<ResolvedModelSelection, String> {
        let trimmed = requested.trim();
        if trimmed.is_empty() {
            return Err("Model identifier must not be empty.".to_owned());
        }

        // 1. Exact union catalog match.
        if let Some(entry) = self.find_catalog_entry(trimmed) {
            let thought = entry.thought_level.clone().or_else(|| {
                fallback_thought_level_if_model_matches(fallback_options, &entry.model_id)
            });
            return Ok(ResolvedModelSelection {
                display_model: entry.model_id.clone(),
                routing_model: Some(entry.model_id.clone()),
                inferred_thought_level: None,
                thought_level_descriptor: thought,
                is_custom_model: false,
            });
        }

        // 2. Exact match in fallback session options (when daemon catalog hasn't discovered yet).
        if let Some(model_opt) = find_model_config_option(fallback_options)
            && let Some(item) = model_opt
                .select_items()
                .into_iter()
                .find(|item| item.value == trimmed)
        {
            let thought = fallback_thought_level_if_model_matches(fallback_options, &item.value);
            return Ok(ResolvedModelSelection {
                display_model: item.value.clone(),
                routing_model: Some(item.value.clone()),
                inferred_thought_level: None,
                thought_level_descriptor: thought,
                is_custom_model: false,
            });
        }

        // 3. Exact match in `DaemonSettings.custom_models` (check longest catalog family prefix
        //    so legacy family slugs listed as custom models keep thought_level & routing hints).
        let is_custom = self
            .settings
            .custom_models
            .iter()
            .any(|c| c.trim() == trimmed);
        if is_custom {
            if let Some((base_id, thought_desc, inferred)) =
                self.match_legacy_family_prefix(trimmed, fallback_options)
            {
                return Ok(ResolvedModelSelection {
                    display_model: trimmed.to_owned(),
                    routing_model: Some(base_id),
                    inferred_thought_level: inferred,
                    thought_level_descriptor: thought_desc,
                    is_custom_model: true,
                });
            }
            return Ok(ResolvedModelSelection {
                display_model: trimmed.to_owned(),
                routing_model: None,
                inferred_thought_level: None,
                thought_level_descriptor: None,
                is_custom_model: true,
            });
        }

        // 4. Legacy family slug (e.g. `gemini-3.8-flash-high` -> longest prefix `gemini-3.8-flash`).
        if let Some((base_id, thought_desc, inferred)) =
            self.match_legacy_family_prefix(trimmed, fallback_options)
        {
            return Ok(ResolvedModelSelection {
                display_model: trimmed.to_owned(),
                routing_model: Some(base_id),
                inferred_thought_level: inferred,
                thought_level_descriptor: thought_desc,
                is_custom_model: false,
            });
        }

        // 5. Unlisted model pass-through (`t3code/AntigravityAcpSupport.ts` `allowUnlistedValue: true`):
        //    allow newly added models to reach upstream `agy` authoritatively with `routing_model: None`.
        Ok(ResolvedModelSelection {
            display_model: trimmed.to_owned(),
            routing_model: None,
            inferred_thought_level: None,
            thought_level_descriptor: None,
            is_custom_model: true,
        })
    }

    /// Looks up the `thought_level` descriptor for the currently selected model (handling legacy
    /// family slugs cleanly).
    pub fn thought_level_for_model(
        &self,
        selected_model: &str,
        fallback_options: &[SessionConfigOption],
    ) -> Option<ThoughtLevelOption> {
        match self.resolve_model_selection(selected_model, fallback_options) {
            Ok(res) => res.thought_level_descriptor,
            Err(_) => fallback_thought_level_if_model_matches(fallback_options, selected_model),
        }
    }

    /// Rewrites an upstream or synthesized `configOptions` list with the merged union model
    /// picker, selected model ID, matching per-model `thought_level`, selected mode, and any
    /// buffered non-model option values formatted for `target_gen`.
    pub fn build_rewritten_config_options(
        &self,
        base_options: &[SessionConfigOption],
        selected_model: Option<&str>,
        selected_thought_level: Option<&str>,
        selected_mode: Option<&str>,
        selected_extra_options: &Map<String, Value>,
        target_gen: AcpGeneration,
    ) -> Vec<SessionConfigOption> {
        let mut options = base_options.to_vec();
        let merged_models = self.merged_model_select_items(base_options);

        let effective_model = selected_model
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .or_else(|| {
                find_model_config_option(&options)
                    .and_then(|m| m.current_value_str().map(str::to_owned))
            })
            .or_else(|| self.catalog.default_model_id.clone())
            .or_else(|| merged_models.first().map(|m| m.value.clone()))
            .unwrap_or_default();

        let thought_descriptor = if !effective_model.is_empty() {
            self.thought_level_for_model(&effective_model, &options)
        } else {
            find_thought_level_config_option(&options).and_then(|o| o.to_core_thought_level())
        };
        let thought_opt = thought_descriptor
            .as_ref()
            .map(|tl| SessionConfigOption::from_core_thought_level(tl, target_gen));

        let inferred_thought = if !effective_model.is_empty() {
            self.resolve_model_selection(&effective_model, &options)
                .ok()
                .and_then(|res| res.inferred_thought_level)
        } else {
            None
        };
        let effective_thought = selected_thought_level.or(inferred_thought.as_deref());

        rewrite_model_and_thought_options(
            &mut options,
            &effective_model,
            &merged_models,
            thought_opt,
            effective_thought,
            target_gen,
        );

        if let Some(mode) = selected_mode
            && let Some(mode_opt) = options.iter_mut().find(|opt| opt.is_mode_option())
        {
            mode_opt.set_current_value_str(mode);
        }

        for (key, value) in selected_extra_options {
            if let Some(opt) = options.iter_mut().find(|o| o.effective_id() == key) {
                opt.current_value = Some(value.clone());
            }
        }

        for opt in &mut options {
            let normalized = opt.clone().into_generation(target_gen);
            *opt = normalized;
        }

        options
    }

    /// Resolves a deferred client `session/set_config_option` mutation locally against cached
    /// union capabilities, updating `state_model` / `state_thought` / `state_mode` / `state_extra`
    /// and returning the rewritten [`SetConfigOptionResponse`].
    #[allow(clippy::too_many_arguments)]
    pub fn apply_deferred_set_config_option(
        &self,
        req: &SetConfigOptionRequest,
        base_options: &[SessionConfigOption],
        state_model: &mut Option<String>,
        state_routing_model: &mut Option<String>,
        state_thought_level: &mut Option<String>,
        state_mode: &mut Option<String>,
        state_extra: &mut Map<String, Value>,
        target_gen: AcpGeneration,
    ) -> Result<SetConfigOptionResponse, String> {
        let config_id = req.config_id.trim();
        let is_model = config_id == "model"
            || find_config_option(base_options, config_id).is_some_and(|o| o.is_model_option());
        let is_thought = config_id == "thought_level"
            || config_id == "thinking"
            || find_config_option(base_options, config_id)
                .is_some_and(|o| o.is_thought_level_option());
        let is_mode = config_id == "mode"
            || find_config_option(base_options, config_id).is_some_and(|o| o.is_mode_option());

        if is_model {
            let requested = req
                .value
                .as_str()
                .ok_or_else(|| "'model' config option value must be a string".to_owned())?;
            let resolved = self.resolve_model_selection(requested, base_options)?;
            *state_model = Some(resolved.display_model);
            *state_routing_model = resolved.routing_model;

            if let Some(descriptor) = resolved.thought_level_descriptor {
                if let Some(inferred) = resolved.inferred_thought_level {
                    *state_thought_level = Some(inferred);
                } else {
                    // Always adopt the target model's authoritative default `thought_level` rather
                    // than carrying over the previous model's value, so T3 Code catalog probes
                    // (`AntigravityDriver.publishCatalog` / `AntigravityProvider.ts`) learn each
                    // model's true default. Clients with a user-selected effort follow immediately
                    // with an explicit `session/set_config_option("thought_level", ...)`.
                    *state_thought_level = descriptor
                        .current_value
                        .or_else(|| descriptor.options.first().map(|c| c.value.clone()));
                }
            } else {
                *state_thought_level = None;
            }
        } else if is_thought {
            let requested = req
                .value
                .as_str()
                .ok_or_else(|| "'thought_level' config option value must be a string".to_owned())?;
            let current_model = state_model
                .as_deref()
                .or_else(|| {
                    find_model_config_option(base_options).and_then(|o| o.current_value_str())
                })
                .unwrap_or_default();
            let descriptor = self
                .thought_level_for_model(current_model, base_options)
                .ok_or_else(|| {
                    format!("Model '{current_model}' does not support 'thought_level'")
                })?;
            if !descriptor.options.is_empty()
                && !descriptor.options.iter().any(|c| c.value == requested)
            {
                return Err(format!(
                    "Thought level '{requested}' is unavailable for model '{current_model}'"
                ));
            }
            *state_thought_level = Some(requested.to_owned());
        } else if is_mode {
            let requested = req
                .value
                .as_str()
                .ok_or_else(|| "'mode' config option value must be a string".to_owned())?;
            if let Some(mode_opt) = base_options.iter().find(|o| o.is_mode_option()) {
                let items = mode_opt.select_items();
                if !items.is_empty() && !items.iter().any(|i| i.value == requested) {
                    return Err(format!("Unknown mode '{requested}'"));
                }
            }
            *state_mode = Some(requested.to_owned());
        } else {
            let opt = find_config_option(base_options, config_id)
                .ok_or_else(|| format!("Unknown config option '{config_id}'"))?;
            if opt.is_boolean() {
                if !req.value.is_boolean() {
                    return Err(format!("Config option '{config_id}' requires a boolean"));
                }
            } else if opt.is_select() {
                let Some(val_str) = req.value.as_str() else {
                    return Err(format!("Config option '{config_id}' requires a string"));
                };
                let items = opt.select_items();
                if !items.is_empty() && !items.iter().any(|i| i.value == val_str) {
                    return Err(format!(
                        "Value '{val_str}' is unavailable for config option '{config_id}'"
                    ));
                }
            }
            state_extra.insert(config_id.to_owned(), req.value.clone());
        }

        let config_options = self.build_rewritten_config_options(
            base_options,
            state_model.as_deref(),
            state_thought_level.as_deref(),
            state_mode.as_deref(),
            state_extra,
            target_gen,
        );

        Ok(SetConfigOptionResponse {
            config_options,
            meta: None,
            extra: Map::new(),
        })
    }

    fn find_catalog_entry(&self, model_id: &str) -> Option<&MergedModelEntry> {
        self.catalog.models.iter().find(|m| m.model_id == model_id)
    }

    fn match_legacy_family_prefix(
        &self,
        requested: &str,
        fallback_options: &[SessionConfigOption],
    ) -> Option<(String, Option<ThoughtLevelOption>, Option<String>)> {
        let mut best: Option<(String, Option<ThoughtLevelOption>)> = None;

        for entry in &self.catalog.models {
            let prefix = format!("{}-", entry.model_id);
            if requested.starts_with(&prefix)
                && best
                    .as_ref()
                    .is_none_or(|(b, _)| entry.model_id.len() > b.len())
            {
                best = Some((entry.model_id.clone(), entry.thought_level.clone()));
            }
        }

        if let Some(model_opt) = find_model_config_option(fallback_options) {
            for item in model_opt.select_items() {
                let prefix = format!("{}-", item.value);
                if requested.starts_with(&prefix)
                    && best
                        .as_ref()
                        .is_none_or(|(b, _)| item.value.len() > b.len())
                {
                    let thought =
                        fallback_thought_level_if_model_matches(fallback_options, &item.value);
                    best = Some((item.value.clone(), thought));
                }
            }
        }

        let (base_id, thought_desc) = best?;
        let suffix = requested.strip_prefix(&format!("{base_id}-"))?;
        if suffix.trim().is_empty() {
            return None;
        }

        let inferred_thought = match &thought_desc {
            Some(desc) => desc
                .options
                .iter()
                .find(|opt| opt.value.eq_ignore_ascii_case(suffix))
                .map(|opt| opt.value.clone()),
            None => known_legacy_thought_suffix(suffix).map(str::to_owned),
        };

        // Require either a valid thought_level suffix or a known family thought suffix so arbitrary
        // unrelated unknown strings (e.g. `gemini-3.8-flash-nonexistent`) still fail cleanly.
        inferred_thought.as_ref()?;

        Some((base_id, thought_desc, inferred_thought))
    }
}

fn known_legacy_thought_suffix(suffix: &str) -> Option<&'static str> {
    match suffix.to_ascii_lowercase().as_str() {
        "off" => Some("off"),
        "none" => Some("none"),
        "minimal" => Some("minimal"),
        "low" => Some("low"),
        "medium" => Some("medium"),
        "high" => Some("high"),
        "xhigh" => Some("xhigh"),
        "max" => Some("max"),
        _ => None,
    }
}

fn fallback_thought_level_if_model_matches(
    fallback_options: &[SessionConfigOption],
    model_id: &str,
) -> Option<ThoughtLevelOption> {
    if model_id.is_empty() {
        return None;
    }
    let current = find_model_config_option(fallback_options)
        .and_then(|m| m.current_value_str())
        .unwrap_or_default();
    if current == model_id {
        find_thought_level_config_option(fallback_options).and_then(|o| o.to_core_thought_level())
    } else {
        None
    }
}

fn merged_entry_to_select_item(entry: &MergedModelEntry) -> SelectOptionItem {
    SelectOptionItem {
        value: entry.model_id.clone(),
        name: entry.display_name.clone(),
        description: entry.description.clone(),
        meta: None,
        extra: Map::new(),
    }
}

/// Determines the ACP protocol generation to synthesize when no cached upstream `initialize`
/// response is available yet.
///
/// Negotiating requests (such as `t3code`'s `toNegotiatingInitializeRequest`) send BOTH `info`
/// and `clientCapabilities` (`protocolVersion: 2`). Any request carrying `clientCapabilities`
/// MUST synthesize Generation 1 (`agentInfo`, no `"info"` key); synthesized Generation 2 is
/// reserved strictly for pure Gen 2 requests lacking `clientCapabilities`.
pub fn synthesized_client_generation(req: &InitializeRequest) -> AcpGeneration {
    if req.info.is_some() && req.client_capabilities.is_none() {
        AcpGeneration::Gen2
    } else {
        AcpGeneration::Gen1
    }
}

fn synthesized_initialize_response(req: &InitializeRequest, version: &str) -> InitializeResponse {
    let target_gen = synthesized_client_generation(req);

    let impl_info = Implementation {
        name: "Antigravity".to_owned(),
        title: Some("Antigravity".to_owned()),
        version: version.to_owned(),
        meta: None,
        extra: Map::new(),
    };

    match target_gen {
        AcpGeneration::Gen1 => InitializeResponse {
            protocol_version: 1,
            agent_capabilities: Some(json!({
                "loadSession": true,
                "promptCapabilities": { "embeddedContext": true, "image": true },
                "mcpCapabilities": { "http": true, "sse": false },
                "sessionCapabilities": { "close": {}, "delete": {}, "fork": {}, "list": {}, "resume": {} }
            })),
            capabilities: None,
            auth_methods: None,
            agent_info: Some(impl_info),
            info: None,
            meta: None,
            extra: Map::new(),
        },
        AcpGeneration::Gen2 => InitializeResponse {
            protocol_version: 2,
            agent_capabilities: None,
            capabilities: Some(json!({
                "session": {
                    "close": {},
                    "delete": {},
                    "fork": {},
                    "list": {},
                    "resume": {},
                    "mcp": { "http": {} }
                }
            })),
            auth_methods: None,
            agent_info: None,
            info: Some(impl_info),
            meta: None,
            extra: Map::new(),
        },
    }
}

fn is_at_least_1_5_1(version: &str) -> bool {
    let core = version
        .trim()
        .trim_start_matches('v')
        .split(['-', '+'])
        .next()
        .unwrap_or("");
    let mut parts = core.split('.');
    let Ok(major) = parts.next().unwrap_or("").parse::<u64>() else {
        return false;
    };
    let Ok(minor) = parts.next().unwrap_or("0").parse::<u64>() else {
        return false;
    };
    let Ok(patch) = parts.next().unwrap_or("0").parse::<u64>() else {
        return false;
    };
    (major, minor, patch) >= (1, 5, 1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use agy_proxy_acp_protocol::SelectOptions;
    use agy_proxy_core::{AccountId, SelectChoice};
    use chrono::Utc;

    fn sample_catalog() -> UnionModelCatalog {
        let now = Utc::now();
        UnionModelCatalog {
            models: vec![
                MergedModelEntry {
                    model_id: "gemini-3.8-flash".to_owned(),
                    display_name: "Gemini 3.8 Flash".to_owned(),
                    description: None,
                    is_default: true,
                    thought_level: Some(ThoughtLevelOption {
                        id: "thought_level".to_owned(),
                        name: "Thinking Level".to_owned(),
                        description: None,
                        category: Some("thought_level".to_owned()),
                        current_value: Some("medium".to_owned()),
                        options: vec![
                            SelectChoice {
                                value: "low".to_owned(),
                                name: "Low".to_owned(),
                                description: None,
                                extra: Map::new(),
                            },
                            SelectChoice {
                                value: "medium".to_owned(),
                                name: "Medium".to_owned(),
                                description: None,
                                extra: Map::new(),
                            },
                            SelectChoice {
                                value: "high".to_owned(),
                                name: "High".to_owned(),
                                description: None,
                                extra: Map::new(),
                            },
                        ],
                        extra: Map::new(),
                    }),
                    entitled_accounts: vec![AccountId::from("acc-1")],
                    is_exclusive: false,
                },
                MergedModelEntry {
                    model_id: "claude-opus-4-6-thinking".to_owned(),
                    display_name: "Claude Opus 4.6 Thinking".to_owned(),
                    description: None,
                    is_default: false,
                    thought_level: None,
                    entitled_accounts: vec![AccountId::from("acc-2")],
                    is_exclusive: true,
                },
            ],
            default_model_id: Some("gemini-3.8-flash".to_owned()),
            cached_at: now,
        }
    }

    fn sample_runtime_config(cached_init: Option<Value>) -> CachedRuntimeConfig {
        let mut settings = DaemonSettings::with_defaults(std::path::Path::new("/tmp/agy-test"));
        settings.custom_models = vec!["my-custom-preview".to_owned()];
        let runtime_proxy = ProxyRuntimeConfig::default();
        let proxy_fingerprint = runtime_proxy.fingerprint();
        CachedRuntimeConfig {
            cached_initialize_json: cached_init,
            agy_version: Some("1.5.22".to_owned()),
            authenticated_accounts: 2,
            settings,
            runtime_proxy,
            proxy_fingerprint,
            catalog: sample_catalog(),
            web_ui_url: Some("http://127.0.0.1:4242".to_owned()),
        }
    }

    #[test]
    fn initialize_response_strips_logout_preserves_meta_and_gates_terminal_auth() {
        let cached_init = json!({
            "protocolVersion": 2,
            "agentInfo": { "name": "Antigravity", "version": "1.5.16" },
            "agentCapabilities": {
                "loadSession": true,
                "auth": { "logout": {} }
            },
            "authMethods": [{ "id": "oauth-personal", "name": "Google", "type": "agent" }],
            "_meta": { "antigravity": { "systemPrompt": { "append": true } } }
        });
        let cfg = sample_runtime_config(Some(cached_init));

        let req_without_terminal: InitializeRequest = serde_json::from_value(json!({
            "protocolVersion": 1,
            "clientCapabilities": {}
        }))
        .unwrap();
        let resp1 = cfg.build_client_initialize_response(&req_without_terminal, None);
        assert_eq!(resp1.generation(), AcpGeneration::Gen1);
        assert_eq!(resp1.agent_version(), Some("1.5.22"));
        assert!(
            resp1
                .agent_capabilities
                .as_ref()
                .unwrap()
                .pointer("/auth/logout")
                .is_none()
        );
        assert_eq!(
            resp1
                .agent_capabilities
                .as_ref()
                .unwrap()
                .pointer("/mcpCapabilities/http"),
            Some(&Value::Bool(true))
        );
        assert_eq!(
            resp1
                .agent_capabilities
                .as_ref()
                .unwrap()
                .pointer("/sessionCapabilities/delete"),
            Some(&json!({}))
        );
        assert_eq!(
            resp1.meta.as_ref().unwrap().get("antigravity"),
            Some(&json!({ "systemPrompt": { "append": true } }))
        );
        let auth1 = resp1.auth_methods.as_ref().unwrap();
        assert_eq!(auth1.len(), 1);
        assert_eq!(auth1[0].effective_id(), "oauth-personal");
        assert!(!auth1[0].is_terminal());

        let req_with_terminal: InitializeRequest = serde_json::from_value(json!({
            "protocolVersion": 1,
            "clientCapabilities": { "auth": { "terminal": true } }
        }))
        .unwrap();
        let resp2 = cfg.build_client_initialize_response(&req_with_terminal, None);
        let auth2 = resp2.auth_methods.as_ref().unwrap();
        assert_eq!(auth2[0].effective_id(), "oauth-personal-terminal");
        assert!(auth2[0].is_terminal());
    }

    #[test]
    fn negotiating_initialize_without_cached_json_synthesizes_gen1_while_pure_gen2_synthesizes_gen2()
     {
        let cfg = sample_runtime_config(None);

        // Matches `t3code`'s `toNegotiatingInitializeRequest`: sends `protocolVersion: 2`,
        // `info`, `capabilities`, AND `clientCapabilities`. Must synthesize Gen 1 (`agentInfo`, no `info`).
        let negotiating_req: InitializeRequest = serde_json::from_value(json!({
            "protocolVersion": 2,
            "info": { "name": "t3code", "version": "1.0.0" },
            "capabilities": {},
            "clientInfo": { "name": "t3code", "version": "1.0.0" },
            "clientCapabilities": { "auth": { "terminal": true } }
        }))
        .unwrap();
        assert_eq!(
            synthesized_client_generation(&negotiating_req),
            AcpGeneration::Gen1
        );
        let resp_neg = cfg.build_client_initialize_response(&negotiating_req, None);
        assert_eq!(resp_neg.generation(), AcpGeneration::Gen1);
        assert!(resp_neg.agent_info.is_some());
        assert!(resp_neg.info.is_none());
        let neg_json = serde_json::to_value(&resp_neg).unwrap();
        assert!(neg_json.get("agentInfo").is_some());
        assert!(neg_json.get("info").is_none());
        assert_eq!(
            neg_json.pointer("/authMethods/0/id"),
            Some(&Value::String("oauth-personal-terminal".to_owned()))
        );

        // Pure Gen 2 request (has `info`, lacks `clientCapabilities`) synthesizes Gen 2.
        let pure_gen2_req: InitializeRequest = serde_json::from_value(json!({
            "protocolVersion": 2,
            "info": { "name": "gen2-client", "version": "2.0.0" },
            "capabilities": { "auth": { "terminal": {} } }
        }))
        .unwrap();
        assert_eq!(
            synthesized_client_generation(&pure_gen2_req),
            AcpGeneration::Gen2
        );
        let resp_g2 = cfg.build_client_initialize_response(&pure_gen2_req, None);
        assert_eq!(resp_g2.generation(), AcpGeneration::Gen2);
        assert!(resp_g2.info.is_some());
        assert!(resp_g2.agent_info.is_none());
        let g2_json = serde_json::to_value(&resp_g2).unwrap();
        assert!(g2_json.get("info").is_some());
        assert!(g2_json.get("agentInfo").is_none());
    }

    #[test]
    fn deferred_set_config_option_handles_union_legacy_slugs_and_custom_models() {
        let cfg = sample_runtime_config(None);
        let base_options = vec![SessionConfigOption {
            id: Some("mode".to_owned()),
            config_id: None,
            name: "Mode".to_owned(),
            description: None,
            category: Some("mode".to_owned()),
            option_type: "select".to_owned(),
            current_value: Some(Value::String("default".to_owned())),
            options: Some(SelectOptions::Flat(vec![
                SelectOptionItem {
                    value: "default".to_owned(),
                    name: "Default".to_owned(),
                    description: None,
                    meta: None,
                    extra: Map::new(),
                },
                SelectOptionItem {
                    value: "yolo".to_owned(),
                    name: "Yolo".to_owned(),
                    description: None,
                    meta: None,
                    extra: Map::new(),
                },
            ])),
            meta: None,
            extra: Map::new(),
        }];

        let mut model = None;
        let mut routing = None;
        let mut thought = None;
        let mut mode = Some("default".to_owned());
        let mut extra = Map::new();

        // 1. Legacy family slug preserves exact requested value in UI picker, resolves family
        //    for router entitlement, and picks matching thought_level.
        let req_legacy = SetConfigOptionRequest::select(
            AcpGeneration::Gen1,
            "00000000-0000-4000-8000-000000000001",
            "model",
            "gemini-3.8-flash-high",
        );
        let resp = cfg
            .apply_deferred_set_config_option(
                &req_legacy,
                &base_options,
                &mut model,
                &mut routing,
                &mut thought,
                &mut mode,
                &mut extra,
                AcpGeneration::Gen1,
            )
            .unwrap();
        assert_eq!(model.as_deref(), Some("gemini-3.8-flash-high"));
        assert_eq!(routing.as_deref(), Some("gemini-3.8-flash"));
        assert_eq!(thought.as_deref(), Some("high"));

        let model_opt = find_model_config_option(&resp.config_options).unwrap();
        assert_eq!(model_opt.current_value_str(), Some("gemini-3.8-flash-high"));
        assert!(
            model_opt
                .select_items()
                .iter()
                .any(|item| item.value == "my-custom-preview")
        );
        let tl_opt = find_thought_level_config_option(&resp.config_options).unwrap();
        assert_eq!(tl_opt.current_value_str(), Some("high"));

        // 2. Switching to exclusive model without thought_level removes stale thought_level.
        let req_opus = SetConfigOptionRequest::select(
            AcpGeneration::Gen1,
            "00000000-0000-4000-8000-000000000001",
            "model",
            "claude-opus-4-6-thinking",
        );
        let resp_opus = cfg
            .apply_deferred_set_config_option(
                &req_opus,
                &base_options,
                &mut model,
                &mut routing,
                &mut thought,
                &mut mode,
                &mut extra,
                AcpGeneration::Gen1,
            )
            .unwrap();
        assert_eq!(routing.as_deref(), Some("claude-opus-4-6-thinking"));
        assert!(find_thought_level_config_option(&resp_opus.config_options).is_none());

        // 3. Custom model succeeds with routing_model = None.
        let req_custom = SetConfigOptionRequest::select(
            AcpGeneration::Gen1,
            "00000000-0000-4000-8000-000000000001",
            "model",
            "my-custom-preview",
        );
        let resp_custom = cfg
            .apply_deferred_set_config_option(
                &req_custom,
                &base_options,
                &mut model,
                &mut routing,
                &mut thought,
                &mut mode,
                &mut extra,
                AcpGeneration::Gen1,
            )
            .unwrap();
        assert_eq!(model.as_deref(), Some("my-custom-preview"));
        assert_eq!(routing, None);
        assert_eq!(
            find_model_config_option(&resp_custom.config_options)
                .unwrap()
                .current_value_str(),
            Some("my-custom-preview")
        );
    }

    #[test]
    fn thought_level_for_model_does_not_leak_default_models_thought_level_onto_models_without_it() {
        let cfg = sample_runtime_config(None);
        // Realistic session `base_options` where the default model (`gemini-3.8-flash`) exposes
        // `thought_level`, while `claude-opus-4-6-thinking` in the catalog has `thought_level: None`.
        let base_options = vec![
            SessionConfigOption {
                id: Some("model".to_owned()),
                config_id: None,
                name: "Model".to_owned(),
                description: None,
                category: Some("model".to_owned()),
                option_type: "select".to_owned(),
                current_value: Some(Value::String("gemini-3.8-flash".to_owned())),
                options: Some(SelectOptions::Flat(vec![SelectOptionItem {
                    value: "gemini-3.8-flash".to_owned(),
                    name: "Gemini 3.8 Flash".to_owned(),
                    description: None,
                    meta: None,
                    extra: Map::new(),
                }])),
                meta: None,
                extra: Map::new(),
            },
            SessionConfigOption {
                id: Some("thought_level".to_owned()),
                config_id: None,
                name: "Thinking Level".to_owned(),
                description: None,
                category: Some("thought_level".to_owned()),
                option_type: "select".to_owned(),
                current_value: Some(Value::String("medium".to_owned())),
                options: Some(SelectOptions::Flat(vec![
                    SelectOptionItem {
                        value: "low".to_owned(),
                        name: "Low".to_owned(),
                        description: None,
                        meta: None,
                        extra: Map::new(),
                    },
                    SelectOptionItem {
                        value: "medium".to_owned(),
                        name: "Medium".to_owned(),
                        description: None,
                        meta: None,
                        extra: Map::new(),
                    },
                ])),
                meta: None,
                extra: Map::new(),
            },
        ];

        assert!(
            cfg.thought_level_for_model("claude-opus-4-6-thinking", &base_options)
                .is_none(),
            "model with thought_level=None in catalog must not inherit default model's thought_level"
        );

        let mut model = Some("gemini-3.8-flash".to_owned());
        let mut routing = Some("gemini-3.8-flash".to_owned());
        let mut thought = Some("medium".to_owned());
        let mut mode = None;
        let mut extra = Map::new();

        let switch_req = SetConfigOptionRequest::select(
            AcpGeneration::Gen1,
            "00000000-0000-4000-8000-000000000002",
            "model",
            "claude-opus-4-6-thinking",
        );
        let switch_resp = cfg
            .apply_deferred_set_config_option(
                &switch_req,
                &base_options,
                &mut model,
                &mut routing,
                &mut thought,
                &mut mode,
                &mut extra,
                AcpGeneration::Gen1,
            )
            .expect("model switch must succeed");
        assert!(thought.is_none());
        assert!(
            find_thought_level_config_option(&switch_resp.config_options).is_none(),
            "rewritten configOptions must strip stale thought_level when active model has none"
        );

        // A follow-up `thought_level` mutation against this model must be rejected instead of
        // being accepted via `base_options` fallback.
        let tl_req = SetConfigOptionRequest::select(
            AcpGeneration::Gen1,
            "00000000-0000-4000-8000-000000000002",
            "thought_level",
            "low",
        );
        let tl_err = cfg
            .apply_deferred_set_config_option(
                &tl_req,
                &base_options,
                &mut model,
                &mut routing,
                &mut thought,
                &mut mode,
                &mut extra,
                AcpGeneration::Gen1,
            )
            .expect_err("thought_level must be rejected for models without thought_level");
        assert!(tl_err.contains("does not support 'thought_level'"));
        assert!(thought.is_none());

        // Partial model-less `fallback_options` carrying only `thought_level` must also never leak
        // onto a catalog model whose `thought_level` is `None`.
        let modelless_fallback = vec![base_options[1].clone()];
        assert!(
            cfg.thought_level_for_model("claude-opus-4-6-thinking", &modelless_fallback)
                .is_none(),
            "model-less fallback_options must not leak thought_level onto models without it"
        );
    }

    #[test]
    fn deferred_model_switch_adopts_target_default_thought_level_and_allows_unlisted_models() {
        let mut cfg = sample_runtime_config(None);
        // Add a second thinking model with overlapping options (`low`, `high`) but default `low`
        // (whereas `gemini-3.8-flash` defaults to `high`).
        cfg.catalog.models.push(MergedModelEntry {
            model_id: "gemini-4-pro".to_owned(),
            display_name: "Gemini 4 Pro".to_owned(),
            description: None,
            is_default: false,
            is_exclusive: false,
            entitled_accounts: vec![AccountId::from("acc-1")],
            thought_level: Some(ThoughtLevelOption {
                id: "thought_level".to_owned(),
                name: "Thought Level".to_owned(),
                description: None,
                category: Some("thought_level".to_owned()),
                current_value: Some("low".to_owned()),
                options: vec![
                    SelectChoice {
                        value: "low".to_owned(),
                        name: "Low".to_owned(),
                        description: None,
                        extra: Map::new(),
                    },
                    SelectChoice {
                        value: "high".to_owned(),
                        name: "High".to_owned(),
                        description: None,
                        extra: Map::new(),
                    },
                ],
                extra: Map::new(),
            }),
        });

        let mut model = Some("gemini-3.8-flash".to_owned());
        let mut routing = Some("gemini-3.8-flash".to_owned());
        let mut thought = Some("high".to_owned());
        let mut mode = None;
        let mut extra = Map::new();

        // Switching to `gemini-4-pro` must report its authoritative default `"low"`, NOT carry over
        // `"high"` from `gemini-3.8-flash` (critical for T3 catalog probes).
        let req = SetConfigOptionRequest::select(
            AcpGeneration::Gen1,
            "00000000-0000-4000-8000-000000000003",
            "model",
            "gemini-4-pro",
        );
        let resp = cfg
            .apply_deferred_set_config_option(
                &req,
                &[],
                &mut model,
                &mut routing,
                &mut thought,
                &mut mode,
                &mut extra,
                AcpGeneration::Gen1,
            )
            .expect("switch to gemini-4-pro");
        assert_eq!(thought.as_deref(), Some("low"));
        assert_eq!(
            find_thought_level_config_option(&resp.config_options)
                .and_then(|o| o.current_value_str()),
            Some("low")
        );

        // Unlisted newly released model passes through (`allowUnlistedValue: true`) with
        // `routing_model: None`.
        let unlisted_req = SetConfigOptionRequest::select(
            AcpGeneration::Gen1,
            "00000000-0000-4000-8000-000000000003",
            "model",
            "gemini-5-preview-unlisted",
        );
        let unlisted_resp = cfg
            .apply_deferred_set_config_option(
                &unlisted_req,
                &[],
                &mut model,
                &mut routing,
                &mut thought,
                &mut mode,
                &mut extra,
                AcpGeneration::Gen1,
            )
            .expect("unlisted model pass-through");
        assert_eq!(model.as_deref(), Some("gemini-5-preview-unlisted"));
        assert_eq!(routing, None);
        assert!(find_thought_level_config_option(&unlisted_resp.config_options).is_none());

        // Live `fallback_options` unseen model is unioned into `merged_model_select_items`.
        let live_opts: Vec<SessionConfigOption> = serde_json::from_value(json!([{
            "id": "model",
            "name": "Model",
            "category": "model",
            "type": "select",
            "currentValue": "gemini-live-new",
            "options": [{ "value": "gemini-live-new", "name": "Gemini Live New" }]
        }]))
        .unwrap();
        let merged = cfg.merged_model_select_items(&live_opts);
        assert!(merged.iter().any(|m| m.value == "gemini-live-new"));
    }
}
