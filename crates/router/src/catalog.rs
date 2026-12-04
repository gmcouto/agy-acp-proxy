//! Union model catalog builder merging entitlements and `thought_level` descriptors
//! across all enabled authenticated backend accounts.

use std::collections::{BTreeMap, HashMap, HashSet};

use agy_proxy_core::{
    AccountId, AccountRecord, MergedModelEntry, ModelEntitlement, ThoughtLevelOption,
    UnionModelCatalog,
};
use chrono::{DateTime, Utc};
use serde_json::Value;

/// Builds a deterministic [`UnionModelCatalog`] across all enabled, authenticated accounts.
///
/// Rules:
/// - Only accounts with `enabled && auth_status.is_authenticated()` participate.
/// - Duplicate `(account_id, model_id)` rows resolve to the latest `updated_at` entry.
/// - `entitled_accounts` is ordered by `priority_rank` ascending (with `created_at` / `id`
///   tie-breakers).
/// - `is_exclusive` is `entitled_accounts.len() < total_eligible_accounts`, where
///   `total_eligible_accounts` is the count of all enabled authenticated accounts in the pool.
/// - `thought_level` prefers the highest-priority entitled account's descriptor and unions any
///   additional distinct `SelectChoice` values reported by compatible descriptors.
/// - `overrides_custom_models` slugs (from `DaemonSettings.custom_models`) are appended without
///   duplicating already-discovered models (`entitled_accounts` empty, `is_exclusive: false`).
pub fn build_union_catalog(
    accounts: &[AccountRecord],
    models: &[ModelEntitlement],
    overrides_custom_models: &[String],
    now: DateTime<Utc>,
) -> UnionModelCatalog {
    let mut eligible_accounts: Vec<&AccountRecord> = accounts
        .iter()
        .filter(|acc| acc.enabled && acc.auth_status.is_authenticated())
        .collect();
    eligible_accounts.sort_by(|a, b| {
        a.priority_rank
            .cmp(&b.priority_rank)
            .then_with(|| a.created_at.cmp(&b.created_at))
            .then_with(|| a.id.cmp(&b.id))
    });

    let total_eligible_accounts = eligible_accounts.len();
    let eligible_pos: HashMap<&AccountId, usize> = eligible_accounts
        .iter()
        .enumerate()
        .map(|(idx, acc)| (&acc.id, idx))
        .collect();

    // Deduplicate by (account_id, trimmed model_id), preferring latest `updated_at`.
    let mut per_account_model: HashMap<(&AccountId, &str), &ModelEntitlement> = HashMap::new();
    for entry in models {
        if !eligible_pos.contains_key(&entry.account_id) {
            continue;
        }
        let model_id = entry.model_id.trim();
        if model_id.is_empty() {
            continue;
        }
        let key = (&entry.account_id, model_id);
        match per_account_model.get(&key) {
            Some(existing) if existing.updated_at > entry.updated_at => {}
            _ => {
                per_account_model.insert(key, entry);
            }
        }
    }

    // Group entries by model_id.
    let mut grouped: BTreeMap<String, Vec<&ModelEntitlement>> = BTreeMap::new();
    for ((_, model_id), entry) in per_account_model {
        grouped.entry(model_id.to_owned()).or_default().push(entry);
    }

    // Sort each model's entitlements by account priority position ascending.
    for entries in grouped.values_mut() {
        entries.sort_by_key(|e| {
            eligible_pos
                .get(&e.account_id)
                .copied()
                .unwrap_or(usize::MAX)
        });
    }

    // Determine preferred default model ID: the default marked by the highest-priority account.
    let default_model_id = determine_preferred_default(&grouped, &eligible_pos);

    struct RankedEntry {
        entry: MergedModelEntry,
        best_account_pos: usize,
        is_preferred_default: bool,
    }

    let mut ranked: Vec<RankedEntry> = Vec::with_capacity(grouped.len());
    let mut seen_model_ids: HashSet<String> = HashSet::with_capacity(grouped.len());

    for (model_id, entries) in grouped {
        seen_model_ids.insert(model_id.clone());

        let entitled_accounts: Vec<AccountId> =
            entries.iter().map(|e| e.account_id.clone()).collect();
        let best_account_pos = entries
            .first()
            .and_then(|e| eligible_pos.get(&e.account_id).copied())
            .unwrap_or(usize::MAX);
        let is_exclusive = entitled_accounts.len() < total_eligible_accounts;
        let display_name = entries
            .iter()
            .map(|e| e.display_name.trim())
            .find(|name| !name.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| model_id.clone());
        let description = entries.iter().find_map(|e| extract_description(e));
        let is_default = entries.iter().any(|e| e.is_default);
        let thought_level = merge_thought_levels(&entries);
        let is_preferred_default = default_model_id
            .as_deref()
            .is_some_and(|def| def == model_id);

        ranked.push(RankedEntry {
            entry: MergedModelEntry {
                model_id,
                display_name,
                description,
                is_default,
                thought_level,
                entitled_accounts,
                is_exclusive,
            },
            best_account_pos,
            is_preferred_default,
        });
    }

    ranked.sort_by(|a, b| {
        b.is_preferred_default
            .cmp(&a.is_preferred_default)
            .then_with(|| a.best_account_pos.cmp(&b.best_account_pos))
            .then_with(|| b.entry.is_default.cmp(&a.entry.is_default))
            .then_with(|| a.entry.model_id.cmp(&b.entry.model_id))
    });

    let mut merged_models: Vec<MergedModelEntry> = ranked.into_iter().map(|r| r.entry).collect();

    for raw_slug in overrides_custom_models {
        let slug = raw_slug.trim();
        if slug.is_empty() || !seen_model_ids.insert(slug.to_owned()) {
            continue;
        }
        merged_models.push(MergedModelEntry {
            model_id: slug.to_owned(),
            display_name: slug.to_owned(),
            description: None,
            is_default: false,
            thought_level: None,
            entitled_accounts: Vec::new(),
            is_exclusive: false,
        });
    }

    UnionModelCatalog {
        models: merged_models,
        default_model_id,
        cached_at: now,
    }
}

fn determine_preferred_default(
    grouped: &BTreeMap<String, Vec<&ModelEntitlement>>,
    eligible_pos: &HashMap<&AccountId, usize>,
) -> Option<String> {
    let mut best: Option<(usize, String)> = None;
    for (model_id, entries) in grouped {
        for entry in entries {
            if !entry.is_default {
                continue;
            }
            let pos = eligible_pos
                .get(&entry.account_id)
                .copied()
                .unwrap_or(usize::MAX);
            let replace = match &best {
                None => true,
                Some((best_pos, best_id)) => (pos, model_id) < (*best_pos, best_id),
            };
            if replace {
                best = Some((pos, model_id.clone()));
            }
        }
    }
    best.map(|(_, model_id)| model_id)
}

fn extract_description(entry: &ModelEntitlement) -> Option<String> {
    let raw = entry.raw_options_json.as_ref()?;
    raw.get("description")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn are_thought_levels_compatible(base: &ThoughtLevelOption, other: &ThoughtLevelOption) -> bool {
    if !base.id.eq_ignore_ascii_case(&other.id) {
        return false;
    }
    match (&base.category, &other.category) {
        (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
        _ => true,
    }
}

fn merge_thought_levels(entries: &[&ModelEntitlement]) -> Option<ThoughtLevelOption> {
    let mut iter = entries.iter().filter_map(|e| e.thought_level.as_ref());
    let first = iter.next()?;
    let mut merged = first.clone();
    let mut seen_values: HashSet<String> = merged
        .options
        .iter()
        .map(|choice| choice.value.clone())
        .collect();

    for other in iter {
        if !are_thought_levels_compatible(&merged, other) {
            continue;
        }
        if merged.description.is_none() && other.description.is_some() {
            merged.description = other.description.clone();
        }
        if merged.category.is_none() && other.category.is_some() {
            merged.category = other.category.clone();
        }
        for choice in &other.options {
            if seen_values.insert(choice.value.clone()) {
                merged.options.push(choice.clone());
            } else if choice.description.is_some()
                && let Some(existing) = merged
                    .options
                    .iter_mut()
                    .find(|c| c.value == choice.value && c.description.is_none())
            {
                existing.description = choice.description.clone();
            }
        }
        if merged.current_value.is_none() && other.current_value.is_some() {
            merged.current_value = other.current_value.clone();
        }
    }

    Some(merged)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use agy_proxy_core::{AuthStatus, SelectChoice};
    use chrono::TimeZone;
    use serde_json::{Map, json};

    use super::*;

    fn account(id: &str, rank: i64, enabled: bool, auth_status: AuthStatus) -> AccountRecord {
        let ts = Utc.with_ymd_and_hms(2026, 12, 4, 0, 0, 0).unwrap();
        AccountRecord {
            id: AccountId::from(id),
            label: id.to_owned(),
            email_hint: None,
            discovered_email: None,
            notes: None,
            tier: None,
            detected_tier: None,
            priority_rank: rank,
            enabled,
            auth_status,
            gemini_home: PathBuf::from(format!("/tmp/{id}")),
            agy_version: Some("1.5.22".to_owned()),
            last_auth_check_at: Some(ts),
            created_at: ts,
            updated_at: ts,
        }
    }

    fn choice(value: &str, name: &str, desc: Option<&str>) -> SelectChoice {
        SelectChoice {
            value: value.to_owned(),
            name: name.to_owned(),
            description: desc.map(str::to_owned),
            extra: Map::new(),
        }
    }

    fn model(
        acct: &str,
        model_id: &str,
        display_name: &str,
        is_default: bool,
        thought_level: Option<ThoughtLevelOption>,
    ) -> ModelEntitlement {
        ModelEntitlement {
            account_id: AccountId::from(acct),
            model_id: model_id.to_owned(),
            display_name: display_name.to_owned(),
            is_default,
            thought_level,
            raw_options_json: None,
            updated_at: Utc.with_ymd_and_hms(2026, 12, 4, 1, 0, 0).unwrap(),
        }
    }

    #[test]
    fn union_catalog_filters_ineligible_accounts_dedups_and_sets_is_exclusive() {
        let now = Utc.with_ymd_and_hms(2026, 12, 4, 2, 0, 0).unwrap();
        // 3 enabled authenticated accounts (acct-3 has no discovered models yet) + 2 ineligible.
        let accounts = vec![
            account("acct-2", 2, true, AuthStatus::Authenticated),
            account("acct-1", 0, true, AuthStatus::Authenticated),
            account("acct-3", 5, true, AuthStatus::Authenticated),
            account("acct-disabled", 1, false, AuthStatus::Authenticated),
            account("acct-unauth", 3, true, AuthStatus::Unauthenticated),
        ];

        let models = vec![
            model("acct-2", "gemini-2.5-pro", "Gemini 2.5 Pro", false, None),
            model("acct-2", "claude-opus-4-6", "Claude Opus 4.6", true, None),
            model("acct-1", "gemini-2.5-pro", "Gemini 2.5 Pro", true, None),
            model(
                "acct-1",
                "gemini-2.5-flash",
                "Gemini 2.5 Flash",
                false,
                None,
            ),
            model("acct-disabled", "secret-disabled", "Secret", false, None),
            model("acct-unauth", "secret-unauth", "Secret Unauth", false, None),
        ];

        let catalog = build_union_catalog(&accounts, &models, &[], now);
        assert_eq!(catalog.cached_at, now);
        assert_eq!(catalog.default_model_id.as_deref(), Some("gemini-2.5-pro"));
        assert_eq!(catalog.models.len(), 3);

        // Preferred default from highest-priority account comes first.
        assert_eq!(catalog.models[0].model_id, "gemini-2.5-pro");
        assert_eq!(
            catalog.models[0].entitled_accounts,
            vec![AccountId::from("acct-1"), AccountId::from("acct-2")]
        );
        // 2 < 3 total eligible accounts -> exclusive!
        assert!(catalog.models[0].is_exclusive);

        assert_eq!(catalog.models[1].model_id, "gemini-2.5-flash");
        assert_eq!(
            catalog.models[1].entitled_accounts,
            vec![AccountId::from("acct-1")]
        );
        assert!(catalog.models[1].is_exclusive);

        assert_eq!(catalog.models[2].model_id, "claude-opus-4-6");
        assert_eq!(
            catalog.models[2].entitled_accounts,
            vec![AccountId::from("acct-2")]
        );
        assert!(catalog.models[2].is_exclusive);
        assert!(catalog.models[2].is_default);

        // If acct-3 also gets gemini-2.5-pro, is_exclusive flips to false (3 == 3).
        let mut models_shared = models;
        models_shared.push(model(
            "acct-3",
            "gemini-2.5-pro",
            "Gemini 2.5 Pro",
            false,
            None,
        ));
        let catalog2 = build_union_catalog(&accounts, &models_shared, &[], now);
        assert!(!catalog2.models[0].is_exclusive);
        assert_eq!(
            catalog2.models[0].entitled_accounts,
            vec![
                AccountId::from("acct-1"),
                AccountId::from("acct-2"),
                AccountId::from("acct-3"),
            ]
        );
    }

    #[test]
    fn union_catalog_merges_thought_levels_and_appends_unique_custom_models() {
        let now = Utc.with_ymd_and_hms(2026, 12, 4, 2, 0, 0).unwrap();
        let accounts = vec![
            account("acct-1", 0, true, AuthStatus::Authenticated),
            account("acct-2", 1, true, AuthStatus::Authenticated),
        ];

        let tl_acct1 = ThoughtLevelOption {
            id: "thought_level".to_owned(),
            name: "Thinking Level".to_owned(),
            description: None,
            category: Some("thought_level".to_owned()),
            current_value: Some("high".to_owned()),
            options: vec![
                choice("low", "Low", None),
                choice("high", "High", Some("Deep thinking")),
            ],
            extra: Map::new(),
        };
        let tl_acct2 = ThoughtLevelOption {
            id: "thought_level".to_owned(),
            name: "Alt Thinking".to_owned(),
            description: Some("Controls thought depth".to_owned()),
            category: Some("thought_level".to_owned()),
            current_value: Some("medium".to_owned()),
            options: vec![
                choice("low", "Low", Some("Minimal thinking")),
                choice("medium", "Medium", None),
                choice("high", "High", None),
            ],
            extra: Map::new(),
        };

        let mut m1 = model(
            "acct-1",
            "gemini-2.5-pro",
            "Gemini 2.5 Pro",
            true,
            Some(tl_acct1),
        );
        m1.raw_options_json = Some(json!({ "description": "Flagship Gemini model" }));
        let m2 = model(
            "acct-2",
            "gemini-2.5-pro",
            "Gemini 2.5 Pro Alt",
            false,
            Some(tl_acct2),
        );

        let custom = vec![
            "gemini-2.5-pro".to_owned(),
            "gemini-3.8-flash-high".to_owned(),
            "gemini-3.8-flash-high".to_owned(),
            "   ".to_owned(),
        ];

        let catalog = build_union_catalog(&accounts, &[m2, m1], &custom, now);
        assert_eq!(catalog.models.len(), 2);

        let gemini = &catalog.models[0];
        assert_eq!(gemini.model_id, "gemini-2.5-pro");
        assert_eq!(gemini.description.as_deref(), Some("Flagship Gemini model"));
        assert!(!gemini.is_exclusive);

        let tl = gemini.thought_level.as_ref().expect("merged thought_level");
        assert_eq!(tl.name, "Thinking Level");
        assert_eq!(tl.current_value.as_deref(), Some("high"));
        assert_eq!(tl.description.as_deref(), Some("Controls thought depth"));
        let values: Vec<&str> = tl.options.iter().map(|o| o.value.as_str()).collect();
        assert_eq!(values, vec!["low", "high", "medium"]);
        assert_eq!(
            tl.options[0].description.as_deref(),
            Some("Minimal thinking")
        );

        let custom_entry = &catalog.models[1];
        assert_eq!(custom_entry.model_id, "gemini-3.8-flash-high");
        assert!(custom_entry.entitled_accounts.is_empty());
        assert!(!custom_entry.is_exclusive);
    }

    #[test]
    fn incompatible_thought_level_ids_are_not_mixed() {
        let now = Utc.with_ymd_and_hms(2026, 12, 4, 2, 0, 0).unwrap();
        let accounts = vec![
            account("acct-1", 0, true, AuthStatus::Authenticated),
            account("acct-2", 1, true, AuthStatus::Authenticated),
        ];

        let tl_1 = ThoughtLevelOption {
            id: "thought_level".to_owned(),
            name: "Thinking".to_owned(),
            description: None,
            category: Some("thought_level".to_owned()),
            current_value: Some("high".to_owned()),
            options: vec![choice("low", "Low", None), choice("high", "High", None)],
            extra: Map::new(),
        };
        let tl_2 = ThoughtLevelOption {
            id: "reasoning_effort".to_owned(),
            name: "Effort".to_owned(),
            description: None,
            category: Some("reasoning_effort".to_owned()),
            current_value: Some("max".to_owned()),
            options: vec![choice("max", "Max", None)],
            extra: Map::new(),
        };

        let models = vec![
            model("acct-1", "claude-opus-4-6", "Claude Opus", true, Some(tl_1)),
            model(
                "acct-2",
                "claude-opus-4-6",
                "Claude Opus",
                false,
                Some(tl_2),
            ),
        ];

        let catalog = build_union_catalog(&accounts, &models, &[], now);
        let tl = catalog.models[0].thought_level.as_ref().expect("tl");
        assert_eq!(tl.id, "thought_level");
        assert_eq!(tl.options.len(), 2);
    }
}
