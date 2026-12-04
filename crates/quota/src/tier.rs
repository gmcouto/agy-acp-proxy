//! Subscription tier detection from upstream ACP `authenticate`, `agy usage --json`,
//! and quota-bucket + entitled-model fallback heuristics.

use agy_proxy_core::{ModelEntitlement, QuotaBucketSnapshot, QuotaWindowKind, UsageCliOutput};
use serde_json::Value;

const MAX_TIER_LEN: usize = 128;

/// Extracts a normalized human-readable subscription tier string from an ACP
/// `authenticate` / `auth/login` response payload (`_meta.antigravity.tier`).
///
/// Prefers `_meta.antigravity.tier.name` (for example `"Antigravity Starter Quota"`,
/// `"Google AI Pro"`, `"Google AI Pro · Trial"`, `"Google AI Ultra"`, `"Google AI Plus"`),
/// falling back to mapping known `_meta.antigravity.tier.id` slugs when `name` is absent.
pub fn extract_tier_from_authenticate_result(val: &Value) -> Option<String> {
    val.pointer("/_meta/antigravity/tier")
        .and_then(extract_tier_from_value)
}

/// Extracts an upstream tier/plan string directly from `agy usage --json` when present in
/// forward-compatible extra fields on `command.data` or the root envelope.
pub fn extract_tier_from_usage_cli_output(cli_output: &UsageCliOutput) -> Option<String> {
    const KEYS: &[&str] = &[
        "tier",
        "user_tier",
        "plan",
        "subscription_tier",
        "tier_name",
        "plan_name",
    ];

    for extra_map in [&cli_output.command.data.extra, &cli_output.extra] {
        for key in KEYS {
            if let Some(val) = extra_map.get(*key)
                && let Some(parsed) = extract_tier_from_value(val)
            {
                return Some(parsed);
            }
        }
        if let Some(meta_tier) = extra_map
            .get("_meta")
            .and_then(|m| m.pointer("/antigravity/tier"))
            && let Some(parsed) = extract_tier_from_value(meta_tier)
        {
            return Some(parsed);
        }
    }

    None
}

/// Fallback heuristic inferring subscription tier from unambiguous quota bucket shapes when
/// upstream `agy` did not advertise `_meta.antigravity.tier` (older CLI releases).
///
/// Only infers `"Antigravity Starter Quota"` when the account has weekly quota with no 5h window
/// and no 3p bucket; all 5h tiers (`Trial`, `Plus`, `Pro`, `Ultra`) require explicit upstream
/// tier reporting and must never be guessed from buckets alone.
pub fn infer_tier_from_quota_and_models(
    buckets: &[QuotaBucketSnapshot],
    _models: &[ModelEntitlement],
) -> Option<String> {
    if buckets.is_empty() {
        return None;
    }

    let shape = summarize_quota_shape(buckets);
    if !shape.has_5h && shape.has_weekly && !shape.has_3p_group {
        return Some("Antigravity Starter Quota".to_owned());
    }

    None
}

/// Returns `true` when `buckets` is non-empty and either `detected_tier` is absent or the
/// observed quota shape contradicts `detected_tier` (indicating the account changed tier).
pub fn quota_buckets_contradict_detected_tier(
    detected_tier: Option<&str>,
    buckets: &[QuotaBucketSnapshot],
) -> bool {
    if buckets.is_empty() {
        return false;
    }

    let Some(tier) = detected_tier.map(str::trim).filter(|s| !s.is_empty()) else {
        return true;
    };

    let shape = summarize_quota_shape(buckets);
    let lower = tier.to_ascii_lowercase();

    if (lower.contains("starter") || lower.contains("free")) && shape.has_5h {
        return true;
    }
    if (lower.contains("pro") || lower.contains("ultra") || lower.contains("plus"))
        && !shape.has_5h
        && shape.has_weekly
    {
        return true;
    }
    if lower.contains("trial") && shape.has_3p_group {
        return true;
    }
    if (lower.contains("pro") || lower.contains("ultra"))
        && !lower.contains("trial")
        && shape.has_5h
        && !shape.has_3p_group
    {
        return true;
    }

    false
}

struct QuotaShape {
    has_5h: bool,
    has_weekly: bool,
    has_3p_group: bool,
}

fn summarize_quota_shape(buckets: &[QuotaBucketSnapshot]) -> QuotaShape {
    let has_5h = buckets.iter().any(|b| {
        b.window == QuotaWindowKind::FiveHour || b.bucket_id.to_ascii_lowercase().ends_with("-5h")
    });
    let has_weekly = buckets.iter().any(|b| {
        b.window == QuotaWindowKind::Weekly || b.bucket_id.to_ascii_lowercase().ends_with("-weekly")
    });
    let has_3p_group = buckets.iter().any(|b| {
        let g = b.group_name.to_ascii_lowercase();
        let id = b.bucket_id.to_ascii_lowercase();
        g.contains("claude") || g.contains("gpt") || id.starts_with("3p-")
    });

    QuotaShape {
        has_5h,
        has_weekly,
        has_3p_group,
    }
}

fn extract_tier_from_value(val: &Value) -> Option<String> {
    match val {
        Value::String(s) => sanitize_tier_string(s),
        Value::Object(map) => {
            if let Some(name) = map.get("name").and_then(Value::as_str)
                && let Some(clean) = sanitize_tier_string(name)
            {
                return Some(clean);
            }
            if let Some(id) = map.get("id").and_then(Value::as_str) {
                return map_tier_id_to_display(id);
            }
            None
        }
        _ => None,
    }
}

fn map_tier_id_to_display(id: &str) -> Option<String> {
    let trimmed = id.trim();
    if trimmed.is_empty() {
        return None;
    }
    match trimmed.to_ascii_lowercase().as_str() {
        "free-tier" => Some("Antigravity Starter Quota".to_owned()),
        "g1-plus-tier" => Some("Google AI Plus".to_owned()),
        "g1-pro-tier" => Some("Google AI Pro".to_owned()),
        "g1-ultra-tier" => Some("Google AI Ultra".to_owned()),
        _ => sanitize_tier_string(trimmed),
    }
}

fn sanitize_tier_string(raw: &str) -> Option<String> {
    let cleaned: String = raw.chars().filter(|c| !c.is_control()).collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.len() <= MAX_TIER_LEN {
        return Some(trimmed.to_owned());
    }
    let mut end = MAX_TIER_LEN;
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    let truncated = trimmed[..end].trim();
    (!truncated.is_empty()).then(|| truncated.to_owned())
}

#[cfg(test)]
mod tests {
    use agy_proxy_core::{AccountId, QuotaSource};
    use chrono::Utc;
    use serde_json::json;

    use super::*;

    fn bucket(group_name: &str, bucket_id: &str, window: QuotaWindowKind) -> QuotaBucketSnapshot {
        QuotaBucketSnapshot {
            account_id: AccountId::from("acct-1"),
            group_name: group_name.to_owned(),
            bucket_id: bucket_id.to_owned(),
            window,
            remaining_fraction: 0.9,
            resets_at: None,
            source: QuotaSource::ProactiveUsageCli,
            observed_at: Utc::now(),
        }
    }

    fn model(model_id: &str) -> ModelEntitlement {
        ModelEntitlement {
            account_id: AccountId::from("acct-1"),
            model_id: model_id.to_owned(),
            display_name: model_id.to_owned(),
            is_default: false,
            thought_level: None,
            raw_options_json: None,
            updated_at: Utc::now(),
        }
    }

    #[test]
    fn extract_tier_from_authenticate_result_covers_real_shapes_and_id_fallbacks() {
        assert_eq!(
            extract_tier_from_authenticate_result(&json!({
                "_meta": { "antigravity": { "tier": {
                    "name": "Antigravity Starter Quota",
                    "id": "free-tier"
                } } }
            }))
            .as_deref(),
            Some("Antigravity Starter Quota")
        );
        assert_eq!(
            extract_tier_from_authenticate_result(&json!({
                "_meta": { "antigravity": { "tier": {
                    "name": "Google AI Pro · Trial",
                    "id": "g1-pro-tier"
                } } }
            }))
            .as_deref(),
            Some("Google AI Pro · Trial")
        );
        assert_eq!(
            extract_tier_from_authenticate_result(&json!({
                "_meta": { "antigravity": { "tier": {
                    "name": "Google AI Pro",
                    "id": "g1-pro-tier"
                } } }
            }))
            .as_deref(),
            Some("Google AI Pro")
        );
        assert_eq!(
            extract_tier_from_authenticate_result(&json!({
                "_meta": { "antigravity": { "tier": {
                    "name": "Google AI Ultra",
                    "id": "g1-ultra-tier"
                } } }
            }))
            .as_deref(),
            Some("Google AI Ultra")
        );
        assert_eq!(
            extract_tier_from_authenticate_result(&json!({
                "_meta": { "antigravity": { "tier": {
                    "id": "g1-plus-tier"
                } } }
            }))
            .as_deref(),
            Some("Google AI Plus")
        );
        assert_eq!(extract_tier_from_authenticate_result(&json!({})), None);
    }

    #[test]
    fn extract_tier_from_usage_cli_output_reads_extra_fields() {
        let parsed: UsageCliOutput = serde_json::from_value(json!({
            "conversation_id": "",
            "status": "SUCCESS",
            "response": "",
            "command": {
                "name": "usage",
                "data": {
                    "tier": { "name": "Google AI Plus", "id": "g1-plus-tier" },
                    "groups": []
                }
            }
        }))
        .expect("parse UsageCliOutput");
        assert_eq!(
            extract_tier_from_usage_cli_output(&parsed).as_deref(),
            Some("Google AI Plus")
        );

        let top_level: UsageCliOutput = serde_json::from_value(json!({
            "conversation_id": "",
            "status": "SUCCESS",
            "response": "",
            "plan": "Google AI Ultra",
            "command": { "name": "usage", "data": { "groups": [] } }
        }))
        .expect("parse top-level plan");
        assert_eq!(
            extract_tier_from_usage_cli_output(&top_level).as_deref(),
            Some("Google AI Ultra")
        );
    }

    #[test]
    fn infer_tier_from_quota_and_models_distinguishes_free_trial_and_paid() {
        let free_buckets = vec![bucket(
            "Gemini Models",
            "gemini-weekly",
            QuotaWindowKind::Weekly,
        )];
        let hydrogen_only = vec![model("gemini-4-hydrogen")];
        assert_eq!(
            infer_tier_from_quota_and_models(&free_buckets, &hydrogen_only).as_deref(),
            Some("Antigravity Starter Quota")
        );

        let trial_buckets = vec![
            bucket("Gemini Models", "gemini-5h", QuotaWindowKind::FiveHour),
            bucket("Gemini Models", "gemini-weekly", QuotaWindowKind::Weekly),
        ];
        assert_eq!(
            infer_tier_from_quota_and_models(&trial_buckets, &hydrogen_only),
            None
        );

        let pro_buckets = vec![
            bucket("Gemini Models", "gemini-5h", QuotaWindowKind::FiveHour),
            bucket("Gemini Models", "gemini-weekly", QuotaWindowKind::Weekly),
            bucket("Claude and GPT models", "3p-5h", QuotaWindowKind::FiveHour),
        ];
        let full_models = vec![model("gemini-4-neon"), model("claude-opus-5-5")];
        assert_eq!(
            infer_tier_from_quota_and_models(&pro_buckets, &full_models),
            None
        );
        assert_eq!(infer_tier_from_quota_and_models(&[], &full_models), None);
    }

    #[test]
    fn quota_buckets_contradict_detected_tier_catches_plan_changes() {
        let free_buckets = vec![bucket(
            "Gemini Models",
            "gemini-weekly",
            QuotaWindowKind::Weekly,
        )];
        let trial_buckets = vec![
            bucket("Gemini Models", "gemini-5h", QuotaWindowKind::FiveHour),
            bucket("Gemini Models", "gemini-weekly", QuotaWindowKind::Weekly),
        ];
        let pro_buckets = vec![
            bucket("Gemini Models", "gemini-5h", QuotaWindowKind::FiveHour),
            bucket("Claude and GPT models", "3p-5h", QuotaWindowKind::FiveHour),
        ];

        assert!(!quota_buckets_contradict_detected_tier(None, &[]));
        assert!(quota_buckets_contradict_detected_tier(None, &free_buckets));
        assert!(!quota_buckets_contradict_detected_tier(
            Some("Antigravity Starter Quota"),
            &free_buckets
        ));
        assert!(quota_buckets_contradict_detected_tier(
            Some("Antigravity Starter Quota"),
            &pro_buckets
        ));
        assert!(quota_buckets_contradict_detected_tier(
            Some("Google AI Ultra"),
            &free_buckets
        ));
        assert!(quota_buckets_contradict_detected_tier(
            Some("Google AI Pro · Trial"),
            &pro_buckets
        ));
        assert!(!quota_buckets_contradict_detected_tier(
            Some("Google AI Pro · Trial"),
            &trial_buckets
        ));
        assert!(quota_buckets_contradict_detected_tier(
            Some("Google AI Pro"),
            &trial_buckets
        ));
        assert!(!quota_buckets_contradict_detected_tier(
            Some("Google AI Ultra"),
            &pro_buckets
        ));
        assert!(!quota_buckets_contradict_detected_tier(
            Some("Google AI Plus"),
            &trial_buckets
        ));
    }
}
