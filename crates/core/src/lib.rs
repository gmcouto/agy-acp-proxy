//! Shared domain types, traits, path utilities, and IPC DTOs for `agy-acp-proxy`.

pub mod constants;
pub mod domain;
pub mod exe_identity;
pub mod ipc_dto;
pub mod paths;
pub mod proxy;
#[cfg(feature = "test-support")]
pub mod test_support;
pub mod traits;

pub use constants::*;
pub use domain::*;
pub use exe_identity::*;
pub use ipc_dto::*;
pub use paths::*;
#[cfg(feature = "test-support")]
pub use test_support::resolve_mock_agy_bin;
pub use traits::{AccountRouter, ControlPlane};

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::path::PathBuf;

    use chrono::{TimeZone, Utc};
    use tempfile::TempDir;

    use super::*;

    #[test]
    fn resolve_data_dir_with_precedence_and_sidecar() {
        let tmp = TempDir::new().expect("tempdir");
        let exe_dir = tmp.path().join("bin");
        std::fs::create_dir_all(&exe_dir).expect("mkdir bin");
        let sidecar_target = tmp.path().join("sidecar-data");
        std::fs::write(
            exe_dir.join(DATA_DIR_SIDECAR_FILENAME),
            format!("  {}  \n", sidecar_target.display()),
        )
        .expect("write sidecar");

        let env_target = tmp.path().join("env-data");
        let fallback = tmp.path().join("fallback-data");

        // 1. Explicit env wins over sidecar and fallback.
        let resolved_env = resolve_data_dir_with(
            Some(env_target.to_string_lossy().as_ref()),
            Some(&exe_dir),
            Some(&fallback),
        )
        .expect("resolve env");
        assert_eq!(
            resolved_env,
            normalize_path_best_effort(&env_target).expect("normalize")
        );

        // 2. Empty env falls back to sidecar beside exe.
        let resolved_sidecar = resolve_data_dir_with(Some("   "), Some(&exe_dir), Some(&fallback))
            .expect("resolve sidecar");
        assert_eq!(
            resolved_sidecar,
            normalize_path_best_effort(&sidecar_target).expect("normalize")
        );

        // 3. Relative sidecar resolves relative to exe_dir.
        std::fs::write(exe_dir.join(DATA_DIR_SIDECAR_FILENAME), "../rel-data\n")
            .expect("write relative sidecar");
        let resolved_rel =
            resolve_data_dir_with(None, Some(&exe_dir), Some(&fallback)).expect("resolve rel");
        assert_eq!(
            resolved_rel,
            normalize_path_best_effort(&tmp.path().join("rel-data")).expect("normalize")
        );

        // 4. Without env or sidecar, uses platform_default.
        let empty_exe_dir = tmp.path().join("no-sidecar");
        std::fs::create_dir_all(&empty_exe_dir).expect("mkdir");
        let resolved_default = resolve_data_dir_with(None, Some(&empty_exe_dir), Some(&fallback))
            .expect("resolve default");
        assert_eq!(
            resolved_default,
            normalize_path_best_effort(&fallback).expect("normalize")
        );

        // 5. All missing returns Unavailable.
        assert!(matches!(
            resolve_data_dir_with(None, None, None),
            Err(PathResolutionError::Unavailable)
        ));
    }

    #[test]
    fn data_dir_hash_is_12_lowercase_hex_chars_and_distinguishes_dirs() {
        let tmp = TempDir::new().expect("tempdir");
        let dir_a = tmp.path().join("pool-a");
        let dir_b = tmp.path().join("pool-b");
        std::fs::create_dir_all(&dir_a).expect("mkdir a");
        std::fs::create_dir_all(&dir_b).expect("mkdir b");

        let hash_a1 = data_dir_hash(&dir_a);
        let hash_a2 = data_dir_hash(&dir_a.join("."));
        let hash_b = data_dir_hash(&dir_b);

        assert_eq!(hash_a1.len(), 12);
        assert!(
            hash_a1
                .chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        );
        assert_eq!(hash_a1, hash_a2);
        assert_ne!(hash_a1, hash_b);
    }

    #[test]
    fn platform_default_data_dir_resolves_cleanly() {
        let dir = resolve_platform_default_data_dir().expect("platform default");
        assert!(dir.ends_with(APP_NAME));
        assert!(!dir.to_string_lossy().starts_with(r"\\?\"));
    }

    #[test]
    fn debug_impls_redact_auth_tokens_and_codes() {
        let info = DaemonDiscoveryInfo {
            protocol_version: IPC_PROTOCOL_VERSION,
            binary_version: "0.1.0".to_owned(),
            binary_fingerprint: Some("a".repeat(64)),
            pid: 4242,
            data_dir: PathBuf::from("/tmp/agy-test"),
            data_dir_hash: "0123456789ab".to_owned(),
            ipc_endpoint: "/tmp/agy.sock".to_owned(),
            auth_token: "super-secret-boot-token-value".to_owned(),
            web_ui_url: "http://127.0.0.1:4242".to_owned(),
            started_at: Utc.with_ymd_and_hms(2026, 12, 3, 12, 0, 0).unwrap(),
        };
        let rendered_info = format!("{info:?}");
        assert!(!rendered_info.contains("super-secret-boot-token-value"));
        assert!(rendered_info.contains("[REDACTED]"));

        let hello = IpcRequest::Hello {
            auth_token: "another-secret-token".to_owned(),
            client_pid: 100,
            client_role: IpcClientRole::AcpProxy,
            protocol_version: IPC_PROTOCOL_VERSION,
        };
        let rendered_hello = format!("{hello:?}");
        assert!(!rendered_hello.contains("another-secret-token"));
        assert!(rendered_hello.contains("[REDACTED]"));

        let submit = IpcRequest::SubmitLogin {
            flow_id: "flow-1".to_owned(),
            code_or_url: "4/0AsecretOAuthCode".to_owned(),
        };
        let rendered_submit = format!("{submit:?}");
        assert!(!rendered_submit.contains("4/0AsecretOAuthCode"));
        assert!(rendered_submit.contains("[REDACTED]"));

        let now = Utc.with_ymd_and_hms(2026, 12, 3, 12, 0, 0).unwrap();
        let secret_auth_url = "https://accounts.google.com/o/oauth2/auth?response_type=code&redirect_uri=https%3A%2F%2Fantigravity.google%2Foauth-callback&state=super-secret-oauth-state-value";
        let flow_state = LoginFlowState {
            flow_id: "flow-secret".to_owned(),
            account_id: None,
            label: "work".to_owned(),
            phase: LoginFlowPhase::AwaitingCode,
            authorization_url: Some(secret_auth_url.to_owned()),
            error: None,
            is_refresh: false,
            created_at: now,
            updated_at: now,
        };
        let rendered_flow = format!("{flow_state:?}");
        assert!(!rendered_flow.contains(secret_auth_url));
        assert!(!rendered_flow.contains("accounts.google.com"));
        assert!(!rendered_flow.contains("super-secret-oauth-state-value"));
        assert!(rendered_flow.contains("Some(\"[REDACTED]\")"));

        let rendered_resp = format!("{:?}", IpcResponse::LoginFlow(flow_state));
        assert!(!rendered_resp.contains(secret_auth_url));
        assert!(!rendered_resp.contains("accounts.google.com"));
        assert!(!rendered_resp.contains("super-secret-oauth-state-value"));
        assert!(rendered_resp.contains("Some(\"[REDACTED]\")"));

        let flow_none = LoginFlowState {
            flow_id: "flow-none".to_owned(),
            account_id: None,
            label: "work".to_owned(),
            phase: LoginFlowPhase::Starting,
            authorization_url: None,
            error: None,
            is_refresh: false,
            created_at: now,
            updated_at: now,
        };
        let rendered_none = format!("{flow_none:?}");
        assert!(rendered_none.contains("authorization_url: None"));

        let parsed_oauth =
            parse_google_oauth_authorization_url(secret_auth_url, AuthorizationUrlKind::Code)
                .expect("valid auth url");
        let rendered_parsed = format!("{parsed_oauth:?}");
        assert!(!rendered_parsed.contains(secret_auth_url));
        assert!(!rendered_parsed.contains("super-secret-oauth-state-value"));
        assert!(rendered_parsed.contains("[REDACTED]"));
        assert!(rendered_parsed.contains(ANTIGRAVITY_OAUTH_CALLBACK_URI));
    }

    #[test]
    fn cooldown_scope_roundtrip_is_lossless() {
        for scope in [
            CooldownScope::Global,
            CooldownScope::Group("Gemini Models".to_owned()),
            CooldownScope::Model("claude-opus-4-6".to_owned()),
        ] {
            let key = scope.to_scope_key();
            let parsed = CooldownScope::from_scope_key(&key);
            assert_eq!(parsed, scope);
        }
        assert_eq!(
            CooldownScope::from_scope_key("Claude and GPT models"),
            CooldownScope::Group("Claude and GPT models".to_owned())
        );
    }

    #[test]
    fn usage_cli_output_matches_t3code_schema() {
        let sample = r#"{
          "conversation_id": "",
          "status": "SUCCESS",
          "response": "",
          "command": {
            "name": "usage",
            "data": {
              "groups": [
                {
                  "name": "Gemini Models",
                  "buckets": [
                    {
                      "id": "gemini-weekly",
                      "name": "Weekly Limit Remaining",
                      "window": "weekly",
                      "remaining_fraction": 0.4327886402606964,
                      "reset_time": "2026-12-08T06:54:52Z"
                    },
                    {
                      "id": "gemini-5h",
                      "name": "Five Hour Limit Remaining",
                      "window": "5h",
                      "remaining_fraction": 0,
                      "reset_time": "2026-12-02T20:37:12Z"
                    }
                  ]
                },
                {
                  "name": "Claude and GPT models",
                  "buckets": [
                    {
                      "id": "3p-5h",
                      "name": "Five Hour Limit Remaining",
                      "window": "5h",
                      "remaining_fraction": 1,
                      "reset_time": "1970-01-01T00:00:00Z"
                    }
                  ]
                }
              ]
            }
          }
        }"#;

        let parsed: UsageCliOutput = serde_json::from_str(sample).expect("parse usage json");
        assert_eq!(parsed.status, "SUCCESS");
        assert_eq!(parsed.command.name, "usage");
        assert_eq!(parsed.command.data.groups.len(), 2);

        let reencoded = serde_json::to_string(&parsed).expect("serialize usage json");
        let reparsed: UsageCliOutput = serde_json::from_str(&reencoded).expect("reparse");
        assert_eq!(parsed, reparsed);
    }

    #[test]
    fn google_verification_url_enforces_t3code_contract() {
        let valid_v3 =
            "https://accounts.google.com/v3/signin/continue?plt=fixture&flowName=GlifWebSignIn";
        let valid_v1 = "https://accounts.google.com/signin/continue?sarp=1&scc=1&plt=fixture";

        assert_eq!(
            validate_google_https_url(valid_v3).as_deref(),
            Some(valid_v3)
        );
        assert_eq!(
            validate_google_https_url(valid_v1).as_deref(),
            Some(valid_v1)
        );
        // Trims outer whitespace while preserving the exact query string without re-serializing.
        let padded = "  \thttps://accounts.google.com/v3/signin/continue?z=1&a=hello%20world\n ";
        assert_eq!(
            validate_google_https_url(padded).as_deref(),
            Some("https://accounts.google.com/v3/signin/continue?z=1&a=hello%20world")
        );

        let boundary_prefix = "https://accounts.google.com/v3/signin/continue?";
        let exact_4096 = format!(
            "{boundary_prefix}{}",
            "a".repeat(4_096 - boundary_prefix.len())
        );
        assert_eq!(exact_4096.len(), 4_096);
        assert_eq!(
            validate_google_https_url(&exact_4096).as_deref(),
            Some(exact_4096.as_str())
        );
        let over_4096 = format!("{exact_4096}b");
        assert_eq!(over_4096.len(), 4_097);
        assert!(validate_google_https_url(&over_4096).is_none());

        for invalid in [
            "",
            "   ",
            "http://accounts.google.com/v3/signin/continue?plt=fixture",
            "https://accounts.google.com/v3/signin/continue?",
            "https://accounts.google.com/signin/continue?",
            "https://accounts.google.com/logout?continue=https://example.invalid",
            "https://accounts.google.com/v3/signin",
            "https://accounts.google.com/v3/signin?plt=fixture",
            "https://accounts.google.com/signin",
            "https://accounts.google.com/v3/signin/continue/extra?plt=fixture",
            "https://support.google.com/accounts/answer/1",
            "https://support.google.com/v3/signin/continue?plt=fixture",
            "https://antigravity.google/oauth-callback",
            "https://antigravity.google/v3/signin/continue?plt=fixture",
            "https://evilgoogle.com/v3/signin/continue?plt=fixture",
            "https://accounts.google.com.example.invalid/v3/signin/continue?plt=fixture",
            "https://accounts.google.com:8443/v3/signin/continue?plt=fixture",
            "https://accounts.google.com:443/v3/signin/continue?plt=fixture",
            "https://user:pass@accounts.google.com/v3/signin/continue?plt=fixture",
            "https://user@accounts.google.com/v3/signin/continue?plt=fixture",
            "https://accounts.google.com/v3/signin/continue?plt=fixture#frag",
            "https://accounts.google.com/v3/signin/continue?plt=fixture#",
            "https://accounts.google.com/v3/signin/continue?plt=a\\b",
            "https://accounts.google.com/v3/signin/continue?plt=a b",
            "https://accounts.google.com/v3/signin/continue?plt=a\nb",
            "https://accounts.google.com/v3/signin/continue?plt=a\tb",
            "https://accounts.google.com/v3/signin/continue?plt=fixture\u{0007}",
            "\u{0007}https://accounts.google.com/v3/signin/continue?plt=fixture",
            "https://accounts.google.com/v3/signin/continue?plt=fixture\u{0000}",
            "https://accounts.google.com/v3/signin/continue?plt=fixture\u{007f}",
        ] {
            assert!(
                validate_google_https_url(invalid).is_none(),
                "expected rejection for verification URL: {invalid:?}"
            );
        }
    }

    #[test]
    fn google_oauth_authorization_url_validates_loopback_and_code_modes() {
        let loopback_url = "https://accounts.google.com/o/oauth2/v2/auth?response_type=code&client_id=test-client&redirect_uri=http%3A%2F%2F127.0.0.1%3A46353%2F&state=test-opaque-state&code_challenge=test-challenge&code_challenge_method=S256";
        let parsed_loopback =
            parse_google_oauth_authorization_url(loopback_url, AuthorizationUrlKind::Loopback)
                .expect("valid loopback authorization url");
        assert_eq!(parsed_loopback.authorization_url, loopback_url);
        assert_eq!(parsed_loopback.redirect_uri, "http://127.0.0.1:46353/");
        assert_eq!(parsed_loopback.state, "test-opaque-state");
        assert!(
            parse_google_oauth_authorization_url(loopback_url, AuthorizationUrlKind::Code).is_err()
        );
        assert!(validate_google_oauth_authorization_url(loopback_url).is_err());

        // Port boundaries for loopback redirect_uri: 1024 and 65535 allowed, 1023 rejected.
        let min_port_url = loopback_url.replace("46353", "1024");
        assert!(
            parse_google_oauth_authorization_url(&min_port_url, AuthorizationUrlKind::Loopback)
                .is_ok()
        );
        let max_port_url = loopback_url.replace("46353", "65535");
        assert!(
            parse_google_oauth_authorization_url(&max_port_url, AuthorizationUrlKind::Loopback)
                .is_ok()
        );
        let low_port_url = loopback_url.replace("46353", "1023");
        assert!(
            parse_google_oauth_authorization_url(&low_port_url, AuthorizationUrlKind::Loopback)
                .is_err()
        );
        let leading_zero_port = loopback_url.replace("46353", "01024");
        assert!(
            parse_google_oauth_authorization_url(
                &leading_zero_port,
                AuthorizationUrlKind::Loopback
            )
            .is_err()
        );

        let invalid_loopback_urls = [
            loopback_url.replace("https:", "http:"),
            loopback_url.replace("accounts.google.com", "accounts.google.com.example.invalid"),
            loopback_url.replace("accounts.google.com", "secret@accounts.google.com"),
            loopback_url.replace("accounts.google.com", "user:pass@accounts.google.com"),
            loopback_url.replace("accounts.google.com", "accounts.google.com:8443"),
            loopback_url.replace("/o/oauth2/v2/auth", "/another-path"),
            loopback_url.replace("/o/oauth2/v2/auth", "/o/oauth2/auth"),
            format!("{loopback_url}#secret-fragment"),
            format!("{loopback_url}#"),
            format!("{loopback_url}&state=another-state"),
            format!("{loopback_url}&redirect_uri=http%3A%2F%2F127.0.0.1%3A46354%2F"),
            format!("{loopback_url}&response_type=code"),
            loopback_url.replace("test-opaque-state", ""),
            loopback_url.replace("test-opaque-state", "opaque%0astate"),
            loopback_url.replace("test-opaque-state", "opaque%20state"),
            loopback_url.replace("test-opaque-state", "opaque+state"),
            loopback_url.replace("test-opaque-state", &"s".repeat(513)),
            loopback_url.replace("127.0.0.1", "localhost"),
            loopback_url.replace("127.0.0.1", "169.254.169.254"),
            loopback_url.replace("46353", "80"),
            loopback_url.replace("46353", "70000"),
            loopback_url.replace("46353%2F", "46353%2Fother"),
            loopback_url.replace("46353%2F", "46353"),
            loopback_url.replace("response_type=code", "response_type=token"),
            loopback_url.replace("response_type=code&", ""),
            format!(" {loopback_url}"),
            format!("{loopback_url}\n"),
            format!("{loopback_url}\t"),
            "not a URL containing secret-code".to_owned(),
        ];
        for invalid in &invalid_loopback_urls {
            let err = parse_google_oauth_authorization_url(invalid, AuthorizationUrlKind::Loopback)
                .expect_err("expected loopback auth URL rejection");
            let rendered_err =
                format!("{err} | {err:?} | {}", serde_json::to_string(&err).unwrap());
            assert!(!rendered_err.contains("test-opaque-state"));
            assert!(!rendered_err.contains("secret-code"));
            assert!(!rendered_err.contains(invalid));
        }

        // State boundary: 512 chars allowed, 513 rejected; total URL length: 16_384 allowed, 16_385 rejected.
        let state_512 = loopback_url.replace("test-opaque-state", &"s".repeat(512));
        assert!(
            parse_google_oauth_authorization_url(&state_512, AuthorizationUrlKind::Loopback)
                .is_ok()
        );
        let pad_prefix = format!("{loopback_url}&extra=");
        let url_16384 = format!("{pad_prefix}{}", "x".repeat(16_384 - pad_prefix.len()));
        assert_eq!(url_16384.len(), 16_384);
        assert!(
            parse_google_oauth_authorization_url(&url_16384, AuthorizationUrlKind::Loopback)
                .is_ok()
        );
        let url_16385 = format!("{url_16384}y");
        assert!(
            parse_google_oauth_authorization_url(&url_16385, AuthorizationUrlKind::Loopback)
                .is_err()
        );

        // Code mode validation (`agy acp --login`).
        let login_url = "https://accounts.google.com/o/oauth2/auth?access_type=offline&code_challenge_method=S256&redirect_uri=https%3A%2F%2Fantigravity.google%2Foauth-callback&response_type=code&state=login-state";
        let parsed_code =
            parse_google_oauth_authorization_url(login_url, AuthorizationUrlKind::Code)
                .expect("valid code authorization url");
        assert_eq!(parsed_code.authorization_url, login_url);
        assert_eq!(
            parsed_code.redirect_uri,
            "https://antigravity.google/oauth-callback"
        );
        assert_eq!(parsed_code.state, "login-state");
        assert_eq!(
            validate_google_oauth_authorization_url(login_url).as_deref(),
            Ok(login_url)
        );

        for other in [
            login_url.replace("antigravity.google", "antigravity.google.example.invalid"),
            login_url.replace("/o/oauth2/auth", "/o/oauth2/v2/auth"),
            login_url.replace("accounts.google.com", "evil.google.com"),
        ] {
            assert!(
                parse_google_oauth_authorization_url(&other, AuthorizationUrlKind::Code).is_err()
            );
            assert!(validate_google_oauth_authorization_url(&other).is_err());
        }
        assert!(
            parse_google_oauth_authorization_url(login_url, AuthorizationUrlKind::Loopback)
                .is_err()
        );
    }

    #[test]
    fn oauth_submission_validation_enforces_raw_code_and_flow_callback_rules() {
        let login_url = "https://accounts.google.com/o/oauth2/auth?access_type=offline&code_challenge_method=S256&redirect_uri=https%3A%2F%2Fantigravity.google%2Foauth-callback&response_type=code&state=login-state";
        let pending_code =
            parse_google_oauth_authorization_url(login_url, AuthorizationUrlKind::Code)
                .expect("pending code flow");

        let loopback_url = "https://accounts.google.com/o/oauth2/v2/auth?response_type=code&client_id=test-client&redirect_uri=http%3A%2F%2F127.0.0.1%3A46353%2F&state=loopback-state";
        let pending_loopback =
            parse_google_oauth_authorization_url(loopback_url, AuthorizationUrlKind::Loopback)
                .expect("pending loopback flow");

        let code_page =
            "https://antigravity.google/oauth-callback?state=login-state&code=4%2F0Ab-c";
        let loopback_page = "http://127.0.0.1:46353/?state=loopback-state&code=4%2F0Ab-c";

        // Standalone submission checks (no flow context).
        assert_eq!(
            validate_oauth_submission_input("  4/0Ab-code_1.x~ \n").expect("valid code"),
            "4/0Ab-code_1.x~"
        );
        assert_eq!(
            validate_oauth_submission_input(&format!("  {code_page}  "))
                .expect("valid code callback"),
            code_page
        );
        assert_eq!(
            validate_oauth_submission_input(loopback_page).expect("valid loopback callback"),
            loopback_page
        );
        assert_eq!(
            validate_oauth_submission_input(&"a".repeat(2_048)).expect("2048-char raw code"),
            "a".repeat(2_048)
        );
        assert!(validate_oauth_submission_input(&"a".repeat(2_049)).is_err());

        // Flow-bound submission checks matching `antigravityLoginResponse`.
        assert_eq!(
            validate_oauth_submission_for_flow(&pending_code, " 4/0Ab-code_1.x~ ")
                .expect("valid flow code"),
            "4/0Ab-code_1.x~"
        );
        assert_eq!(
            validate_oauth_submission_for_flow(&pending_code, code_page)
                .expect("valid flow callback"),
            code_page
        );
        assert_eq!(
            validate_oauth_submission_for_flow(&pending_loopback, loopback_page)
                .expect("valid loopback callback"),
            loopback_page
        );
        // Cross-flow callback mismatch rejected even though URL is structurally trusted.
        assert_eq!(
            validate_oauth_submission_for_flow(&pending_code, loopback_page),
            Err(DomainValidationError::FlowMismatch)
        );
        assert_eq!(
            validate_oauth_submission_for_flow(&pending_loopback, code_page),
            Err(DomainValidationError::FlowMismatch)
        );
        assert_eq!(
            validate_oauth_submission_for_flow(
                &pending_loopback,
                &loopback_page.replace("46353", "46354")
            ),
            Err(DomainValidationError::FlowMismatch)
        );

        let invalid_for_both = [
            "".to_owned(),
            "   ".to_owned(),
            "4/0Ab code".to_owned(),
            "4/0Ab\nsecond line".to_owned(),
            "4/0Ab\r\nsecond line".to_owned(),
            "4/0Ab\u{0000}".to_owned(),
            "4/0Ab\u{0007}".to_owned(),
            "code!bad".to_owned(),
            code_page.replace("antigravity.google", "evil.example"),
            code_page.replace("antigravity.google", "user:pass@antigravity.google"),
            code_page.replace("antigravity.google", "antigravity.google:8443"),
            code_page.replace("&code=4%2F0Ab-c", ""),
            code_page.replace("4%2F0Ab-c", ""),
            format!("{code_page}&code=again"),
            code_page.replace("state=login-state&", ""),
            code_page.replace("login-state", ""),
            format!("{code_page}&state=extra"),
            "http://127.0.0.1:80/?state=login-state&code=4%2F0Ab-c".to_owned(),
            "http://127.0.0.1:1023/?state=login-state&code=4%2F0Ab-c".to_owned(),
            "http://127.0.0.1:46353/other?state=login-state&code=4%2F0Ab-c".to_owned(),
            "http://localhost:46353/?state=login-state&code=4%2F0Ab-c".to_owned(),
            format!("{code_page}\nextra"),
            format!("{code_page}&pad={}", "x".repeat(16_385)),
        ];
        for invalid in &invalid_for_both {
            assert!(
                validate_oauth_submission_input(invalid).is_err(),
                "expected standalone rejection for: {invalid:?}"
            );
            let err = validate_oauth_submission_for_flow(&pending_code, invalid)
                .expect_err("expected flow rejection");
            let rendered_err = format!("{err} | {err:?}");
            assert!(!rendered_err.contains("login-state"));
            assert!(!rendered_err.contains("4%2F0Ab-c"));
        }

        // Wrong state for pending flow rejected without leaking state.
        let wrong_state = code_page.replace("login-state", "other-state");
        assert_eq!(
            validate_oauth_submission_for_flow(&pending_code, &wrong_state),
            Err(DomainValidationError::FlowMismatch)
        );
    }

    #[test]
    fn auth_status_and_quota_window_helpers_work() {
        assert!(AuthStatus::Authenticated.is_authenticated());
        assert!(!AuthStatus::Unauthenticated.is_authenticated());

        let vr = AuthStatus::from_db(
            "validation_required",
            Some("  https://accounts.google.com/v3/signin/continue?plt=fixture  ".to_owned()),
        )
        .expect("parse validation_required");
        assert_eq!(
            vr,
            AuthStatus::ValidationRequired(
                "https://accounts.google.com/v3/signin/continue?plt=fixture".to_owned()
            )
        );

        let missing_continue = AuthStatus::from_db(
            "validation_required",
            Some("https://accounts.google.com/v3/signin".to_owned()),
        )
        .expect("parse validation_required without /continue");
        assert_eq!(
            missing_continue,
            AuthStatus::ValidationRequired(String::new())
        );

        let unsafe_vr = AuthStatus::from_db(
            "validation_required",
            Some("http://evil.example/phish".to_owned()),
        )
        .expect("parse unsafe validation_required");
        assert_eq!(unsafe_vr, AuthStatus::ValidationRequired(String::new()));
        assert!(AuthStatus::from_db("bogus", None).is_err());

        assert_eq!(
            QuotaWindowKind::from_wire_str("5h"),
            QuotaWindowKind::FiveHour
        );
        assert_eq!(QuotaWindowKind::FiveHour.window_duration_mins(), Some(300));
        assert_eq!(
            QuotaWindowKind::from_wire_str("weekly"),
            QuotaWindowKind::Weekly
        );
        assert_eq!(QuotaWindowKind::Weekly.window_duration_mins(), Some(10_080));
        assert_eq!(
            QuotaWindowKind::from_wire_str("monthly").window_duration_mins(),
            None
        );

        let short = AccountId::new_short();
        assert!(short.as_str().starts_with("acct-"));
        assert_eq!(sanitize_account_dir_component("acct/1:foo"), "acct_1_foo");
    }

    #[test]
    fn ipc_envelope_roundtrip_covers_duplex_and_push_messages() {
        let evict = IpcEnvelope {
            id: 0,
            payload: IpcMessageKind::Push(IpcPushEvent::EvictAccountLease {
                account_id: AccountId::from("acct-123"),
                reason: "refresh_auth".to_owned(),
            }),
        };
        let encoded = serde_json::to_string(&evict).expect("serialize push");
        let decoded: IpcEnvelope = serde_json::from_str(&encoded).expect("deserialize push");
        assert_eq!(decoded, evict);

        let failover = IpcEnvelope {
            id: 99,
            payload: IpcMessageKind::Request(IpcRequest::FailoverLease {
                session_id: uuid::Uuid::new_v4().to_string(),
                failed_account_id: AccountId::from("acct-1"),
                requested_model: Some("claude-opus-4-6".to_owned()),
                reason: SwitchReason::ReactiveQuotaExhausted,
                cooldown_scope: Some(CooldownScope::Group(QUOTA_GROUP_CLAUDE_GPT.to_owned())),
                cooldown_reason: Some(CooldownReason::QuotaExhausted),
                reset_at: Some(Utc.with_ymd_and_hms(2026, 12, 3, 18, 0, 0).unwrap()),
                mark_auth_status: None,
                excluded_accounts: vec![AccountId::from("acct-1")],
                detail: Some("429 RESOURCE_EXHAUSTED".to_owned()),
            }),
        };
        let encoded_req = serde_json::to_string(&failover).expect("serialize req");
        let decoded_req: IpcEnvelope = serde_json::from_str(&encoded_req).expect("deserialize req");
        assert_eq!(decoded_req, failover);

        let mut map = HashMap::new();
        map.insert(AccountId::from("acct-1"), 1usize);
        assert_eq!(map.get(&AccountId::from("acct-1")), Some(&1));
    }

    #[test]
    fn ipc_dto_v030_backwards_compat_and_drain_roundtrip() {
        // Legacy v0.3.0 DaemonDiscoveryInfo JSON without binary_fingerprint deserializes cleanly.
        let legacy_discovery_json = r#"{
            "protocol_version": 1,
            "binary_version": "0.3.0",
            "pid": 1234,
            "data_dir": "/tmp/agy-test",
            "data_dir_hash": "0123456789ab",
            "ipc_endpoint": "/tmp/agy.sock",
            "auth_token": "tok",
            "web_ui_url": "http://127.0.0.1:4242",
            "started_at": "2026-12-03T12:00:00Z"
        }"#;
        let parsed_discovery: DaemonDiscoveryInfo =
            serde_json::from_str(legacy_discovery_json).expect("parse legacy discovery");
        assert_eq!(parsed_discovery.binary_fingerprint, None);

        // Legacy v0.3.0 HelloAck without binary_fingerprint or capabilities deserializes cleanly.
        let legacy_ack_json = r#"{
            "kind": "hello_ack",
            "data": {
                "protocol_version": 1,
                "daemon_pid": 1234,
                "binary_version": "0.3.0"
            }
        }"#;
        let parsed_ack: IpcResponse =
            serde_json::from_str(legacy_ack_json).expect("parse legacy HelloAck");
        assert_eq!(
            parsed_ack,
            IpcResponse::HelloAck {
                protocol_version: 1,
                daemon_pid: 1234,
                binary_version: "0.3.0".to_owned(),
                binary_fingerprint: None,
                capabilities: Vec::new(),
            }
        );

        // IpcRequest::Shutdown wire format remains identical for v0.3.0 compatibility.
        let shutdown_json =
            serde_json::to_string(&IpcRequest::Shutdown).expect("serialize Shutdown");
        assert_eq!(shutdown_json, r#"{"method":"shutdown"}"#);

        // DrainAndExit push event roundtrip.
        let push = IpcEnvelope {
            id: 0,
            payload: IpcMessageKind::Push(IpcPushEvent::DrainAndExit {
                reason: "upgrade".to_owned(),
                grace_ms: 5_000,
            }),
        };
        let encoded_push = serde_json::to_string(&push).expect("encode DrainAndExit");
        let decoded_push: IpcEnvelope =
            serde_json::from_str(&encoded_push).expect("decode DrainAndExit");
        assert_eq!(decoded_push, push);

        // DrainClients request roundtrip.
        let drain_req = IpcRequest::DrainClients {
            reason: "daemon stopping".to_owned(),
            timeout_ms: 5_000,
            shutdown_after: true,
            force_kill_after_timeout: true,
        };
        let encoded_req = serde_json::to_string(&drain_req).expect("encode DrainClients");
        let decoded_req: IpcRequest =
            serde_json::from_str(&encoded_req).expect("decode DrainClients");
        assert_eq!(decoded_req, drain_req);

        // ClientsDrained response roundtrip.
        let report = DrainClientsReport {
            notified_clients: 2,
            drained_clients: 1,
            force_terminated_pids: vec![4321],
            remaining_clients: vec![RemainingClientInfo {
                conn_id: 7,
                pid: 9876,
                start_time_secs: Some(1_700_000_000),
            }],
            timed_out: true,
        };
        let drain_resp = IpcResponse::ClientsDrained(report);
        let encoded_resp = serde_json::to_string(&drain_resp).expect("encode ClientsDrained");
        let decoded_resp: IpcResponse =
            serde_json::from_str(&encoded_resp).expect("decode ClientsDrained");
        assert_eq!(decoded_resp, drain_resp);
    }

    #[test]
    fn web_ui_bind_mode_parsing_and_canonicalization() {
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

        assert_eq!(
            WebUiBindMode::parse("127.0.0.1"),
            Ok(WebUiBindMode::Loopback)
        );
        assert_eq!(
            WebUiBindMode::parse("localhost"),
            Ok(WebUiBindMode::Loopback)
        );
        assert_eq!(
            WebUiBindMode::parse("LOOPBACK"),
            Ok(WebUiBindMode::Loopback)
        );
        assert_eq!(WebUiBindMode::Loopback.as_canonical_str(), "127.0.0.1");

        assert_eq!(
            WebUiBindMode::parse("tailscale"),
            Ok(WebUiBindMode::Tailscale)
        );
        assert_eq!(
            WebUiBindMode::parse("TailNet"),
            Ok(WebUiBindMode::Tailscale)
        );
        assert_eq!(WebUiBindMode::Tailscale.as_canonical_str(), "tailscale");

        assert_eq!(WebUiBindMode::parse("auto"), Ok(WebUiBindMode::Auto));
        assert_eq!(WebUiBindMode::Auto.as_canonical_str(), "auto");

        assert_eq!(
            WebUiBindMode::parse("0.0.0.0"),
            Ok(WebUiBindMode::AllInterfaces)
        );
        assert_eq!(
            WebUiBindMode::parse("all"),
            Ok(WebUiBindMode::AllInterfaces)
        );
        assert_eq!(
            WebUiBindMode::parse("any"),
            Ok(WebUiBindMode::AllInterfaces)
        );
        assert_eq!(WebUiBindMode::AllInterfaces.as_canonical_str(), "0.0.0.0");

        assert_eq!(
            WebUiBindMode::parse("100.99.24.73"),
            Ok(WebUiBindMode::Explicit(IpAddr::V4(Ipv4Addr::new(
                100, 99, 24, 73
            ))))
        );
        assert_eq!(
            WebUiBindMode::parse("[::1]"),
            Ok(WebUiBindMode::Explicit(IpAddr::V6(Ipv6Addr::LOCALHOST)))
        );
        assert_eq!(
            WebUiBindMode::parse("::"),
            Ok(WebUiBindMode::Explicit(IpAddr::V6(Ipv6Addr::UNSPECIFIED)))
        );

        for invalid in ["", "   ", "example.com", "127.0.0.1:4242", "http://0.0.0.0"] {
            assert!(
                WebUiBindMode::parse(invalid).is_err(),
                "expected invalid bind host for {invalid:?}"
            );
        }
    }

    #[cfg(feature = "test-support")]
    #[test]
    fn test_support_resolves_mock_agy_binary() {
        let bin = resolve_mock_agy_bin().expect("resolve mock-agy");
        assert!(bin.is_file(), "expected mock-agy at {}", bin.display());
    }

    #[test]
    fn debug_impls_redact_proxy_passwords_and_inline_userinfo() {
        let explicit_secret = "explicit-super-secret-proxy-pw-9876";
        let inline_secret = "inline-super-secret-proxy-pw-4321";
        let inline_url = format!("http://alice:{inline_secret}@proxy.corp.local:8080");
        let malformed_inline_url = format!("socks4://bob:{inline_secret}@bad host:1080");

        let parsed = validate_and_normalize_proxy_url(&inline_url).expect("parse inline proxy url");
        let rendered_parsed = format!("{parsed:?}");
        assert!(!rendered_parsed.contains(inline_secret));
        assert!(rendered_parsed.contains("Some(\"[REDACTED]\")"));

        let patch = ProxySettingsPatch {
            enabled: Some(true),
            url: Some(Some(inline_url.clone())),
            username: Some(Some("alice".to_owned())),
            password: Some(Some(explicit_secret.to_owned())),
            no_proxy: Some(vec![".corp.local".to_owned()]),
            ca_cert_path: Some(Some(PathBuf::from("/etc/ssl/corp.pem"))),
        };
        let rendered_patch = format!("{patch:?}");
        assert!(!rendered_patch.contains(explicit_secret));
        assert!(!rendered_patch.contains(inline_secret));
        assert!(rendered_patch.contains("[REDACTED]"));

        let malformed_patch = ProxySettingsPatch {
            url: Some(Some(malformed_inline_url.clone())),
            password: Some(Some(explicit_secret.to_owned())),
            ..Default::default()
        };
        let rendered_malformed_patch = format!("{malformed_patch:?}");
        assert!(!rendered_malformed_patch.contains(explicit_secret));
        assert!(!rendered_malformed_patch.contains(inline_secret));
        assert!(rendered_malformed_patch.contains("[REDACTED]"));

        let runtime_cfg = ProxyRuntimeConfig {
            enabled: true,
            url: Some(inline_url.clone()),
            username: Some("alice".to_owned()),
            password: Some(explicit_secret.to_owned()),
            no_proxy: vec![".corp.local".to_owned()],
            ca_cert_path: Some(PathBuf::from("/etc/ssl/corp.pem")),
        };
        let rendered_runtime = format!("{runtime_cfg:?}");
        assert!(!rendered_runtime.contains(explicit_secret));
        assert!(!rendered_runtime.contains(inline_secret));
        assert!(rendered_runtime.contains("[REDACTED]"));

        let test_req = ProxyTestRequest {
            url: Some(inline_url.clone()),
            username: Some("alice".to_owned()),
            password: Some(explicit_secret.to_owned()),
            use_saved_password: false,
            ca_cert_path: None,
        };
        let rendered_test_req = format!("{test_req:?}");
        assert!(!rendered_test_req.contains(explicit_secret));
        assert!(!rendered_test_req.contains(inline_secret));
        assert!(rendered_test_req.contains("[REDACTED]"));

        let ipc_update = IpcRequest::UpdateSettings {
            patch: DaemonSettingsPatch {
                proxy: Some(patch),
                ..Default::default()
            },
        };
        let rendered_ipc_update = format!("{ipc_update:?}");
        assert!(!rendered_ipc_update.contains(explicit_secret));
        assert!(!rendered_ipc_update.contains(inline_secret));
        assert!(rendered_ipc_update.contains("UpdateSettings"));
        assert!(rendered_ipc_update.contains("[REDACTED]"));

        let ipc_test = IpcRequest::TestProxy { request: test_req };
        let rendered_ipc_test = format!("{ipc_test:?}");
        assert!(!rendered_ipc_test.contains(explicit_secret));
        assert!(!rendered_ipc_test.contains(inline_secret));
        assert!(rendered_ipc_test.contains("TestProxy"));
        assert!(rendered_ipc_test.contains("[REDACTED]"));

        let ipc_resp = IpcResponse::RuntimeProxyConfig(runtime_cfg);
        let rendered_ipc_resp = format!("{ipc_resp:?}");
        assert!(!rendered_ipc_resp.contains(explicit_secret));
        assert!(!rendered_ipc_resp.contains(inline_secret));
        assert!(rendered_ipc_resp.contains("RuntimeProxyConfig"));
        assert!(rendered_ipc_resp.contains("[REDACTED]"));
    }

    #[test]
    fn proxy_url_validation_normalizes_schemes_hosts_ports_and_userinfo() {
        // Default ports & case normalization
        let http = validate_and_normalize_proxy_url("  HTTP://PROXY.CORP.LOCAL  ")
            .expect("valid http default port");
        assert_eq!(http.scheme, ProxyScheme::Http);
        assert_eq!(http.host, "proxy.corp.local");
        assert_eq!(http.port, 80);
        assert_eq!(http.canonical_url, "http://proxy.corp.local:80");
        assert!(!http.normalized_from_socks5h);
        assert_eq!(http.extracted_username, None);
        assert_eq!(http.extracted_password, None);

        let https = validate_and_normalize_proxy_url("https://Proxy.Corp:8443/")
            .expect("valid https trailing slash");
        assert_eq!(https.scheme, ProxyScheme::Https);
        assert_eq!(https.host, "proxy.corp");
        assert_eq!(https.port, 8443);
        assert_eq!(https.canonical_url, "https://proxy.corp:8443");

        let https_default =
            validate_and_normalize_proxy_url("https://proxy.corp").expect("valid https default");
        assert_eq!(https_default.port, 443);
        assert_eq!(https_default.canonical_url, "https://proxy.corp:443");

        // socks5h normalization + IPv6 single-bracketing
        let socks5h =
            validate_and_normalize_proxy_url("SOCKS5H://[::1]").expect("valid socks5h ipv6");
        assert_eq!(socks5h.scheme, ProxyScheme::Socks5);
        assert_eq!(socks5h.host, "::1");
        assert_eq!(socks5h.port, 1080);
        assert_eq!(socks5h.canonical_url, "socks5://[::1]:1080");
        assert!(socks5h.normalized_from_socks5h);

        // Non-special socks5 domain lowercasing
        let socks5_upper = validate_and_normalize_proxy_url("socks5://PROXY.EXAMPLE.COM:1081")
            .expect("valid socks5 upper host");
        assert_eq!(socks5_upper.scheme, ProxyScheme::Socks5);
        assert_eq!(socks5_upper.host, "proxy.example.com");
        assert_eq!(socks5_upper.port, 1081);
        assert_eq!(
            socks5_upper.canonical_url,
            "socks5://proxy.example.com:1081"
        );
        assert!(!socks5_upper.normalized_from_socks5h);

        // RFC 3986 percent-decode + encode round-trip without double-encoding
        let encoded_inline = format!(
            "{}://{}:{}@{}",
            "http", "user%40corp", "p%3As%25w%2Fd%3Fa%23b%20%5Bx%5D", "proxy.corp:3128"
        );
        let ep = validate_and_normalize_proxy_url(&encoded_inline).expect("valid encoded creds");
        assert_eq!(ep.canonical_url, "http://proxy.corp:3128");
        assert_eq!(ep.extracted_username.as_deref(), Some("user@corp"));
        assert_eq!(ep.extracted_password.as_deref(), Some("p:s%w/d?a#b [x]"));

        let cfg = ProxyRuntimeConfig {
            enabled: true,
            url: Some(ep.canonical_url.clone()),
            username: ep.extracted_username.clone(),
            password: ep.extracted_password.clone(),
            no_proxy: Vec::new(),
            ca_cert_path: None,
        };
        assert_eq!(
            cfg.effective_env_url().as_deref(),
            Some(encoded_inline.as_str())
        );
        let reparsed =
            validate_and_normalize_proxy_url(cfg.effective_env_url().as_deref().expect("env url"))
                .expect("reparse effective url");
        assert_eq!(reparsed.extracted_username, ep.extracted_username);
        assert_eq!(reparsed.extracted_password, ep.extracted_password);

        // IPv6 with credentials never double-brackets
        let ipv6_cfg = ProxyRuntimeConfig {
            enabled: true,
            url: Some("socks5://[::1]:1080".to_owned()),
            username: Some("alice".to_owned()),
            password: Some("p@ss".to_owned()),
            no_proxy: Vec::new(),
            ca_cert_path: None,
        };
        assert_eq!(
            ipv6_cfg.effective_env_url().as_deref(),
            Some("socks5://alice:p%40ss@[::1]:1080")
        );

        // Reject socks4 / socks4a with specific guidance
        for s4 in ["socks4://127.0.0.1:1080", "socks4a://proxy.corp:1080"] {
            let err = validate_and_normalize_proxy_url(s4).expect_err("socks4 rejected");
            assert!(err.contains("SOCKS4/SOCKS4a"), "unexpected err: {err}");
        }

        // Reject invalid schemes, non-special opaque hosts, port 0, paths, queries, fragments,
        // control chars, whitespace, bad percent-encoding, and bad inline credentials.
        for invalid in [
            "",
            "   ",
            "ftp://proxy.corp:21",
            "http://proxy.corp:0",
            "socks5://proxy.corp:0",
            "http://proxy.corp:8080/path",
            "socks5://proxy.corp:1080/sub",
            "http://proxy.corp:8080?a=1",
            "http://proxy.corp:8080?",
            "http://proxy.corp:8080#frag",
            "http://proxy.corp:8080#",
            "socks5://a%20b:1080",
            "socks5://[fe80::1%25eth0]:1080",
            "socks5://bad!host:1080",
            "socks5://-bad.corp:1080",
            "socks5://bad..corp:1080",
            "socks5:proxy.corp:1080",
            "http:proxy.corp:8080",
            "http:///proxy.corp:8080",
            "http://\\proxy.corp:8080",
            "http:@proxy.corp:8080",
            "socks5://proxy.corp\\:1080",
            "http://proxy.corp:8080\r\n",
            "http://proxy.corp:8080\n",
            "http://proxy.corp:8080\t",
            "http://proxy.corp:8080\0",
            "http://proxy corp:8080",
            "http://user%ZZ:pass@proxy.corp:8080",
            "http://user:pass%2@proxy.corp:8080",
            "http://user:pass%FF@proxy.corp:8080",
            "http://user:@proxy.corp:8080",
            "http://:pass@proxy.corp:8080",
            "http://user%3Acolon:pass@proxy.corp:8080",
            "http://user:p%0D%0Aass@proxy.corp:8080",
        ] {
            let err = validate_and_normalize_proxy_url(invalid)
                .expect_err(&format!("expected rejection for {invalid:?}"));
            assert!(
                !err.contains("pass%2") && !err.contains("p%0D%0Aass"),
                "error leaked raw secret: {err}"
            );
        }
    }

    #[test]
    fn proxy_credential_validation_enforces_scheme_and_length_rules() {
        // Valid cases
        assert!(validate_proxy_credentials(Some(ProxyScheme::Http), None, None, true).is_ok());
        assert!(
            validate_proxy_credentials(Some(ProxyScheme::Http), Some("alice"), None, true).is_ok()
        );
        assert!(
            validate_proxy_credentials(
                Some(ProxyScheme::Socks5),
                Some("alice:domain"),
                Some("secret"),
                true
            )
            .is_ok()
        );
        // Staging SOCKS5 username while disabled is allowed
        assert!(
            validate_proxy_credentials(Some(ProxyScheme::Socks5), Some("alice"), None, false)
                .is_ok()
        );

        // Password without username always rejected
        assert!(
            validate_proxy_credentials(Some(ProxyScheme::Http), None, Some("secret"), false)
                .is_err()
        );
        // Enabled SOCKS5 username without password rejected
        assert!(
            validate_proxy_credentials(Some(ProxyScheme::Socks5), Some("alice"), None, true)
                .is_err()
        );
        // Empty username or empty password rejected
        assert!(
            validate_proxy_credentials(Some(ProxyScheme::Http), Some(""), None, false).is_err()
        );
        assert!(
            validate_proxy_credentials(Some(ProxyScheme::Http), Some("alice"), Some(""), false)
                .is_err()
        );
        // Colon banned in HTTP/HTTPS username
        assert!(
            validate_proxy_credentials(
                Some(ProxyScheme::Http),
                Some("alice:bob"),
                Some("secret"),
                true
            )
            .is_err()
        );
        assert!(
            validate_proxy_credentials(
                Some(ProxyScheme::Https),
                Some("alice:bob"),
                Some("secret"),
                true
            )
            .is_err()
        );
        // Control characters rejected
        assert!(
            validate_proxy_credentials(
                Some(ProxyScheme::Http),
                Some("alice\r\n"),
                Some("secret"),
                true
            )
            .is_err()
        );
        assert!(
            validate_proxy_credentials(
                Some(ProxyScheme::Socks5),
                Some("alice"),
                Some("sec\0ret"),
                true
            )
            .is_err()
        );

        // Length caps: SOCKS5 = 255 bytes, HTTP/HTTPS = 1024 bytes
        let s255 = "a".repeat(MAX_SOCKS5_PROXY_CRED_BYTES);
        let s256 = "a".repeat(MAX_SOCKS5_PROXY_CRED_BYTES + 1);
        assert!(
            validate_proxy_credentials(Some(ProxyScheme::Socks5), Some(&s255), Some(&s255), true)
                .is_ok()
        );
        assert!(
            validate_proxy_credentials(Some(ProxyScheme::Socks5), Some(&s256), Some("pw"), true)
                .is_err()
        );
        assert!(
            validate_proxy_credentials(Some(ProxyScheme::Socks5), Some("u"), Some(&s256), true)
                .is_err()
        );

        let h1024 = "b".repeat(MAX_HTTP_PROXY_CRED_BYTES);
        let h1025 = "b".repeat(MAX_HTTP_PROXY_CRED_BYTES + 1);
        assert!(
            validate_proxy_credentials(Some(ProxyScheme::Http), Some(&h1024), Some(&h1024), true)
                .is_ok()
        );
        assert!(
            validate_proxy_credentials(Some(ProxyScheme::Http), Some(&h1025), Some("pw"), true)
                .is_err()
        );
        assert!(
            validate_proxy_credentials(Some(ProxyScheme::Https), Some("u"), Some(&h1025), true)
                .is_err()
        );
    }

    #[test]
    fn no_proxy_normalization_dedups_and_enforces_bounds() {
        let entries = vec![
            " LOCALHOST ".to_owned(),
            "127.0.0.1".to_owned(),
            "[::1]".to_owned(),
            "::1".to_owned(),
            "  ".to_owned(),
            ".internal.corp".to_owned(),
            ".INTERNAL.CORP".to_owned(),
            "10.0.0.0/8".to_owned(),
        ];
        let normalized = normalize_no_proxy_entries(&entries).expect("valid no_proxy");
        assert_eq!(normalized, vec![".internal.corp", "10.0.0.0/8"]);

        let cfg = ProxyRuntimeConfig {
            enabled: true,
            url: Some("http://proxy.corp:8080".to_owned()),
            no_proxy: vec![
                "[::1]".to_owned(),
                "LOCALHOST".to_owned(),
                ".internal.corp".to_owned(),
                ".INTERNAL.CORP".to_owned(),
            ],
            ..Default::default()
        };
        assert_eq!(
            cfg.effective_no_proxy(),
            "localhost,127.0.0.1,::1,.internal.corp"
        );

        // Max entry count (128 allowed, 129 rejected)
        let ok_128: Vec<String> = (0..MAX_NO_PROXY_ENTRIES)
            .map(|i| format!("host-{i}.internal"))
            .collect();
        assert_eq!(
            normalize_no_proxy_entries(&ok_128)
                .expect("128 entries ok")
                .len(),
            MAX_NO_PROXY_ENTRIES
        );
        let too_many: Vec<String> = (0..=MAX_NO_PROXY_ENTRIES)
            .map(|i| format!("host-{i}.internal"))
            .collect();
        assert!(normalize_no_proxy_entries(&too_many).is_err());

        // Max entry length (255 allowed, 256 rejected)
        let len_255 = vec!["a".repeat(MAX_NO_PROXY_ENTRY_LEN)];
        assert!(normalize_no_proxy_entries(&len_255).is_ok());
        let len_256 = vec!["a".repeat(MAX_NO_PROXY_ENTRY_LEN + 1)];
        assert!(normalize_no_proxy_entries(&len_256).is_err());

        // Reject delimiters, whitespace, control chars
        for bad in ["a,b", "a;b", "a b", "a\tb", "a\nb", "a\r\n", "a\0b"] {
            assert!(
                normalize_no_proxy_entries(&[bad.to_owned()]).is_err(),
                "expected rejection for no_proxy entry {bad:?}"
            );
        }
    }

    #[test]
    fn proxy_runtime_fingerprint_is_deterministic_secret_free_and_sensitive() {
        let disabled_a = ProxyRuntimeConfig::default();
        let disabled_b = ProxyRuntimeConfig {
            enabled: false,
            url: Some("http://proxy.corp:8080".to_owned()),
            username: Some("alice".to_owned()),
            password: Some("draft-secret".to_owned()),
            no_proxy: vec![".corp".to_owned()],
            ca_cert_path: Some(PathBuf::from("/etc/ssl/ca.pem")),
        };
        assert!(!disabled_a.is_active());
        assert!(!disabled_b.is_active());
        assert_eq!(disabled_a.effective_env_url(), None);
        assert_eq!(disabled_b.effective_env_url(), None);
        assert_eq!(disabled_a.fingerprint(), disabled_b.fingerprint());

        let active_a = ProxyRuntimeConfig {
            enabled: true,
            url: Some("socks5h://PROXY.CORP:1080".to_owned()),
            username: Some("alice".to_owned()),
            password: Some("my-secret-pw".to_owned()),
            no_proxy: vec!["[::1]".to_owned(), ".corp".to_owned()],
            ca_cert_path: None,
        };
        let active_equiv = ProxyRuntimeConfig {
            enabled: true,
            url: Some("socks5://proxy.corp:1080".to_owned()),
            username: Some("alice".to_owned()),
            password: Some("my-secret-pw".to_owned()),
            no_proxy: vec![".corp".to_owned()],
            ca_cert_path: None,
        };
        let fp_a = active_a.fingerprint();
        assert_eq!(fp_a.len(), 64);
        assert!(
            fp_a.chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        );
        assert!(!fp_a.contains("my-secret-pw"));
        assert_eq!(fp_a, active_equiv.fingerprint());
        assert_ne!(fp_a, disabled_a.fingerprint());

        // Changing password, no_proxy, or ca_cert_path changes fingerprint
        let mut diff_pw = active_equiv.clone();
        diff_pw.password = Some("other-secret-pw".to_owned());
        assert_ne!(fp_a, diff_pw.fingerprint());

        let mut diff_no_proxy = active_equiv.clone();
        diff_no_proxy.no_proxy.push("10.0.0.0/8".to_owned());
        assert_ne!(fp_a, diff_no_proxy.fingerprint());

        let mut diff_ca = active_equiv.clone();
        diff_ca.ca_cert_path = Some(PathBuf::from("/etc/ssl/corp.pem"));
        assert_ne!(fp_a, diff_ca.fingerprint());

        // Redacted projection hides password
        let redacted = active_a.to_redacted_settings();
        assert!(redacted.enabled);
        assert_eq!(redacted.url.as_deref(), Some("socks5://proxy.corp:1080"));
        assert_eq!(redacted.username.as_deref(), Some("alice"));
        assert!(redacted.has_password);
    }

    #[test]
    fn proxy_ipc_envelopes_and_settings_defaults_roundtrip() {
        let recycle = IpcEnvelope {
            id: 0,
            payload: IpcMessageKind::Push(IpcPushEvent::RecycleUpstreams {
                reason: "proxy_settings_changed".to_owned(),
                proxy_fingerprint: "deadbeef".to_owned(),
            }),
        };
        let encoded = serde_json::to_string(&recycle).expect("serialize recycle push");
        let decoded: IpcEnvelope = serde_json::from_str(&encoded).expect("deserialize recycle");
        assert_eq!(decoded, recycle);

        let get_proxy = IpcEnvelope {
            id: 7,
            payload: IpcMessageKind::Request(IpcRequest::GetRuntimeProxyConfig),
        };
        let decoded_req: IpcEnvelope =
            serde_json::from_str(&serde_json::to_string(&get_proxy).expect("ser")).expect("de");
        assert_eq!(decoded_req, get_proxy);

        let test_proxy = IpcEnvelope {
            id: 8,
            payload: IpcMessageKind::Request(IpcRequest::TestProxy {
                request: ProxyTestRequest {
                    url: Some("http://127.0.0.1:8080".to_owned()),
                    use_saved_password: true,
                    ..Default::default()
                },
            }),
        };
        let decoded_test: IpcEnvelope =
            serde_json::from_str(&serde_json::to_string(&test_proxy).expect("ser")).expect("de");
        assert_eq!(decoded_test, test_proxy);

        let test_resp = IpcEnvelope {
            id: 8,
            payload: IpcMessageKind::Response(IpcResponse::ProxyTest(ProxyTestResult {
                ok: true,
                scheme: Some(ProxyScheme::Http),
                redacted_url: "http://127.0.0.1:8080".to_owned(),
                latency_ms: 12,
                stage: "ok".to_owned(),
                message: "HTTP CONNECT tunnel established".to_owned(),
            })),
        };
        let decoded_resp: IpcEnvelope =
            serde_json::from_str(&serde_json::to_string(&test_resp).expect("ser")).expect("de");
        assert_eq!(decoded_resp, test_resp);

        let err_forbidden = IpcEnvelope {
            id: 9,
            payload: IpcMessageKind::Response(IpcResponse::Error {
                code: IpcErrorCode::Forbidden,
                message: "forbidden".to_owned(),
            }),
        };
        let decoded_err: IpcEnvelope =
            serde_json::from_str(&serde_json::to_string(&err_forbidden).expect("ser")).expect("de");
        assert_eq!(decoded_err, err_forbidden);

        let defaults = DaemonSettings::with_defaults(std::path::Path::new("/tmp/agy-data"));
        assert_eq!(defaults.proxy, ProxySettings::default());
        assert!(!defaults.proxy.enabled);
        assert!(!defaults.proxy.has_password);
    }

    #[test]
    fn proxy_settings_patch_double_options_roundtrip_none_some_none_and_some_some() {
        let cases = [
            ProxySettingsPatch::default(),
            ProxySettingsPatch {
                enabled: Some(false),
                url: Some(None),
                username: Some(None),
                password: Some(None),
                no_proxy: Some(Vec::new()),
                ca_cert_path: Some(None),
            },
            ProxySettingsPatch {
                enabled: Some(true),
                url: Some(Some("http://proxy.corp:8080".to_owned())),
                username: Some(Some("alice".to_owned())),
                password: Some(Some("s3cr3t".to_owned())),
                no_proxy: Some(vec![".corp".to_owned()]),
                ca_cert_path: Some(Some(PathBuf::from("/etc/ssl/corp.pem"))),
            },
            // Mixed None, Some(None), and Some(Some(...)) in one patch
            ProxySettingsPatch {
                enabled: None,
                url: None,
                username: Some(Some("bob".to_owned())),
                password: Some(None),
                no_proxy: None,
                ca_cert_path: Some(None),
            },
        ];

        for patch in cases {
            let encoded = serde_json::to_string(&patch).expect("serialize proxy patch");
            let decoded: ProxySettingsPatch =
                serde_json::from_str(&encoded).expect("deserialize proxy patch");
            assert_eq!(decoded, patch);

            let ipc_req = IpcEnvelope {
                id: 42,
                payload: IpcMessageKind::Request(IpcRequest::UpdateSettings {
                    patch: DaemonSettingsPatch {
                        proxy: Some(patch.clone()),
                        ..Default::default()
                    },
                }),
            };
            let encoded_ipc = serde_json::to_string(&ipc_req).expect("serialize ipc update");
            let decoded_ipc: IpcEnvelope =
                serde_json::from_str(&encoded_ipc).expect("deserialize ipc update");
            assert_eq!(decoded_ipc, ipc_req);
        }

        // Verify exact wire representation distinguishes omitted (None) vs explicit null (Some(None)).
        let clear_pw = ProxySettingsPatch {
            password: Some(None),
            ..Default::default()
        };
        let wire = serde_json::to_string(&clear_pw).expect("serialize clear_pw");
        assert_eq!(wire, r#"{"password":null}"#);
        let parsed: ProxySettingsPatch = serde_json::from_str(&wire).expect("parse clear_pw");
        assert_eq!(parsed.password, Some(None));
        assert_eq!(parsed.url, None);
        assert_eq!(parsed.username, None);
        assert_eq!(parsed.ca_cert_path, None);
    }

    #[test]
    fn redact_proxy_url_never_leaks_passwords_with_delimiters_or_without_scheme() {
        let leaky_cases = [
            ("http://alice:my/secret@proxy.corp:8080", "my/secret"),
            ("http://alice:p?w@proxy.corp:8080", "p?w"),
            ("http://alice:p#w@proxy.corp:8080", "p#w"),
            ("http://alice:p@ss/word@proxy.corp:8080", "p@ss/word"),
            ("http://alice:p\\w@proxy.corp:8080", "p\\w"),
            ("alice:secret@proxy:8080", "secret"),
            ("http:alice:secret@proxy:8080", "secret"),
            ("user:secret@http://proxy.corp:8080", "secret"),
        ];

        for (raw, secret) in leaky_cases {
            let redacted = redact_proxy_url_for_display(raw);
            assert!(
                !redacted.contains(secret)
                    && !redacted.contains("alice")
                    && !redacted.contains("word"),
                "redacted output leaked secret for {raw:?}: {redacted:?}"
            );
            assert!(
                redacted.contains("[REDACTED]"),
                "expected [REDACTED] marker for {raw:?}, got {redacted:?}"
            );
        }

        // Safe malformed URL with '@' strictly in authority still preserves host/suffix.
        assert_eq!(
            redact_proxy_url_for_display("socks4://bob:inline-secret@bad host:1080"),
            "socks4://[REDACTED]@bad host:1080"
        );
    }

    #[test]
    fn effective_env_url_does_not_mix_explicit_and_inline_credentials() {
        let explicit_user_only = ProxyRuntimeConfig {
            enabled: true,
            url: Some("http://alice:oldpw@proxy:8080".to_owned()),
            username: Some("bob".to_owned()),
            password: None,
            no_proxy: Vec::new(),
            ca_cert_path: None,
        };
        let env_url = explicit_user_only
            .effective_env_url()
            .expect("effective env url");
        assert_eq!(env_url, "http://bob@proxy:8080");
        assert!(!env_url.contains("oldpw"));
        assert!(!env_url.contains("alice"));

        let explicit_pw_only = ProxyRuntimeConfig {
            enabled: true,
            url: Some("http://alice:oldpw@proxy:8080".to_owned()),
            username: None,
            password: Some("newpw".to_owned()),
            no_proxy: Vec::new(),
            ca_cert_path: None,
        };
        let env_url_pw_only = explicit_pw_only
            .effective_env_url()
            .expect("effective env url");
        assert_eq!(env_url_pw_only, "http://proxy:8080");
        assert!(!env_url_pw_only.contains("oldpw"));
        assert!(!env_url_pw_only.contains("alice"));
        assert!(!env_url_pw_only.contains("newpw"));

        let inline_fallback = ProxyRuntimeConfig {
            enabled: true,
            url: Some("http://alice:oldpw@proxy:8080".to_owned()),
            username: None,
            password: None,
            no_proxy: Vec::new(),
            ca_cert_path: None,
        };
        assert_eq!(
            inline_fallback.effective_env_url().as_deref(),
            Some("http://alice:oldpw@proxy:8080")
        );
    }
}
