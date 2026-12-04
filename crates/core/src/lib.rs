//! Shared domain types, traits, path utilities, and IPC DTOs for `agy-acp-proxy`.

pub mod constants;
pub mod domain;
pub mod ipc_dto;
pub mod paths;
#[cfg(feature = "test-support")]
pub mod test_support;
pub mod traits;

pub use constants::*;
pub use domain::*;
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
}
