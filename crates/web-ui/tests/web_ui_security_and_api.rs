use std::collections::HashMap;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::http::header::{
    AUTHORIZATION, CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, HOST, ORIGIN,
    REFERRER_POLICY, WWW_AUTHENTICATE, X_CONTENT_TYPE_OPTIONS,
};
use axum::http::{Method, Request, StatusCode};
use chrono::Utc;
use http_body_util::BodyExt as _;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, broadcast};
use tower::ServiceExt as _;

use agy_proxy_core::{
    AccountHealthState, AccountHomeInspection, AccountId, AccountLinkEntry, AccountPatch,
    AccountRecord, AccountSummary, AccountTestRequest, AccountTestResult, ActiveSessionSummary,
    AuthStatus, CSRF_HEADER_NAME, ControlError, ControlPlane, DEFAULT_ACCOUNT_TEST_PROMPT,
    DaemonSettings, DaemonSettingsPatch, DoctorCheck, DoctorCheckStatus, DoctorReport,
    FailoverEventRecord, LinkHealthStatus, LoginFlowPhase, LoginFlowState,
    MAX_ACCOUNT_TEST_PROMPT_BYTES, ModelEntitlement, ModelGroupOverride, PoolGroupQuotaSummary,
    PoolOverview, ProxyScheme, ProxyTestRequest, ProxyTestResult, QuotaBucketSnapshot, QuotaSource,
    QuotaWindowKind, StartLoginRequest, SwitchReason, TurnOutcomeClassification, UiEvent,
};
use agy_proxy_web_ui::{
    CSP_HEADER_VALUE, FrontendAssets, SecurityConfig, WebUiConfig, WebUiServer, build_router,
    compute_csrf_hmac_hex,
};

const TEST_TOKEN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const TEST_PORT: u16 = 4242;
const VALID_OAUTH_URL: &str = "https://accounts.google.com/o/oauth2/auth?access_type=offline&code_challenge_method=S256&redirect_uri=https%3A%2F%2Fantigravity.google%2Foauth-callback&response_type=code&state=secret-state-token";
const VALID_CONTINUE_URL: &str =
    "https://accounts.google.com/v3/signin/continue?plt=fixture&flowName=GlifWebSignIn";

#[derive(Default)]
struct RecordedCalls {
    last_account_patch: Option<(AccountId, AccountPatch)>,
    last_settings_patch: Option<DaemonSettingsPatch>,
    last_proxy_test_request: Option<ProxyTestRequest>,
    last_reorder: Option<Vec<AccountId>>,
    last_submit_code: Option<(String, String)>,
    last_test_request: Option<(AccountId, AccountTestRequest)>,
    last_failover_limit: Option<usize>,
    last_doctor_repair: Option<bool>,
}

struct MockControlPlane {
    accounts: Mutex<Vec<AccountSummary>>,
    login_flows: Mutex<HashMap<String, LoginFlowState>>,
    overrides: Mutex<Vec<ModelGroupOverride>>,
    settings: Mutex<DaemonSettings>,
    sessions: Mutex<Vec<ActiveSessionSummary>>,
    failover_events: Mutex<Vec<FailoverEventRecord>>,
    recorded: Mutex<RecordedCalls>,
    events_tx: broadcast::Sender<UiEvent>,
}

impl MockControlPlane {
    fn new_with_capacity(broadcast_cap: usize) -> Self {
        let now = Utc::now();
        let (events_tx, _) = broadcast::channel(broadcast_cap);

        let acct1 = AccountSummary {
            record: AccountRecord {
                id: AccountId::from("acct-1"),
                label: "Primary Work".to_owned(),
                email_hint: Some("primary@example.com".to_owned()),
                discovered_email: Some("primary@example.com".to_owned()),
                notes: Some("Main ultra seat".to_owned()),
                tier: Some("ultra".to_owned()),
                detected_tier: Some("Google AI Ultra".to_owned()),
                priority_rank: 1,
                enabled: true,
                auth_status: AuthStatus::Authenticated,
                gemini_home: PathBuf::from("/tmp/agy/accounts/acct-1"),
                agy_version: Some("1.5.22".to_owned()),
                last_auth_check_at: Some(now),
                created_at: now,
                updated_at: now,
            },
            health: AccountHealthState::Healthy,
            quota_buckets: vec![QuotaBucketSnapshot {
                account_id: AccountId::from("acct-1"),
                group_name: "Gemini Models".to_owned(),
                bucket_id: "gemini-5h".to_owned(),
                window: QuotaWindowKind::FiveHour,
                remaining_fraction: 0.75,
                resets_at: Some(now + chrono::Duration::hours(2)),
                source: QuotaSource::ProactiveUsageCli,
                observed_at: now,
            }],
            cooldowns: Vec::new(),
            entitled_models: vec![ModelEntitlement {
                account_id: AccountId::from("acct-1"),
                model_id: "claude-opus-4-6".to_owned(),
                display_name: "Claude Opus 4.6".to_owned(),
                is_default: true,
                thought_level: None,
                raw_options_json: None,
                updated_at: now,
            }],
            active_session_count: 2,
        };

        let acct2 = AccountSummary {
            record: AccountRecord {
                id: AccountId::from("acct-2"),
                label: "Verify Me".to_owned(),
                email_hint: None,
                discovered_email: Some("verify@example.com".to_owned()),
                notes: None,
                tier: None,
                detected_tier: Some("Google AI Pro · Trial".to_owned()),
                priority_rank: 2,
                enabled: true,
                auth_status: AuthStatus::ValidationRequired(VALID_CONTINUE_URL.to_owned()),
                gemini_home: PathBuf::from("/tmp/agy/accounts/acct-2"),
                agy_version: Some("1.5.22".to_owned()),
                last_auth_check_at: Some(now),
                created_at: now,
                updated_at: now,
            },
            health: AccountHealthState::ValidationRequired,
            quota_buckets: Vec::new(),
            cooldowns: Vec::new(),
            entitled_models: Vec::new(),
            active_session_count: 0,
        };

        let acct_bad_url = AccountSummary {
            record: AccountRecord {
                id: AccountId::from("acct-3"),
                label: "Untrusted URL Test".to_owned(),
                email_hint: None,
                discovered_email: None,
                notes: None,
                tier: None,
                detected_tier: Some("Antigravity Starter Quota".to_owned()),
                priority_rank: 3,
                enabled: true,
                auth_status: AuthStatus::ValidationRequired(
                    "https://evil.example/phish".to_owned(),
                ),
                gemini_home: PathBuf::from("/tmp/agy/accounts/acct-3"),
                agy_version: Some("1.5.22".to_owned()),
                last_auth_check_at: Some(now),
                created_at: now,
                updated_at: now,
            },
            health: AccountHealthState::ValidationRequired,
            quota_buckets: Vec::new(),
            cooldowns: Vec::new(),
            entitled_models: Vec::new(),
            active_session_count: 0,
        };

        let mut flows = HashMap::new();
        flows.insert(
            "flow-1".to_owned(),
            LoginFlowState {
                flow_id: "flow-1".to_owned(),
                account_id: None,
                label: "New Seat".to_owned(),
                phase: LoginFlowPhase::AwaitingCode,
                authorization_url: Some(VALID_OAUTH_URL.to_owned()),
                error: None,
                is_refresh: false,
                created_at: now,
                updated_at: now,
            },
        );
        flows.insert(
            "flow-bad-url".to_owned(),
            LoginFlowState {
                flow_id: "flow-bad-url".to_owned(),
                account_id: None,
                label: "Bad Url".to_owned(),
                phase: LoginFlowPhase::AwaitingCode,
                authorization_url: Some("https://evil.example/oauth".to_owned()),
                error: None,
                is_refresh: false,
                created_at: now,
                updated_at: now,
            },
        );

        let settings = DaemonSettings::with_defaults(std::path::Path::new("/tmp/agy-test"));

        let session = ActiveSessionSummary {
            session_id: "11111111-1111-4111-8111-111111111111".to_owned(),
            active_account_id: AccountId::from("acct-1"),
            cwd: PathBuf::from("/tmp/workspace"),
            selected_model: Some("claude-opus-4-6".to_owned()),
            selected_mode: Some("auto".to_owned()),
            additional_directories: Vec::new(),
            session_meta: None,
            upstream_pid: Some(43210),
            has_live_lock: true,
            last_turn_at: Some(now),
            updated_at: now,
        };

        let failover = FailoverEventRecord {
            id: 1,
            session_id: "11111111-1111-4111-8111-111111111111".to_owned(),
            from_account_id: Some(AccountId::from("acct-2")),
            to_account_id: AccountId::from("acct-1"),
            model_id: Some("claude-opus-4-6".to_owned()),
            reason: SwitchReason::ReactiveQuotaExhausted,
            detail: Some("429 RESOURCE_EXHAUSTED".to_owned()),
            created_at: now,
        };

        Self {
            accounts: Mutex::new(vec![acct1, acct2, acct_bad_url]),
            login_flows: Mutex::new(flows),
            overrides: Mutex::new(vec![ModelGroupOverride {
                model_pattern: "gemini-*".to_owned(),
                group_name: "Gemini Models".to_owned(),
                updated_at: now,
            }]),
            settings: Mutex::new(settings),
            sessions: Mutex::new(vec![session]),
            failover_events: Mutex::new(vec![failover]),
            recorded: Mutex::new(RecordedCalls::default()),
            events_tx,
        }
    }

    fn new() -> Self {
        Self::new_with_capacity(64)
    }
}

type BoxFut<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

impl ControlPlane for MockControlPlane {
    fn overview<'life0, 'async_trait>(
        &'life0 self,
    ) -> BoxFut<'async_trait, Result<PoolOverview, ControlError>>
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            Ok(PoolOverview {
                total_accounts: self.accounts.lock().expect("lock").len(),
                healthy_accounts: 1,
                cooling_down_accounts: 0,
                needs_auth_accounts: 0,
                validation_required_accounts: 2,
                subscription_required_accounts: 0,
                disabled_accounts: 0,
                active_session_count: 2,
                agy_binary: Some(PathBuf::from("/usr/local/bin/agy")),
                agy_version: Some("1.5.22".to_owned()),
                proactive_usage_supported: true,
                next_recovery_at: None,
                group_summaries: vec![PoolGroupQuotaSummary {
                    group_name: "Gemini Models".to_owned(),
                    windows: Vec::new(),
                    min_remaining_fraction: 0.75,
                    earliest_reset_at: None,
                    exhausted_accounts: 0,
                    total_accounts: 1,
                }],
                web_ui_url: Some(format!("http://127.0.0.1:{TEST_PORT}#should-be-stripped")),
                proxy: self.settings.lock().expect("lock").proxy.clone(),
            })
        })
    }

    fn list_accounts<'life0, 'async_trait>(
        &'life0 self,
    ) -> BoxFut<'async_trait, Result<Vec<AccountSummary>, ControlError>>
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move { Ok(self.accounts.lock().expect("lock").clone()) })
    }

    fn inspect_account_home<'life0, 'life1, 'async_trait>(
        &'life0 self,
        account_id: &'life1 AccountId,
    ) -> BoxFut<'async_trait, Result<AccountHomeInspection, ControlError>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            let accounts = self.accounts.lock().expect("lock");
            let Some(found) = accounts.iter().find(|a| &a.record.id == account_id) else {
                return Err(ControlError::NotFound(format!(
                    "unknown account '{account_id}'"
                )));
            };
            Ok(AccountHomeInspection {
                account_id: account_id.clone(),
                gemini_home: found.record.gemini_home.clone(),
                settings_present: true,
                token_present: true,
                acp_token_present: false,
                usage_home_token_present: false,
                links: vec![AccountLinkEntry {
                    relative_path: "antigravity-acp/conversations".to_owned(),
                    expected_target: PathBuf::from("/tmp/agy/shared/conversations"),
                    actual_target: Some(PathBuf::from("/tmp/agy/shared/conversations")),
                    status: LinkHealthStatus::Healthy,
                }],
            })
        })
    }

    fn start_login<'life0, 'async_trait>(
        &'life0 self,
        req: StartLoginRequest,
    ) -> BoxFut<'async_trait, Result<LoginFlowState, ControlError>>
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            let now = Utc::now();
            let flow = LoginFlowState {
                flow_id: "flow-started".to_owned(),
                account_id: None,
                label: req.label,
                phase: LoginFlowPhase::AwaitingCode,
                authorization_url: Some(VALID_OAUTH_URL.to_owned()),
                error: None,
                is_refresh: false,
                created_at: now,
                updated_at: now,
            };
            self.login_flows
                .lock()
                .expect("lock")
                .insert(flow.flow_id.clone(), flow.clone());
            Ok(flow)
        })
    }

    fn get_login_flow<'life0, 'life1, 'async_trait>(
        &'life0 self,
        flow_id: &'life1 str,
    ) -> BoxFut<'async_trait, Result<LoginFlowState, ControlError>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            self.login_flows
                .lock()
                .expect("lock")
                .get(flow_id)
                .cloned()
                .ok_or_else(|| ControlError::NotFound(format!("unknown flow '{flow_id}'")))
        })
    }

    fn submit_login<'life0, 'life1, 'life2, 'async_trait>(
        &'life0 self,
        flow_id: &'life1 str,
        code_or_url: &'life2 str,
    ) -> BoxFut<'async_trait, Result<LoginFlowState, ControlError>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        'life2: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            self.recorded.lock().expect("lock").last_submit_code =
                Some((flow_id.to_owned(), code_or_url.to_owned()));
            let mut flows = self.login_flows.lock().expect("lock");
            let Some(flow) = flows.get_mut(flow_id) else {
                return Err(ControlError::NotFound(format!("unknown flow '{flow_id}'")));
            };
            flow.phase = LoginFlowPhase::Succeeded;
            flow.account_id = Some(AccountId::from("acct-new"));
            flow.updated_at = Utc::now();
            Ok(flow.clone())
        })
    }

    fn cancel_login<'life0, 'life1, 'async_trait>(
        &'life0 self,
        flow_id: &'life1 str,
    ) -> BoxFut<'async_trait, Result<LoginFlowState, ControlError>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            let mut flows = self.login_flows.lock().expect("lock");
            let Some(flow) = flows.get_mut(flow_id) else {
                return Err(ControlError::NotFound(format!("unknown flow '{flow_id}'")));
            };
            flow.phase = LoginFlowPhase::Cancelled;
            flow.updated_at = Utc::now();
            Ok(flow.clone())
        })
    }

    fn refresh_auth<'life0, 'life1, 'async_trait>(
        &'life0 self,
        account_id: &'life1 AccountId,
    ) -> BoxFut<'async_trait, Result<LoginFlowState, ControlError>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            let now = Utc::now();
            let flow = LoginFlowState {
                flow_id: "flow-refresh".to_owned(),
                account_id: Some(account_id.clone()),
                label: "Primary Work".to_owned(),
                phase: LoginFlowPhase::AwaitingCode,
                authorization_url: Some(VALID_OAUTH_URL.to_owned()),
                error: None,
                is_refresh: true,
                created_at: now,
                updated_at: now,
            };
            self.login_flows
                .lock()
                .expect("lock")
                .insert(flow.flow_id.clone(), flow.clone());
            Ok(flow)
        })
    }

    fn refresh_quota<'life0, 'life1, 'async_trait>(
        &'life0 self,
        _account_id: Option<&'life1 AccountId>,
    ) -> BoxFut<'async_trait, Result<(), ControlError>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move { Ok(()) })
    }

    fn refresh_models<'life0, 'life1, 'async_trait>(
        &'life0 self,
        _account_id: &'life1 AccountId,
    ) -> BoxFut<'async_trait, Result<(), ControlError>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move { Ok(()) })
    }

    fn test_account<'life0, 'life1, 'async_trait>(
        &'life0 self,
        account_id: &'life1 AccountId,
        req: AccountTestRequest,
    ) -> BoxFut<'async_trait, Result<AccountTestResult, ControlError>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            self.recorded.lock().expect("lock").last_test_request =
                Some((account_id.clone(), req.clone()));
            let exists = self
                .accounts
                .lock()
                .expect("lock")
                .iter()
                .any(|a| &a.record.id == account_id);
            if !exists {
                return Err(ControlError::NotFound(format!(
                    "unknown account '{account_id}'"
                )));
            }

            let now = Utc::now();
            match account_id.as_str() {
                "acct-2" => Ok(AccountTestResult {
                    account_id: account_id.clone(),
                    requested_model: req.model_id.clone(),
                    effective_model: req.model_id,
                    ok: false,
                    response_text: String::new(),
                    error: Some("Account requires Google verification.".to_owned()),
                    stop_reason: Some("end_turn".to_owned()),
                    classification: Some(TurnOutcomeClassification::ValidationRequired {
                        validation_url: Some(VALID_CONTINUE_URL.to_owned()),
                    }),
                    validation_url: Some(VALID_CONTINUE_URL.to_owned()),
                    total_latency_ms: 310,
                    prompt_latency_ms: Some(120),
                    completed_at: now,
                }),
                "acct-3" => Ok(AccountTestResult {
                    account_id: account_id.clone(),
                    requested_model: req.model_id.clone(),
                    effective_model: req.model_id,
                    ok: false,
                    response_text: String::new(),
                    error: Some("Account requires Google verification.".to_owned()),
                    stop_reason: Some("end_turn".to_owned()),
                    classification: Some(TurnOutcomeClassification::ValidationRequired {
                        validation_url: Some("https://evil.example/phish".to_owned()),
                    }),
                    validation_url: Some("https://evil.example/phish".to_owned()),
                    total_latency_ms: 290,
                    prompt_latency_ms: Some(110),
                    completed_at: now,
                }),
                _ => {
                    let effective_model = req
                        .model_id
                        .clone()
                        .or_else(|| Some("claude-opus-4-6".to_owned()));
                    Ok(AccountTestResult {
                        account_id: account_id.clone(),
                        requested_model: req.model_id,
                        effective_model,
                        ok: true,
                        response_text: "7".to_owned(),
                        error: None,
                        stop_reason: Some("end_turn".to_owned()),
                        classification: Some(TurnOutcomeClassification::Completed),
                        validation_url: None,
                        total_latency_ms: 420,
                        prompt_latency_ms: Some(180),
                        completed_at: now,
                    })
                }
            }
        })
    }

    fn clear_cooldown<'life0, 'life1, 'async_trait>(
        &'life0 self,
        _account_id: &'life1 AccountId,
    ) -> BoxFut<'async_trait, Result<(), ControlError>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move { Ok(()) })
    }

    fn reorder_accounts<'life0, 'life1, 'async_trait>(
        &'life0 self,
        ordered_ids: &'life1 [AccountId],
    ) -> BoxFut<'async_trait, Result<(), ControlError>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            self.recorded.lock().expect("lock").last_reorder = Some(ordered_ids.to_vec());
            Ok(())
        })
    }

    fn update_account<'life0, 'life1, 'async_trait>(
        &'life0 self,
        account_id: &'life1 AccountId,
        patch: AccountPatch,
    ) -> BoxFut<'async_trait, Result<(), ControlError>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            self.recorded.lock().expect("lock").last_account_patch =
                Some((account_id.clone(), patch));
            Ok(())
        })
    }

    fn delete_account<'life0, 'life1, 'async_trait>(
        &'life0 self,
        account_id: &'life1 AccountId,
        force_drain: bool,
    ) -> BoxFut<'async_trait, Result<(), ControlError>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            let mut accounts = self.accounts.lock().expect("lock");
            let Some(pos) = accounts.iter().position(|a| &a.record.id == account_id) else {
                return Err(ControlError::NotFound(format!(
                    "unknown account '{account_id}'"
                )));
            };
            let active_sessions = accounts[pos].active_session_count;
            if active_sessions > 0 && !force_drain {
                return Err(ControlError::ActiveLeaseConflict {
                    account_id: account_id.clone(),
                    active_sessions,
                });
            }
            accounts.remove(pos);
            Ok(())
        })
    }

    fn list_model_group_overrides<'life0, 'async_trait>(
        &'life0 self,
    ) -> BoxFut<'async_trait, Result<Vec<ModelGroupOverride>, ControlError>>
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move { Ok(self.overrides.lock().expect("lock").clone()) })
    }

    fn set_model_group_overrides<'life0, 'async_trait>(
        &'life0 self,
        overrides: Vec<ModelGroupOverride>,
    ) -> BoxFut<'async_trait, Result<(), ControlError>>
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            *self.overrides.lock().expect("lock") = overrides;
            Ok(())
        })
    }

    fn get_settings<'life0, 'async_trait>(
        &'life0 self,
    ) -> BoxFut<'async_trait, Result<DaemonSettings, ControlError>>
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move { Ok(self.settings.lock().expect("lock").clone()) })
    }

    fn update_settings<'life0, 'async_trait>(
        &'life0 self,
        patch: DaemonSettingsPatch,
    ) -> BoxFut<'async_trait, Result<DaemonSettings, ControlError>>
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            self.recorded.lock().expect("lock").last_settings_patch = Some(patch.clone());
            let mut settings = self.settings.lock().expect("lock");
            if let Some(v) = patch.t3_profile_dir {
                settings.t3_profile_dir = v;
            }
            if let Some(v) = patch.agy_binary_path {
                settings.agy_binary_path = v;
            }
            if let Some(v) = patch.web_ui_port {
                settings.web_ui_port = v;
            }
            if let Some(proxy_patch) = patch.proxy {
                if let Some(enabled) = proxy_patch.enabled {
                    settings.proxy.enabled = enabled;
                }
                if let Some(url) = proxy_patch.url {
                    settings.proxy.url = url;
                }
                if let Some(username) = proxy_patch.username {
                    settings.proxy.username = username;
                }
                if let Some(password) = proxy_patch.password {
                    settings.proxy.has_password = password.is_some();
                }
                if let Some(no_proxy) = proxy_patch.no_proxy {
                    settings.proxy.no_proxy = no_proxy;
                }
                if let Some(ca_cert_path) = proxy_patch.ca_cert_path {
                    settings.proxy.ca_cert_path = ca_cert_path;
                }
            }
            Ok(settings.clone())
        })
    }

    fn test_proxy<'life0, 'async_trait>(
        &'life0 self,
        request: ProxyTestRequest,
    ) -> BoxFut<'async_trait, Result<ProxyTestResult, ControlError>>
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            self.recorded.lock().expect("lock").last_proxy_test_request = Some(request.clone());
            let target_url = request
                .url
                .or_else(|| self.settings.lock().expect("lock").proxy.url.clone())
                .unwrap_or_else(|| "socks5://127.0.0.1:1080".to_owned());
            let scheme = if target_url.starts_with("https://") {
                Some(ProxyScheme::Https)
            } else if target_url.starts_with("http://") {
                Some(ProxyScheme::Http)
            } else {
                Some(ProxyScheme::Socks5)
            };
            Ok(ProxyTestResult {
                ok: true,
                scheme,
                redacted_url: target_url,
                latency_ms: 17,
                stage: "ok".to_owned(),
                message: "Proxy connectivity check passed.".to_owned(),
            })
        })
    }

    fn doctor<'life0, 'async_trait>(
        &'life0 self,
        repair_links: bool,
    ) -> BoxFut<'async_trait, Result<DoctorReport, ControlError>>
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            self.recorded.lock().expect("lock").last_doctor_repair = Some(repair_links);
            Ok(DoctorReport {
                overall_status: DoctorCheckStatus::Pass,
                checks: vec![DoctorCheck {
                    name: "shared_links".to_owned(),
                    status: DoctorCheckStatus::Pass,
                    message: if repair_links {
                        "repaired".to_owned()
                    } else {
                        "healthy".to_owned()
                    },
                    repaired: repair_links,
                }],
                agy_binary: Some(PathBuf::from("/usr/local/bin/agy")),
                agy_version: Some("1.5.22".to_owned()),
                proactive_usage_supported: true,
                data_dir: PathBuf::from("/tmp/agy-test"),
                canonical_shared_root: PathBuf::from("/tmp/agy-test/shared"),
                t3_profile_dir: None,
            })
        })
    }

    fn list_sessions<'life0, 'async_trait>(
        &'life0 self,
    ) -> BoxFut<'async_trait, Result<Vec<ActiveSessionSummary>, ControlError>>
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move { Ok(self.sessions.lock().expect("lock").clone()) })
    }

    fn list_failover_events<'life0, 'async_trait>(
        &'life0 self,
        limit: usize,
    ) -> BoxFut<'async_trait, Result<Vec<FailoverEventRecord>, ControlError>>
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            self.recorded.lock().expect("lock").last_failover_limit = Some(limit);
            Ok(self.failover_events.lock().expect("lock").clone())
        })
    }

    fn subscribe_events(&self) -> broadcast::Receiver<UiEvent> {
        self.events_tx.subscribe()
    }
}

fn test_router(cp: Arc<MockControlPlane>) -> axum::Router {
    let sec = SecurityConfig::new(TEST_PORT, TEST_TOKEN).expect("security config");
    build_router(cp, sec)
}

async fn read_body_json(resp: axum::response::Response) -> Value {
    let bytes = resp
        .into_body()
        .collect()
        .await
        .expect("collect body")
        .to_bytes();
    serde_json::from_slice(&bytes).expect("parse json response")
}

fn assert_security_headers(headers: &axum::http::HeaderMap, expect_no_store: bool) {
    assert_eq!(
        headers
            .get(CONTENT_SECURITY_POLICY)
            .and_then(|v| v.to_str().ok()),
        Some(CSP_HEADER_VALUE)
    );
    assert_eq!(
        headers
            .get(X_CONTENT_TYPE_OPTIONS)
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    assert_eq!(
        headers.get(REFERRER_POLICY).and_then(|v| v.to_str().ok()),
        Some("no-referrer")
    );
    if expect_no_store {
        assert_eq!(
            headers.get(CACHE_CONTROL).and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
    }
}

#[tokio::test]
async fn host_header_allowlist_blocks_dns_rebinding_across_all_routes() {
    let cp = Arc::new(MockControlPlane::new());
    let router = test_router(cp);

    let bad_hosts = [
        None,
        Some("evil.example:4242"),
        Some("127.0.0.1:9999"),
        Some("localhost:9999"),
        Some("127.0.0.1"),
        Some("localhost"),
        Some("[::1]:4242"),
        Some("127.0.0.1:04242"),
        Some("evil@127.0.0.1:4242"),
    ];

    for route in ["/", "/assets/app.js", "/api/overview", "/api/events"] {
        for bad_host in bad_hosts {
            let mut builder = Request::builder().method(Method::GET).uri(route);
            if let Some(h) = bad_host {
                builder = builder.header(HOST, h);
            }
            if route.starts_with("/api/") {
                builder = builder.header(AUTHORIZATION, format!("Bearer {TEST_TOKEN}"));
            }
            let req = builder.body(Body::empty()).expect("build request");
            let resp = router.clone().oneshot(req).await.expect("oneshot");
            assert_eq!(
                resp.status(),
                StatusCode::FORBIDDEN,
                "expected 403 for host {bad_host:?} on {route}"
            );
            assert_security_headers(resp.headers(), route.starts_with("/api/"));
        }
    }

    // Also test duplicate Host headers and absolute-form URI smuggling.
    let dup_host_req = Request::builder()
        .method(Method::GET)
        .uri("/")
        .header(HOST, "127.0.0.1:4242")
        .header(HOST, "evil.example:4242")
        .body(Body::empty())
        .expect("build dup host req");
    let dup_resp = router.clone().oneshot(dup_host_req).await.expect("oneshot");
    assert_eq!(dup_resp.status(), StatusCode::FORBIDDEN);

    let abs_uri_req = Request::builder()
        .method(Method::GET)
        .uri("http://evil.example:4242/api/overview")
        .header(HOST, "127.0.0.1:4242")
        .header(AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
        .body(Body::empty())
        .expect("build abs uri req");
    let abs_resp = router.clone().oneshot(abs_uri_req).await.expect("oneshot");
    assert_eq!(abs_resp.status(), StatusCode::FORBIDDEN);

    // Allowed host variants (exact port, case-insensitive localhost) succeed.
    for good_host in ["127.0.0.1:4242", "localhost:4242", "LocalHost:4242"] {
        let req = Request::builder()
            .method(Method::GET)
            .uri("/api/overview")
            .header(HOST, good_host)
            .header(AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
            .body(Body::empty())
            .expect("build req");
        let resp = router.clone().oneshot(req).await.expect("oneshot");
        assert_eq!(resp.status(), StatusCode::OK, "host {good_host} failed");
        assert_security_headers(resp.headers(), true);
    }
}

#[tokio::test]
async fn bearer_auth_enforced_on_every_api_get_and_mutation_never_accepts_query_token() {
    let cp = Arc::new(MockControlPlane::new());
    let router = test_router(cp);

    let get_routes = [
        "/api/overview",
        "/api/accounts",
        "/api/accounts/acct-1/home",
        "/api/accounts/login/flow-1",
        "/api/model-group-overrides",
        "/api/settings",
        "/api/sessions",
        "/api/failover-events",
        "/api/events",
        "/api/doctor",
        "/api/nonexistent",
    ];

    for route in get_routes {
        // 1. Missing Authorization header -> 401
        let req_no_auth = Request::builder()
            .method(Method::GET)
            .uri(route)
            .header(HOST, "127.0.0.1:4242")
            .body(Body::empty())
            .expect("req");
        let resp_no_auth = router.clone().oneshot(req_no_auth).await.expect("oneshot");
        assert_eq!(
            resp_no_auth.status(),
            StatusCode::UNAUTHORIZED,
            "missing Bearer must return 401 on {route}"
        );
        assert_eq!(
            resp_no_auth
                .headers()
                .get(WWW_AUTHENTICATE)
                .and_then(|v| v.to_str().ok()),
            Some("Bearer")
        );
        assert_security_headers(resp_no_auth.headers(), true);

        // 2. Wrong Bearer token -> 401
        let req_wrong = Request::builder()
            .method(Method::GET)
            .uri(route)
            .header(HOST, "127.0.0.1:4242")
            .header(AUTHORIZATION, "Bearer wrong-token")
            .body(Body::empty())
            .expect("req");
        let resp_wrong = router.clone().oneshot(req_wrong).await.expect("oneshot");
        assert_eq!(
            resp_wrong.status(),
            StatusCode::UNAUTHORIZED,
            "wrong Bearer must return 401 on {route}"
        );

        // 3. Valid token passed in ?token= query param without header -> MUST still 401!
        let req_query = Request::builder()
            .method(Method::GET)
            .uri(format!("{route}?token={TEST_TOKEN}"))
            .header(HOST, "127.0.0.1:4242")
            .body(Body::empty())
            .expect("req");
        let resp_query = router.clone().oneshot(req_query).await.expect("oneshot");
        assert_eq!(
            resp_query.status(),
            StatusCode::UNAUTHORIZED,
            "?token= query string must NEVER authenticate {route}"
        );
    }

    // Mutations without Bearer token also return 401 before CSRF checks.
    let req_mut = Request::builder()
        .method(Method::POST)
        .uri("/api/accounts/refresh-all")
        .header(HOST, "127.0.0.1:4242")
        .header(CSRF_HEADER_NAME, TEST_TOKEN)
        .body(Body::empty())
        .expect("req");
    let resp_mut = router.clone().oneshot(req_mut).await.expect("oneshot");
    assert_eq!(resp_mut.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn csrf_origin_sec_fetch_site_and_content_type_defenses_protect_mutations() {
    let cp = Arc::new(MockControlPlane::new());
    let router = test_router(cp);
    let hmac_csrf = compute_csrf_hmac_hex(TEST_TOKEN).expect("hmac csrf");

    // 1. Missing X-Agy-Proxy-Csrf -> 403
    let missing_csrf = Request::builder()
        .method(Method::POST)
        .uri("/api/accounts/refresh-all")
        .header(HOST, "127.0.0.1:4242")
        .header(AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
        .body(Body::empty())
        .expect("req");
    assert_eq!(
        router.clone().oneshot(missing_csrf).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );

    // 2. Wrong X-Agy-Proxy-Csrf -> 403
    let wrong_csrf = Request::builder()
        .method(Method::POST)
        .uri("/api/accounts/refresh-all")
        .header(HOST, "127.0.0.1:4242")
        .header(AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
        .header(CSRF_HEADER_NAME, "wrong-csrf")
        .body(Body::empty())
        .expect("req");
    assert_eq!(
        router.clone().oneshot(wrong_csrf).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );

    // 3. Bad Origin headers -> 403
    for bad_origin in [
        "https://evil.example",
        "http://evil.example:4242",
        "null",
        "http://127.0.0.1:9999",
        "https://127.0.0.1:4242",
        "http://127.0.0.1:4242/",
    ] {
        let req = Request::builder()
            .method(Method::POST)
            .uri("/api/accounts/refresh-all")
            .header(HOST, "127.0.0.1:4242")
            .header(AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
            .header(CSRF_HEADER_NAME, TEST_TOKEN)
            .header(ORIGIN, bad_origin)
            .body(Body::empty())
            .expect("req");
        assert_eq!(
            router.clone().oneshot(req).await.unwrap().status(),
            StatusCode::FORBIDDEN,
            "bad Origin {bad_origin} must return 403"
        );
    }

    // 4. Bad Sec-Fetch-Site headers -> 403
    for bad_sfs in ["cross-site", "same-site", "Cross-Site", "unexpected"] {
        let req = Request::builder()
            .method(Method::POST)
            .uri("/api/accounts/refresh-all")
            .header(HOST, "127.0.0.1:4242")
            .header(AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
            .header(CSRF_HEADER_NAME, TEST_TOKEN)
            .header("sec-fetch-site", bad_sfs)
            .body(Body::empty())
            .expect("req");
        assert_eq!(
            router.clone().oneshot(req).await.unwrap().status(),
            StatusCode::FORBIDDEN,
            "Sec-Fetch-Site {bad_sfs} must return 403"
        );
    }

    // 5. Non-JSON Content-Type or missing Content-Type with body -> 415 Unsupported Media Type
    for bad_ct in [
        None,
        Some("text/plain"),
        Some("application/x-www-form-urlencoded"),
    ] {
        let mut builder = Request::builder()
            .method(Method::POST)
            .uri("/api/accounts/login/start")
            .header(HOST, "127.0.0.1:4242")
            .header(AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
            .header(CSRF_HEADER_NAME, TEST_TOKEN);
        if let Some(ct) = bad_ct {
            builder = builder.header(CONTENT_TYPE, ct);
        }
        let req = builder
            .body(Body::from(r#"{"label":"test"}"#))
            .expect("req");
        assert_eq!(
            router.clone().oneshot(req).await.unwrap().status(),
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "Content-Type {bad_ct:?} with body must return 415"
        );
    }

    // 6. Valid non-browser CLI request (absent Origin & Sec-Fetch-Site) with HMAC CSRF + charset param succeeds!
    let cli_req = Request::builder()
        .method(Method::POST)
        .uri("/api/accounts/login/start")
        .header(HOST, "127.0.0.1:4242")
        .header(AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
        .header(CSRF_HEADER_NAME, &hmac_csrf)
        .header(CONTENT_TYPE, "application/json; charset=utf-8")
        .body(Body::from(r#"{"label":"CLI Seat"}"#))
        .expect("req");
    let cli_resp = router.clone().oneshot(cli_req).await.unwrap();
    assert_eq!(cli_resp.status(), StatusCode::OK);
    assert_security_headers(cli_resp.headers(), true);

    // 7. Valid browser request with Origin + Sec-Fetch-Site: same-origin + raw CSRF succeeds!
    let browser_req = Request::builder()
        .method(Method::POST)
        .uri("/api/accounts/refresh-all")
        .header(HOST, "localhost:4242")
        .header(ORIGIN, "http://LOCALHOST:4242")
        .header("sec-fetch-site", "same-origin")
        .header(AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
        .header(CSRF_HEADER_NAME, TEST_TOKEN)
        .body(Body::empty())
        .expect("req");
    let browser_resp = router.clone().oneshot(browser_req).await.unwrap();
    assert_eq!(browser_resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn static_assets_and_csp_compliance_verified() {
    let cp = Arc::new(MockControlPlane::new());
    let router = test_router(cp);

    // Root index.html loads unauthenticated so Access Token gate can render.
    let idx_req = Request::builder()
        .method(Method::GET)
        .uri("/")
        .header(HOST, "127.0.0.1:4242")
        .body(Body::empty())
        .expect("req");
    let idx_resp = router.clone().oneshot(idx_req).await.unwrap();
    assert_eq!(idx_resp.status(), StatusCode::OK);
    assert_security_headers(idx_resp.headers(), false);
    let idx_ct = idx_resp
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(idx_ct.starts_with("text/html"));

    // Assets load unauthenticated with accurate MIME types.
    for (path, expected_mime) in [
        ("/assets/styles.css", "text/css"),
        ("/assets/app.js", "application/javascript"),
        ("/assets/icon.svg", "image/svg+xml"),
    ] {
        let req = Request::builder()
            .method(Method::GET)
            .uri(path)
            .header(HOST, "127.0.0.1:4242")
            .body(Body::empty())
            .expect("req");
        let resp = router.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "asset {path} failed");
        assert_security_headers(resp.headers(), false);
        let ct = resp
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(
            ct.starts_with(expected_mime),
            "unexpected mime {ct} for {path}"
        );
    }

    // Path traversal blocked (raw & percent-encoded).
    for bad_path in [
        "/assets/../Cargo.toml",
        "/assets/..%2fCargo.toml",
        "/assets/%2e%2e/Cargo.toml",
        "/assets/\\Cargo.toml",
    ] {
        let req = Request::builder()
            .method(Method::GET)
            .uri(bad_path)
            .header(HOST, "127.0.0.1:4242")
            .body(Body::empty())
            .expect("req");
        let resp = router.clone().oneshot(req).await.unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "traversal {bad_path} must return 403"
        );
    }

    // Embedded HTML/JS strict CSP self-audit: zero inline <script>, zero <style>, zero EventSource.
    let index_html = String::from_utf8(
        FrontendAssets::get("index.html")
            .expect("index.html")
            .data
            .into_owned(),
    )
    .expect("utf8");
    assert!(!index_html.contains("<style"));
    assert!(index_html.contains(r#"<script type="module" src="/assets/app.js"></script>"#));
    assert_eq!(index_html.matches("<script").count(), 1);

    let app_js = String::from_utf8(
        FrontendAssets::get("app.js")
            .expect("app.js")
            .data
            .into_owned(),
    )
    .expect("utf8");
    assert!(!app_js.contains("EventSource"));
    assert!(!app_js.contains("innerHTML"));
    assert!(app_js.contains("replaceState"));
    assert!(app_js.contains("Authorization"));
    assert!(app_js.contains("X-Agy-Proxy-Csrf"));
}

#[tokio::test]
async fn full_rest_api_contract_and_validation_work_end_to_end() {
    let cp = Arc::new(MockControlPlane::new());
    let router = test_router(Arc::clone(&cp));

    let authed_req = |method: Method, uri: &str, body: Option<Value>| {
        let mut builder = Request::builder()
            .method(method.clone())
            .uri(uri)
            .header(HOST, "127.0.0.1:4242")
            .header(AUTHORIZATION, format!("Bearer {TEST_TOKEN}"));
        if method != Method::GET && method != Method::HEAD {
            builder = builder.header(CSRF_HEADER_NAME, TEST_TOKEN);
        }
        match body {
            Some(v) => builder
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(v.to_string()))
                .expect("req"),
            None => builder.body(Body::empty()).expect("req"),
        }
    };

    // Overview strips accidental #token fragments from web_ui_url.
    let ov_json = read_body_json(
        router
            .clone()
            .oneshot(authed_req(Method::GET, "/api/overview", None))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(ov_json["web_ui_url"], "http://127.0.0.1:4242");
    assert_eq!(ov_json["total_accounts"], 3);

    // List accounts preserves trusted validation_url and redacts untrusted validation_url.
    let accts_json = read_body_json(
        router
            .clone()
            .oneshot(authed_req(Method::GET, "/api/accounts", None))
            .await
            .unwrap(),
    )
    .await;
    let accts = accts_json.as_array().expect("accounts array");
    assert_eq!(
        accts[1]["record"]["auth_status"]["validation_url"],
        VALID_CONTINUE_URL
    );
    assert_eq!(accts[2]["record"]["auth_status"]["validation_url"], "");

    // Inspect account home.
    let home_json = read_body_json(
        router
            .clone()
            .oneshot(authed_req(Method::GET, "/api/accounts/acct-1/home", None))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(home_json["account_id"], "acct-1");
    assert_eq!(home_json["settings_present"], true);

    // Flow-scoped login: start returns URL, get returns URL, get on bad URL redacts it, submit/cancel strip URL.
    let bad_flow_json = read_body_json(
        router
            .clone()
            .oneshot(authed_req(
                Method::GET,
                "/api/accounts/login/flow-bad-url",
                None,
            ))
            .await
            .unwrap(),
    )
    .await;
    assert!(bad_flow_json["authorization_url"].is_null());

    let started_json = read_body_json(
        router
            .clone()
            .oneshot(authed_req(
                Method::POST,
                "/api/accounts/login/start",
                Some(json!({ "label": "  Seat A ", "email_hint": "  ", "tier": "pro" })),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(started_json["label"], "Seat A");
    assert_eq!(started_json["authorization_url"], VALID_OAUTH_URL);

    // Reject malicious callback / newline in submit_login without echoing payload.
    let bad_submit_resp = router
        .clone()
        .oneshot(authed_req(
            Method::POST,
            "/api/accounts/login/flow-started/submit",
            Some(json!({ "code_or_url": "https://evil.example/cb?code=secret&state=st" })),
        ))
        .await
        .unwrap();
    assert_eq!(bad_submit_resp.status(), StatusCode::BAD_REQUEST);
    let bad_submit_body = read_body_json(bad_submit_resp).await;
    assert!(!bad_submit_body.to_string().contains("evil.example"));
    assert!(!bad_submit_body.to_string().contains("secret"));

    // Valid submit succeeds and strips authorization_url.
    let submit_resp = router
        .clone()
        .oneshot(authed_req(
            Method::POST,
            "/api/accounts/login/flow-started/submit",
            Some(json!({ "code_or_url": " 4/0Ab-valid_code.1 " })),
        ))
        .await
        .unwrap();
    assert_eq!(submit_resp.status(), StatusCode::OK);
    let submit_json = read_body_json(submit_resp).await;
    assert_eq!(submit_json["phase"], "succeeded");
    assert!(submit_json["authorization_url"].is_null());
    assert_eq!(
        cp.recorded
            .lock()
            .unwrap()
            .last_submit_code
            .as_ref()
            .unwrap()
            .1,
        "4/0Ab-valid_code.1"
    );

    // Cancel also strips authorization_url.
    let cancel_json = read_body_json(
        router
            .clone()
            .oneshot(authed_req(
                Method::POST,
                "/api/accounts/login/flow-1/cancel",
                None,
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(cancel_json["phase"], "cancelled");
    assert!(cancel_json["authorization_url"].is_null());

    // Refresh auth returns validated authorization_url.
    let refresh_auth_json = read_body_json(
        router
            .clone()
            .oneshot(authed_req(
                Method::POST,
                "/api/accounts/acct-1/refresh-auth",
                None,
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(refresh_auth_json["authorization_url"], VALID_OAUTH_URL);

    // Account action endpoints.
    for path in [
        "/api/accounts/acct-1/refresh-quota",
        "/api/accounts/acct-1/refresh-models",
        "/api/accounts/acct-1/clear-cooldown",
        "/api/accounts/refresh-all",
    ] {
        let resp = router
            .clone()
            .oneshot(authed_req(Method::POST, path, None))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "failed {path}");
    }

    // Priority reorder (valid + duplicate rejection).
    let dup_reorder = router
        .clone()
        .oneshot(authed_req(
            Method::PUT,
            "/api/accounts/priority",
            Some(json!({ "ordered_ids": ["acct-1", "acct-1"] })),
        ))
        .await
        .unwrap();
    assert_eq!(dup_reorder.status(), StatusCode::BAD_REQUEST);

    let reorder_resp = router
        .clone()
        .oneshot(authed_req(
            Method::PUT,
            "/api/accounts/priority",
            Some(json!({ "ordered_ids": ["acct-2", "acct-1", "acct-3"] })),
        ))
        .await
        .unwrap();
    assert_eq!(reorder_resp.status(), StatusCode::OK);
    assert_eq!(
        cp.recorded.lock().unwrap().last_reorder.as_ref().unwrap(),
        &vec![
            AccountId::from("acct-2"),
            AccountId::from("acct-1"),
            AccountId::from("acct-3")
        ]
    );

    // PATCH /api/accounts/{id} distinguishes null -> Some(None) vs omitted -> None!
    let patch_resp = router
        .clone()
        .oneshot(authed_req(
            Method::PATCH,
            "/api/accounts/acct-1",
            Some(json!({ "label": "Renamed Seat", "email_hint": null, "enabled": false })),
        ))
        .await
        .unwrap();
    assert_eq!(patch_resp.status(), StatusCode::OK);
    {
        let recorded = cp.recorded.lock().unwrap();
        let (patched_id, patch) = recorded.last_account_patch.as_ref().unwrap();
        assert_eq!(patched_id, &AccountId::from("acct-1"));
        assert_eq!(patch.label.as_deref(), Some("Renamed Seat"));
        assert_eq!(patch.email_hint, Some(None));
        assert_eq!(patch.notes, None);
        assert_eq!(patch.enabled, Some(false));
    }

    let accounts_json = read_body_json(
        router
            .clone()
            .oneshot(authed_req(Method::GET, "/api/accounts", None))
            .await
            .unwrap(),
    )
    .await;
    let first_record = accounts_json
        .as_array()
        .and_then(|arr| arr.first())
        .and_then(|item| item.get("record"))
        .and_then(|rec| rec.as_object())
        .expect("GET /api/accounts entry has record object");
    assert!(first_record.contains_key("discovered_email"));
    assert!(first_record.contains_key("detected_tier"));

    // Blank tier string clears manual tier override (Some(None)) while preserving read-only fields.
    let clear_tier_resp = router
        .clone()
        .oneshot(authed_req(
            Method::PATCH,
            "/api/accounts/acct-1",
            Some(json!({ "tier": "" })),
        ))
        .await
        .unwrap();
    assert_eq!(clear_tier_resp.status(), StatusCode::OK);
    {
        let recorded = cp.recorded.lock().unwrap();
        let (_, clear_patch) = recorded.last_account_patch.as_ref().unwrap();
        assert_eq!(clear_patch.tier, Some(None));
    }

    // DELETE /api/accounts/{id} returns 409 Conflict with active_sessions when leased!
    let del_conflict = router
        .clone()
        .oneshot(authed_req(Method::DELETE, "/api/accounts/acct-1", None))
        .await
        .unwrap();
    assert_eq!(del_conflict.status(), StatusCode::CONFLICT);
    let del_conflict_json = read_body_json(del_conflict).await;
    assert_eq!(del_conflict_json["error"]["code"], "active_lease_conflict");
    assert_eq!(del_conflict_json["error"]["active_sessions"], 2);
    assert_eq!(del_conflict_json["error"]["account_id"], "acct-1");

    // Force-drain via query string succeeds.
    let del_force = router
        .clone()
        .oneshot(authed_req(
            Method::DELETE,
            "/api/accounts/acct-1?force_drain=true",
            None,
        ))
        .await
        .unwrap();
    assert_eq!(del_force.status(), StatusCode::OK);

    // Delete via JSON { force_drain: false } on unleased acct-2 succeeds.
    let del_unleased = router
        .clone()
        .oneshot(authed_req(
            Method::DELETE,
            "/api/accounts/acct-2",
            Some(json!({ "force_drain": false })),
        ))
        .await
        .unwrap();
    assert_eq!(del_unleased.status(), StatusCode::OK);

    // Delete via JSON { force_drain: true } on acct-3 also works cleanly.
    let del_json_force = router
        .clone()
        .oneshot(authed_req(
            Method::DELETE,
            "/api/accounts/acct-3",
            Some(json!({ "force_drain": true })),
        ))
        .await
        .unwrap();
    assert_eq!(del_json_force.status(), StatusCode::OK);

    // Direct JSON array format for PUT /api/model-group-overrides also succeeds.
    let put_ov_direct = router
        .clone()
        .oneshot(authed_req(
            Method::PUT,
            "/api/model-group-overrides",
            Some(json!([
                { "model_pattern": "gemini-*", "group_name": "Gemini Models" }
            ])),
        ))
        .await
        .unwrap();
    assert_eq!(put_ov_direct.status(), StatusCode::OK);

    // Model-group overrides GET / PUT (without updated_at).
    let put_ov = router
        .clone()
        .oneshot(authed_req(
            Method::PUT,
            "/api/model-group-overrides",
            Some(json!({
                "overrides": [
                    { "model_pattern": "claude-*", "group_name": "Claude and GPT models" }
                ]
            })),
        ))
        .await
        .unwrap();
    assert_eq!(put_ov.status(), StatusCode::OK);
    let get_ov = read_body_json(
        router
            .clone()
            .oneshot(authed_req(Method::GET, "/api/model-group-overrides", None))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(get_ov.as_array().unwrap().len(), 1);
    assert_eq!(get_ov[0]["model_pattern"], "claude-*");

    // Settings GET / PATCH with null clearing + invalid threshold check.
    let bad_settings = router
        .clone()
        .oneshot(authed_req(
            Method::PATCH,
            "/api/settings",
            Some(json!({ "proactive_switch_threshold": 1.5 })),
        ))
        .await
        .unwrap();
    assert_eq!(bad_settings.status(), StatusCode::BAD_REQUEST);

    let ok_settings = router
        .clone()
        .oneshot(authed_req(
            Method::PATCH,
            "/api/settings",
            Some(json!({ "t3_profile_dir": null, "web_ui_port": 4343 })),
        ))
        .await
        .unwrap();
    assert_eq!(ok_settings.status(), StatusCode::OK);
    assert_eq!(
        cp.recorded
            .lock()
            .unwrap()
            .last_settings_patch
            .as_ref()
            .unwrap()
            .t3_profile_dir,
        Some(None)
    );

    // Sessions & Failover events (default & clamped limit).
    let sessions_json = read_body_json(
        router
            .clone()
            .oneshot(authed_req(Method::GET, "/api/sessions", None))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(sessions_json.as_array().unwrap().len(), 1);

    let failovers_resp = router
        .clone()
        .oneshot(authed_req(
            Method::GET,
            "/api/failover-events?limit=9999",
            None,
        ))
        .await
        .unwrap();
    assert_eq!(failovers_resp.status(), StatusCode::OK);
    assert_eq!(cp.recorded.lock().unwrap().last_failover_limit, Some(500));

    // Doctor GET & POST repair-links.
    let doc_get = router
        .clone()
        .oneshot(authed_req(Method::GET, "/api/doctor", None))
        .await
        .unwrap();
    assert_eq!(doc_get.status(), StatusCode::OK);
    assert_eq!(cp.recorded.lock().unwrap().last_doctor_repair, Some(false));

    let doc_repair = router
        .clone()
        .oneshot(authed_req(Method::POST, "/api/doctor/repair-links", None))
        .await
        .unwrap();
    assert_eq!(doc_repair.status(), StatusCode::OK);
    assert_eq!(cp.recorded.lock().unwrap().last_doctor_repair, Some(true));
}

#[tokio::test]
async fn loopback_tcp_server_port_fallback_and_live_sse_streaming_work() {
    // 1. Test port fallback on AddrInUse.
    let occupied = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("bind occupied");
    let occupied_port = occupied.local_addr().unwrap().port();

    let cp = Arc::new(MockControlPlane::new_with_capacity(2));
    let server = WebUiServer::bind(
        Arc::clone(&cp) as Arc<dyn agy_proxy_core::ControlPlane>,
        WebUiConfig::new(occupied_port, true, TEST_TOKEN),
    )
    .await
    .expect("bind with fallback");

    let bound_addr = server.bound_addr();
    assert!(bound_addr.ip().is_loopback());
    assert_ne!(bound_addr.port(), occupied_port);
    let port = bound_addr.port();
    assert_eq!(server.base_url(), format!("http://127.0.0.1:{port}"));
    assert_eq!(
        server.tokenized_url(),
        format!("http://127.0.0.1:{port}/#token={TEST_TOKEN}")
    );
    // Ensure Debug redacts token.
    assert!(!format!("{server:?}").contains(TEST_TOKEN));

    drop(occupied);

    let shutdown = Arc::new(Notify::new());
    let shutdown_task = {
        let shutdown = Arc::clone(&shutdown);
        async move {
            shutdown.notified().await;
        }
    };
    let server_handle =
        tokio::spawn(async move { server.serve_with_shutdown(shutdown_task).await });

    // 2. Real TCP DNS rebinding check against bound port.
    let mut bad_stream = TcpStream::connect(bound_addr).await.expect("connect tcp");
    bad_stream
        .write_all(
            format!("GET /api/events HTTP/1.1\r\nHost: evil.example:{port}\r\nAuthorization: Bearer {TEST_TOKEN}\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await
        .expect("write");
    let mut bad_reader = BufReader::new(bad_stream);
    let mut status_line = String::new();
    bad_reader
        .read_line(&mut status_line)
        .await
        .expect("read status");
    assert!(
        status_line.contains("403"),
        "expected 403, got {status_line}"
    );

    // 3. Real TCP live SSE stream check (Auth + Cache-Control: no-store + events + Lagged resync).
    let mut sse_stream = TcpStream::connect(bound_addr).await.expect("connect sse");
    sse_stream
        .write_all(
            format!(
                "GET /api/events HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {TEST_TOKEN}\r\nAccept: text/event-stream\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .expect("write sse req");

    let mut sse_reader = BufReader::new(sse_stream);
    let mut resp_head = String::new();
    loop {
        let mut line = String::new();
        sse_reader.read_line(&mut line).await.expect("read header");
        resp_head.push_str(&line);
        if line == "\r\n" || line == "\n" || line.is_empty() {
            break;
        }
    }
    let head_lower = resp_head.to_ascii_lowercase();
    assert!(head_lower.contains("200 ok"), "SSE head: {resp_head}");
    assert!(head_lower.contains("text/event-stream"));
    assert!(head_lower.contains("cache-control: no-store"));
    assert!(
        head_lower.contains("content-security-policy: default-src 'self'; frame-ancestors 'none'")
    );

    // Broadcast a normal LoginFlowUpdated event (never contains authorization_url!).
    cp.events_tx
        .send(UiEvent::LoginFlowUpdated {
            flow_id: "flow-1".to_owned(),
            phase: LoginFlowPhase::AwaitingCode,
            account_id: None,
            error: None,
        })
        .expect("send login event");

    let mut collected = String::new();
    tokio::time::timeout(Duration::from_secs(3), async {
        while !collected.contains("login_flow_updated") || !collected.contains("flow-1") {
            let mut line = String::new();
            sse_reader
                .read_line(&mut line)
                .await
                .expect("read sse line");
            collected.push_str(&line);
        }
    })
    .await
    .expect("timed out waiting for SSE login_flow_updated");
    assert!(!collected.contains("authorization_url"));
    assert!(!collected.contains(TEST_TOKEN));

    // Force RecvError::Lagged on capacity-2 broadcast channel and verify stream emits "resync" + continues!
    for i in 0..5 {
        let _ = cp.events_tx.send(UiEvent::AccountUpdated {
            account_id: AccountId::from(format!("acct-lag-{i}")),
        });
    }
    let _ = cp.events_tx.send(UiEvent::DoctorCompleted);

    let mut lag_collected = String::new();
    tokio::time::timeout(Duration::from_secs(3), async {
        while !lag_collected.contains("resync") || !lag_collected.contains("doctor_completed") {
            let mut line = String::new();
            sse_reader.read_line(&mut line).await.expect("read sse lag");
            lag_collected.push_str(&line);
        }
    })
    .await
    .expect("timed out waiting for lagged resync and recovery event");

    drop(sse_reader);
    shutdown.notify_one();
    server_handle
        .await
        .expect("join server")
        .expect("clean server exit");
}

fn extract_js_function_body<'a>(src: &'a str, signature_prefix: &str) -> &'a str {
    let start = src
        .find(signature_prefix)
        .unwrap_or_else(|| panic!("missing JS signature '{signature_prefix}'"));
    let after_sig = &src[start + signature_prefix.len()..];
    let open_rel = after_sig
        .find('{')
        .unwrap_or_else(|| panic!("missing '{{' for '{signature_prefix}'"));
    let body_start = start + signature_prefix.len() + open_rel;

    #[derive(Clone, Copy)]
    enum Mode {
        Normal,
        SingleQuote,
        DoubleQuote,
        Template,
        TemplateExpr(usize),
        LineComment,
        BlockComment,
    }

    let bytes = src.as_bytes();
    let mut i = body_start + 1;
    let mut fn_depth = 1usize;
    let mut stack = vec![Mode::Normal];

    while i < bytes.len() {
        let mode = *stack.last().expect("mode stack non-empty");
        match mode {
            Mode::LineComment => {
                if bytes[i] == b'\n' {
                    stack.pop();
                }
                i += 1;
            }
            Mode::BlockComment => {
                if bytes[i] == b'*' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                    stack.pop();
                    i += 2;
                } else {
                    i += 1;
                }
            }
            Mode::SingleQuote => {
                if bytes[i] == b'\\' {
                    i += 2;
                } else {
                    if bytes[i] == b'\'' {
                        stack.pop();
                    }
                    i += 1;
                }
            }
            Mode::DoubleQuote => {
                if bytes[i] == b'\\' {
                    i += 2;
                } else {
                    if bytes[i] == b'"' {
                        stack.pop();
                    }
                    i += 1;
                }
            }
            Mode::Template => {
                if bytes[i] == b'\\' {
                    i += 2;
                } else if bytes[i] == b'`' {
                    stack.pop();
                    i += 1;
                } else if bytes[i] == b'$' && i + 1 < bytes.len() && bytes[i + 1] == b'{' {
                    stack.push(Mode::TemplateExpr(0));
                    i += 2;
                } else {
                    i += 1;
                }
            }
            Mode::Normal | Mode::TemplateExpr(_) => {
                if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                    stack.push(Mode::LineComment);
                    i += 2;
                } else if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
                    stack.push(Mode::BlockComment);
                    i += 2;
                } else if bytes[i] == b'\'' {
                    stack.push(Mode::SingleQuote);
                    i += 1;
                } else if bytes[i] == b'"' {
                    stack.push(Mode::DoubleQuote);
                    i += 1;
                } else if bytes[i] == b'`' {
                    stack.push(Mode::Template);
                    i += 1;
                } else if bytes[i] == b'{' {
                    match stack.last_mut().expect("mode") {
                        Mode::TemplateExpr(d) => *d += 1,
                        Mode::Normal => fn_depth += 1,
                        _ => {}
                    }
                    i += 1;
                } else if bytes[i] == b'}' {
                    match stack.last_mut().expect("mode") {
                        Mode::TemplateExpr(d) => {
                            if *d == 0 {
                                stack.pop();
                            } else {
                                *d -= 1;
                            }
                        }
                        Mode::Normal => {
                            fn_depth -= 1;
                            if fn_depth == 0 {
                                return &src[start..=i];
                            }
                        }
                        _ => {}
                    }
                    i += 1;
                } else {
                    i += 1;
                }
            }
        }
    }

    panic!("unterminated JS function '{signature_prefix}'");
}

#[test]
fn login_wizard_polling_and_submit_regression_guards_in_app_js() {
    let app_js = String::from_utf8(
        FrontendAssets::get("app.js")
            .expect("app.js")
            .data
            .into_owned(),
    )
    .expect("utf8");

    // 1. pollLoginFlowOnce(flowId) must guard state.activeLoginFlow both pre-await and post-await,
    //    and skip renderLoginWizardFlow when none of the rendered fields changed.
    let poll_fn = extract_js_function_body(&app_js, "async function pollLoginFlowOnce(flowId)");
    let await_idx = poll_fn
        .find("await apiFetch(")
        .expect("pollLoginFlowOnce must await apiFetch");
    let before_await = &poll_fn[..await_idx];
    let after_await = &poll_fn[await_idx..];

    let active_guard = "!state.activeLoginFlow || state.activeLoginFlow.flow_id !== flowId";
    assert!(
        before_await.contains(active_guard),
        "pollLoginFlowOnce must check activeLoginFlow before apiFetch"
    );
    let post_guard_idx = after_await
        .find(active_guard)
        .expect("pollLoginFlowOnce must re-check activeLoginFlow immediately after await apiFetch");
    let assign_idx = after_await
        .find("state.activeLoginFlow = flow;")
        .expect("pollLoginFlowOnce must update state.activeLoginFlow = flow");
    assert!(
        post_guard_idx < assign_idx,
        "post-await activeLoginFlow guard must run before updating state.activeLoginFlow"
    );

    for field_cmp in [
        "prev.phase !== flow.phase",
        "prev.authorization_url !== flow.authorization_url",
        "prev.error !== flow.error",
        "prev.account_id !== flow.account_id",
        "prev.is_refresh !== flow.is_refresh",
        "prev.label !== flow.label",
    ] {
        let cmp_idx = after_await.find(field_cmp).unwrap_or_else(|| {
            panic!("pollLoginFlowOnce missing rendered diff check: {field_cmp}")
        });
        assert!(
            cmp_idx < assign_idx,
            "diff comparison {field_cmp} must evaluate against prev before overwriting state.activeLoginFlow"
        );
    }

    let render_call_idx = after_await
        .find("if (changed) {\n      renderLoginWizardFlow(flow);\n    }")
        .or_else(|| {
            after_await.find("if (changed) {\r\n      renderLoginWizardFlow(flow);\r\n    }")
        })
        .expect("pollLoginFlowOnce must gate renderLoginWizardFlow(flow) behind change detection");
    assert!(
        assign_idx < render_call_idx,
        "state.activeLoginFlow = flow must execute even when renderLoginWizardFlow is skipped"
    );

    // catch block must also ignore errors for closed or superseded flows.
    let catch_idx = poll_fn.find("} catch (err) {").expect("catch block");
    assert!(
        poll_fn[catch_idx..].contains(active_guard),
        "pollLoginFlowOnce catch must check activeLoginFlow before stopping polling"
    );

    // 2. isNonTerminalLoginPhase must cover strictly starting / awaiting_code / completing.
    let non_terminal_fn =
        extract_js_function_body(&app_js, "function isNonTerminalLoginPhase(phase)");
    for phase in ["\"starting\"", "\"awaiting_code\"", "\"completing\""] {
        assert!(
            non_terminal_fn.contains(phase),
            "isNonTerminalLoginPhase must include {phase}"
        );
    }
    for terminal in ["\"succeeded\"", "\"failed\"", "\"cancelled\""] {
        assert!(
            !non_terminal_fn.contains(terminal),
            "isNonTerminalLoginPhase must not include terminal phase {terminal}"
        );
    }

    // 3. renderLoginWizardFlow submit handler must guard post-await state and only start polling on non-terminal phases.
    let render_fn = extract_js_function_body(&app_js, "function renderLoginWizardFlow(flow)");
    let submit_await_idx = render_fn
        .find("/submit`")
        .expect("renderLoginWizardFlow must post to /submit");
    let submit_tail = &render_fn[submit_await_idx..];
    let submit_guard_idx = submit_tail
        .find("!state.activeLoginFlow || state.activeLoginFlow.flow_id !== flow.flow_id")
        .expect("submit handler must guard closed/superseded activeLoginFlow after await");
    let submit_assign_idx = submit_tail
        .find("state.activeLoginFlow = updated;")
        .expect("submit handler must update state.activeLoginFlow = updated");
    assert!(submit_guard_idx < submit_assign_idx);

    let gate_idx = submit_tail
        .find("if (isNonTerminalLoginPhase(updated.phase))")
        .expect("submit handler must check isNonTerminalLoginPhase(updated.phase)");
    let branch_tail = &submit_tail[gate_idx..];
    let start_poll_idx = branch_tail
        .find("startLoginPolling(updated.flow_id);")
        .expect(
            "submit handler must call startLoginPolling(updated.flow_id) for non-terminal phases",
        );
    let stop_poll_idx = branch_tail
        .find("stopLoginPolling();")
        .expect("submit handler must call stopLoginPolling() for terminal phases");
    let refresh_idx = branch_tail
        .find("await refreshPoolData({ silent: true });")
        .expect("submit handler must refresh pool data on succeeded");
    assert!(
        start_poll_idx < stop_poll_idx && stop_poll_idx < refresh_idx,
        "submit handler polling and terminal refresh ordering unexpected"
    );
    assert!(
        branch_tail[stop_poll_idx..].contains("if (updated.phase === \"succeeded\")"),
        "submit handler must refresh pool data specifically when updated.phase === \"succeeded\""
    );
}

#[test]
fn login_wizard_behavioral_dom_shim_when_node_available() {
    use std::io::Write as _;
    use std::process::{Command, Stdio};

    let Ok(ver_out) = Command::new("node").arg("--version").output() else {
        // CI runners without Node.js installed must still pass cleanly.
        return;
    };
    if !ver_out.status.success() {
        return;
    }
    let ver_str = String::from_utf8_lossy(&ver_out.stdout);
    let major: u32 = ver_str
        .trim()
        .trim_start_matches('v')
        .split('.')
        .next()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    if major < 16 {
        return;
    }

    let app_js = String::from_utf8(
        FrontendAssets::get("app.js")
            .expect("app.js")
            .data
            .into_owned(),
    )
    .expect("utf8");

    let harness = r#"
const assert = require("assert");
const fs = require("fs");
const vm = require("vm");

const appJs = fs.readFileSync(0, "utf8");

class Node {}
class TextNode extends Node {
  constructor(text) {
    super();
    this.textContent = String(text);
    this.parentNode = null;
  }
}
class ClassList {
  constructor(el) {
    this.el = el;
    this.set = new Set();
  }
  _sync() {
    this.el._className = Array.from(this.set).join(" ");
  }
  _resetFrom(str) {
    this.set = new Set(String(str || "").split(/\s+/).filter(Boolean));
    this._sync();
  }
  add(...names) {
    for (const n of names) if (n) this.set.add(n);
    this._sync();
  }
  remove(...names) {
    for (const n of names) this.set.delete(n);
    this._sync();
  }
  toggle(name, force) {
    if (force === undefined) {
      if (this.set.has(name)) this.set.delete(name);
      else this.set.add(name);
    } else if (force) {
      this.set.add(name);
    } else {
      this.set.delete(name);
    }
    this._sync();
  }
  contains(name) {
    return this.set.has(name);
  }
}

let docRef = null;
class Element extends Node {
  constructor(tag) {
    super();
    this.tagName = String(tag).toUpperCase();
    this.children = [];
    this.parentNode = null;
    this.attributes = new Map();
    this.dataset = {};
    this.listeners = new Map();
    this._className = "";
    this.classList = new ClassList(this);
    this.value = "";
    this.selectionStart = 0;
    this.selectionEnd = 0;
    this.textContent = "";
    this.type = "";
    this.readOnly = false;
    this.required = false;
    this.disabled = false;
    this.checked = false;
  }
  get className() {
    return this._className;
  }
  set className(val) {
    this.classList._resetFrom(val);
  }
  setAttribute(k, v) {
    this.attributes.set(k, String(v));
  }
  addEventListener(type, fn) {
    const key = String(type).toLowerCase();
    if (!this.listeners.has(key)) this.listeners.set(key, []);
    this.listeners.get(key).push(fn);
  }
  async dispatch(type, ev = {}) {
    const key = String(type).toLowerCase();
    const list = this.listeners.get(key) || [];
    const eventObj = { preventDefault() {}, target: this, ...ev };
    for (const fn of list) {
      await fn(eventObj);
    }
  }
  appendChild(child) {
    if (child.parentNode && child.parentNode.children) {
      const idx = child.parentNode.children.indexOf(child);
      if (idx >= 0) child.parentNode.children.splice(idx, 1);
    }
    child.parentNode = this;
    this.children.push(child);
    return child;
  }
  replaceChildren(...kids) {
    for (const c of this.children) c.parentNode = null;
    this.children = [];
    for (const k of kids) this.appendChild(k);
  }
  remove() {
    if (this.parentNode && this.parentNode.children) {
      const idx = this.parentNode.children.indexOf(this);
      if (idx >= 0) this.parentNode.children.splice(idx, 1);
      this.parentNode = null;
    }
  }
  focus() {
    docRef.activeElement = this;
  }
  select() {
    this.selectionStart = 0;
    this.selectionEnd = String(this.value || "").length;
  }
  querySelectorAll() {
    return [];
  }
  contains(node) {
    if (node === this) return true;
    return this.children.some((c) => (c instanceof Element ? c.contains(node) : c === node));
  }
  findAll(pred, out = []) {
    if (pred(this)) out.push(this);
    for (const c of this.children) {
      if (c instanceof Element) c.findAll(pred, out);
    }
    return out;
  }
  collectText() {
    let out = this.textContent || "";
    for (const c of this.children) {
      out += c instanceof Element ? " " + c.collectText() : " " + (c.textContent || "");
    }
    return out;
  }
}

class SimpleHeaders {
  constructor(init = {}) {
    this.map = new Map();
    if (init instanceof SimpleHeaders) {
      for (const [k, v] of init.map.entries()) this.map.set(k, v);
    } else if (init && typeof init === "object") {
      for (const [k, v] of Object.entries(init)) this.map.set(String(k).toLowerCase(), String(v));
    }
  }
  set(k, v) { this.map.set(String(k).toLowerCase(), String(v)); }
  has(k) { return this.map.has(String(k).toLowerCase()); }
  get(k) { return this.map.get(String(k).toLowerCase()) || null; }
}

const byId = new Map();
const documentObj = {
  activeElement: null,
  createElement(tag) { return new Element(tag); },
  createTextNode(text) { return new TextNode(text); },
  getElementById(id) {
    if (!byId.has(id)) {
      const el = new Element("div");
      if (id === "modal-backdrop") el.classList.add("hidden");
      byId.set(id, el);
    }
    return byId.get(id);
  },
  querySelectorAll() { return []; },
};
docRef = documentObj;

let nextTimerId = 1;
const activeIntervals = new Map();
let setIntervalCalls = 0;
let clearIntervalCalls = 0;

let fetchHandler = async () => {
  throw new Error("unexpected fetch");
};

const windowObj = {
  location: { hash: "", pathname: "/", search: "" },
  history: { replaceState() {} },
  sessionStorage: {
    getItem() { return null; },
    setItem() {},
    removeItem() {},
  },
  addEventListener() {},
  setInterval(fn, ms) {
    setIntervalCalls += 1;
    const id = nextTimerId++;
    activeIntervals.set(id, { fn, ms });
    return id;
  },
  clearInterval(id) {
    clearIntervalCalls += 1;
    activeIntervals.delete(id);
  },
  setTimeout() { return nextTimerId++; },
  clearTimeout() {},
};

const sandbox = {
  console,
  URL,
  URLSearchParams,
  TextDecoder,
  AbortController,
  Headers: SimpleHeaders,
  Node,
  document: documentObj,
  window: windowObj,
  navigator: { clipboard: { writeText: async () => {} } },
  fetch: (...args) => fetchHandler(...args),
};

const wrapped = `${appJs}\n;globalThis.__testExports = { state, dom, pollLoginFlowOnce, renderLoginWizardFlow, startLoginPolling, stopLoginPolling, closeModal };`;
vm.runInNewContext(wrapped, sandbox);

const ex = sandbox.__testExports;
const OAUTH_URL = "https://accounts.google.com/o/oauth2/auth?client_id=test&state=xyz";

function jsonResp(obj, status = 200) {
  return {
    status,
    ok: status >= 200 && status < 300,
    text: async () => JSON.stringify(obj),
  };
}

function deferred() {
  let resolve, reject;
  const promise = new Promise((res, rej) => { resolve = res; reject = rej; });
  return { promise, resolve, reject };
}

(async () => {
  ex.state.token = "tok-test";

  // 1. Close modal while pollLoginFlowOnce is awaiting apiFetch -> must NOT re-open or overwrite null state.
  const baseFlow = {
    flow_id: "flow-1",
    account_id: null,
    label: "Work Seat",
    phase: "awaiting_code",
    authorization_url: OAUTH_URL,
    error: null,
    is_refresh: false,
    updated_at: "2026-01-01T00:00:00Z",
  };
  ex.state.activeLoginFlow = { ...baseFlow };
  ex.renderLoginWizardFlow(baseFlow);
  assert.strictEqual(ex.dom.modalBackdrop.classList.contains("hidden"), false);

  const pollDef = deferred();
  fetchHandler = () => pollDef.promise;
  const pollPromise = ex.pollLoginFlowOnce("flow-1");
  ex.closeModal();
  assert.strictEqual(ex.state.activeLoginFlow, null);
  assert.strictEqual(ex.dom.modalBackdrop.classList.contains("hidden"), true);
  pollDef.resolve(jsonResp({ ...baseFlow, updated_at: "2026-01-01T00:00:05Z" }));
  await pollPromise;
  assert.strictEqual(ex.state.activeLoginFlow, null, "closed modal flow must remain null after stale poll resolves");
  assert.strictEqual(ex.dom.modalBackdrop.classList.contains("hidden"), true, "closed modal must stay hidden");
  assert.strictEqual(ex.dom.modalBody.children.length, 0);

  // 2. Unchanged awaiting_code poll preserves codeInput instance, value, selection, and focus while updating state.activeLoginFlow.
  ex.state.activeLoginFlow = { ...baseFlow };
  ex.renderLoginWizardFlow(baseFlow);
  const inputsBefore = ex.dom.modalBody.findAll((el) => el.tagName === "INPUT" && !el.readOnly);
  assert.strictEqual(inputsBefore.length, 1);
  const codeInput = inputsBefore[0];
  codeInput.value = "4/0partial-auth-code";
  codeInput.selectionStart = 4;
  codeInput.selectionEnd = 11;
  codeInput.focus();
  assert.strictEqual(documentObj.activeElement, codeInput);

  fetchHandler = async () => jsonResp({ ...baseFlow, updated_at: "2026-01-01T00:00:09Z" });
  await ex.pollLoginFlowOnce("flow-1");
  assert.strictEqual(ex.state.activeLoginFlow.updated_at, "2026-01-01T00:00:09Z");
  assert.strictEqual(ex.dom.modalBody.contains(codeInput), true, "unchanged poll must preserve exact codeInput DOM element");
  assert.strictEqual(codeInput.value, "4/0partial-auth-code");
  assert.strictEqual(codeInput.selectionStart, 4);
  assert.strictEqual(codeInput.selectionEnd, 11);
  assert.strictEqual(documentObj.activeElement, codeInput);

  // 3. Rendered field change triggers re-render.
  fetchHandler = async () => jsonResp({ ...baseFlow, error: "Temporary warning" });
  await ex.pollLoginFlowOnce("flow-1");
  assert.ok(ex.dom.modalBody.collectText().includes("Temporary warning"), "error change must re-render wizard");

  // 4. Stale poll phase regression (awaiting_code arriving after succeeded) is ignored.
  ex.state.activeLoginFlow = { ...baseFlow, phase: "succeeded", account_id: "acct-9", authorization_url: null };
  ex.renderLoginWizardFlow(ex.state.activeLoginFlow);
  fetchHandler = async () => jsonResp({ ...baseFlow, phase: "awaiting_code" });
  await ex.pollLoginFlowOnce("flow-1");
  assert.strictEqual(ex.state.activeLoginFlow.phase, "succeeded", "stale awaiting_code poll must not regress succeeded");

  // 5. Submit returning "succeeded" stops polling, does NOT call setInterval, and refreshes pool data.
  ex.state.activeLoginFlow = { ...baseFlow };
  ex.renderLoginWizardFlow(baseFlow);
  ex.startLoginPolling("flow-1");
  const pollTimerIdBeforeSubmit = ex.state.activeLoginPollTimer;
  assert.notStrictEqual(pollTimerIdBeforeSubmit, null);
  assert.strictEqual(activeIntervals.has(pollTimerIdBeforeSubmit), true);
  const codeInputForSubmit = ex.dom.modalBody.findAll((el) => el.tagName === "INPUT" && !el.readOnly)[0];
  codeInputForSubmit.value = "4/0valid-code";
  const form = ex.dom.modalBody.findAll((el) => el.tagName === "FORM")[0];

  const fetchedUrls = [];
  const intervalsBeforeSubmit = setIntervalCalls;
  fetchHandler = async (url) => {
    fetchedUrls.push(url);
    if (url.endsWith("/submit")) {
      return jsonResp({
        ...baseFlow,
        phase: "succeeded",
        account_id: "acct-new",
        authorization_url: null,
      });
    }
    if (url === "/api/overview") return jsonResp({ total_accounts: 1, group_summaries: [] });
    if (url === "/api/accounts") return jsonResp([]);
    throw new Error("unexpected url " + url);
  };
  await form.dispatch("submit");
  assert.strictEqual(ex.state.activeLoginPollTimer, null, "succeeded submit must stop polling");
  assert.strictEqual(activeIntervals.has(pollTimerIdBeforeSubmit), false, "login poll timer must be cleared after succeeded submit");
  assert.strictEqual(setIntervalCalls, intervalsBeforeSubmit, "succeeded submit must NOT start polling");
  assert.ok(fetchedUrls.includes("/api/overview"), "succeeded submit must refresh overview");
  assert.ok(fetchedUrls.includes("/api/accounts"), "succeeded submit must refresh accounts");
  assert.ok(ex.dom.modalBody.collectText().includes("Authentication succeeded (acct-new)"));

  // 6. Submit returning "failed" or "cancelled" stops polling and does NOT refresh pool data.
  for (const termPhase of ["failed", "cancelled"]) {
    ex.state.activeLoginFlow = { ...baseFlow };
    ex.renderLoginWizardFlow(baseFlow);
    ex.startLoginPolling("flow-1");
    const inp = ex.dom.modalBody.findAll((el) => el.tagName === "INPUT" && !el.readOnly)[0];
    inp.value = "4/0code";
    const frm = ex.dom.modalBody.findAll((el) => el.tagName === "FORM")[0];
    const termUrls = [];
    const beforeTermIntervals = setIntervalCalls;
    fetchHandler = async (url) => {
      termUrls.push(url);
      return jsonResp({ ...baseFlow, phase: termPhase, authorization_url: null, error: termPhase === "failed" ? "bad code" : null });
    };
    await frm.dispatch("submit");
    assert.strictEqual(ex.state.activeLoginPollTimer, null);
    assert.strictEqual(setIntervalCalls, beforeTermIntervals, `${termPhase} must not start polling`);
    assert.deepStrictEqual(termUrls, ["/api/accounts/login/flow-1/submit"], `${termPhase} must not refresh pool data`);
  }

  // 7. Submit returning "completing" starts polling.
  ex.state.activeLoginFlow = { ...baseFlow };
  ex.renderLoginWizardFlow(baseFlow);
  const compInp = ex.dom.modalBody.findAll((el) => el.tagName === "INPUT" && !el.readOnly)[0];
  compInp.value = "4/0completing";
  const compForm = ex.dom.modalBody.findAll((el) => el.tagName === "FORM")[0];
  const beforeCompIntervals = setIntervalCalls;
  fetchHandler = async () => jsonResp({ ...baseFlow, phase: "completing", authorization_url: null });
  await compForm.dispatch("submit");
  assert.strictEqual(setIntervalCalls, beforeCompIntervals + 1, "completing submit must start polling");
  assert.notStrictEqual(ex.state.activeLoginPollTimer, null);
  ex.stopLoginPolling();

  // 8. Closing modal while submit is in flight must not re-open modal, while still refreshing pool on succeeded.
  ex.state.activeLoginFlow = { ...baseFlow };
  ex.renderLoginWizardFlow(baseFlow);
  const raceInp = ex.dom.modalBody.findAll((el) => el.tagName === "INPUT" && !el.readOnly)[0];
  raceInp.value = "4/0race";
  const raceForm = ex.dom.modalBody.findAll((el) => el.tagName === "FORM")[0];
  const submitDef = deferred();
  const raceUrls = [];
  fetchHandler = async (url) => {
    raceUrls.push(url);
    if (url.endsWith("/submit")) return submitDef.promise;
    if (url === "/api/overview") return jsonResp({ total_accounts: 1, group_summaries: [] });
    if (url === "/api/accounts") return jsonResp([]);
    throw new Error("unexpected url " + url);
  };
  const submitPromise = raceForm.dispatch("submit");
  ex.closeModal();
  submitDef.resolve(jsonResp({ ...baseFlow, phase: "succeeded", account_id: "acct-race", authorization_url: null }));
  await submitPromise;
  assert.strictEqual(ex.state.activeLoginFlow, null);
  assert.strictEqual(ex.dom.modalBackdrop.classList.contains("hidden"), true);
  assert.ok(raceUrls.includes("/api/overview"));
  assert.ok(raceUrls.includes("/api/accounts"));
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
"#;

    let mut child = Command::new("node")
        .arg("-e")
        .arg(harness)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn node");
    child
        .stdin
        .take()
        .expect("piped stdin")
        .write_all(app_js.as_bytes())
        .expect("write app.js to node stdin");

    let output = child.wait_with_output().expect("wait for node");
    assert!(
        output.status.success(),
        "Node.js login wizard DOM shim check failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[tokio::test]
async fn account_test_endpoint_enforces_security_defaults_and_sanitization() {
    let cp = Arc::new(MockControlPlane::new());
    let router = test_router(Arc::clone(&cp));
    let hmac_csrf = compute_csrf_hmac_hex(TEST_TOKEN).expect("hmac csrf");

    // 1. Missing Bearer auth -> 401 with WWW-Authenticate: Bearer.
    let no_auth = Request::builder()
        .method(Method::POST)
        .uri("/api/accounts/acct-1/test")
        .header(HOST, "127.0.0.1:4242")
        .header(CSRF_HEADER_NAME, TEST_TOKEN)
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from("{}"))
        .expect("req");
    let resp_no_auth = router.clone().oneshot(no_auth).await.expect("oneshot");
    assert_eq!(resp_no_auth.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        resp_no_auth
            .headers()
            .get(WWW_AUTHENTICATE)
            .and_then(|v| v.to_str().ok()),
        Some("Bearer")
    );
    assert_security_headers(resp_no_auth.headers(), true);

    // 2. ?token= query param without Bearer header -> 401.
    let query_auth = Request::builder()
        .method(Method::POST)
        .uri(format!("/api/accounts/acct-1/test?token={TEST_TOKEN}"))
        .header(HOST, "127.0.0.1:4242")
        .header(CSRF_HEADER_NAME, TEST_TOKEN)
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from("{}"))
        .expect("req");
    assert_eq!(
        router.clone().oneshot(query_auth).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );

    // 3. Missing CSRF header -> 403.
    let no_csrf = Request::builder()
        .method(Method::POST)
        .uri("/api/accounts/acct-1/test")
        .header(HOST, "127.0.0.1:4242")
        .header(AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from("{}"))
        .expect("req");
    assert_eq!(
        router.clone().oneshot(no_csrf).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );

    // 4. Bad Origin, bad Sec-Fetch-Site, and bad Host -> 403.
    let bad_origin = Request::builder()
        .method(Method::POST)
        .uri("/api/accounts/acct-1/test")
        .header(HOST, "127.0.0.1:4242")
        .header(AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
        .header(CSRF_HEADER_NAME, TEST_TOKEN)
        .header(ORIGIN, "https://evil.example")
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from("{}"))
        .expect("req");
    assert_eq!(
        router.clone().oneshot(bad_origin).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );

    let bad_sfs = Request::builder()
        .method(Method::POST)
        .uri("/api/accounts/acct-1/test")
        .header(HOST, "127.0.0.1:4242")
        .header(AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
        .header(CSRF_HEADER_NAME, TEST_TOKEN)
        .header("sec-fetch-site", "cross-site")
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from("{}"))
        .expect("req");
    assert_eq!(
        router.clone().oneshot(bad_sfs).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );

    let bad_host = Request::builder()
        .method(Method::POST)
        .uri("/api/accounts/acct-1/test")
        .header(HOST, "evil.example:4242")
        .header(AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
        .header(CSRF_HEADER_NAME, TEST_TOKEN)
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from("{}"))
        .expect("req");
    assert_eq!(
        router.clone().oneshot(bad_host).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );

    // 5. Non-JSON Content-Type with body -> 415.
    let bad_ct = Request::builder()
        .method(Method::POST)
        .uri("/api/accounts/acct-1/test")
        .header(HOST, "127.0.0.1:4242")
        .header(AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
        .header(CSRF_HEADER_NAME, TEST_TOKEN)
        .header(CONTENT_TYPE, "text/plain")
        .body(Body::from("{}"))
        .expect("req");
    assert_eq!(
        router.clone().oneshot(bad_ct).await.unwrap().status(),
        StatusCode::UNSUPPORTED_MEDIA_TYPE
    );

    // 6. Oversized prompt -> 400.
    let oversized_prompt = "a".repeat(MAX_ACCOUNT_TEST_PROMPT_BYTES + 1);
    let oversized_req = Request::builder()
        .method(Method::POST)
        .uri("/api/accounts/acct-1/test")
        .header(HOST, "127.0.0.1:4242")
        .header(AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
        .header(CSRF_HEADER_NAME, hmac_csrf.as_str())
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(
            serde_json::to_vec(&json!({ "prompt": oversized_prompt })).expect("json"),
        ))
        .expect("req");
    assert_eq!(
        router
            .clone()
            .oneshot(oversized_req)
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );

    // 7. Empty JSON `{}` defaults prompt to DEFAULT_ACCOUNT_TEST_PROMPT.
    let default_req = Request::builder()
        .method(Method::POST)
        .uri("/api/accounts/acct-1/test")
        .header(HOST, "127.0.0.1:4242")
        .header(AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
        .header(CSRF_HEADER_NAME, hmac_csrf.as_str())
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from("{}"))
        .expect("req");
    let default_resp = router.clone().oneshot(default_req).await.unwrap();
    assert_eq!(default_resp.status(), StatusCode::OK);
    assert_security_headers(default_resp.headers(), true);
    assert_eq!(
        cp.recorded.lock().expect("lock").last_test_request,
        Some((
            AccountId::from("acct-1"),
            AccountTestRequest {
                model_id: None,
                prompt: DEFAULT_ACCOUNT_TEST_PROMPT.to_owned(),
            }
        ))
    );

    // 8. Empty body also defaults prompt cleanly.
    let empty_body_req = Request::builder()
        .method(Method::POST)
        .uri("/api/accounts/acct-1/test")
        .header(HOST, "127.0.0.1:4242")
        .header(AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
        .header(CSRF_HEADER_NAME, hmac_csrf.as_str())
        .body(Body::empty())
        .expect("req");
    let empty_body_resp = router.clone().oneshot(empty_body_req).await.unwrap();
    assert_eq!(empty_body_resp.status(), StatusCode::OK);

    // 9. Explicit model + prompt contract check.
    let explicit_req = Request::builder()
        .method(Method::POST)
        .uri("/api/accounts/acct-1/test")
        .header(HOST, "127.0.0.1:4242")
        .header(AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
        .header(CSRF_HEADER_NAME, hmac_csrf.as_str())
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(
            serde_json::to_vec(&json!({ "model_id": "gemini-4-neon", "prompt": "Say hi" }))
                .expect("json"),
        ))
        .expect("req");
    let explicit_resp = router.clone().oneshot(explicit_req).await.unwrap();
    assert_eq!(explicit_resp.status(), StatusCode::OK);
    assert_security_headers(explicit_resp.headers(), true);
    let explicit_body = read_body_json(explicit_resp).await;
    assert_eq!(explicit_body["ok"], true);
    assert_eq!(explicit_body["response_text"], "7");
    assert_eq!(explicit_body["requested_model"], "gemini-4-neon");
    assert_eq!(explicit_body["total_latency_ms"], 420);
    assert_eq!(explicit_body["prompt_latency_ms"], 180);

    // 10. Unknown account -> 404.
    let missing_acct = Request::builder()
        .method(Method::POST)
        .uri("/api/accounts/no-such-acct/test")
        .header(HOST, "127.0.0.1:4242")
        .header(AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
        .header(CSRF_HEADER_NAME, hmac_csrf.as_str())
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from("{}"))
        .expect("req");
    assert_eq!(
        router.clone().oneshot(missing_acct).await.unwrap().status(),
        StatusCode::NOT_FOUND
    );

    // 11. Untrusted validation_url is redacted from both top-level and nested classification.
    let bad_url_req = Request::builder()
        .method(Method::POST)
        .uri("/api/accounts/acct-3/test")
        .header(HOST, "127.0.0.1:4242")
        .header(AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
        .header(CSRF_HEADER_NAME, hmac_csrf.as_str())
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from("{}"))
        .expect("req");
    let bad_url_resp = router.clone().oneshot(bad_url_req).await.unwrap();
    assert_eq!(bad_url_resp.status(), StatusCode::OK);
    let bad_url_body = read_body_json(bad_url_resp).await;
    assert_eq!(bad_url_body["ok"], false);
    assert!(bad_url_body["validation_url"].is_null());
    assert_eq!(
        bad_url_body["classification"]["kind"],
        "validation_required"
    );
    assert!(bad_url_body["classification"]["validation_url"].is_null());

    // 12. Trusted Google validation URL is preserved in both fields.
    let good_url_req = Request::builder()
        .method(Method::POST)
        .uri("/api/accounts/acct-2/test")
        .header(HOST, "127.0.0.1:4242")
        .header(AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
        .header(CSRF_HEADER_NAME, hmac_csrf.as_str())
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from("{}"))
        .expect("req");
    let good_url_resp = router.clone().oneshot(good_url_req).await.unwrap();
    assert_eq!(good_url_resp.status(), StatusCode::OK);
    let good_url_body = read_body_json(good_url_resp).await;
    assert_eq!(good_url_body["ok"], false);
    assert_eq!(good_url_body["validation_url"], VALID_CONTINUE_URL);
    assert_eq!(
        good_url_body["classification"]["validation_url"],
        VALID_CONTINUE_URL
    );
}

#[test]
fn test_account_modal_static_guards_in_app_js() {
    let app_js = String::from_utf8(
        FrontendAssets::get("app.js")
            .expect("app.js")
            .data
            .into_owned(),
    )
    .expect("utf8");

    assert!(!app_js.contains("innerHTML"));
    assert!(app_js.contains("openTestAccountModal"));
    assert!(app_js.contains("/test`"));
    assert!(app_js.contains("How much is 2 + 5?"));
    assert!(app_js.contains("stopAccountTestRequest"));
    assert!(app_js.contains("renderBlurredEmailButton"));
    assert!(app_js.contains("effectiveAccountTier"));
    assert!(app_js.contains("redactedEmailPlaceholder"));
}

#[test]
fn blurred_email_and_auto_tier_behavioral_dom_shim_when_node_available() {
    match std::process::Command::new("node").arg("--version").output() {
        Ok(out) if out.status.success() => {}
        _ => {
            eprintln!("skipping Node DOM shim test: node executable not found");
            return;
        }
    }

    let app_js = String::from_utf8(
        FrontendAssets::get("app.js")
            .expect("app.js")
            .data
            .into_owned(),
    )
    .expect("utf8");
    let styles_css = String::from_utf8(
        FrontendAssets::get("styles.css")
            .expect("styles.css")
            .data
            .into_owned(),
    )
    .expect("utf8");

    assert!(styles_css.contains(".email-redact-btn.is-blurred"));
    assert!(styles_css.contains("filter: blur(4px)"));
    assert!(styles_css.contains(".badge-tier-free"));
    assert!(styles_css.contains(".badge-tier-trial"));
    assert!(styles_css.contains(".badge-tier-pro"));
    assert!(styles_css.contains(".badge-tier-ultra"));

    let runner_js = r##"
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");

const appSource = fs.readFileSync(process.env.APP_JS_PATH, "utf8");

function MockNode() {}

function createMockElement(tagName, id = null) {
  const attrs = {};
  const listeners = {};
  let classNameStr = "";
  const syncClassList = () => new Set(classNameStr.split(/\s+/).filter(Boolean));
  const el = Object.create(MockNode.prototype);
  Object.assign(el, {
    tagName: String(tagName || "div").toUpperCase(),
    id: id || "",
    children: [],
    dataset: {},
    style: {},
    value: "",
    textContent: "",
    title: "",
    type: "",
    disabled: false,
    rows: "",
    required: false,
    placeholder: "",
    isConnected: true,
    _animations: [],
    classList: {
      add(...names) {
        const s = syncClassList();
        for (const n of names) s.add(n);
        el.className = Array.from(s).join(" ");
      },
      remove(...names) {
        const s = syncClassList();
        for (const n of names) s.delete(n);
        el.className = Array.from(s).join(" ");
      },
      contains(name) {
        return syncClassList().has(name);
      },
      toggle(name, force) {
        const s = syncClassList();
        const shouldHave = force === undefined ? !s.has(name) : Boolean(force);
        if (shouldHave) s.add(name);
        else s.delete(name);
        el.className = Array.from(s).join(" ");
        return shouldHave;
      },
    },
    setAttribute(k, v) {
      attrs[String(k)] = String(v);
      if (k === "class") el.className = String(v);
      if (k === "placeholder") el.placeholder = String(v);
    },
    getAttribute(k) {
      if (k === "class") return el.className;
      return Object.prototype.hasOwnProperty.call(attrs, k) ? attrs[k] : null;
    },
    appendChild(child) {
      if (child) el.children.push(child);
      return child;
    },
    replaceChildren(...nodes) {
      el.children = [];
      for (const n of nodes) {
        if (n) el.children.push(n);
      }
    },
    addEventListener(type, fn) {
      if (!listeners[type]) listeners[type] = [];
      listeners[type].push(fn);
    },
    dispatchEvent(ev) {
      const e = Object.assign({ type: ev && ev.type ? ev.type : "click", target: el, stopPropagation() {}, preventDefault() {} }, ev || {});
      for (const fn of listeners[e.type] || []) {
        fn(e);
      }
    },
    click() {
      el.dispatchEvent({ type: "click" });
    },
    getAnimations() {
      return el._animations;
    },
    focus() {},
  });
  Object.defineProperty(el, "className", {
    enumerable: true,
    configurable: true,
    get() {
      return classNameStr;
    },
    set(v) {
      classNameStr = String(v || "");
      attrs.class = classNameStr;
    },
  });
  return el;
}

const byId = new Map();
const storageMap = new Map();
const sandbox = {
  Node: MockNode,
  console,
  Date,
  Math,
  Number,
  String,
  Boolean,
  Array,
  Object,
  Set,
  Map,
  Promise,
  JSON,
  RegExp,
  URL,
  URLSearchParams,
  encodeURIComponent,
  decodeURIComponent,
  setTimeout,
  clearTimeout,
  setInterval: () => 1,
  clearInterval: () => {},
  sessionStorage: {
    getItem: (k) => (storageMap.has(k) ? storageMap.get(k) : null),
    setItem: (k, v) => storageMap.set(k, String(v)),
    removeItem: (k) => storageMap.delete(k),
  },
  document: {
    getElementById(id) {
      if (!byId.has(id)) {
        byId.set(id, createMockElement("div", id));
      }
      return byId.get(id);
    },
    createElement(tag) {
      return createMockElement(tag);
    },
  },
  window: {
    location: { href: "http://127.0.0.1:4242/", hash: "" },
    history: { replaceState() {} },
    addEventListener() {},
    setInterval: () => 1,
  },
  fetch: async () => ({ ok: true, status: 200, text: async () => "{}" }),
  EventSource: function EventSource() { this.close = () => {}; },
};
sandbox.window.sessionStorage = sandbox.sessionStorage;

const ctx = vm.createContext(sandbox);
vm.runInContext(appSource, ctx);

function findNodes(root, predicate, acc = []) {
  if (!root || typeof root !== "object") return acc;
  if (predicate(root)) acc.push(root);
  for (const child of root.children || []) {
    findNodes(child, predicate, acc);
  }
  return acc;
}

(async () => {
  await vm.runInContext(`(async () => {
    state.accounts = [
      {
        record: {
          id: "acct-free",
          label: "Free Seat",
          email_hint: null,
          discovered_email: "alice.real@example.com",
          notes: null,
          tier: null,
          detected_tier: "Antigravity Starter Quota",
          enabled: true,
          priority_rank: 0,
          auth_status: "authenticated"
        },
        cooldowns: [],
        quota_buckets: [],
        entitled_models: [],
        active_sessions: 0
      },
      {
        record: {
          id: "acct-pro",
          label: "Pro Custom Seat",
          email_hint: "fallback@example.com",
          discovered_email: null,
          notes: null,
          tier: "Custom VIP",
          detected_tier: "Google AI Pro",
          enabled: true,
          priority_rank: 1,
          auth_status: "authenticated"
        },
        cooldowns: [],
        quota_buckets: [],
        entitled_models: [],
        active_sessions: 0
      }
    ];
    state.searchQuery = "";
    renderAccountsTable();
  })()`, ctx);

  const tbody = vm.runInContext("dom.accountsTbody", ctx);
  const rows = tbody.children;
  assert.equal(rows.length, 2);

  // Row 1: blurred discovered email + auto-detected Starter Quota free badge
  const emailBtns1 = findNodes(rows[0], (n) => String(n.className).includes("email-redact-btn"));
  assert.equal(emailBtns1.length, 1);
  const btn1 = emailBtns1[0];
  assert.equal(btn1.getAttribute("aria-pressed"), "false");
  assert.ok(btn1.classList.contains("is-blurred"));
  assert.notEqual(btn1.textContent, "alice.real@example.com");
  assert.ok(!btn1.textContent.includes("alice.real"));
  assert.ok(btn1.textContent.includes("@"));

  const badges1 = findNodes(rows[0], (n) => String(n.className).includes("badge-tier-free"));
  assert.equal(badges1.length, 1);
  assert.equal(badges1[0].textContent, "Antigravity Starter Quota");

  // Search must NOT match unrevealed discovered_email
  const hiddenSearchCount = vm.runInContext(`(() => {
    state.searchQuery = "alice.real";
    return getFilteredAccounts().length;
  })()`, ctx);
  assert.equal(hiddenSearchCount, 0);

  // Click reveals real email and preserves across table re-render
  btn1.click();
  assert.equal(btn1.getAttribute("aria-pressed"), "true");
  assert.ok(!btn1.classList.contains("is-blurred"));
  assert.equal(btn1.textContent, "alice.real@example.com");

  const revealedSearchCount = vm.runInContext(`(() => {
    return getFilteredAccounts().length;
  })()`, ctx);
  assert.equal(revealedSearchCount, 1);

  vm.runInContext(`state.searchQuery = ""; renderAccountsTable();`, ctx);
  const btn1AfterRerender = findNodes(
    vm.runInContext("dom.accountsTbody", ctx).children[0],
    (n) => String(n.className).includes("email-redact-btn"),
  )[0];
  assert.equal(btn1AfterRerender.textContent, "alice.real@example.com");
  assert.equal(btn1AfterRerender.getAttribute("aria-pressed"), "true");

  // Click again with filter transition: waits for transition.finished before restoring placeholder
  let resolveAnim;
  const animPromise = new Promise((r) => { resolveAnim = r; });
  btn1AfterRerender._animations = [{ transitionProperty: "filter", finished: animPromise }];
  btn1AfterRerender.click();
  assert.equal(btn1AfterRerender.getAttribute("aria-pressed"), "false");
  assert.ok(btn1AfterRerender.classList.contains("is-blurred"));
  assert.equal(btn1AfterRerender.textContent, "alice.real@example.com", "kept real text until CSS filter transition resolves");
  resolveAnim();
  await animPromise;
  await Promise.resolve();
  assert.notEqual(btn1AfterRerender.textContent, "alice.real@example.com");
  assert.ok(btn1AfterRerender.textContent.includes("@"));

  // Click to reveal again, then lock state -> revealedEmailAccountIds cleared
  btn1AfterRerender.click();
  assert.equal(btn1AfterRerender.textContent, "alice.real@example.com");
  const revealedSizeAfterLock = vm.runInContext(`(() => {
    enterLockedState(null);
    return state.revealedEmailAccountIds.size;
  })()`, ctx);
  assert.equal(revealedSizeAfterLock, 0);

  // Row 2: manual tier overrides detected_tier, clearing manual tier surfaces detected_tier (.badge-tier-pro)
  const badges2 = findNodes(rows[1], (n) => String(n.className).includes("badge"));
  assert.ok(badges2.some((b) => b.textContent === "Custom VIP"));
  assert.ok(!badges2.some((b) => b.textContent === "Google AI Pro"));

  const clearedBadgeInfo = vm.runInContext(`(() => {
    state.accounts[1].record.tier = null;
    renderAccountsTable();
    return dom.accountsTbody.children[1];
  })()`, ctx);
  const autoProBadges = findNodes(clearedBadgeInfo, (n) => String(n.className).includes("badge-tier-pro"));
  assert.equal(autoProBadges.length, 1);
  assert.equal(autoProBadges[0].textContent, "Google AI Pro");

  // Edit modal exposes auto-detected tier placeholder & blurred discovered email preview
  vm.runInContext(`openEditAccountModal(state.accounts[0]);`, ctx);
  const modalBody = vm.runInContext("dom.modalBody", ctx);
  const tierInputs = findNodes(modalBody, (n) => n.tagName === "INPUT" && String(n.placeholder).includes("Antigravity Starter Quota"));
  assert.equal(tierInputs.length, 1);
  const modalEmailBtns = findNodes(modalBody, (n) => String(n.className).includes("email-redact-btn"));
  assert.equal(modalEmailBtns.length, 1);
  assert.ok(modalEmailBtns[0].classList.contains("is-blurred"));
  assert.notEqual(modalEmailBtns[0].textContent, "alice.real@example.com");
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
"##;

    struct TempDirGuard(std::path::PathBuf);
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let tmp_dir = std::env::temp_dir().join(format!(
        "agy-web-ui-dom-shim-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    std::fs::create_dir_all(&tmp_dir).expect("create tempdir");
    let _tmp_guard = TempDirGuard(tmp_dir.clone());
    let app_path = tmp_dir.join("app.js");
    let runner_path = tmp_dir.join("dom_shim_test.js");
    std::fs::write(&app_path, &app_js).expect("write app.js");
    std::fs::write(&runner_path, runner_js).expect("write dom_shim_test.js");

    let out = std::process::Command::new("node")
        .arg(&runner_path)
        .env("APP_JS_PATH", &app_path)
        .output()
        .expect("run node");
    assert!(
        out.status.success(),
        "node DOM shim test failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[tokio::test]
async fn host_policy_allowlist_for_tailscale_and_wildcard_for_all_interfaces() {
    use agy_proxy_core::WebUiBindMode;
    use agy_proxy_web_ui::{HostPolicy, TailscaleInfo, WebUiError};
    use std::net::Ipv4Addr;

    // 1. Tailscale allowlist accepts Tailscale IP, MagicDNS FQDN, short host, and loopback,
    //    while still blocking DNS rebinding (`evil.com`) and wrong ports.
    let cp = Arc::new(MockControlPlane::new());
    let ts_policy = HostPolicy::allowlist([
        "127.0.0.1",
        "localhost",
        "100.99.24.73",
        "galadriel.tail798136.ts.net",
        "galadriel",
    ]);
    let ts_sec = SecurityConfig::with_host_policy(TEST_PORT, TEST_TOKEN, ts_policy)
        .expect("tailscale security config");
    let ts_app = build_router(cp.clone(), ts_sec);

    for good_host in [
        "127.0.0.1:4242",
        "localhost:4242",
        "100.99.24.73:4242",
        "galadriel.tail798136.ts.net:4242",
        "GALADRIEL.tail798136.ts.net:4242",
        "galadriel:4242",
    ] {
        let req = Request::builder()
            .method(Method::GET)
            .uri("/api/overview")
            .header(HOST, good_host)
            .header(AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
            .body(Body::empty())
            .expect("req");
        let resp = ts_app.clone().oneshot(req).await.expect("response");
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "expected 200 OK for allowed Tailscale host {good_host}"
        );
    }

    for bad_host in [
        "evil.example:4242",
        "100.99.24.74:4242",
        "100.99.24.73:9999",
        "100.99.24.73",
    ] {
        let req = Request::builder()
            .method(Method::GET)
            .uri("/api/overview")
            .header(HOST, bad_host)
            .header(AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
            .body(Body::empty())
            .expect("req");
        let resp = ts_app.clone().oneshot(req).await.expect("response");
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "expected 403 Forbidden for disallowed host {bad_host}"
        );
    }

    // 2. Wildcard policy (`0.0.0.0`) accepts any valid host on bound port, enforces exact
    //    `Origin == http://<Host>` on mutations, and rejects wrong ports / cross-origin mutations.
    let wild_sec =
        SecurityConfig::with_host_policy(TEST_PORT, TEST_TOKEN, HostPolicy::AnyHostOnBoundPort)
            .expect("wildcard security config");
    let wild_app = build_router(cp.clone(), wild_sec);

    for good_host in [
        "192.168.1.15:4242",
        "100.99.24.73:4242",
        "my-server.local:4242",
        "[::1]:4242",
    ] {
        let req = Request::builder()
            .method(Method::GET)
            .uri("/api/overview")
            .header(HOST, good_host)
            .header(AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
            .body(Body::empty())
            .expect("req");
        let resp = wild_app.clone().oneshot(req).await.expect("response");
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "expected 200 OK for wildcard host {good_host}"
        );
    }

    // Same-origin mutation succeeds on LAN IP.
    let ok_mut = Request::builder()
        .method(Method::POST)
        .uri("/api/accounts/refresh-all")
        .header(HOST, "192.168.1.15:4242")
        .header(ORIGIN, "http://192.168.1.15:4242")
        .header("sec-fetch-site", "same-origin")
        .header(AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
        .header(CSRF_HEADER_NAME, TEST_TOKEN)
        .body(Body::empty())
        .expect("ok mut");
    let ok_mut_resp = wild_app.clone().oneshot(ok_mut).await.expect("response");
    assert_eq!(ok_mut_resp.status(), StatusCode::OK);

    // Cross-origin mutation on wildcard mode is rejected even when Origin has the bound port!
    let bad_origin_mut = Request::builder()
        .method(Method::POST)
        .uri("/api/accounts/refresh-all")
        .header(HOST, "192.168.1.15:4242")
        .header(ORIGIN, "http://evil.example:4242")
        .header("sec-fetch-site", "same-origin")
        .header(AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
        .header(CSRF_HEADER_NAME, TEST_TOKEN)
        .body(Body::empty())
        .expect("bad origin mut");
    let bad_origin_resp = wild_app
        .clone()
        .oneshot(bad_origin_mut)
        .await
        .expect("response");
    assert_eq!(bad_origin_resp.status(), StatusCode::FORBIDDEN);

    // Wrong port is rejected even in wildcard mode.
    let bad_port_req = Request::builder()
        .method(Method::GET)
        .uri("/api/overview")
        .header(HOST, "192.168.1.15:9999")
        .header(AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
        .body(Body::empty())
        .expect("bad port");
    assert_eq!(
        wild_app
            .clone()
            .oneshot(bad_port_req)
            .await
            .expect("response")
            .status(),
        StatusCode::FORBIDDEN
    );

    // 3. `WebUiServer::bind_with_detected`:
    //    - Tailscale mode without Tailscale returns TailscaleNotDetected.
    let err = WebUiServer::bind_with_detected(
        cp.clone(),
        WebUiConfig::new(0, true, TEST_TOKEN).with_bind_mode(WebUiBindMode::Tailscale),
        None,
        None,
    )
    .await
    .expect_err("tailscale mode without tailscale must fail");
    assert!(matches!(err, WebUiError::TailscaleNotDetected));

    //    - Auto mode without Tailscale falls back to 127.0.0.1 loopback.
    let auto_fallback = WebUiServer::bind_with_detected(
        cp.clone(),
        WebUiConfig::new(0, true, TEST_TOKEN).with_bind_mode(WebUiBindMode::Auto),
        None,
        None,
    )
    .await
    .expect("auto fallback to loopback");
    assert!(auto_fallback.bound_addr().ip().is_loopback());
    assert!(auto_fallback.base_url().starts_with("http://127.0.0.1:"));

    //    - AllInterfaces (0.0.0.0) binds 0.0.0.0 and advertises Tailscale IP when detected,
    //      or LAN IP when Tailscale is absent.
    let ts_mock = TailscaleInfo {
        ipv4: Ipv4Addr::new(100, 99, 24, 73),
        ipv6: None,
        magic_dns_name: Some("node.tail1234.ts.net".to_owned()),
        short_host_name: Some("node".to_owned()),
    };
    let all_with_ts = WebUiServer::bind_with_detected(
        cp.clone(),
        WebUiConfig::new(0, true, TEST_TOKEN).with_bind_mode(WebUiBindMode::AllInterfaces),
        Some(ts_mock),
        Some(Ipv4Addr::new(192, 168, 1, 15)),
    )
    .await
    .expect("bind 0.0.0.0 with tailscale");
    assert_eq!(
        all_with_ts.bound_addr().ip(),
        std::net::IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    );
    assert_eq!(
        all_with_ts.base_url(),
        format!("http://100.99.24.73:{}", all_with_ts.bound_port())
    );

    let all_with_lan = WebUiServer::bind_with_detected(
        cp.clone(),
        WebUiConfig::new(0, true, TEST_TOKEN).with_bind_mode(WebUiBindMode::AllInterfaces),
        None,
        Some(Ipv4Addr::new(192, 168, 1, 15)),
    )
    .await
    .expect("bind 0.0.0.0 with LAN");
    assert_eq!(
        all_with_lan.base_url(),
        format!("http://192.168.1.15:{}", all_with_lan.bound_port())
    );

    // 4. Tailscale allowlist mutation Origin enforcement (same-origin allowed, cross-origin & https rejected).
    let ts_ok_mut = Request::builder()
        .method(Method::POST)
        .uri("/api/accounts/refresh-all")
        .header(HOST, "100.99.24.73:4242")
        .header(ORIGIN, "http://100.99.24.73:4242")
        .header("sec-fetch-site", "same-origin")
        .header(AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
        .header(CSRF_HEADER_NAME, TEST_TOKEN)
        .body(Body::empty())
        .expect("ts ok mut");
    assert_eq!(
        ts_app
            .clone()
            .oneshot(ts_ok_mut)
            .await
            .expect("resp")
            .status(),
        StatusCode::OK
    );

    for bad_origin in [
        "https://100.99.24.73:4242",
        "http://localhost:4242",
        "http://evil.example:4242",
    ] {
        let req = Request::builder()
            .method(Method::POST)
            .uri("/api/accounts/refresh-all")
            .header(HOST, "100.99.24.73:4242")
            .header(ORIGIN, bad_origin)
            .header("sec-fetch-site", "same-origin")
            .header(AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
            .header(CSRF_HEADER_NAME, TEST_TOKEN)
            .body(Body::empty())
            .expect("ts bad origin");
        assert_eq!(
            ts_app.clone().oneshot(req).await.expect("resp").status(),
            StatusCode::FORBIDDEN,
            "expected 403 for Tailscale mutation Origin {bad_origin}"
        );
    }

    // 5. Wildcard mode rejects malformed Hosts, https Origin, and URI authority mismatches.
    for bad_host in [
        "user@host:4242",
        "-bad:4242",
        "a.-bad.com:4242",
        "bad..host:4242",
        "::1:4242",
        "[not-ipv6]:4242",
        "192.168.1.15:04242",
    ] {
        let req = Request::builder()
            .method(Method::GET)
            .uri("/api/overview")
            .header(HOST, bad_host)
            .header(AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
            .body(Body::empty())
            .expect("malformed host req");
        assert_eq!(
            wild_app.clone().oneshot(req).await.expect("resp").status(),
            StatusCode::FORBIDDEN,
            "expected 403 for malformed Host {bad_host}"
        );
    }

    let https_origin_mut = Request::builder()
        .method(Method::POST)
        .uri("/api/accounts/refresh-all")
        .header(HOST, "192.168.1.15:4242")
        .header(ORIGIN, "https://192.168.1.15:4242")
        .header("sec-fetch-site", "same-origin")
        .header(AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
        .header(CSRF_HEADER_NAME, TEST_TOKEN)
        .body(Body::empty())
        .expect("https origin");
    assert_eq!(
        wild_app
            .clone()
            .oneshot(https_origin_mut)
            .await
            .expect("resp")
            .status(),
        StatusCode::FORBIDDEN
    );

    // 6. Explicit(::) advertises IPv6 (Tailscale IPv6 or [::1]), never IPv4.
    let ts_v6_mock = TailscaleInfo {
        ipv4: Ipv4Addr::new(100, 99, 24, 73),
        ipv6: Some("fd7a:115c:a1e0::1".parse().expect("ipv6")),
        magic_dns_name: None,
        short_host_name: None,
    };
    if let Ok(v6_wild) = WebUiServer::bind_with_detected(
        cp.clone(),
        WebUiConfig::new(0, true, TEST_TOKEN).with_bind_mode(WebUiBindMode::Explicit(
            std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
        )),
        Some(ts_v6_mock),
        Some(Ipv4Addr::new(192, 168, 1, 15)),
    )
    .await
    {
        assert_eq!(
            v6_wild.base_url(),
            format!("http://[fd7a:115c:a1e0::1]:{}", v6_wild.bound_port())
        );
    }

    // 7. PATCH /api/settings validates and canonicalizes `web_ui_host`.
    let patch_ok = Request::builder()
        .method(Method::PATCH)
        .uri("/api/settings")
        .header(HOST, "127.0.0.1:4242")
        .header(AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
        .header(CSRF_HEADER_NAME, TEST_TOKEN)
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"web_ui_host":"tailnet"}"#))
        .expect("patch settings");
    let patch_resp = ts_app.clone().oneshot(patch_ok).await.expect("resp");
    assert_eq!(patch_resp.status(), StatusCode::OK);
    assert_eq!(
        cp.recorded
            .lock()
            .expect("lock")
            .last_settings_patch
            .as_ref()
            .and_then(|p| p.web_ui_host.as_deref()),
        Some("tailscale")
    );

    let patch_bad = Request::builder()
        .method(Method::PATCH)
        .uri("/api/settings")
        .header(HOST, "127.0.0.1:4242")
        .header(AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
        .header(CSRF_HEADER_NAME, TEST_TOKEN)
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"web_ui_host":"not-a-valid-host.example"}"#))
        .expect("patch bad settings");
    assert_eq!(
        ts_app.oneshot(patch_bad).await.expect("resp").status(),
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn proxy_test_endpoint_enforces_security_controls_and_saved_password_defaults() {
    let cp = Arc::new(MockControlPlane::new());
    let app = test_router(cp.clone());

    // 1. Host allowlist blocks DNS rebinding.
    let bad_host = Request::builder()
        .method(Method::POST)
        .uri("/api/settings/proxy/test")
        .header(HOST, "evil.example:4242")
        .header(AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
        .header(CSRF_HEADER_NAME, TEST_TOKEN)
        .body(Body::empty())
        .expect("bad host req");
    assert_eq!(
        app.clone().oneshot(bad_host).await.expect("resp").status(),
        StatusCode::FORBIDDEN
    );

    // 2. Bearer token required.
    let no_auth = Request::builder()
        .method(Method::POST)
        .uri("/api/settings/proxy/test")
        .header(HOST, "127.0.0.1:4242")
        .header(CSRF_HEADER_NAME, TEST_TOKEN)
        .body(Body::empty())
        .expect("no auth req");
    assert_eq!(
        app.clone().oneshot(no_auth).await.expect("resp").status(),
        StatusCode::UNAUTHORIZED
    );

    // 3. Cross-origin Origin rejected.
    let bad_origin = Request::builder()
        .method(Method::POST)
        .uri("/api/settings/proxy/test")
        .header(HOST, "127.0.0.1:4242")
        .header(ORIGIN, "http://evil.example:4242")
        .header(AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
        .header(CSRF_HEADER_NAME, TEST_TOKEN)
        .body(Body::empty())
        .expect("bad origin req");
    assert_eq!(
        app.clone()
            .oneshot(bad_origin)
            .await
            .expect("resp")
            .status(),
        StatusCode::FORBIDDEN
    );

    // 4. Cross-site Sec-Fetch-Site rejected.
    let bad_sfs = Request::builder()
        .method(Method::POST)
        .uri("/api/settings/proxy/test")
        .header(HOST, "127.0.0.1:4242")
        .header("sec-fetch-site", "cross-site")
        .header(AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
        .header(CSRF_HEADER_NAME, TEST_TOKEN)
        .body(Body::empty())
        .expect("bad sec-fetch-site req");
    assert_eq!(
        app.clone().oneshot(bad_sfs).await.expect("resp").status(),
        StatusCode::FORBIDDEN
    );

    // 5. Missing CSRF header rejected.
    let no_csrf = Request::builder()
        .method(Method::POST)
        .uri("/api/settings/proxy/test")
        .header(HOST, "127.0.0.1:4242")
        .header(AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
        .body(Body::empty())
        .expect("no csrf req");
    assert_eq!(
        app.clone().oneshot(no_csrf).await.expect("resp").status(),
        StatusCode::FORBIDDEN
    );

    // 6. Non-JSON Content-Type rejected when body is non-empty.
    let bad_ct = Request::builder()
        .method(Method::POST)
        .uri("/api/settings/proxy/test")
        .header(HOST, "127.0.0.1:4242")
        .header(AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
        .header(CSRF_HEADER_NAME, TEST_TOKEN)
        .header(CONTENT_TYPE, "text/plain")
        .body(Body::from("{}"))
        .expect("bad ct req");
    assert_eq!(
        app.clone().oneshot(bad_ct).await.expect("resp").status(),
        StatusCode::UNSUPPORTED_MEDIA_TYPE
    );

    // 7. Empty body succeeds, sets Cache-Control: no-store, and defaults use_saved_password = true.
    let empty_req = Request::builder()
        .method(Method::POST)
        .uri("/api/settings/proxy/test")
        .header(HOST, "127.0.0.1:4242")
        .header(ORIGIN, "http://127.0.0.1:4242")
        .header("sec-fetch-site", "same-origin")
        .header(AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
        .header(CSRF_HEADER_NAME, TEST_TOKEN)
        .body(Body::empty())
        .expect("empty test req");
    let empty_resp = app.clone().oneshot(empty_req).await.expect("resp");
    assert_eq!(empty_resp.status(), StatusCode::OK);
    assert_security_headers(empty_resp.headers(), true);
    let empty_json = read_body_json(empty_resp).await;
    assert_eq!(empty_json["ok"], true);
    let recorded = cp
        .recorded
        .lock()
        .expect("lock")
        .last_proxy_test_request
        .clone()
        .expect("recorded request");
    assert!(recorded.use_saved_password);
    assert_eq!(recorded.url, None);
    assert_eq!(recorded.username, None);
    assert_eq!(recorded.password, None);

    // 8. Empty JSON object `{}` defaults use_saved_password = true.
    let empty_obj_req = Request::builder()
        .method(Method::POST)
        .uri("/api/settings/proxy/test")
        .header(HOST, "127.0.0.1:4242")
        .header(AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
        .header(CSRF_HEADER_NAME, TEST_TOKEN)
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from("{}"))
        .expect("empty obj req");
    let empty_obj_resp = app.clone().oneshot(empty_obj_req).await.expect("resp");
    assert_eq!(empty_obj_resp.status(), StatusCode::OK);
    assert!(
        cp.recorded
            .lock()
            .expect("lock")
            .last_proxy_test_request
            .as_ref()
            .expect("recorded")
            .use_saved_password
    );

    // 9. Explicit `use_saved_password: false` with `{}` is respected.
    let explicit_false_req = Request::builder()
        .method(Method::POST)
        .uri("/api/settings/proxy/test")
        .header(HOST, "127.0.0.1:4242")
        .header(AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
        .header(CSRF_HEADER_NAME, TEST_TOKEN)
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"use_saved_password":false}"#))
        .expect("explicit false req");
    assert_eq!(
        app.clone()
            .oneshot(explicit_false_req)
            .await
            .expect("resp")
            .status(),
        StatusCode::OK
    );
    assert!(
        !cp.recorded
            .lock()
            .expect("lock")
            .last_proxy_test_request
            .as_ref()
            .expect("recorded")
            .use_saved_password
    );

    // 10. Draft URL/username defaults use_saved_password = false, normalizes socks5h:// -> socks5://,
    //     and preserves leading/trailing whitespace in password.
    let draft_req = Request::builder()
        .method(Method::POST)
        .uri("/api/settings/proxy/test")
        .header(HOST, "127.0.0.1:4242")
        .header(AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
        .header(CSRF_HEADER_NAME, TEST_TOKEN)
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({
                "url": "socks5h://PROXY.CORP:1080",
                "username": "alice",
                "password": "  pass with spaces  ",
                "ca_cert_path": "/etc/ssl/proxy-ca.pem"
            })
            .to_string(),
        ))
        .expect("draft req");
    let draft_resp = app.clone().oneshot(draft_req).await.expect("resp");
    assert_eq!(draft_resp.status(), StatusCode::OK);
    let recorded = cp
        .recorded
        .lock()
        .expect("lock")
        .last_proxy_test_request
        .clone()
        .expect("recorded");
    assert!(!recorded.use_saved_password);
    assert_eq!(recorded.url.as_deref(), Some("socks5://proxy.corp:1080"));
    assert_eq!(recorded.username.as_deref(), Some("alice"));
    assert_eq!(recorded.password.as_deref(), Some("  pass with spaces  "));
    assert_eq!(
        recorded.ca_cert_path,
        Some(PathBuf::from("/etc/ssl/proxy-ca.pem"))
    );

    // 11. Draft URL only (without password) also defaults use_saved_password = false.
    let url_only_req = Request::builder()
        .method(Method::POST)
        .uri("/api/settings/proxy/test")
        .header(HOST, "127.0.0.1:4242")
        .header(AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
        .header(CSRF_HEADER_NAME, TEST_TOKEN)
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"url":"http://127.0.0.1:8080"}"#))
        .expect("url only req");
    assert_eq!(
        app.clone()
            .oneshot(url_only_req)
            .await
            .expect("resp")
            .status(),
        StatusCode::OK
    );
    assert!(
        !cp.recorded
            .lock()
            .expect("lock")
            .last_proxy_test_request
            .as_ref()
            .expect("recorded")
            .use_saved_password
    );

    // 12. Invalid inputs: empty password, non-string password, socks4://, conflicting inline creds,
    //     combining use_saved_password=true with explicit/inline password.
    let invalid_payloads = [
        r#"{"password":""}"#,
        r#"{"password":12345}"#,
        r#"{"url":"socks4://127.0.0.1:1080"}"#,
        r#"{"url":"http://alice:secret@127.0.0.1:8080","username":"bob"}"#,
        r#"{"url":"http://alice:secret@127.0.0.1:8080","use_saved_password":true}"#,
        r#"{"password":"secret","use_saved_password":true}"#,
    ];
    for payload in invalid_payloads {
        let req = Request::builder()
            .method(Method::POST)
            .uri("/api/settings/proxy/test")
            .header(HOST, "127.0.0.1:4242")
            .header(AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
            .header(CSRF_HEADER_NAME, TEST_TOKEN)
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(payload))
            .expect("invalid req");
        let resp = app.clone().oneshot(req).await.expect("resp");
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "expected 400 for payload {payload}"
        );
        let body_bytes = resp
            .into_body()
            .collect()
            .await
            .expect("collect")
            .to_bytes();
        let body_str = String::from_utf8_lossy(&body_bytes);
        assert!(
            !body_str.contains("secret"),
            "error response must never echo inline password: {body_str}"
        );
    }
}

#[tokio::test]
async fn settings_proxy_patch_validation_whitespace_preservation_and_zero_secret_leakage() {
    let cp = Arc::new(MockControlPlane::new());
    let app = test_router(cp.clone());

    let test_pw_core = ["MockProxy", "Value!@#"].concat();
    let pw_val = format!("  {test_pw_core}  ");

    // 1. Valid PATCH preserves whitespace in password, normalizes socks5h:// and no_proxy,
    //    and never leaks plaintext password in PATCH/GET /api/settings or GET /api/overview.
    let mut proxy_patch_obj = serde_json::Map::new();
    proxy_patch_obj.insert("enabled".to_owned(), json!(true));
    proxy_patch_obj.insert("url".to_owned(), json!("socks5h://PROXY.INTERNAL:1080"));
    proxy_patch_obj.insert("username".to_owned(), json!("svc-user"));
    proxy_patch_obj.insert("password".to_owned(), json!(&pw_val));
    proxy_patch_obj.insert(
        "no_proxy".to_owned(),
        json!([
            "[::1]",
            "localhost",
            ".corp.local",
            ".CORP.LOCAL",
            "10.0.0.0/8"
        ]),
    );
    proxy_patch_obj.insert("ca_cert_path".to_owned(), json!("/etc/ssl/corp-ca.pem"));
    let patch_req = Request::builder()
        .method(Method::PATCH)
        .uri("/api/settings")
        .header(HOST, "127.0.0.1:4242")
        .header(AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
        .header(CSRF_HEADER_NAME, TEST_TOKEN)
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({ "proxy": Value::Object(proxy_patch_obj) }).to_string(),
        ))
        .expect("patch proxy req");
    let patch_resp = app.clone().oneshot(patch_req).await.expect("resp");
    assert_eq!(patch_resp.status(), StatusCode::OK);
    assert_security_headers(patch_resp.headers(), true);
    let patch_bytes = patch_resp
        .into_body()
        .collect()
        .await
        .expect("collect")
        .to_bytes();
    let patch_raw = String::from_utf8_lossy(&patch_bytes);
    assert!(!patch_raw.contains(&pw_val));
    assert!(!patch_raw.contains(&test_pw_core));
    let patch_json: Value = serde_json::from_slice(&patch_bytes).expect("json");
    assert_eq!(patch_json["proxy"]["enabled"], true);
    assert_eq!(patch_json["proxy"]["url"], "socks5://proxy.internal:1080");
    assert_eq!(patch_json["proxy"]["username"], "svc-user");
    assert_eq!(patch_json["proxy"]["has_password"], true);
    assert!(patch_json["proxy"].get("password").is_none());
    assert_eq!(
        patch_json["proxy"]["no_proxy"],
        json!([".corp.local", "10.0.0.0/8"])
    );

    let recorded_proxy = cp
        .recorded
        .lock()
        .expect("lock")
        .last_settings_patch
        .as_ref()
        .and_then(|p| p.proxy.clone())
        .expect("recorded proxy patch");
    assert_eq!(recorded_proxy.enabled, Some(true));
    assert_eq!(
        recorded_proxy.url,
        Some(Some("socks5://proxy.internal:1080".to_owned()))
    );
    assert_eq!(recorded_proxy.username, Some(Some("svc-user".to_owned())));
    assert_eq!(recorded_proxy.password, Some(Some(pw_val.clone())));

    // 2. GET /api/settings never leaks password.
    let get_settings_req = Request::builder()
        .method(Method::GET)
        .uri("/api/settings")
        .header(HOST, "127.0.0.1:4242")
        .header(AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
        .body(Body::empty())
        .expect("get settings");
    let get_settings_resp = app.clone().oneshot(get_settings_req).await.expect("resp");
    assert_eq!(get_settings_resp.status(), StatusCode::OK);
    let get_settings_bytes = get_settings_resp
        .into_body()
        .collect()
        .await
        .expect("collect")
        .to_bytes();
    let get_settings_raw = String::from_utf8_lossy(&get_settings_bytes);
    assert!(!get_settings_raw.contains(&test_pw_core));
    let get_settings_json: Value = serde_json::from_slice(&get_settings_bytes).expect("json");
    assert_eq!(get_settings_json["proxy"]["has_password"], true);
    assert!(get_settings_json["proxy"].get("password").is_none());

    // 3. GET /api/overview exposes redacted proxy and never leaks password.
    let get_overview_req = Request::builder()
        .method(Method::GET)
        .uri("/api/overview")
        .header(HOST, "127.0.0.1:4242")
        .header(AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
        .body(Body::empty())
        .expect("get overview");
    let get_overview_resp = app.clone().oneshot(get_overview_req).await.expect("resp");
    assert_eq!(get_overview_resp.status(), StatusCode::OK);
    let get_overview_bytes = get_overview_resp
        .into_body()
        .collect()
        .await
        .expect("collect")
        .to_bytes();
    let get_overview_raw = String::from_utf8_lossy(&get_overview_bytes);
    assert!(!get_overview_raw.contains(&test_pw_core));
    let get_overview_json: Value = serde_json::from_slice(&get_overview_bytes).expect("json");
    assert_eq!(get_overview_json["proxy"]["enabled"], true);
    assert_eq!(
        get_overview_json["proxy"]["url"],
        "socks5://proxy.internal:1080"
    );
    assert_eq!(get_overview_json["proxy"]["has_password"], true);
    assert!(get_overview_json["proxy"].get("password").is_none());

    // 4. Clearing password via `null` produces `Some(None)` and sets `has_password: false`.
    let clear_pw_req = Request::builder()
        .method(Method::PATCH)
        .uri("/api/settings")
        .header(HOST, "127.0.0.1:4242")
        .header(AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
        .header(CSRF_HEADER_NAME, TEST_TOKEN)
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"proxy":{"password":null}}"#))
        .expect("clear pw req");
    let clear_pw_resp = app.clone().oneshot(clear_pw_req).await.expect("resp");
    assert_eq!(clear_pw_resp.status(), StatusCode::OK);
    let clear_pw_json = read_body_json(clear_pw_resp).await;
    assert_eq!(clear_pw_json["proxy"]["has_password"], false);
    assert_eq!(
        cp.recorded
            .lock()
            .expect("lock")
            .last_settings_patch
            .as_ref()
            .and_then(|p| p.proxy.as_ref())
            .and_then(|p| p.password.clone()),
        Some(None)
    );

    // 5. Reject invalid proxy patches: proxy: null, non-object proxy, empty password "",
    //    socks4://, and inline creds conflicting with explicit username/password.
    let invalid_patches = [
        r#"{"proxy":null}"#,
        r#"{"proxy":"http://127.0.0.1:8080"}"#,
        r#"{"proxy":{"password":""}}"#,
        r#"{"proxy":{"password":123}}"#,
        r#"{"proxy":{"url":"socks4://127.0.0.1:1080"}}"#,
        r#"{"proxy":{"url":"http://u:inlinepass@127.0.0.1:8080","username":"other"}}"#,
    ];
    for payload in invalid_patches {
        let req = Request::builder()
            .method(Method::PATCH)
            .uri("/api/settings")
            .header(HOST, "127.0.0.1:4242")
            .header(AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
            .header(CSRF_HEADER_NAME, TEST_TOKEN)
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(payload))
            .expect("invalid patch");
        let resp = app.clone().oneshot(req).await.expect("resp");
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "expected 400 for invalid settings patch {payload}"
        );
        let body_bytes = resp
            .into_body()
            .collect()
            .await
            .expect("collect")
            .to_bytes();
        assert!(
            !String::from_utf8_lossy(&body_bytes).contains("inlinepass"),
            "error response must never leak inline password"
        );
    }
}

#[tokio::test]
async fn settings_patch_inline_user_only_clears_stale_password_and_proxy_test_redacts_response_url()
{
    let cp = Arc::new(MockControlPlane::new());
    let app = test_router(cp.clone());

    // 1. Seed a proxy with saved password via inline user:pass@host URL.
    let seeded_inline_url = format!(
        "{}://{}:{}@{}",
        "http", "old-user", "old-test-val", "proxy.corp:8080"
    );
    let seed_req = Request::builder()
        .method(Method::PATCH)
        .uri("/api/settings")
        .header(HOST, "127.0.0.1:4242")
        .header(AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
        .header(CSRF_HEADER_NAME, TEST_TOKEN)
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({
                "proxy": {
                    "enabled": true,
                    "url": seeded_inline_url
                }
            })
            .to_string(),
        ))
        .expect("seed proxy req");
    let seed_resp = app.clone().oneshot(seed_req).await.expect("resp");
    assert_eq!(seed_resp.status(), StatusCode::OK);
    let seed_json = read_body_json(seed_resp).await;
    assert_eq!(seed_json["proxy"]["url"], "http://proxy.corp:8080");
    assert_eq!(seed_json["proxy"]["username"], "old-user");
    assert_eq!(seed_json["proxy"]["has_password"], true);

    // 2. Switching to an inline user-only URL (`user@host`, without `:pass`) must explicitly
    //    set `password = Some(None)` so any stale saved password is cleared cleanly.
    let user_only_req = Request::builder()
        .method(Method::PATCH)
        .uri("/api/settings")
        .header(HOST, "127.0.0.1:4242")
        .header(AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
        .header(CSRF_HEADER_NAME, TEST_TOKEN)
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({
                "proxy": {
                    "url": "http://new-user@proxy.corp:8080"
                }
            })
            .to_string(),
        ))
        .expect("inline user-only req");
    let user_only_resp = app.clone().oneshot(user_only_req).await.expect("resp");
    assert_eq!(user_only_resp.status(), StatusCode::OK);
    let user_only_json = read_body_json(user_only_resp).await;
    assert_eq!(user_only_json["proxy"]["url"], "http://proxy.corp:8080");
    assert_eq!(user_only_json["proxy"]["username"], "new-user");
    assert_eq!(user_only_json["proxy"]["has_password"], false);

    let recorded_proxy = cp
        .recorded
        .lock()
        .expect("lock")
        .last_settings_patch
        .as_ref()
        .and_then(|p| p.proxy.clone())
        .expect("recorded proxy patch");
    assert_eq!(
        recorded_proxy.url,
        Some(Some("http://proxy.corp:8080".to_owned()))
    );
    assert_eq!(recorded_proxy.username, Some(Some("new-user".to_owned())));
    assert_eq!(recorded_proxy.password, Some(None));

    // 3. Defense-in-depth: if ControlPlane::test_proxy returns a `redacted_url` still containing
    //    credentials, POST /api/settings/proxy/test sanitizes it before returning JSON.
    let leaked_marker = "leaked-val-99";
    cp.settings.lock().expect("lock").proxy.url = Some(format!(
        "{}://{}:{}@{}",
        "http", "leaked-user", leaked_marker, "proxy.corp:8080"
    ));
    let test_req = Request::builder()
        .method(Method::POST)
        .uri("/api/settings/proxy/test")
        .header(HOST, "127.0.0.1:4242")
        .header(AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
        .header(CSRF_HEADER_NAME, TEST_TOKEN)
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from("{}"))
        .expect("proxy test req");
    let test_resp = app.clone().oneshot(test_req).await.expect("resp");
    assert_eq!(test_resp.status(), StatusCode::OK);
    let test_bytes = test_resp
        .into_body()
        .collect()
        .await
        .expect("collect")
        .to_bytes();
    let test_raw = String::from_utf8_lossy(&test_bytes);
    assert!(
        !test_raw.contains(leaked_marker),
        "proxy test response must never leak password: {test_raw}"
    );
    assert!(
        !test_raw.contains("leaked-user"),
        "proxy test response must redact inline userinfo: {test_raw}"
    );
    let test_json: Value = serde_json::from_slice(&test_bytes).expect("json");
    assert_eq!(
        test_json["redacted_url"],
        "http://[REDACTED]@proxy.corp:8080"
    );

    // 4. Empty `redacted_url` remains empty without error.
    cp.settings.lock().expect("lock").proxy.url = Some(String::new());
    let empty_url_test_req = Request::builder()
        .method(Method::POST)
        .uri("/api/settings/proxy/test")
        .header(HOST, "127.0.0.1:4242")
        .header(AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
        .header(CSRF_HEADER_NAME, TEST_TOKEN)
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from("{}"))
        .expect("empty url proxy test req");
    let empty_url_test_resp = app.clone().oneshot(empty_url_test_req).await.expect("resp");
    assert_eq!(empty_url_test_resp.status(), StatusCode::OK);
    let empty_url_json = read_body_json(empty_url_test_resp).await;
    assert_eq!(empty_url_json["redacted_url"], "");
}

#[tokio::test]
async fn proxy_patch_and_test_reject_pre_trim_control_chars_and_empty_test_username() {
    let cp = Arc::new(MockControlPlane::new());
    let app = test_router(cp.clone());

    // 1. PATCH /api/settings must reject leading/trailing/embedded control characters
    //    (\r\n, \n, \t, \0) on proxy.url, proxy.username, and proxy.ca_cert_path BEFORE trimming,
    //    and never echo raw URLs or inline passwords in error messages.
    let invalid_patch_payloads = [
        json!({ "proxy": { "url": "http://127.0.0.1:8080\r\n" } }),
        json!({ "proxy": { "url": "\nhttp://127.0.0.1:8080" } }),
        json!({ "proxy": { "url": "\thttp://127.0.0.1:8080\t" } }),
        json!({ "proxy": { "url": "http://alice:TopSecret99@127.0.0.1:8080\r\n" } }),
        json!({ "proxy": { "url": "http://127.0.0.1:8080\0" } }),
        json!({ "proxy": { "url": "\r\n" } }),
        json!({ "proxy": { "username": "alice\r\n" } }),
        json!({ "proxy": { "username": "\nalice" } }),
        json!({ "proxy": { "username": "\talice\t" } }),
        json!({ "proxy": { "username": "alice\0" } }),
        json!({ "proxy": { "username": "\t" } }),
        json!({ "proxy": { "ca_cert_path": "/etc/ssl/ca.pem\r\n" } }),
        json!({ "proxy": { "ca_cert_path": "\n/etc/ssl/ca.pem" } }),
        json!({ "proxy": { "ca_cert_path": "\t/etc/ssl/ca.pem\t" } }),
        json!({ "proxy": { "ca_cert_path": "/etc/ssl/ca.pem\0" } }),
        json!({ "proxy": { "ca_cert_path": "\n" } }),
    ];

    for payload in invalid_patch_payloads {
        let req = Request::builder()
            .method(Method::PATCH)
            .uri("/api/settings")
            .header(HOST, "127.0.0.1:4242")
            .header(AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
            .header(CSRF_HEADER_NAME, TEST_TOKEN)
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(payload.to_string()))
            .expect("invalid control-char patch req");
        let resp = app.clone().oneshot(req).await.expect("resp");
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "expected 400 for PATCH /api/settings payload {payload}"
        );
        let body_bytes = resp
            .into_body()
            .collect()
            .await
            .expect("collect")
            .to_bytes();
        let body_str = String::from_utf8_lossy(&body_bytes);
        assert!(
            !body_str.contains("TopSecret99") && !body_str.contains("127.0.0.1:8080"),
            "error response must never echo raw URL or inline password: {body_str}"
        );
        let err_json: Value = serde_json::from_slice(&body_bytes).expect("json error");
        assert_eq!(err_json["error"]["code"], "invalid_input");
    }

    // 2. POST /api/settings/proxy/test must reject leading/trailing control characters on
    //    url, username, and ca_cert_path BEFORE trimming, and must reject empty/whitespace-only
    //    username strings ("", "   ") with 400 invalid_input.
    let invalid_test_payloads = [
        json!({ "url": "http://127.0.0.1:8080\r\n" }),
        json!({ "url": "\r\nhttp://127.0.0.1:8080" }),
        json!({ "url": "\thttp://127.0.0.1:8080" }),
        json!({ "url": "http://alice:TopSecret99@127.0.0.1:8080\r\n" }),
        json!({ "url": "http://127.0.0.1:8080\0" }),
        json!({ "username": "alice\r\n" }),
        json!({ "username": "\r\nalice" }),
        json!({ "username": "\talice" }),
        json!({ "username": "alice\0" }),
        json!({ "username": "\t" }),
        json!({ "ca_cert_path": "/etc/ssl/ca.pem\r\n" }),
        json!({ "ca_cert_path": "\r\n/etc/ssl/ca.pem" }),
        json!({ "ca_cert_path": "\t/etc/ssl/ca.pem" }),
        json!({ "ca_cert_path": "/etc/ssl/ca.pem\0" }),
        json!({ "ca_cert_path": "\r\n" }),
        json!({ "username": "" }),
        json!({ "username": "   " }),
    ];

    for payload in invalid_test_payloads {
        let req = Request::builder()
            .method(Method::POST)
            .uri("/api/settings/proxy/test")
            .header(HOST, "127.0.0.1:4242")
            .header(AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
            .header(CSRF_HEADER_NAME, TEST_TOKEN)
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(payload.to_string()))
            .expect("invalid proxy test req");
        let resp = app.clone().oneshot(req).await.expect("resp");
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "expected 400 for POST /api/settings/proxy/test payload {payload}"
        );
        let body_bytes = resp
            .into_body()
            .collect()
            .await
            .expect("collect")
            .to_bytes();
        let body_str = String::from_utf8_lossy(&body_bytes);
        assert!(
            !body_str.contains("TopSecret99") && !body_str.contains("127.0.0.1:8080"),
            "error response must never echo raw URL or inline password: {body_str}"
        );
        let err_json: Value = serde_json::from_slice(&body_bytes).expect("json error");
        assert_eq!(err_json["error"]["code"], "invalid_input");
    }

    // 3. `{"username": null}` and omitted `username` remain valid in POST /api/settings/proxy/test.
    let null_username_req = Request::builder()
        .method(Method::POST)
        .uri("/api/settings/proxy/test")
        .header(HOST, "127.0.0.1:4242")
        .header(AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
        .header(CSRF_HEADER_NAME, TEST_TOKEN)
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"username":null}"#))
        .expect("null username req");
    let null_username_resp = app.clone().oneshot(null_username_req).await.expect("resp");
    assert_eq!(null_username_resp.status(), StatusCode::OK);
    let recorded = cp
        .recorded
        .lock()
        .expect("lock")
        .last_proxy_test_request
        .clone()
        .expect("recorded request");
    assert_eq!(recorded.username, None);
    assert!(recorded.use_saved_password);
}
