use std::io::Cursor;

use agy_proxy_core::{SelectChoice, ThoughtLevelOption};
use serde_json::{Map, Value, json};
use tokio::io::BufReader;

use agy_proxy_acp_protocol::{
    AcpCodecError, AcpGeneration, AcpReader, AcpWriter, AuthLoginRequest, CancelNotification,
    CloseSessionRequest, DeleteSessionRequest, DisableProviderRequest,
    ElicitationCompleteNotification, ElicitationRequest, ElicitationResponse, ForkSessionRequest,
    InitializeRequest, InitializeResponse, JsonRpcId, JsonRpcMessage, JsonRpcNotification,
    JsonRpcRequest, JsonRpcResponse, ListProvidersResponse, ListSessionsResponse,
    LoadSessionRequest, McpMessagePayload, NewSessionRequest, PromptRequest, PromptResponse,
    ReplayFrom, RequestIdRemapper, RequestPermissionParams, ResumeSessionRequest, SelectOptionItem,
    SessionConfigOption, SessionSetupResponse, SessionUpdate, SessionUpdateEnvelope,
    SetConfigOptionRequest, SetProviderRequest, UpstreamTarget, decode_elicitation_response,
    detect_generation, encode_elicitation_response_for_method, find_model_config_option,
    find_thought_level_config_option, methods, rewrite_model_and_thought_options,
};

const ANTIGRAVITY_INIT_FIXTURE: &str = include_str!("fixtures/antigravity-initialize.json");

#[test]
fn antigravity_initialize_fixture_parses_as_gen1_and_rewrites_capabilities() {
    let raw: Value = serde_json::from_str(ANTIGRAVITY_INIT_FIXTURE).expect("fixture json");
    //Fixture has protocolVersion: 2 + agentInfo (no "info") -> MUST be Gen1.
    assert_eq!(detect_generation(&raw), AcpGeneration::Gen1);

    let mut parsed: InitializeResponse =
        serde_json::from_value(raw).expect("parse InitializeResponse");
    assert_eq!(parsed.generation(), AcpGeneration::Gen1);
    assert_eq!(parsed.protocol_version, 2);
    assert_eq!(parsed.agent_version(), Some("agy_acp_server_1.1.1"));
    assert_eq!(parsed.auth_methods.as_ref().map(Vec::len), Some(4));

    // Preserve _meta and snake_case aliases when rewriting capabilities.
    if let Some(Value::Object(caps)) = parsed.agent_capabilities.as_mut() {
        caps.insert(
            "_meta".to_owned(),
            json!({ "antigravity": { "tier": true, "systemPrompt": { "append": true } } }),
        );
        caps.insert(
            "session_capabilities".to_owned(),
            json!({ "list": {}, "resume": {} }),
        );
    }

    parsed.strip_auth_logout();
    parsed.set_mcp_http_capability(true);
    parsed.set_session_delete_capability(true);
    parsed.configure_auth_methods(true);

    let reserialized = serde_json::to_value(&parsed).expect("serialize rewritten response");
    assert_eq!(detect_generation(&reserialized), AcpGeneration::Gen1);
    assert!(reserialized["agentCapabilities"].get("auth").is_none());
    assert_eq!(
        reserialized["agentCapabilities"]["mcpCapabilities"]["http"],
        true
    );
    assert_eq!(
        reserialized["agentCapabilities"]["sessionCapabilities"]["delete"],
        json!({})
    );
    assert_eq!(
        reserialized["agentCapabilities"]["session_capabilities"]["delete"],
        json!({})
    );
    assert_eq!(
        reserialized["agentCapabilities"]["_meta"]["antigravity"]["systemPrompt"]["append"],
        true
    );

    let methods = reserialized["authMethods"].as_array().unwrap();
    assert_eq!(methods.len(), 1);
    assert_eq!(methods[0]["id"], "oauth-personal-terminal");
    assert_eq!(methods[0]["type"], "terminal");
    assert_eq!(methods[0]["args"], json!(["--login"]));
    assert!(methods[0].get("methodId").is_none());

    // Without terminal auth capability, revert to agent-handled oauth-personal.
    let mut non_term: InitializeResponse =
        serde_json::from_str(ANTIGRAVITY_INIT_FIXTURE).expect("reparse");
    non_term.configure_auth_methods(false);
    let non_term_val = serde_json::to_value(&non_term).expect("serialize");
    let non_term_methods = non_term_val["authMethods"].as_array().unwrap();
    assert_eq!(non_term_methods.len(), 1);
    assert_eq!(non_term_methods[0]["id"], "oauth-personal");
    assert!(non_term_methods[0].get("type").is_none());
}

#[test]
fn initialize_request_terminal_auth_detection_works_across_v1_and_v2() {
    let v1_req: InitializeRequest = serde_json::from_value(json!({
        "protocolVersion": 1,
        "clientInfo": { "name": "t3-code", "version": "0.1.0" },
        "clientCapabilities": { "auth": { "terminal": true } }
    }))
    .unwrap();
    assert!(v1_req.supports_terminal_auth());

    let v2_req: InitializeRequest = serde_json::from_value(json!({
        "protocolVersion": 2,
        "info": { "name": "t3-code", "version": "0.1.0" },
        "capabilities": { "auth": { "terminal": {} } }
    }))
    .unwrap();
    assert!(v2_req.supports_terminal_auth());

    let no_term: InitializeRequest = serde_json::from_value(json!({
        "protocolVersion": 2,
        "clientCapabilities": { "auth": { "terminal": false } }
    }))
    .unwrap();
    assert!(!no_term.supports_terminal_auth());
}

#[test]
fn gen2_detection_state_update_config_id_and_method_id_roundtrip() {
    let gen2_init_raw = json!({
        "protocolVersion": 2,
        "info": { "name": "next-acp", "version": "2.1.0" },
        "capabilities": {
            "session": { "list": {}, "resume": {} },
            "auth": { "logout": {} },
            "providers": {}
        },
        "authMethods": [
            {
                "type": "agent",
                "methodId": "oauth-personal",
                "name": "Google",
                "description": "Sign in with Google"
            },
            {
                "type": "terminal",
                "methodId": "cli-term",
                "name": "Terminal",
                "args": ["--login"],
                "env": [{ "name": "FOO", "value": "bar" }]
            }
        ],
        "_meta": { "vendor": "gen2" }
    });
    assert_eq!(detect_generation(&gen2_init_raw), AcpGeneration::Gen2);

    let mut gen2_init: InitializeResponse = serde_json::from_value(gen2_init_raw).unwrap();
    assert_eq!(gen2_init.generation(), AcpGeneration::Gen2);
    gen2_init.strip_auth_logout();
    gen2_init.set_mcp_http_capability(true);
    gen2_init.set_session_delete_capability(true);
    gen2_init.configure_auth_methods(false);

    let gen2_val = serde_json::to_value(&gen2_init).unwrap();
    assert_eq!(
        gen2_val["capabilities"]["session"]["mcp"]["http"],
        json!({})
    );
    assert_eq!(gen2_val["capabilities"]["session"]["delete"], json!({}));
    assert!(gen2_val["capabilities"].get("auth").is_none());
    assert_eq!(gen2_val["authMethods"][0]["methodId"], "oauth-personal");
    assert_eq!(gen2_val["authMethods"][0]["type"], "agent");
    assert_eq!(gen2_val["_meta"]["vendor"], "gen2");

    // Gen 2 immediate prompt ack + async state_update idle completion
    let ack: PromptResponse =
        serde_json::from_value(json!({ "_meta": { "accepted": true } })).unwrap();
    assert!(ack.is_v2_ack());

    let idle_env: SessionUpdateEnvelope = serde_json::from_value(json!({
        "sessionId": "550e8400-e29b-41d4-a716-446655440000",
        "update": {
            "sessionUpdate": "state_update",
            "state": "idle",
            "stopReason": "end_turn",
            "usage": {
                "totalTokens": 150,
                "inputTokens": 100,
                "outputTokens": 50
            },
            "_meta": { "turnId": "t1" }
        }
    }))
    .unwrap();
    let idle = idle_env.update.as_idle_state_update().unwrap();
    let synthesized = idle.into_prompt_response().unwrap();
    assert_eq!(synthesized.stop_reason.as_deref(), Some("end_turn"));
    assert_eq!(
        synthesized.usage.as_ref().and_then(|u| u.total_tokens),
        Some(150)
    );

    // Gen 2 configId + groupId + rewrite_model_and_thought_options
    let mut setup: SessionSetupResponse = serde_json::from_value(json!({
        "sessionId": "550e8400-e29b-41d4-a716-446655440000",
        "configOptions": [
            {
                "configId": "model",
                "name": "Model",
                "category": "model",
                "type": "select",
                "currentValue": "m-old",
                "options": [
                    {
                        "groupId": "grp",
                        "name": "Group",
                        "options": [{ "value": "m-old", "name": "Old" }]
                    }
                ]
            }
        ]
    }))
    .unwrap();
    let mut cfg_opts = setup.config_options.take().unwrap();
    assert_eq!(
        find_model_config_option(&cfg_opts).map(|o| o.effective_id()),
        Some("model")
    );
    let cached_tl = ThoughtLevelOption {
        id: "thought_level".to_owned(),
        name: "Thinking".to_owned(),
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
    };
    let tl_cfg = SessionConfigOption::from_core_thought_level(&cached_tl, AcpGeneration::Gen2);
    rewrite_model_and_thought_options(
        &mut cfg_opts,
        "claude-sonnet-4-5",
        &[SelectOptionItem {
            value: "claude-sonnet-4-5".to_owned(),
            name: "Claude Sonnet 4.5".to_owned(),
            description: None,
            meta: None,
            extra: Map::new(),
        }],
        Some(tl_cfg),
        Some("high"),
        AcpGeneration::Gen2,
    );
    assert_eq!(
        find_model_config_option(&cfg_opts).and_then(|o| o.current_value_str()),
        Some("claude-sonnet-4-5")
    );
    let tl_out = find_thought_level_config_option(&cfg_opts).unwrap();
    assert_eq!(tl_out.config_id.as_deref(), Some("thought_level"));
    assert_eq!(tl_out.current_value_str(), Some("high"));
    assert_eq!(
        tl_out
            .to_core_thought_level()
            .unwrap()
            .current_value
            .as_deref(),
        Some("high")
    );

    let set_req = SetConfigOptionRequest::select(
        AcpGeneration::Gen2,
        "550e8400-e29b-41d4-a716-446655440000",
        "model",
        "claude-sonnet-4-5",
    );
    assert_eq!(serde_json::to_value(&set_req).unwrap()["type"], "id");
    assert!(
        serde_json::to_value(set_req.into_generation(AcpGeneration::Gen1))
            .unwrap()
            .get("type")
            .is_none()
    );
}

#[test]
fn elicitation_mcp_message_providers_and_session_methods_roundtrip() {
    // Elicitation flat vs nested
    let elicitation_req: ElicitationRequest = serde_json::from_value(json!({
        "mode": "form",
        "message": "Provide details",
        "sessionId": "s1",
        "toolCallId": "tc1",
        "requestedSchema": { "type": "object", "properties": { "q1": { "type": "string" } } },
        "_meta": { "ask": true }
    }))
    .unwrap();
    assert_eq!(elicitation_req.mode, "form");

    let flat_resp = ElicitationResponse {
        action: "accept".to_owned(),
        content: Some([("q1".to_owned(), json!("answer"))].into_iter().collect()),
        meta: Some([("m".to_owned(), json!(1))].into_iter().collect()),
        extra: Map::new(),
    };
    let nested_wire =
        encode_elicitation_response_for_method(methods::SESSION_ELICITATION, flat_resp.clone())
            .unwrap();
    assert_eq!(nested_wire["action"]["action"], "accept");
    assert_eq!(nested_wire["_meta"]["m"], 1);
    assert_eq!(
        decode_elicitation_response(&nested_wire).unwrap(),
        flat_resp
    );

    let flat_wire =
        encode_elicitation_response_for_method(methods::ELICITATION_CREATE, flat_resp.clone())
            .unwrap();
    assert_eq!(flat_wire["action"], "accept");
    assert_eq!(decode_elicitation_response(&flat_wire).unwrap(), flat_resp);

    let complete_notif: ElicitationCompleteNotification = serde_json::from_value(json!({
        "elicitationId": "el-1",
        "_custom": "preserved"
    }))
    .unwrap();
    assert_eq!(complete_notif.extra["_custom"], "preserved");

    // mcp/message as both Request and Notification
    let mcp_payload = McpMessagePayload {
        connection_id: "conn-1".to_owned(),
        method: "tools/call".to_owned(),
        params: Some(json!({ "name": "ping" })),
        meta: None,
        extra: Map::new(),
    };
    let mcp_req = JsonRpcMessage::Request(
        JsonRpcRequest::from_params(JsonRpcId::Number(5), methods::MCP_MESSAGE, &mcp_payload)
            .unwrap(),
    );
    let mcp_notif = JsonRpcMessage::Notification(
        JsonRpcNotification::from_params(methods::MCP_MESSAGE, &mcp_payload).unwrap(),
    );
    let mcp_req_json: Value =
        serde_json::from_str(&serde_json::to_string(&mcp_req).unwrap()).unwrap();
    let mcp_notif_json: Value =
        serde_json::from_str(&serde_json::to_string(&mcp_notif).unwrap()).unwrap();
    assert_eq!(mcp_req_json["id"], 5);
    assert!(mcp_notif_json.get("id").is_none());

    // RequestPermissionParams (Gen 1 toolCall vs Gen 2 subject)
    let gen2_perm: RequestPermissionParams = serde_json::from_value(json!({
        "sessionId": "s1",
        "title": "Run cargo test",
        "subject": { "type": "command", "command": "cargo test", "cwd": "/repo" },
        "options": [{ "optionId": "allow", "name": "Allow", "kind": "allow_once" }]
    }))
    .unwrap();
    let tc = gen2_perm.effective_tool_call("fallback-id");
    assert_eq!(tc.tool_call_id, "fallback-id");
    assert_eq!(tc.kind_str(), Some("execute"));

    // Unknown _meta, _* extensions, replayFrom, providers/*, session ops
    let new_sess: NewSessionRequest = serde_json::from_value(json!({
        "cwd": "/repo",
        "additionalDirectories": ["/extra"],
        "extraRoots": ["/legacy"],
        "mcpServers": [{ "type": "http", "name": "t3", "url": "http://127.0.0.1:9999/mcp" }],
        "_meta": { "antigravity": { "systemPrompt": { "append": "Stay concise." } } },
        "_customExt": { "flag": true }
    }))
    .unwrap();
    assert_eq!(new_sess.extra["extraRoots"], json!(["/legacy"]));
    assert_eq!(new_sess.extra["_customExt"]["flag"], true);

    let load_sess: LoadSessionRequest = serde_json::from_value(json!({
        "sessionId": "s1",
        "cwd": "/repo"
    }))
    .unwrap();
    let resume_sess = ResumeSessionRequest::from_load_request(load_sess, true);
    assert!(
        resume_sess
            .replay_from
            .as_ref()
            .is_some_and(ReplayFrom::is_start)
    );

    let list_resp: ListSessionsResponse = serde_json::from_value(json!({
        "sessions": [{ "sessionId": "s1", "cwd": "/repo", "title": "Session" }],
        "nextCursor": "c2"
    }))
    .unwrap();
    assert_eq!(list_resp.sessions.len(), 1);

    let _: DeleteSessionRequest = serde_json::from_value(json!({ "sessionId": "s1" })).unwrap();
    let _: ForkSessionRequest =
        serde_json::from_value(json!({ "sessionId": "s1", "cwd": "/repo" })).unwrap();
    let _: CloseSessionRequest = serde_json::from_value(json!({ "sessionId": "s1" })).unwrap();
    let _: PromptRequest = serde_json::from_value(json!({
        "sessionId": "s1",
        "prompt": [{ "type": "text", "text": "hello" }, { "type": "_custom_block", "data": 123 }]
    }))
    .unwrap();
    let _: CancelNotification = serde_json::from_value(json!({ "sessionId": "s1" })).unwrap();
    let _: AuthLoginRequest =
        serde_json::from_value(json!({ "methodId": "oauth-personal" })).unwrap();
    let _: ListProvidersResponse = serde_json::from_value(json!({
        "providers": [{
            "providerId": "main",
            "supported": ["gemini"],
            "required": true,
            "current": { "apiType": "gemini", "baseUrl": "https://example.invalid" }
        }]
    }))
    .unwrap();
    let _: SetProviderRequest = serde_json::from_value(json!({
        "providerId": "openai",
        "apiType": "openai",
        "baseUrl": "https://api.openai.com/v1"
    }))
    .unwrap();
    let _: DisableProviderRequest =
        serde_json::from_value(json!({ "providerId": "openai" })).unwrap();

    // Replay envelope check
    let replay_env: SessionUpdateEnvelope = serde_json::from_value(json!({
        "sessionId": "s1",
        "update": { "sessionUpdate": "_ext_event", "payload": 1 },
        "_meta": { "isReplay": true }
    }))
    .unwrap();
    assert!(replay_env.is_replay());
    assert!(matches!(replay_env.update, SessionUpdate::Unknown { .. }));
}

#[tokio::test]
async fn codec_eof_vs_malformed_and_remapper_across_reset() {
    let mut remapper = RequestIdRemapper::new();
    let up1 = remapper
        .allocate_upstream_for_client(JsonRpcId::String("c-1".to_owned()))
        .unwrap();
    let down1 = remapper
        .allocate_downstream_for_agent(JsonRpcId::Number(1))
        .unwrap();
    let drained = remapper.reset_upstream();
    assert_eq!(drained.interrupted_client_requests.len(), 1);
    assert_eq!(drained.invalidated_downstream_requests.len(), 1);
    assert_eq!(
        remapper.resolve_downstream_response(&JsonRpcId::Number(i64::from(down1))),
        None
    );
    let up2 = remapper
        .allocate_upstream_for_client(JsonRpcId::String("c-1".to_owned()))
        .unwrap();
    assert!(up2 > up1);
    assert_eq!(
        remapper.resolve_upstream_response(&JsonRpcId::Number(i64::from(up2))),
        Some(UpstreamTarget::Client(JsonRpcId::String("c-1".to_owned())))
    );

    // Writer -> Reader roundtrip with trailing truncated frame at clean EOF
    let mut wire = Vec::new();
    {
        let mut writer = AcpWriter::new(&mut wire);
        writer
            .write_message(&JsonRpcMessage::Response(JsonRpcResponse::result(
                JsonRpcId::Number(i64::from(up2)),
                serde_json::from_str(ANTIGRAVITY_INIT_FIXTURE).unwrap(),
            )))
            .await
            .unwrap();
    }
    wire.extend_from_slice(br#"{"jsonrpc":"2.0","method":"session/update","params":{"trun"#);

    let mut reader = AcpReader::new(BufReader::new(Cursor::new(wire)));
    let first = reader.read_message().await.unwrap().unwrap();
    assert_eq!(first.id(), Some(&JsonRpcId::Number(i64::from(up2))));
    assert_eq!(reader.read_message().await.unwrap(), None);

    // Malformed terminated line MUST fail with typed AcpCodecError
    let mut bad_reader = AcpReader::new(BufReader::new(Cursor::new(b"{bad json}\n".as_slice())));
    assert!(matches!(
        bad_reader.read_message().await.unwrap_err(),
        AcpCodecError::InvalidJson(_)
    ));
}
