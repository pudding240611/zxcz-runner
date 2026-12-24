use super::*;

const MCP_IMPORT_TRUSTED_REDIRECT: &str = "https://chatgpt.example/connector/oauth/webcodex-test";

async fn lock_mcp_import_test() -> tokio::sync::MutexGuard<'static, ()> {
    crate::tool_runtime::conversation_import::lock_import_test_network().await
}

fn run_mcp_import_in_large_stack_test_thread<F, Fut>(test: F)
where
    F: FnOnce() -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()>,
{
    // These end-to-end import tests retain the OAuth/router/import fixture across
    // several awaits. Keep their larger stack local to this test group instead
    // of raising RUST_MIN_STACK for the whole suite.
    let result = std::thread::Builder::new()
        .name("mcp-file-import-test".to_string())
        .stack_size(8 * 1024 * 1024)
        .spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("build isolated file-import test runtime")
                .block_on(test());
        })
        .expect("spawn isolated file-import test thread")
        .join();
    if let Err(payload) = result {
        std::panic::resume_unwind(payload);
    }
}

struct McpImportNetworkOverride;

impl McpImportNetworkOverride {
    fn set(base_url: String) -> Self {
        crate::tool_runtime::conversation_import::set_import_test_download_base_url(Some(base_url));
        crate::tool_runtime::conversation_import::set_import_test_resolved_ips(Some(vec![
            "8.8.8.8".parse().unwrap(),
        ]));
        crate::tool_runtime::conversation_import::reset_import_test_dns_resolution_count();
        Self
    }

    fn without_download() -> Self {
        crate::tool_runtime::conversation_import::set_import_test_download_base_url(None);
        crate::tool_runtime::conversation_import::set_import_test_resolved_ips(Some(vec![
            "8.8.8.8".parse().unwrap(),
        ]));
        crate::tool_runtime::conversation_import::reset_import_test_dns_resolution_count();
        Self
    }
}

impl Drop for McpImportNetworkOverride {
    fn drop(&mut self) {
        crate::tool_runtime::conversation_import::set_import_test_download_base_url(None);
        crate::tool_runtime::conversation_import::set_import_test_resolved_ips(None);
        crate::tool_runtime::conversation_import::reset_import_test_dns_resolution_count();
    }
}

struct McpImportMockServer {
    base_url: String,
    handle: tokio::task::JoinHandle<()>,
}

impl Drop for McpImportMockServer {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

fn mcp_import_http_response(status: &str, headers: &[(&str, String)], body: &[u8]) -> Vec<u8> {
    let mut response = format!("HTTP/1.1 {status}\r\n").into_bytes();
    for (name, value) in headers {
        response.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
    }
    response.extend_from_slice(b"\r\n");
    response.extend_from_slice(body);
    response
}

async fn start_mcp_import_mock_server(response: Vec<u8>) -> McpImportMockServer {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let Ok((mut stream, _)) = listener.accept().await else {
            return;
        };
        let mut buf = [0_u8; 4096];
        let _ = stream.read(&mut buf).await;
        let _ = stream.write_all(&response).await;
        let _ = stream.shutdown().await;
    });
    McpImportMockServer {
        base_url: format!("http://{addr}"),
        handle,
    }
}

#[tokio::test]
async fn mcp_import_loopback_proxy_sends_https_connect() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("local test listener");
    let local_port = listener.local_addr().unwrap().port();
    let client = crate::tool_runtime::conversation_import::build_loopback_proxy_client_for_test(
        &format!("http://127.0.0.1:{local_port}"),
    )
    .expect("client must accept an explicit loopback proxy");
    let probe = tokio::spawn(async move {
        let (mut connection, _) = listener.accept().await.expect("CONNECT should arrive");
        let mut buf = [0u8; 2048];
        let count = connection
            .read(&mut buf)
            .await
            .expect("read CONNECT request");
        let request = String::from_utf8_lossy(&buf[..count]);
        assert!(
            request.starts_with("CONNECT files.oaiusercontent.com:443 HTTP/1.1"),
            "unexpected CONNECT target"
        );
        connection
            .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n")
            .await
            .expect("reply to CONNECT");
    });
    let _ = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        client.get("https://files.oaiusercontent.com/file").send(),
    )
    .await
    .expect("the mocked proxy must respond promptly");
    tokio::time::timeout(std::time::Duration::from_secs(5), probe)
        .await
        .expect("the local proxy was not contacted")
        .expect("proxy probe failed");
}

fn seed_mcp_import_client(
    db: &crate::Database,
    user: &crate::models::UserRecord,
    name: &str,
    redirect_uris: &str,
) -> crate::models::OAuthClientRecord {
    let record = crate::models::OAuthClientRecord {
        id: uuid::Uuid::new_v4().to_string(),
        client_id: crate::auth::generate_oauth_client_id(),
        dynamic_registration: None,
        client_secret_hash: crate::auth::hash_token("test-client-secret"),
        name: name.to_string(),
        owner_user_id: Some(user.id.clone()),
        owner_project_grant_id: None,
        owner_shared_key_hash: None,
        redirect_uris: redirect_uris.to_string(),
        allowed_scopes: "project:write".to_string(),
        created_at: chrono::Utc::now().timestamp(),
        revoked_at: None,
    };
    db.insert_oauth_client(&record).unwrap();
    record
}

fn seed_mcp_import_pat(db: &crate::Database, user: &crate::models::UserRecord) -> String {
    let plaintext = crate::auth::generate_api_token();
    let record = crate::models::ApiKeyRecord {
        id: uuid::Uuid::new_v4().to_string(),
        user_id: user.id.clone(),
        name: "mcp-import-client-manager".to_string(),
        key_prefix: crate::auth::token_prefix(&plaintext),
        created_at: chrono::Utc::now().timestamp(),
        last_used_at: None,
        revoked_at: None,
        scopes: "runtime:read project:read project:write job:run account:manage".to_string(),
        expires_at: None,
        kind: crate::models::TOKEN_KIND_USER.to_string(),
        allowed_client_id: None,
    };
    db.insert_api_key(&record, &crate::auth::hash_token(&plaintext))
        .unwrap();
    plaintext
}

fn mcp_import_oauth_auth(client_id: &str) -> crate::auth::AuthContext {
    let mut auth = crate::auth::AuthContext::new(crate::auth::AuthKind::OAuth2Token);
    auth.username = Some("alice".to_string());
    auth.token_kind = Some("oauth2".to_string());
    auth.scopes = vec![crate::auth::SCOPE_PROJECT_WRITE.to_string()];
    auth.allowed_client_id = Some(client_id.to_string());
    auth
}

async fn mcp_import_runtime(
    root: &std::path::Path,
    owner: Option<&str>,
) -> (Arc<ToolRuntime>, Arc<crate::runner_http::RunnerRegistry>) {
    mcp_import_runtime_inner(root, owner).await
}

async fn mcp_import_runtime_inner(
    root: &std::path::Path,
    owner: Option<&str>,
) -> (Arc<ToolRuntime>, Arc<crate::runner_http::RunnerRegistry>) {
    use crate::runner_protocol::{RunnerCapabilities, RunnerProjectSummary, RunnerRegisterRequest};
    let registry = Arc::new(crate::runner_http::RunnerRegistry::default());
    registry
        .register(crate::test_support::current_runner_registration(
            RunnerRegisterRequest {
                computer_session_availability: None,
                computer_control_epoch: None,
                process_started_at: None,
                build: None,
                job_concurrency_limit: None,
                job_inventory: None,
                coding_agent_providers: None,
                coding_agent_inventory: None,
                client_id: "importer".to_string(),
                runner_instance_id: "inst-import".to_string(),
                runner_protocol_generation: crate::runner_protocol::RUNNER_PROTOCOL_GENERATION_V2,
                display_name: None,
                owner: owner.map(str::to_string),
                hostname: None,
                host_context: None,
                capabilities: RunnerCapabilities {
                    file_write: true,
                    ..Default::default()
                },
                policy: None,
            },
        ))
        .await
        .unwrap();
    crate::test_support::apply_project_inventory_snapshot(
        &registry,
        "importer",
        "inst-import",
        vec![RunnerProjectSummary {
            deferred_root_path: None,
            registration_incarnation: None,
            id: "demo".to_string(),
            name: Some("demo".to_string()),
            path: root.to_string_lossy().into_owned(),
            allow_patch: true,
            kind: None,
            registration_source: None,
            description: None,
            hooks: Vec::new(),
            disabled: false,
            revision: None,
            root_fingerprint: None,
            lineage: None,
            git_branch: None,
            git_head: None,
            git_dirty: None,
            updated_at: chrono::Utc::now().timestamp(),
            shell_profile: None,
        }],
    )
    .await;
    let runtime = Arc::new(ToolRuntime::new_for_tests_with_runner_registry(
        registry.clone(),
    ));
    (runtime, registry)
}

async fn complete_mcp_import_save(
    registry: Arc<crate::runner_http::RunnerRegistry>,
    expected_bytes: Vec<u8>,
) {
    use crate::runner_protocol::{RunnerPollRequest, RunnerResultRequest};
    use base64::Engine as _;
    use sha2::{Digest, Sha256};

    async fn next_request(
        registry: &crate::runner_http::RunnerRegistry,
    ) -> crate::runner_protocol::RunnerRequest {
        loop {
            if let Some(request) = registry
                .poll(RunnerPollRequest {
                    client_id: "importer".to_string(),
                    runner_instance_id: "inst-import".to_string(),
                })
                .await
                .unwrap()
            {
                return request;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    }

    let request = next_request(&registry).await;
    assert_eq!(request.kind, "file_artifact_upload_begin");
    let begin: Value = serde_json::from_str(request.content.as_deref().unwrap()).unwrap();
    assert!(begin.get("download_url").is_none());
    assert!(begin.get("download_link").is_none());
    assert!(begin.get("openaiFileIdRefs").is_none());
    assert_eq!(begin["max_bytes"], expected_bytes.len().max(1));
    assert_eq!(begin["expected_bytes"], expected_bytes.len());
    let path = begin["path"].as_str().unwrap().to_string();
    let mime_type = begin["mime_type"].as_str().unwrap().to_string();
    let upload_id = "wc_upload_mcp_import_fixture";
    registry
        .complete(RunnerResultRequest {
            client_id: "importer".to_string(),
            runner_instance_id: "inst-import".to_string(),
            request_id: request.request_id,
            exit_code: Some(0),
            stdout: Some(
                json!({
                    "path": path,
                    "upload_id": upload_id,
                    "received_bytes": 0,
                    "next_offset": 0,
                    "expected_bytes": expected_bytes.len(),
                    "expected_sha256": null,
                    "max_bytes": expected_bytes.len(),
                    "mime_type": mime_type,
                    "committed": false
                })
                .to_string(),
            ),
            stderr: None,
            stdout_truncated: false,
            stderr_truncated: false,
            duration_ms: Some(1),
            error: None,
        })
        .await
        .unwrap();

    let mut bytes = Vec::new();
    loop {
        let request = next_request(&registry).await;
        let payload: Value = serde_json::from_str(request.content.as_deref().unwrap()).unwrap();
        assert_eq!(payload["path"], path);
        assert_eq!(payload["upload_id"], upload_id);
        match request.kind.as_str() {
            "file_artifact_upload_chunk" => {
                assert_eq!(
                    payload["max_chunk_bytes"],
                    crate::tool_runtime::files::MAX_PROJECT_ARTIFACT_UPLOAD_CHUNK_BYTES
                );
                assert_eq!(payload["offset"], bytes.len());
                let chunk = base64::engine::general_purpose::STANDARD
                    .decode(payload["content_base64"].as_str().unwrap())
                    .unwrap();
                assert!(!chunk.is_empty());
                assert!(
                    chunk.len()
                        <= crate::tool_runtime::files::MAX_PROJECT_ARTIFACT_UPLOAD_CHUNK_BYTES
                );
                bytes.extend_from_slice(&chunk);
                registry
                    .complete(RunnerResultRequest {
                        client_id: "importer".to_string(),
                        runner_instance_id: "inst-import".to_string(),
                        request_id: request.request_id,
                        exit_code: Some(0),
                        stdout: Some(
                            json!({
                                "path": path,
                                "upload_id": upload_id,
                                "received_bytes": bytes.len(),
                                "next_offset": bytes.len(),
                                "expected_bytes": expected_bytes.len(),
                                "expected_sha256": null,
                                "max_bytes": expected_bytes.len(),
                                "mime_type": mime_type,
                                "committed": false
                            })
                            .to_string(),
                        ),
                        stderr: None,
                        stdout_truncated: false,
                        stderr_truncated: false,
                        duration_ms: Some(1),
                        error: None,
                    })
                    .await
                    .unwrap();
            }
            "file_artifact_upload_finish" => {
                assert_eq!(bytes, expected_bytes);
                let sha256 = format!("{:x}", Sha256::digest(&bytes));
                registry
                    .complete(RunnerResultRequest {
                        client_id: "importer".to_string(),
                        runner_instance_id: "inst-import".to_string(),
                        request_id: request.request_id,
                        exit_code: Some(0),
                        stdout: Some(
                            json!({
                                "path": path,
                                "upload_id": upload_id,
                                "bytes": bytes.len(),
                                "received_bytes": bytes.len(),
                                "expected_bytes": expected_bytes.len(),
                                "expected_sha256": null,
                                "sha256": sha256,
                                "mime_type": mime_type,
                                "committed": true
                            })
                            .to_string(),
                        ),
                        stderr: None,
                        stdout_truncated: false,
                        stderr_truncated: false,
                        duration_ms: Some(1),
                        error: None,
                    })
                    .await
                    .unwrap();
                break;
            }
            other => panic!("unexpected MCP import artifact request: {other}"),
        }
    }
}

#[test]
fn mcp_file_import_trust_decision_reports_exact_failure_stage() {
    let mut config = (*test_config_oauth2(Some("secret"))).clone();
    let (_tmp, db) = test_db();
    let user = seed_user(&db, "alice");
    let client =
        seed_mcp_import_client(&db, &user, "ChatGPT WebCodex", MCP_IMPORT_TRUSTED_REDIRECT);
    config.oauth2.trusted_mcp_file_client_ids = vec![client.client_id.clone()];

    let missing_auth = mcp_host_file_import_trust_decision_from_state(&config, &db, None);
    assert_eq!(missing_auth.reason, HostFileImportTrustReason::MissingAuth);

    let api_auth = crate::auth::AuthContext::new(crate::auth::AuthKind::ApiToken);
    let not_oauth = mcp_host_file_import_trust_decision_from_state(&config, &db, Some(&api_auth));
    assert_eq!(not_oauth.reason, HostFileImportTrustReason::NotOAuthToken);

    let mut loopback_api_token_config = (*test_config(Some("secret"))).clone();
    loopback_api_token_config
        .oauth2
        .trust_loopback_api_token_mcp_file_import = true;
    let mut user_api_auth = crate::auth::AuthContext::new(crate::auth::AuthKind::ApiToken);
    user_api_auth.token_kind = Some("user".to_string());
    let trusted_loopback = mcp_host_file_import_trust_decision_from_state(
        &loopback_api_token_config,
        &db,
        Some(&user_api_auth),
    );
    assert_eq!(
        trusted_loopback.reason,
        HostFileImportTrustReason::TrustedLoopbackApiToken
    );
    assert_eq!(
        trusted_loopback.trust,
        HostFileImportTrust::LoopbackTrustedMcpHostFile
    );

    let bootstrap_auth = crate::auth::AuthContext {
        is_bootstrap: true,
        ..crate::auth::AuthContext::new(crate::auth::AuthKind::Bootstrap)
    };
    let trusted_bootstrap = mcp_host_file_import_trust_decision_from_state(
        &loopback_api_token_config,
        &db,
        Some(&bootstrap_auth),
    );
    assert_eq!(
        trusted_bootstrap.reason,
        HostFileImportTrustReason::TrustedLoopbackBootstrap
    );
    assert_eq!(
        trusted_bootstrap.trust,
        HostFileImportTrust::LoopbackTrustedMcpHostFile
    );

    let mut bootstrap_flag_disabled_config = loopback_api_token_config.clone();
    bootstrap_flag_disabled_config
        .oauth2
        .trust_loopback_api_token_mcp_file_import = false;
    let bootstrap_flag_disabled = mcp_host_file_import_trust_decision_from_state(
        &bootstrap_flag_disabled_config,
        &db,
        Some(&bootstrap_auth),
    );
    assert_eq!(
        bootstrap_flag_disabled.reason,
        HostFileImportTrustReason::NotOAuthToken
    );
    assert_eq!(
        bootstrap_flag_disabled.trust,
        HostFileImportTrust::Untrusted
    );

    loopback_api_token_config.addr = "0.0.0.0:8080".to_string();
    let non_loopback = mcp_host_file_import_trust_decision_from_state(
        &loopback_api_token_config,
        &db,
        Some(&user_api_auth),
    );
    assert_eq!(
        non_loopback.reason,
        HostFileImportTrustReason::LoopbackApiTokenTrustRequiresLoopback
    );
    assert_eq!(non_loopback.trust, HostFileImportTrust::Untrusted);

    let bootstrap_non_loopback = mcp_host_file_import_trust_decision_from_state(
        &loopback_api_token_config,
        &db,
        Some(&bootstrap_auth),
    );
    assert_eq!(
        bootstrap_non_loopback.reason,
        HostFileImportTrustReason::LoopbackBootstrapTrustRequiresLoopback
    );
    assert_eq!(bootstrap_non_loopback.trust, HostFileImportTrust::Untrusted);

    let mut loopback_rejection_config = (*test_config(Some("secret"))).clone();
    loopback_rejection_config
        .oauth2
        .trust_loopback_api_token_mcp_file_import = true;
    for kind in [
        crate::auth::AuthKind::SharedKey,
        crate::auth::AuthKind::AgentToken,
        crate::auth::AuthKind::AccountCredential,
        crate::auth::AuthKind::ProjectCredential,
        crate::auth::AuthKind::OpenAnonymous,
    ] {
        let auth = crate::auth::AuthContext::new(kind);
        let decision = mcp_host_file_import_trust_decision_from_state(
            &loopback_rejection_config,
            &db,
            Some(&auth),
        );
        assert_eq!(
            decision.trust,
            HostFileImportTrust::Untrusted,
            "kind: {kind:?}"
        );
        assert_eq!(
            decision.reason,
            HostFileImportTrustReason::NotOAuthToken,
            "kind: {kind:?}"
        );
    }

    let mut missing_id = mcp_import_oauth_auth(&client.client_id);
    missing_id.allowed_client_id = None;
    assert_eq!(
        mcp_host_file_import_trust_decision_from_state(&config, &db, Some(&missing_id)).reason,
        HostFileImportTrustReason::MissingAllowedClientId
    );

    let mut disabled = config.clone();
    disabled.oauth2.enabled = false;
    assert_eq!(
        mcp_host_file_import_trust_decision_from_state(
            &disabled,
            &db,
            Some(&mcp_import_oauth_auth(&client.client_id))
        )
        .reason,
        HostFileImportTrustReason::OAuthDisabled
    );

    let tier2_client = seed_mcp_import_client(
        &db,
        &user,
        "Reprovisioned ChatGPT WebCodex",
        MCP_IMPORT_TRUSTED_REDIRECT,
    );
    let dynamic = crate::models::OAuthClientRecord {
        id: uuid::Uuid::new_v4().to_string(),
        client_id: crate::auth::generate_oauth_client_id(),
        dynamic_registration: Some(crate::models::DynamicClientRegistration {
            issuer: "https://issuer.example".into(),
            auth_method: crate::models::DynamicClientAuth::Post,
            refresh: true,
        }),
        ..client.clone()
    };
    assert_eq!(
        db.register_dynamic_oauth_client(&dynamic, None).unwrap(),
        webcodex_store::DynamicRegistrationOutcome::Created
    );
    let untrusted = mcp_host_file_import_trust_decision_from_state(
        &config,
        &db,
        Some(&mcp_import_oauth_auth(&dynamic.client_id)),
    );
    assert_eq!(untrusted.trust, HostFileImportTrust::Untrusted);
    assert_eq!(
        untrusted.reason,
        HostFileImportTrustReason::DynamicClientNotTrusted
    );

    let tier2 = mcp_host_file_import_trust_decision_from_state(
        &config,
        &db,
        Some(&mcp_import_oauth_auth(&tier2_client.client_id)),
    );
    assert_eq!(
        tier2.reason,
        HostFileImportTrustReason::AuthenticatedOAuthOpenAiHostOnly
    );
    assert_eq!(
        tier2.trust,
        HostFileImportTrust::AuthenticatedMcpOpenAiHostFile
    );
    assert_eq!(tier2.client_id_configured, Some(false));
    assert_eq!(tier2.active_client_registration_found, Some(true));

    let missing_client_id = crate::auth::generate_oauth_client_id();
    assert_eq!(
        mcp_host_file_import_trust_decision_from_state(
            &config,
            &db,
            Some(&mcp_import_oauth_auth(&missing_client_id))
        )
        .reason,
        HostFileImportTrustReason::ClientRegistrationMissingOrRevoked
    );

    let unknown_configured_id = crate::auth::generate_oauth_client_id();
    let mut unknown_config = config.clone();
    unknown_config.oauth2.trusted_mcp_file_client_ids = vec![unknown_configured_id.clone()];
    assert_eq!(
        mcp_host_file_import_trust_decision_from_state(
            &unknown_config,
            &db,
            Some(&mcp_import_oauth_auth(&unknown_configured_id))
        )
        .reason,
        HostFileImportTrustReason::ClientRegistrationMissingOrRevoked
    );

    let trusted = mcp_host_file_import_trust_decision_from_state(
        &config,
        &db,
        Some(&mcp_import_oauth_auth(&client.client_id)),
    );
    assert_eq!(trusted.reason, HostFileImportTrustReason::Trusted);
    assert_eq!(trusted.trust, HostFileImportTrust::TrustedMcpHostFile);
    assert_eq!(trusted.client_id_configured, Some(true));
    assert_eq!(trusted.active_client_registration_found, Some(true));
}

#[test]
fn loopback_api_token_mcp_file_import_saves_pptx_when_explicitly_enabled() {
    run_mcp_import_in_large_stack_test_thread(
        loopback_api_token_mcp_file_import_saves_pptx_when_explicitly_enabled_impl,
    );
}

async fn loopback_api_token_mcp_file_import_saves_pptx_when_explicitly_enabled_impl() {
    use sha2::{Digest, Sha256};

    let _lock = lock_mcp_import_test().await;
    let pptx = b"trusted-loopback-api-token-pptx".to_vec();
    let expected_sha256 = format!("{:x}", Sha256::digest(&pptx));
    let server = start_mcp_import_mock_server(mcp_import_http_response(
        "200 OK",
        &[("Content-Length", pptx.len().to_string())],
        &pptx,
    ))
    .await;
    let _network = McpImportNetworkOverride::set(server.base_url.clone());
    crate::tool_runtime::conversation_import::set_import_test_resolved_ips(Some(vec![
        "198.18.0.42".parse().unwrap(),
    ]));

    let (_db_tmp, db) = test_db();
    let user = seed_user(&db, "alice");
    let token = seed_mcp_import_pat(&db, &user);
    let project_tmp = tempfile::tempdir().unwrap();
    let (runtime, registry) = mcp_import_runtime(project_tmp.path(), Some("alice")).await;
    let mut config = (*test_config(Some("secret"))).clone();
    config.oauth2.trust_loopback_api_token_mcp_file_import = true;
    let service = Service::new(build_test_router(Arc::new(config), db, runtime));
    let agent = tokio::spawn(complete_mcp_import_save(registry, pptx.clone()));
    let temporary_url =
        "https://files.oaiusercontent.com/temporary-secret-token/loopback-import.pptx";

    let (status, body, _) = oauth_mcp_request(
        &service,
        &token,
        "tools/call",
        json!({
            "name": "import_host_files",
            "arguments": {
                "project": "agent:importer:demo",
                "openaiFileIdRefs": [{
                    "download_url": temporary_url,
                    "file_id": "file_loopback_host_rewritten",
                    "mime_type": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
                    "file_name": "source.pptx"
                }],
                "output_dir": "paper/export",
                "targets": ["loopback-import.pptx"],
                "overwrite": false
            }
        }),
    )
    .await;

    let decision = take_last_mcp_host_file_import_trust_decision()
        .expect("MCP import must evaluate host-file trust");
    assert_eq!(
        decision.reason,
        HostFileImportTrustReason::TrustedLoopbackApiToken
    );
    assert_eq!(
        decision.trust,
        HostFileImportTrust::LoopbackTrustedMcpHostFile
    );
    tokio::time::timeout(std::time::Duration::from_secs(5), agent)
        .await
        .expect("save_project_artifact fixture timed out")
        .unwrap();

    assert_eq!(status, StatusCode::OK, "body: {body:?}");
    assert_eq!(body["result"]["isError"], false, "body: {body:?}");
    let imported = &body["result"]["structuredContent"]["output"]["imported"][0];
    assert_eq!(imported["path"], "paper/export/loopback-import.pptx");
    assert_eq!(imported["bytes_written"], pptx.len());
    assert_eq!(imported["sha256"], expected_sha256);
    assert_eq!(
        crate::tool_runtime::conversation_import::import_test_dns_resolution_count(),
        1
    );
    let serialized = serde_json::to_string(&body).unwrap();
    assert!(!serialized.contains(temporary_url));
    assert!(!serialized.contains("file_loopback_host_rewritten"));
}

#[test]
fn loopback_bootstrap_mcp_file_import_saves_pptx_when_explicitly_enabled() {
    run_mcp_import_in_large_stack_test_thread(
        loopback_bootstrap_mcp_file_import_saves_pptx_when_explicitly_enabled_impl,
    );
}

async fn loopback_bootstrap_mcp_file_import_saves_pptx_when_explicitly_enabled_impl() {
    use sha2::{Digest, Sha256};

    let _lock = lock_mcp_import_test().await;
    let pptx = b"trusted-loopback-bootstrap-pptx".to_vec();
    let expected_sha256 = format!("{:x}", Sha256::digest(&pptx));
    let server = start_mcp_import_mock_server(mcp_import_http_response(
        "200 OK",
        &[("Content-Length", pptx.len().to_string())],
        &pptx,
    ))
    .await;
    let _network = McpImportNetworkOverride::set(server.base_url.clone());

    let (_db_tmp, db) = test_db();
    let project_tmp = tempfile::tempdir().unwrap();
    let (runtime, registry) = mcp_import_runtime(project_tmp.path(), None).await;
    let mut config = (*test_config(Some("secret"))).clone();
    config.oauth2.trust_loopback_api_token_mcp_file_import = true;
    let service = Service::new(build_test_router(Arc::new(config), db, runtime));
    let agent = tokio::spawn(complete_mcp_import_save(registry, pptx.clone()));
    let temporary_url = "https://download.example/temporary-secret-token/bootstrap-import.pptx";

    let (status, body, _) = oauth_mcp_request(
        &service,
        "secret",
        "tools/call",
        json!({
            "name": "import_host_files",
            "arguments": {
                "project": "agent:importer:demo",
                "openaiFileIdRefs": [{
                    "download_url": temporary_url,
                    "file_id": "file_loopback_bootstrap_host_rewritten",
                    "mime_type": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
                    "file_name": "source.pptx"
                }],
                "output_dir": "paper/export",
                "targets": ["bootstrap-import.pptx"],
                "overwrite": false
            }
        }),
    )
    .await;

    let decision = take_last_mcp_host_file_import_trust_decision()
        .expect("MCP import must evaluate bootstrap host-file trust after authentication");
    assert_eq!(
        decision.reason,
        HostFileImportTrustReason::TrustedLoopbackBootstrap
    );
    assert_eq!(
        decision.trust,
        HostFileImportTrust::LoopbackTrustedMcpHostFile
    );
    tokio::time::timeout(std::time::Duration::from_secs(5), agent)
        .await
        .expect("save_project_artifact fixture timed out")
        .unwrap();

    assert_eq!(status, StatusCode::OK, "body: {body:?}");
    assert_eq!(body["result"]["isError"], false, "body: {body:?}");
    let imported = &body["result"]["structuredContent"]["output"]["imported"][0];
    assert_eq!(imported["path"], "paper/export/bootstrap-import.pptx");
    assert_eq!(imported["bytes_written"], pptx.len());
    assert_eq!(imported["sha256"], expected_sha256);
    assert_eq!(
        crate::tool_runtime::conversation_import::import_test_dns_resolution_count(),
        1
    );
    let serialized = serde_json::to_string(&body).unwrap();
    assert!(!serialized.contains(temporary_url));
    assert!(!serialized.contains("file_loopback_bootstrap_host_rewritten"));
}
