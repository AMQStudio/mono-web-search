#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::{IpAddr, Ipv4Addr};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use monoharness_body_kit::PersistentBodyRuntime;
use monoharness_body_sdk::{
    ActionExecuteParams, ActionExecuteResult, ActionId, ActorId, ApprovalResolveParams,
    ApprovalResolveResult, Audience, BodyDiscoverParams, BodyDiscoverResult, BodyId,
    BodyShutdownParams, BodyShutdownResult, CURRENT_PROTOCOL_VERSION, CapabilityId, HAct,
    OpaquePayload, PlaceId, ReceiptOutcome, StateQueryParams, StateQueryResult, StateQueryStatus,
    Waist2ErrorCode, Waist2Headers, Waist2Method, Waist2Request, Waist2Response, sort_capabilities,
};
use serde_json::json;
use tempfile::TempDir;

use plugin_web_search::config::{
    ENV_BRAVE_API_KEY, ENV_PLUGIN_CONFIG, ENV_PLUGIN_STATE_DIR, ENV_TAVILY_API_KEY, MemoryEnv,
    SearxngExtensionConfig, SearxngMode, WebSearchConfig,
};
use plugin_web_search::fetch::FetchOutput;
use plugin_web_search::providers::{SearchChainError, SearchOutput};
use plugin_web_search::sidecar::{SearxngSidecarManager, SidecarError};
use plugin_web_search::ssrf::MockDnsResolver;
use plugin_web_search::transport::{HttpResponse, MockWebTransport, WebTransport};
use plugin_web_search::{DEFAULT_BODY_ID, DEFAULT_PLACE, WebSearchBody};

fn make_test_body(
    config: WebSearchConfig,
    transport: MockWebTransport,
    resolver: MockDnsResolver,
    env: MemoryEnv,
) -> WebSearchBody<MockWebTransport, MockDnsResolver, MemoryEnv> {
    WebSearchBody::new(
        BodyId::new(DEFAULT_BODY_ID),
        PlaceId::new(DEFAULT_PLACE),
        config,
        transport,
        resolver,
        env,
    )
}

fn dispatch_rpc<P: serde::Serialize, R: serde::de::DeserializeOwned>(
    runtime: &mut PersistentBodyRuntime,
    handler: &mut dyn monoharness_body_sdk::BodyHandler,
    id: i64,
    method: Waist2Method,
    params: P,
) -> Waist2Response<R> {
    let req = Waist2Request::new(Some(monoharness_body_sdk::RpcId::Int(id)), method, params);
    let line = serde_json::to_string(&req).unwrap();
    let out = runtime.dispatch_line(&line, handler).unwrap();
    serde_json::from_str(&out).unwrap()
}

fn exec_params(
    key: &str,
    action_id: &str,
    capability_id: &str,
    payload: &[u8],
) -> ActionExecuteParams {
    ActionExecuteParams {
        headers: Waist2Headers::new(key),
        action_id: ActionId::new(action_id),
        capability_id: CapabilityId::new(capability_id),
        places: vec![PlaceId::new(DEFAULT_PLACE)],
        audience: Audience::new([ActorId::new("per_owner")]),
        payload: OpaquePayload::from_bytes(payload),
        timeout_ms: Some(5_000),
        h_act: None,
    }
}

#[test]
fn ssrf_blocks_private_loopback_metadata_cgnat_ipv6_ports_and_schemes_without_http_calls() {
    let transport = MockWebTransport::new();
    let resolver = MockDnsResolver::new();
    let env = MemoryEnv::new();
    let mut body = make_test_body(WebSearchConfig::default(), transport, resolver, env);
    let mut runtime = PersistentBodyRuntime::new(None);

    let blocked_targets = [
        "http://127.0.0.1/",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.1/internal",
        "http://192.168.1.1/router",
        "http://100.64.0.1/cgnat",
        "http://[::1]/",
        "http://[::ffff:127.0.0.1]/",
        "http://93.184.216.34:22/",
        "file:///etc/passwd",
    ];

    for (idx, url) in blocked_targets.iter().enumerate() {
        let payload = json!({ "url": url }).to_string();
        let resp: Waist2Response<ActionExecuteResult> = dispatch_rpc(
            &mut runtime,
            &mut body,
            idx as i64 + 1,
            Waist2Method::ActionExecute,
            exec_params(
                &format!("ssrf-{idx}"),
                &format!("act-ssrf-{idx}"),
                "web.fetch",
                payload.as_bytes(),
            ),
        );
        assert!(resp.error.is_none(), "unexpected RPC error for {url}");
        let res = resp.result.unwrap();
        assert!(!res.accepted, "expected accepted=false for {url}");
        let rcpt = res.receipt.unwrap();
        assert_eq!(rcpt.outcome, ReceiptOutcome::Refused);
        assert_eq!(rcpt.reason_code.as_deref(), Some("ERR_SSRF_BLOCKED"));
    }

    assert!(
        body.transport().recorded_requests().is_empty(),
        "SSRF-blocked URLs must never issue outbound HTTP requests"
    );
}

#[test]
fn redirect_to_ssrf_target_is_refused_and_bounded_redirects_work() {
    let transport = MockWebTransport::new();
    transport.push_route(
        "https://public.example.com/evil-redirect",
        Ok(HttpResponse {
            status: 302,
            headers: BTreeMap::from([(
                "location".to_owned(),
                "http://169.254.169.254/latest/meta-data/".to_owned(),
            )]),
            body: Vec::new(),
        }),
    );
    transport.push_route(
        "https://public.example.com/start",
        Ok(HttpResponse {
            status: 301,
            headers: BTreeMap::from([("location".to_owned(), "/final".to_owned())]),
            body: Vec::new(),
        }),
    );
    transport.push_route(
        "https://public.example.com/final",
        Ok(HttpResponse {
            status: 200,
            headers: BTreeMap::from([("content-type".to_owned(), "text/html; charset=utf-8".to_owned())]),
            body: b"<html><head><title>Final Page</title></head><body><script>bad()</script><style>h1{}</style><p>Hello &amp; Welcome</p></body></html>".to_vec(),
        }),
    );

    let mut resolver = MockDnsResolver::new();
    resolver.insert(
        "public.example.com",
        vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))],
    );
    let mut body = make_test_body(
        WebSearchConfig::default(),
        transport,
        resolver,
        MemoryEnv::new(),
    );
    let mut runtime = PersistentBodyRuntime::new(None);

    // 1. Redirect targeting metadata IP must be refused before second request.
    let resp: Waist2Response<ActionExecuteResult> = dispatch_rpc(
        &mut runtime,
        &mut body,
        1,
        Waist2Method::ActionExecute,
        exec_params(
            "redir-ssrf",
            "act-redir-ssrf",
            "web.fetch",
            br#"{"url":"https://public.example.com/evil-redirect"}"#,
        ),
    );
    let res = resp.result.unwrap();
    assert!(!res.accepted);
    let rcpt = res.receipt.unwrap();
    assert_eq!(rcpt.outcome, ReceiptOutcome::Refused);
    assert_eq!(rcpt.reason_code.as_deref(), Some("ERR_SSRF_BLOCKED"));
    assert_eq!(body.transport().recorded_requests().len(), 1);

    // 2. Valid public relative redirect completes and extracts clean HTML text.
    let resp2: Waist2Response<ActionExecuteResult> = dispatch_rpc(
        &mut runtime,
        &mut body,
        2,
        Waist2Method::ActionExecute,
        exec_params(
            "redir-ok",
            "act-redir-ok",
            "web.fetch",
            br#"{"url":"https://public.example.com/start","max_chars":200}"#,
        ),
    );
    let res2 = resp2.result.unwrap();
    assert!(res2.accepted);
    let rcpt2 = res2.receipt.unwrap();
    assert_eq!(rcpt2.outcome, ReceiptOutcome::Done);
    let output: FetchOutput = serde_json::from_str(rcpt2.detail.as_deref().unwrap()).unwrap();
    assert_eq!(output.url, "https://public.example.com/final");
    assert_eq!(output.status, 200);
    assert_eq!(output.title, "Final Page");
    assert_eq!(output.text, "Hello & Welcome");
    assert!(!output.truncated);
}

#[test]
fn provider_chain_falls_back_through_searxng_tavily_brave_to_duckduckgo() {
    let transport = MockWebTransport::new();
    // Tavily fails with 500; Brave has no key; DuckDuckGo returns HTML lite results.
    transport.push_route(
        "https://api.tavily.com/search",
        Ok(HttpResponse {
            status: 500,
            headers: BTreeMap::new(),
            body: b"internal error".to_vec(),
        }),
    );
    transport.push_route(
        "https://html.duckduckgo.com/html/",
        Ok(HttpResponse {
            status: 200,
            headers: BTreeMap::from([("content-type".to_owned(), "text/html".to_owned())]),
            body: br#"
            <html><body>
              <div class="result">
                <a class="result__a" href="//duckduckgo.com/l/?uddg=https%3A%2F%2Frust-lang.org%2F">Rust &amp; Programming</a>
                <a class="result__snippet">Systems <b>language</b> for safety.</a>
              </div>
              <div class="result">
                <a class="result__a" href="https://docs.rs/">Docs.rs</a>
                <a class="result__snippet">Rust crate documentation.</a>
              </div>
            </body></html>"#
                .to_vec(),
        }),
    );

    let mut env = MemoryEnv::new();
    env.insert(ENV_TAVILY_API_KEY, "tvly-secret-do-not-leak");

    let mut body = make_test_body(
        WebSearchConfig::default(),
        transport,
        MockDnsResolver::new(),
        env,
    );
    let mut runtime = PersistentBodyRuntime::new(None);

    let resp: Waist2Response<ActionExecuteResult> = dispatch_rpc(
        &mut runtime,
        &mut body,
        1,
        Waist2Method::ActionExecute,
        exec_params(
            "search-fallback",
            "act-search-1",
            "web.search",
            br#"{"query":"rust programming","max_results":2}"#,
        ),
    );

    let res = resp.result.unwrap();
    assert!(res.accepted);
    let rcpt = res.receipt.unwrap();
    assert_eq!(rcpt.outcome, ReceiptOutcome::Done);
    let detail = rcpt.detail.as_deref().unwrap();
    assert!(!detail.contains("tvly-secret-do-not-leak"));

    let out: SearchOutput = serde_json::from_str(detail).unwrap();
    assert_eq!(out.provider, "duckduckgo");
    assert_eq!(out.query, "rust programming");
    assert_eq!(out.results.len(), 2);
    assert_eq!(out.results[0].title, "Rust & Programming");
    assert_eq!(out.results[0].url, "https://rust-lang.org/");
    assert_eq!(out.results[0].snippet, "Systems language for safety.");
    assert_eq!(out.results[1].url, "https://docs.rs/");
}

#[test]
fn provider_chain_uses_searxng_tavily_and_brave_when_configured() {
    // 1. SearXNG wins first when searxng_url is set.
    {
        let transport = MockWebTransport::new();
        transport.push_route(
            "http://127.0.0.1:8888/search",
            Ok(HttpResponse {
                status: 200,
                headers: BTreeMap::new(),
                body: br#"{"results":[{"title":"SX","url":"https://sx.example","content":"SearXNG hit"}]}"#.to_vec(),
            }),
        );
        let cfg = WebSearchConfig {
            searxng_url: "http://127.0.0.1:8888".to_owned(),
            ..WebSearchConfig::default()
        };
        let mut body = make_test_body(cfg, transport, MockDnsResolver::new(), MemoryEnv::new());
        let mut runtime = PersistentBodyRuntime::new(None);
        let resp: Waist2Response<ActionExecuteResult> = dispatch_rpc(
            &mut runtime,
            &mut body,
            1,
            Waist2Method::ActionExecute,
            exec_params("sx", "act-sx", "web.search", br#"{"query":"monoharness"}"#),
        );
        let out: SearchOutput = serde_json::from_str(
            resp.result
                .unwrap()
                .receipt
                .unwrap()
                .detail
                .as_deref()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(out.provider, "searxng");
        assert_eq!(out.results[0].url, "https://sx.example");
    }

    // 2. Brave wins when SearXNG/Tavily absent and BRAVE_API_KEY is set.
    {
        let transport = MockWebTransport::new();
        transport.push_route(
            "https://api.search.brave.com/res/v1/web/search",
            Ok(HttpResponse {
                status: 200,
                headers: BTreeMap::new(),
                body: br#"{"web":{"results":[{"title":"Brave Hit","url":"https://brave.example","description":"Brave desc"}]}}"#.to_vec(),
            }),
        );
        let mut env = MemoryEnv::new();
        env.insert(ENV_BRAVE_API_KEY, "BSA-secret-key");
        let mut body = make_test_body(
            WebSearchConfig::default(),
            transport,
            MockDnsResolver::new(),
            env,
        );
        let mut runtime = PersistentBodyRuntime::new(None);
        let resp: Waist2Response<ActionExecuteResult> = dispatch_rpc(
            &mut runtime,
            &mut body,
            2,
            Waist2Method::ActionExecute,
            exec_params(
                "brave",
                "act-brave",
                "web.search",
                br#"{"query":"brave test"}"#,
            ),
        );
        let out: SearchOutput = serde_json::from_str(
            resp.result
                .unwrap()
                .receipt
                .unwrap()
                .detail
                .as_deref()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(out.provider, "brave");
        assert_eq!(out.results[0].snippet, "Brave desc");
        let reqs = body.transport().recorded_requests();
        assert_eq!(
            reqs[0]
                .headers
                .get("X-Subscription-Token")
                .map(String::as_str),
            Some("BSA-secret-key")
        );
    }
}

#[test]
fn waist2_discover_unknown_capability_and_held_approval_roundtrip() {
    let mut body = make_test_body(
        WebSearchConfig::default(),
        MockWebTransport::new(),
        MockDnsResolver::new(),
        MemoryEnv::new(),
    );
    let mut runtime = PersistentBodyRuntime::new(None);

    // 1. body/discover
    let disc: Waist2Response<BodyDiscoverResult> = dispatch_rpc(
        &mut runtime,
        &mut body,
        1,
        Waist2Method::BodyDiscover,
        BodyDiscoverParams {
            headers: Waist2Headers::new("disc-1"),
            body_id: None,
        },
    );
    let disc_res = disc.result.unwrap();
    assert_eq!(disc_res.body_id.as_str(), DEFAULT_BODY_ID);
    assert_eq!(disc_res.protocol_version, CURRENT_PROTOCOL_VERSION);
    assert_eq!(disc_res.places, vec![PlaceId::new(DEFAULT_PLACE)]);
    let mut sorted = disc_res.capabilities.clone();
    sort_capabilities(&mut sorted);
    assert_eq!(disc_res.capabilities, sorted);
    assert_eq!(disc_res.capabilities.len(), 2);
    assert!(
        disc_res
            .capabilities
            .iter()
            .all(|c| !c.capability_schema_hash.as_str().is_empty())
    );

    // 2. -32001 ERR_UNKNOWN_CAPABILITY
    let unk: Waist2Response<ActionExecuteResult> = dispatch_rpc(
        &mut runtime,
        &mut body,
        2,
        Waist2Method::ActionExecute,
        exec_params("unk-1", "act-unk", "web.nonexistent", b"{}"),
    );
    assert_eq!(
        unk.error.unwrap().code,
        Waist2ErrorCode::UnknownCapability.code()
    );

    // 3. B-MUST-05 held + approval/resolve
    let mut hold_req = exec_params("hold-1", "act-hold-1", "web.fetch", b"hold");
    hold_req.h_act = Some(HAct::new("blake3:held-test"));
    let hold_resp: Waist2Response<ActionExecuteResult> = dispatch_rpc(
        &mut runtime,
        &mut body,
        3,
        Waist2Method::ActionExecute,
        hold_req,
    );
    let hold_rcpt = hold_resp.result.unwrap().receipt.unwrap();
    assert_eq!(hold_rcpt.outcome, ReceiptOutcome::Held);

    let approve_resp: Waist2Response<ApprovalResolveResult> = dispatch_rpc(
        &mut runtime,
        &mut body,
        4,
        Waist2Method::ApprovalResolve,
        ApprovalResolveParams {
            headers: Waist2Headers::new("approve-1"),
            action_id: ActionId::new("act-hold-1"),
            h_act: HAct::new("blake3:held-test"),
            state_epoch: 1,
            approved: true,
            resolver: ActorId::new("per_owner"),
            resolved_at_ms: 100.into(),
            signature: None,
            out_of_band_channel: false,
            reason: None,
        },
    );
    assert!(approve_resp.result.unwrap().applied);

    let sq: Waist2Response<StateQueryResult> = dispatch_rpc(
        &mut runtime,
        &mut body,
        5,
        Waist2Method::StateQuery,
        StateQueryParams {
            headers: Waist2Headers::new("sq-1"),
            action_id: ActionId::new("act-hold-1"),
        },
    );
    assert!(matches!(
        sq.result.unwrap().status,
        StateQueryStatus::Terminal { receipt } if receipt.outcome == ReceiptOutcome::Done
    ));
}

#[test]
fn binary_auto_initializes_plugin_config_and_prefers_plugin_state_dir() {
    let tmp = TempDir::new().unwrap();
    let config_path = tmp.path().join("cfg/web-search.toml");
    let plugin_state_dir = tmp.path().join("plugin-state");
    let body_state_dir = tmp.path().join("body-state");

    let bin = env!("CARGO_BIN_EXE_plugin-web-search");

    // 1. Launch binary with MONOHARNESS_PLUGIN_CONFIG & MONOHARNESS_PLUGIN_STATE_DIR set.
    let mut child = Command::new(bin)
        .env(ENV_PLUGIN_CONFIG, &config_path)
        .env(ENV_PLUGIN_STATE_DIR, &plugin_state_dir)
        .env("MONOHARNESS_BODY_STATE_DIR", &body_state_dir)
        .env(ENV_TAVILY_API_KEY, "secret-env-key-should-not-be-written")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    {
        let stdin = child.stdin.as_mut().unwrap();
        let req = Waist2Request::new(
            Some(monoharness_body_sdk::RpcId::Int(1)),
            Waist2Method::BodyDiscover,
            BodyDiscoverParams {
                headers: Waist2Headers::new("bin-disc-1"),
                body_id: None,
            },
        );
        writeln!(stdin, "{}", serde_json::to_string(&req).unwrap()).unwrap();
        stdin.flush().unwrap();
    }
    drop(child.stdin.take());

    let mut stdout_reader = BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    stdout_reader.read_line(&mut line).unwrap();
    let resp: Waist2Response<BodyDiscoverResult> = serde_json::from_str(&line).unwrap();
    assert_eq!(resp.result.unwrap().body_id.as_str(), DEFAULT_BODY_ID);

    let status = child.wait().unwrap();
    assert!(status.success());

    // Config file auto-generated and excludes env API keys.
    assert!(config_path.exists());
    let cfg_contents = fs::read_to_string(&config_path).unwrap();
    assert!(cfg_contents.contains("version = 1"));
    assert!(!cfg_contents.contains("secret-env-key-should-not-be-written"));

    // State persisted under MONOHARNESS_PLUGIN_STATE_DIR, NOT MONOHARNESS_BODY_STATE_DIR.
    assert!(plugin_state_dir.join("waist2_body_state.json").exists());
    assert!(!body_state_dir.join("waist2_body_state.json").exists());

    // 2. Edit config on disk and verify next launch reloads cleanly without overwriting.
    let updated_cfg = "version = 1\ntimeout_secs = 42\nallow_ports = [80, 443]\n";
    fs::write(&config_path, updated_cfg).unwrap();
    let reloaded = WebSearchConfig::load_or_init_from_path(&config_path).unwrap();
    assert_eq!(reloaded.timeout_secs, 42);
    assert_eq!(fs::read_to_string(&config_path).unwrap(), updated_cfg);
}

struct MockSidecarManager {
    start_calls: Arc<AtomicUsize>,
    stop_calls: Arc<AtomicUsize>,
    outcome: Result<String, SidecarError>,
}

impl MockSidecarManager {
    fn ok(url: impl Into<String>) -> (Self, Arc<AtomicUsize>, Arc<AtomicUsize>) {
        let starts = Arc::new(AtomicUsize::new(0));
        let stops = Arc::new(AtomicUsize::new(0));
        (
            Self {
                start_calls: Arc::clone(&starts),
                stop_calls: Arc::clone(&stops),
                outcome: Ok(url.into()),
            },
            starts,
            stops,
        )
    }

    fn err(err: SidecarError) -> (Self, Arc<AtomicUsize>, Arc<AtomicUsize>) {
        let starts = Arc::new(AtomicUsize::new(0));
        let stops = Arc::new(AtomicUsize::new(0));
        (
            Self {
                start_calls: Arc::clone(&starts),
                stop_calls: Arc::clone(&stops),
                outcome: Err(err),
            },
            starts,
            stops,
        )
    }
}

impl SearxngSidecarManager for MockSidecarManager {
    fn ensure_started(
        &self,
        _cfg: &SearxngExtensionConfig,
        _transport: &dyn WebTransport,
    ) -> Result<String, SidecarError> {
        self.start_calls.fetch_add(1, Ordering::SeqCst);
        self.outcome.clone()
    }

    fn stop(&self) {
        self.stop_calls.fetch_add(1, Ordering::SeqCst);
    }
}

#[test]
fn searxng_mode_off_never_starts_a_container() {
    let transport = MockWebTransport::new();
    transport.push_route(
        "https://html.duckduckgo.com/html/",
        Ok(HttpResponse {
            status: 200,
            headers: BTreeMap::new(),
            body: br#"<html><body><a class="result__a" href="https://example.org">Example</a></body></html>"#
                .to_vec(),
        }),
    );
    let (mock_sidecar, starts, _stops) = MockSidecarManager::ok("http://127.0.0.1:18888");
    let mut cfg = WebSearchConfig::default();
    cfg.searxng.mode = SearxngMode::Off;
    let mut body = make_test_body(cfg, transport, MockDnsResolver::new(), MemoryEnv::new())
        .with_sidecar(Box::new(mock_sidecar));
    let mut runtime = PersistentBodyRuntime::new(None);

    let resp: Waist2Response<ActionExecuteResult> = dispatch_rpc(
        &mut runtime,
        &mut body,
        1,
        Waist2Method::ActionExecute,
        exec_params("off-1", "act-off-1", "web.search", br#"{"query":"test"}"#),
    );
    let out: SearchOutput = serde_json::from_str(
        resp.result
            .unwrap()
            .receipt
            .unwrap()
            .detail
            .as_deref()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(out.provider, "duckduckgo");
    assert_eq!(starts.load(Ordering::SeqCst), 0);
}

#[test]
fn searxng_sidecar_mode_lazily_starts_queries_blocks_ssrf_fetch_and_stops_on_shutdown() {
    let transport = MockWebTransport::new();
    transport.push_route(
        "http://127.0.0.1:18888/search",
        Ok(HttpResponse {
            status: 200,
            headers: BTreeMap::new(),
            body: br#"{"results":[{"title":"Without an address","url":"http:///go/v1/abc","content":""},{"title":"Sidecar Hit","url":"https://docs.rs/monoharness","content":"Found via managed sidecar"}]}"#.to_vec(),
        }),
    );
    let (mock_sidecar, starts, stops) = MockSidecarManager::ok("http://127.0.0.1:18888");
    let mut cfg = WebSearchConfig::default();
    cfg.searxng.mode = SearxngMode::Sidecar;
    cfg.searxng.port = 18_888;

    let mut body = make_test_body(cfg, transport, MockDnsResolver::new(), MemoryEnv::new())
        .with_sidecar(Box::new(mock_sidecar));
    let mut runtime = PersistentBodyRuntime::new(None);

    // 1. Lazy start happens on web.search, not at body construction.
    assert_eq!(starts.load(Ordering::SeqCst), 0);
    let resp: Waist2Response<ActionExecuteResult> = dispatch_rpc(
        &mut runtime,
        &mut body,
        1,
        Waist2Method::ActionExecute,
        exec_params(
            "sc-1",
            "act-sc-1",
            "web.search",
            br#"{"query":"monoharness"}"#,
        ),
    );
    let rcpt = resp.result.unwrap().receipt.unwrap();
    assert_eq!(rcpt.outcome, ReceiptOutcome::Done);
    let out: SearchOutput = serde_json::from_str(rcpt.detail.as_deref().unwrap()).unwrap();
    assert_eq!(out.provider, "searxng");
    assert_eq!(out.results[0].title, "Sidecar Hit");
    assert_eq!(starts.load(Ordering::SeqCst), 1);

    // Verify loopback forwarding headers were attached for SearXNG.
    let reqs = body.transport().recorded_requests();
    assert_eq!(
        reqs[0].headers.get("X-Forwarded-For").map(String::as_str),
        Some("127.0.0.1")
    );

    // 2. web.fetch MUST STILL block http://127.0.0.1:18888/ under fail-closed SSRF guard.
    let fetch_resp: Waist2Response<ActionExecuteResult> = dispatch_rpc(
        &mut runtime,
        &mut body,
        2,
        Waist2Method::ActionExecute,
        exec_params(
            "sc-ssrf",
            "act-sc-ssrf",
            "web.fetch",
            br#"{"url":"http://127.0.0.1:18888/search?q=test"}"#,
        ),
    );
    let fetch_res = fetch_resp.result.unwrap();
    assert!(!fetch_res.accepted);
    assert_eq!(
        fetch_res.receipt.unwrap().reason_code.as_deref(),
        Some("ERR_SSRF_BLOCKED")
    );

    // 3. body/shutdown stops the managed sidecar cleanly.
    let shutdown_resp: Waist2Response<BodyShutdownResult> = dispatch_rpc(
        &mut runtime,
        &mut body,
        3,
        Waist2Method::BodyShutdown,
        BodyShutdownParams {
            headers: Waist2Headers::new("sc-shutdown"),
            body_id: BodyId::new(DEFAULT_BODY_ID),
            reason: Some("test shutdown".to_owned()),
        },
    );
    assert!(shutdown_resp.result.unwrap().accepted);
    assert_eq!(stops.load(Ordering::SeqCst), 1);
}

#[test]
fn searxng_sidecar_runtime_unavailable_records_diagnostic_and_falls_through() {
    let transport = MockWebTransport::new();
    transport.push_route(
        "https://html.duckduckgo.com/html/",
        Ok(HttpResponse {
            status: 503,
            headers: BTreeMap::new(),
            body: b"unavailable".to_vec(),
        }),
    );
    let (mock_sidecar, starts, _stops) = MockSidecarManager::err(SidecarError::RuntimeUnavailable(
        "podman/docker missing".to_owned(),
    ));
    let mut cfg = WebSearchConfig::default();
    cfg.searxng.mode = SearxngMode::Sidecar;

    let mut body = make_test_body(cfg, transport, MockDnsResolver::new(), MemoryEnv::new())
        .with_sidecar(Box::new(mock_sidecar));
    let mut runtime = PersistentBodyRuntime::new(None);

    let resp: Waist2Response<ActionExecuteResult> = dispatch_rpc(
        &mut runtime,
        &mut body,
        1,
        Waist2Method::ActionExecute,
        exec_params(
            "sc-err",
            "act-sc-err",
            "web.search",
            br#"{"query":"fallback"}"#,
        ),
    );
    assert_eq!(starts.load(Ordering::SeqCst), 1);
    let rcpt = resp.result.unwrap().receipt.unwrap();
    assert_eq!(rcpt.outcome, ReceiptOutcome::Failed);
    let chain_err: SearchChainError =
        serde_json::from_str(rcpt.detail.as_deref().unwrap()).unwrap();
    assert_eq!(chain_err.tried[0].provider, "searxng");
    assert_eq!(chain_err.tried[0].reason, "sidecar_runtime_unavailable");
    assert!(chain_err.error.contains("Podman or Docker"));
    assert!(chain_err.tried.iter().any(|t| t.provider == "duckduckgo"));
}

#[test]
fn searxng_external_mode_queries_proxy_json_and_handles_429() {
    let transport = MockWebTransport::new();
    transport.push_route(
        "http://127.0.0.1:18890/search",
        Ok(HttpResponse {
            status: 200,
            headers: BTreeMap::new(),
            body: br#"{"results":[{"title":"Proxy Hit","url":"https://example.org/a","snippet":"cached snippet"}]}"#.to_vec(),
        }),
    );
    transport.push_route(
        "http://127.0.0.1:18890/search",
        Ok(HttpResponse {
            status: 429,
            headers: BTreeMap::new(),
            body: br#"{"error":"rate_limited"}"#.to_vec(),
        }),
    );
    transport.push_route(
        "https://html.duckduckgo.com/html/",
        Ok(HttpResponse {
            status: 200,
            headers: BTreeMap::new(),
            body: b"<html></html>".to_vec(),
        }),
    );

    let (mock_sidecar, starts, _stops) = MockSidecarManager::err(SidecarError::StartFailed(
        "external mode must never launch sidecar".to_owned(),
    ));
    let mut cfg = WebSearchConfig::default();
    cfg.searxng.mode = SearxngMode::External;
    cfg.searxng.url = "http://127.0.0.1:18890".to_owned();

    let mut body = make_test_body(cfg, transport, MockDnsResolver::new(), MemoryEnv::new())
        .with_sidecar(Box::new(mock_sidecar));
    let mut runtime = PersistentBodyRuntime::new(None);

    let resp: Waist2Response<ActionExecuteResult> = dispatch_rpc(
        &mut runtime,
        &mut body,
        1,
        Waist2Method::ActionExecute,
        exec_params(
            "ext-ok",
            "act-ext-ok",
            "web.search",
            br#"{"query":"monoharness"}"#,
        ),
    );
    assert_eq!(starts.load(Ordering::SeqCst), 0);
    let rcpt = resp.result.unwrap().receipt.unwrap();
    assert_eq!(rcpt.outcome, ReceiptOutcome::Done);
    let out: SearchOutput = serde_json::from_str(rcpt.detail.as_deref().unwrap()).unwrap();
    assert_eq!(out.provider, "searxng");
    assert_eq!(out.results[0].snippet, "cached snippet");

    let resp2: Waist2Response<ActionExecuteResult> = dispatch_rpc(
        &mut runtime,
        &mut body,
        2,
        Waist2Method::ActionExecute,
        exec_params(
            "ext-429",
            "act-ext-429",
            "web.search",
            br#"{"query":"rate"}"#,
        ),
    );
    let rcpt2 = resp2.result.unwrap().receipt.unwrap();
    assert_eq!(rcpt2.outcome, ReceiptOutcome::Failed);
    let chain_err: SearchChainError =
        serde_json::from_str(rcpt2.detail.as_deref().unwrap()).unwrap();
    assert_eq!(chain_err.tried[0].provider, "searxng");
    assert_eq!(chain_err.tried[0].reason, "http_429");
}

#[test]
fn cli_overrides_isolation_body_id_place_and_config_path() {
    let dir = TempDir::new().unwrap();
    let bogus_workspace_cfg = dir.path().join("workspace.toml");
    fs::write(&bogus_workspace_cfg, "root = \"/workspace\"\n").unwrap();
    let custom_search_cfg = dir.path().join("web-search.toml");
    let state_dir = dir.path().join("state");

    let mut child = Command::new(env!("CARGO_BIN_EXE_plugin-web-search"))
        .args([
            "--config",
            custom_search_cfg.to_str().unwrap(),
            "--searxng-url",
            "http://127.0.0.1:18890",
            "--body-id",
            "body-web-search",
            "--place",
            "saas:web-search",
        ])
        .env("MONOHARNESS_PLUGIN_CONFIG", &bogus_workspace_cfg)
        .env("MONOHARNESS_PLUGIN_STATE_DIR", &state_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn plugin-web-search with CLI args");

    {
        let mut stdin = child.stdin.take().unwrap();
        let req = Waist2Request::new(
            Some(monoharness_body_sdk::RpcId::Int(1)),
            Waist2Method::BodyDiscover,
            BodyDiscoverParams {
                headers: Waist2Headers::new("cli-disc-1"),
                body_id: None,
            },
        );
        writeln!(stdin, "{}", serde_json::to_string(&req).unwrap()).unwrap();
        stdin.flush().unwrap();
    }

    let mut stdout_reader = BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    stdout_reader.read_line(&mut line).unwrap();
    let resp: Waist2Response<BodyDiscoverResult> = serde_json::from_str(&line).unwrap();
    let res = resp.result.unwrap();
    assert_eq!(res.body_id.as_str(), "body-web-search");
    assert_eq!(res.places[0].as_str(), "saas:web-search");
    assert!(child.wait().unwrap().success());
    assert!(custom_search_cfg.exists());
}

#[test]
fn transport_errors_preserve_specific_reasons_instead_of_collapsing() {
    for (err_msg, expected_reason) in [
        ("http request failed: connect_error", "connect_error"),
        ("http request failed: timeout", "timeout"),
        ("http request failed: dns_error", "dns_error"),
        ("http request failed: tls_error", "tls_error"),
    ] {
        let transport = MockWebTransport::new();
        transport.push_route("http://127.0.0.1:4320/search", Err(err_msg.to_owned()));
        transport.push_route("https://html.duckduckgo.com/html/", Err(err_msg.to_owned()));
        transport.push_route("https://lite.duckduckgo.com/lite/", Err(err_msg.to_owned()));

        let mut cfg = WebSearchConfig::default();
        cfg.searxng.mode = SearxngMode::External;
        cfg.searxng.url = "http://127.0.0.1:4320".to_owned();

        let mut body = make_test_body(cfg, transport, MockDnsResolver::new(), MemoryEnv::new());
        let mut runtime = PersistentBodyRuntime::new(None);
        let resp: Waist2Response<ActionExecuteResult> = dispatch_rpc(
            &mut runtime,
            &mut body,
            1,
            Waist2Method::ActionExecute,
            exec_params(
                "err-kind",
                "act-err-kind",
                "web.search",
                br#"{"query":"test"}"#,
            ),
        );
        let rcpt = resp.result.unwrap().receipt.unwrap();
        assert_eq!(rcpt.outcome, ReceiptOutcome::Failed);
        let chain_err: SearchChainError =
            serde_json::from_str(rcpt.detail.as_deref().unwrap()).unwrap();
        assert_eq!(chain_err.tried[0].provider, "searxng");
        assert_eq!(chain_err.tried[0].reason, expected_reason);
    }
}

#[test]
fn duckduckgo_sends_browser_headers_and_falls_back_to_lite_when_html_is_empty() {
    let transport = MockWebTransport::new();
    transport.push_route(
        "https://html.duckduckgo.com/html/",
        Ok(HttpResponse {
            status: 200,
            headers: BTreeMap::new(),
            body: b"<html><body><div>No results container</div></body></html>".to_vec(),
        }),
    );
    transport.push_route(
        "https://lite.duckduckgo.com/lite/",
        Ok(HttpResponse {
            status: 200,
            headers: BTreeMap::new(),
            body: br#"
            <html><body><table>
              <tr>
                <td>1.</td>
                <td><a rel="nofollow" href="/l/?uddg=https%3A%2F%2Frust-lang.org%2F&amp;rut=abc" class='result-link'>Rust <b>Lang</b></a></td>
              </tr>
              <tr>
                <td></td>
                <td class='result-snippet'>Fast &amp; reliable systems language.</td>
              </tr>
            </table></body></html>"#
                .to_vec(),
        }),
    );

    let mut body = make_test_body(
        WebSearchConfig::default(),
        transport,
        MockDnsResolver::new(),
        MemoryEnv::new(),
    );
    let mut runtime = PersistentBodyRuntime::new(None);
    let resp: Waist2Response<ActionExecuteResult> = dispatch_rpc(
        &mut runtime,
        &mut body,
        1,
        Waist2Method::ActionExecute,
        exec_params(
            "ddg-lite",
            "act-ddg-lite",
            "web.search",
            br#"{"query":"rust"}"#,
        ),
    );
    let rcpt = resp.result.unwrap().receipt.unwrap();
    assert_eq!(rcpt.outcome, ReceiptOutcome::Done);
    let out: SearchOutput = serde_json::from_str(rcpt.detail.as_deref().unwrap()).unwrap();
    assert_eq!(out.provider, "duckduckgo");
    assert_eq!(out.results.len(), 1);
    assert_eq!(out.results[0].title, "Rust Lang");
    assert_eq!(out.results[0].url, "https://rust-lang.org/");
    assert_eq!(out.results[0].snippet, "Fast & reliable systems language.");

    let reqs = body.transport().recorded_requests();
    assert_eq!(reqs.len(), 2);
    assert!(reqs[0].url.starts_with("https://html.duckduckgo.com/html/"));
    assert!(reqs[1].url.starts_with("https://lite.duckduckgo.com/lite/"));
    for req in &reqs {
        let ua = req
            .headers
            .get("User-Agent")
            .map(String::as_str)
            .unwrap_or("");
        assert!(
            ua.contains("Mozilla/5.0"),
            "expected browser User-Agent, got {ua}"
        );
        assert!(
            req.headers
                .get("Accept-Language")
                .is_some_and(|v| v.contains("en-US")),
            "expected Accept-Language header"
        );
    }
}

#[test]
fn duckduckgo_detects_http_202_and_bot_challenge_html() {
    // 1. HTTP 202 on both /html/ and /lite/ -> bot_challenge
    {
        let transport = MockWebTransport::new();
        transport.push_route(
            "https://html.duckduckgo.com/html/",
            Ok(HttpResponse {
                status: 202,
                headers: BTreeMap::new(),
                body: b"<html><body>Please verify</body></html>".to_vec(),
            }),
        );
        transport.push_route(
            "https://lite.duckduckgo.com/lite/",
            Ok(HttpResponse {
                status: 202,
                headers: BTreeMap::new(),
                body: b"<html><body>Challenge</body></html>".to_vec(),
            }),
        );
        let mut body = make_test_body(
            WebSearchConfig::default(),
            transport,
            MockDnsResolver::new(),
            MemoryEnv::new(),
        );
        let mut runtime = PersistentBodyRuntime::new(None);
        let resp: Waist2Response<ActionExecuteResult> = dispatch_rpc(
            &mut runtime,
            &mut body,
            1,
            Waist2Method::ActionExecute,
            exec_params(
                "ddg-202",
                "act-ddg-202",
                "web.search",
                br#"{"query":"test"}"#,
            ),
        );
        let rcpt = resp.result.unwrap().receipt.unwrap();
        assert_eq!(rcpt.outcome, ReceiptOutcome::Failed);
        let chain_err: SearchChainError =
            serde_json::from_str(rcpt.detail.as_deref().unwrap()).unwrap();
        let ddg = chain_err
            .tried
            .iter()
            .find(|t| t.provider == "duckduckgo")
            .expect("duckduckgo attempt recorded");
        assert_eq!(ddg.reason, "bot_challenge");
    }

    // 2. HTTP 200 anomaly challenge HTML on /html/ and empty on /lite/ -> bot_challenge
    {
        let transport = MockWebTransport::new();
        transport.push_route(
            "https://html.duckduckgo.com/html/",
            Ok(HttpResponse {
                status: 200,
                headers: BTreeMap::new(),
                body: b"<html><body><div class=\"anomaly-modal\">Unfortunately, bots use DuckDuckGo too.</div></body></html>".to_vec(),
            }),
        );
        transport.push_route(
            "https://lite.duckduckgo.com/lite/",
            Ok(HttpResponse {
                status: 200,
                headers: BTreeMap::new(),
                body: b"<html><body><script src=\"/anomaly.js\"></script></body></html>".to_vec(),
            }),
        );
        let mut body = make_test_body(
            WebSearchConfig::default(),
            transport,
            MockDnsResolver::new(),
            MemoryEnv::new(),
        );
        let mut runtime = PersistentBodyRuntime::new(None);
        let resp: Waist2Response<ActionExecuteResult> = dispatch_rpc(
            &mut runtime,
            &mut body,
            2,
            Waist2Method::ActionExecute,
            exec_params(
                "ddg-bot-html",
                "act-ddg-bot-html",
                "web.search",
                br#"{"query":"test"}"#,
            ),
        );
        let rcpt = resp.result.unwrap().receipt.unwrap();
        assert_eq!(rcpt.outcome, ReceiptOutcome::Failed);
        let chain_err: SearchChainError =
            serde_json::from_str(rcpt.detail.as_deref().unwrap()).unwrap();
        let ddg = chain_err
            .tried
            .iter()
            .find(|t| t.provider == "duckduckgo")
            .expect("duckduckgo attempt recorded");
        assert_eq!(ddg.reason, "bot_challenge");
    }
}
