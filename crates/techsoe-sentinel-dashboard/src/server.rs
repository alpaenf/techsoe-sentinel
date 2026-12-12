use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::thread;

use chrono::Utc;
use serde::Serialize;
use serde_json::json;
use techsoe_sentinel_core::{branding, RemediationMode, SecurityReport, LATEST_REPORT_FILENAME};
use techsoe_sentinel_remediation::{
    generate_remediation_plan, render_for_agent, AiAgent, RemediationOptions,
};
use techsoe_sentinel_report::load_report_json;
use techsoe_sentinel_rules::{RuleEngine, SecurityRule};
use techsoe_sentinel_verification::{
    load_history, RemediationHistory, VerificationReport, LATEST_VERIFICATION_FILENAME,
    VERIFICATION_HISTORY_FILENAME,
};

use crate::error::{DashboardError, Result};

const INDEX_HTML: &str = include_str!("../assets/index.html");

/// Configuration for the local TechSoe Sentinel dashboard HTTP server.
#[derive(Debug, Clone)]
pub struct DashboardConfig {
    pub host: String,
    pub port: u16,
    pub report_dir: PathBuf,
    pub rules_paths: Vec<PathBuf>,
    pub disabled_rules: Vec<String>,
    pub sentinel_version: String,
    pub default_mode: RemediationMode,
}

impl Default for DashboardConfig {
    fn default() -> Self {
        Self {
            host: "127.0.0.1".to_string(),
            port: 3000,
            report_dir: PathBuf::from(".techsoe-sentinel/reports"),
            rules_paths: vec![PathBuf::from("rules")],
            disabled_rules: Vec::new(),
            sentinel_version: env!("CARGO_PKG_VERSION").to_string(),
            default_mode: RemediationMode::Assisted,
        }
    }
}

/// Bound local dashboard server ready to accept HTTP connections.
pub struct DashboardServer {
    listener: TcpListener,
    config: Arc<DashboardConfig>,
    local_addr: SocketAddr,
}

impl DashboardServer {
    /// Binds the dashboard HTTP server to `config.host:config.port`.
    pub fn bind(config: DashboardConfig) -> Result<Self> {
        let address = format!("{}:{}", config.host, config.port);
        let listener = TcpListener::bind(&address)
            .map_err(|source| DashboardError::Bind { address, source })?;
        let local_addr = listener.local_addr()?;
        Ok(Self {
            listener,
            config: Arc::new(config),
            local_addr,
        })
    }

    /// Returns the actual bound socket address (useful when binding port `0` in tests).
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Returns the human-friendly browser URL (`http://localhost:<port>` when on loopback).
    pub fn display_url(&self) -> String {
        if self.local_addr.ip().is_loopback() {
            format!("http://localhost:{}", self.local_addr.port())
        } else {
            format!("http://{}", self.local_addr)
        }
    }

    /// Handles a single incoming TCP connection (useful for deterministic tests).
    pub fn accept_one(&self) -> Result<()> {
        let (stream, _) = self.listener.accept()?;
        handle_connection(stream, Arc::clone(&self.config));
        Ok(())
    }

    /// Serves incoming requests continuously until the process is interrupted.
    pub fn serve_forever(self) -> Result<()> {
        for incoming in self.listener.incoming() {
            match incoming {
                Ok(stream) => {
                    let cfg = Arc::clone(&self.config);
                    thread::spawn(move || handle_connection(stream, cfg));
                }
                Err(err) => {
                    tracing::warn!(error = %err, "failed to accept dashboard connection");
                }
            }
        }
        Ok(())
    }
}

/// Convenience helper that binds and serves the local dashboard indefinitely.
pub fn serve_dashboard(config: DashboardConfig) -> Result<()> {
    let server = DashboardServer::bind(config)?;
    server.serve_forever()
}

#[derive(Debug, Serialize)]
struct DashboardStatePayload {
    product: &'static str,
    brand: &'static str,
    website: &'static str,
    sentinel_version: String,
    server_time: String,
    report_dir: String,
    default_mode: RemediationMode,
    latest_scan: Option<SecurityReport>,
    latest_verification: Option<VerificationReport>,
    history: RemediationHistory,
    rules_count: usize,
    rules: BTreeMap<String, SecurityRule>,
}

fn handle_connection(mut stream: TcpStream, config: Arc<DashboardConfig>) {
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
    let mut reader = BufReader::new(&stream);

    let mut request_line = String::new();
    if reader.read_line(&mut request_line).is_err() || request_line.trim().is_empty() {
        return;
    }

    // Drain remaining headers cleanly.
    let mut header_line = String::new();
    while let Ok(n) = reader.read_line(&mut header_line) {
        if n == 0 || header_line == "\r\n" || header_line == "\n" {
            break;
        }
        header_line.clear();
    }

    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("/");

    if method != "GET" && method != "HEAD" {
        write_response(
            &mut stream,
            "405 Method Not Allowed",
            "application/json; charset=utf-8",
            r#"{"error":"method not allowed"}"#.as_bytes(),
            method == "HEAD",
        );
        return;
    }

    let (path, query) = split_path_and_query(target);

    match path {
        "/" | "/index.html" => {
            write_response(
                &mut stream,
                "200 OK",
                "text/html; charset=utf-8",
                INDEX_HTML.as_bytes(),
                method == "HEAD",
            );
        }
        "/api/health" => {
            let body = json!({
                "status": "ok",
                "product": branding::PRODUCT_NAME,
                "version": config.sentinel_version,
                "server_time": Utc::now().to_rfc3339(),
            })
            .to_string();
            write_response(
                &mut stream,
                "200 OK",
                "application/json; charset=utf-8",
                body.as_bytes(),
                method == "HEAD",
            );
        }
        "/api/state" => {
            let payload = build_state_payload(&config);
            let body = serde_json::to_string(&payload).unwrap_or_else(|_| "{}".to_string());
            write_response(
                &mut stream,
                "200 OK",
                "application/json; charset=utf-8",
                body.as_bytes(),
                method == "HEAD",
            );
        }
        "/api/remediate" => {
            let (status, body) = build_remediate_response(&config, query);
            write_response(
                &mut stream,
                status,
                "application/json; charset=utf-8",
                body.as_bytes(),
                method == "HEAD",
            );
        }
        _ => {
            write_response(
                &mut stream,
                "404 Not Found",
                "application/json; charset=utf-8",
                r#"{"error":"not found"}"#.as_bytes(),
                method == "HEAD",
            );
        }
    }
}

fn build_state_payload(config: &DashboardConfig) -> DashboardStatePayload {
    let latest_scan_path = config.report_dir.join(LATEST_REPORT_FILENAME);
    let latest_scan = load_report_json(&latest_scan_path).ok();

    let latest_ver_path = config.report_dir.join(LATEST_VERIFICATION_FILENAME);
    let latest_verification = std::fs::read_to_string(&latest_ver_path)
        .ok()
        .and_then(|raw| serde_json::from_str::<VerificationReport>(&raw).ok());

    let history_path = config.report_dir.join(VERIFICATION_HISTORY_FILENAME);
    let history = load_history(&history_path).unwrap_or_default();

    let rule_engine = load_rules_best_effort(&config.rules_paths, &config.disabled_rules);
    let rules: BTreeMap<String, SecurityRule> = rule_engine
        .all()
        .iter()
        .map(|r| (r.id.clone(), r.clone()))
        .collect();

    DashboardStatePayload {
        product: branding::PRODUCT_NAME,
        brand: branding::BRAND,
        website: branding::OFFICIAL_WEBSITE,
        sentinel_version: config.sentinel_version.clone(),
        server_time: Utc::now().to_rfc3339(),
        report_dir: config.report_dir.display().to_string(),
        default_mode: config.default_mode,
        latest_scan,
        latest_verification,
        history,
        rules_count: rules.len(),
        rules,
    }
}

fn build_remediate_response(config: &DashboardConfig, query: &str) -> (&'static str, String) {
    let params = parse_query_params(query);

    let agent = params
        .get("agent")
        .and_then(|s| s.parse::<AiAgent>().ok())
        .unwrap_or(AiAgent::Cursor);

    let mode = match params
        .get("mode")
        .map(|s| s.trim().to_ascii_lowercase())
        .as_deref()
    {
        Some("suggest") => RemediationMode::Suggest,
        Some("assisted") => RemediationMode::Assisted,
        Some("autonomous") => RemediationMode::Autonomous,
        _ => config.default_mode,
    };

    let rule_filter = params
        .get("rule")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let finding_id_filter = params
        .get("finding_id")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let latest_scan_path = config.report_dir.join(LATEST_REPORT_FILENAME);
    let Ok(mut report) = load_report_json(&latest_scan_path) else {
        return (
            "404 Not Found",
            json!({
                "error": "Belum ada laporan scan. Jalankan `techsoe-sentinel scan .` terlebih dahulu."
            })
            .to_string(),
        );
    };

    if let Some(ref target_finding_id) = finding_id_filter {
        report.findings.retain(|f| &f.id == target_finding_id);
        report.total_findings = report.findings.len();
    }

    let rule_engine = load_rules_best_effort(&config.rules_paths, &config.disabled_rules);
    let options = RemediationOptions {
        agent,
        mode,
        rule_filter,
        min_severity: None,
    };

    let plan = generate_remediation_plan(&report, &rule_engine, &options);
    let prompt = render_for_agent(&plan);

    (
        "200 OK",
        json!({
            "agent": agent.as_str(),
            "agent_name": agent.display_name(),
            "mode": mode,
            "total_items": plan.total_items,
            "prompt": prompt,
        })
        .to_string(),
    )
}

fn load_rules_best_effort(paths: &[PathBuf], disabled: &[String]) -> RuleEngine {
    let existing: Vec<PathBuf> = paths.iter().filter(|p| p.exists()).cloned().collect();
    if existing.is_empty() {
        return RuleEngine::default();
    }
    RuleEngine::load_from_paths(&existing, disabled).unwrap_or_default()
}

fn split_path_and_query(target: &str) -> (&str, &str) {
    match target.split_once('?') {
        Some((p, q)) => (p, q),
        None => (target, ""),
    }
}

fn parse_query_params(query: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = match pair.split_once('=') {
            Some((k, v)) => (percent_decode(k), percent_decode(v)),
            None => (percent_decode(pair), String::new()),
        };
        map.insert(k, v);
    }
    map
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 3;
                } else {
                    out.push(b'%');
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn write_response(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &[u8],
    head_only: bool,
) {
    let headers = format!(
        "HTTP/1.1 {status}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store, max-age=0\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Connection: close\r\n\
         \r\n",
        body.len()
    );

    let _ = stream.write_all(headers.as_bytes());
    if !head_only {
        let _ = stream.write_all(body);
    }
    let _ = stream.flush();
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use techsoe_sentinel_core::{
        Confidence, FileLocation, Finding, Language, ReportMetadata, RuleCategory,
        ScannerExecutionStatus, ScannerRunSummary, Severity, StandardsReference,
    };
    use techsoe_sentinel_report::save_report_json;
    use tempfile::tempdir;

    fn http_get(addr: SocketAddr, path: &str) -> String {
        let mut stream = TcpStream::connect(addr).unwrap();
        let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        stream.write_all(req.as_bytes()).unwrap();
        let mut buf = String::new();
        stream.read_to_string(&mut buf).unwrap();
        buf
    }

    #[test]
    fn serves_dashboard_html_state_and_remediation_prompt_live() {
        let dir = tempdir().unwrap();
        let report_dir = dir.path().join("reports");

        let meta = ReportMetadata::new(
            "demo-web",
            PathBuf::from("."),
            "0.1.0",
            "0.1.0",
            4,
            vec![Language::Php],
        );
        let scanners = vec![ScannerRunSummary {
            scanner: "semgrep".to_string(),
            status: ScannerExecutionStatus::Success,
            version: Some("1.90.0".to_string()),
            findings_count: 1,
            duration_ms: 35,
            message: None,
        }];
        let findings = vec![Finding {
            id: "tss-f-sqli-99".to_string(),
            rule_id: "TSS-DB-001".to_string(),
            title: "SQL Injection Prevention".to_string(),
            description: "Unsafe SQL concatenation.".to_string(),
            category: RuleCategory::DatabaseSecurity,
            severity: Severity::Critical,
            confidence: Confidence::High,
            scanner: "semgrep".to_string(),
            location: FileLocation {
                path: PathBuf::from("login.php"),
                start_line: 9,
                end_line: Some(9),
                start_column: None,
                end_column: None,
            },
            evidence: Some("$pdo->query($sql)".to_string()),
            standards: StandardsReference {
                cwe: Some("CWE-89".to_string()),
                owasp_asvs: Some("5.0.0".to_string()),
                ..Default::default()
            },
            remediation_guidance: Some("Use prepared statements.".to_string()),
            verification_status: None,
            detected_at: Utc::now(),
        }];

        let report = SecurityReport::build(meta, scanners, findings);
        save_report_json(&report, &report_dir.join(LATEST_REPORT_FILENAME)).unwrap();

        let cfg = DashboardConfig {
            host: "127.0.0.1".to_string(),
            port: 0,
            report_dir,
            rules_paths: Vec::new(),
            disabled_rules: Vec::new(),
            sentinel_version: "0.1.0".to_string(),
            default_mode: RemediationMode::Assisted,
        };

        let server = DashboardServer::bind(cfg).unwrap();
        let addr = server.local_addr();

        // Spawn a worker handling 3 sequential requests: /, /api/state, /api/remediate
        let handle = thread::spawn(move || {
            for _ in 0..3 {
                server.accept_one().unwrap();
            }
        });

        let html_resp = http_get(addr, "/");
        assert!(html_resp.contains("200 OK"));
        assert!(html_resp.contains("Plus Jakarta Sans"));
        assert!(html_resp.contains("TechSoe Sentinel"));

        let state_resp = http_get(addr, "/api/state");
        assert!(state_resp.contains("200 OK"));
        assert!(state_resp.contains("demo-web"));
        assert!(state_resp.contains("TSS-DB-001"));

        let rem_resp = http_get(
            addr,
            "/api/remediate?agent=cursor&mode=assisted&finding_id=tss-f-sqli-99",
        );
        assert!(rem_resp.contains("200 OK"));
        assert!(rem_resp.contains("Cursor"));
        assert!(rem_resp.contains("@login.php:9"));
        assert!(rem_resp.contains("techsoe-sentinel verify"));

        handle.join().unwrap();
    }
}
