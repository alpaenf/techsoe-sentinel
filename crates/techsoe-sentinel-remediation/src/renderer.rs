use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use techsoe_sentinel_core::RemediationMode;

use crate::error::{RemediationError, Result};
use crate::model::{AiAgent, RemediationItem, RemediationPlan};

/// Renders a `RemediationPlan` into instructions tailored for the target AI coding agent.
pub fn render_for_agent(plan: &RemediationPlan) -> String {
    match plan.agent {
        AiAgent::Universal => render_universal(plan),
        AiAgent::Codex => render_codex(plan),
        AiAgent::Cursor => render_cursor(plan),
        AiAgent::ClaudeCode => render_claude_code(plan),
        AiAgent::Antigravity => render_antigravity(plan),
    }
}

/// Renders a `RemediationPlan` as pretty-printed JSON.
pub fn render_plan_json(plan: &RemediationPlan) -> Result<String> {
    Ok(serde_json::to_string_pretty(plan)?)
}

/// Writes rendered remediation instructions or JSON to `path`.
pub fn save_remediation_output(content: &str, path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|source| RemediationError::Io {
                path: parent.to_path_buf(),
                source,
            })?;
        }
    }

    fs::write(path, content).map_err(|source| RemediationError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(())
}

fn mode_label(mode: RemediationMode) -> &'static str {
    match mode {
        RemediationMode::Suggest => "suggest (read-only recommendations)",
        RemediationMode::Assisted => "assisted (propose minimal diff for developer approval)",
        RemediationMode::Autonomous => "autonomous (isolated changes + mandatory verification)",
    }
}

fn render_universal(plan: &RemediationPlan) -> String {
    let mut out = String::new();
    write_header(
        &mut out,
        plan,
        "Universal Security Remediation Instructions",
    );
    write_safety_section(&mut out, plan);
    write_items_markdown(&mut out, plan, false);
    write_verification_section(&mut out, plan);
    out
}

fn render_codex(plan: &RemediationPlan) -> String {
    let mut out = String::new();
    write_header(&mut out, plan, "OpenAI Codex Remediation Task Brief");
    let _ = writeln!(out, "## Agent Protocol (OpenAI Codex)\n");
    let _ = writeln!(
        out,
        "- Follow repository `AGENTS.md` conventions if present."
    );
    let _ = writeln!(
        out,
        "- Scope edits strictly to the file paths listed below; keep patches minimal and reviewable."
    );
    let _ = writeln!(
        out,
        "- After applying fixes, run the project's test suite and `techsoe-sentinel verify`.\n"
    );
    write_safety_section(&mut out, plan);
    write_items_markdown(&mut out, plan, false);
    write_verification_section(&mut out, plan);
    out
}

fn render_cursor(plan: &RemediationPlan) -> String {
    let mut out = String::new();
    write_header(&mut out, plan, "Cursor Security Remediation Prompt");
    let _ = writeln!(out, "## Cursor Agent Instructions\n");
    let _ = writeln!(
        out,
        "- Inspect each referenced `@file` location before proposing edits."
    );
    let _ = writeln!(
        out,
        "- Present minimal, targeted diffs per finding and preserve existing business logic."
    );
    let _ = writeln!(
        out,
        "- Do not suppress linter/scanner rules; verify every change with `techsoe-sentinel verify`.\n"
    );
    write_safety_section(&mut out, plan);
    write_items_markdown(&mut out, plan, true);
    write_verification_section(&mut out, plan);
    out
}

fn render_claude_code(plan: &RemediationPlan) -> String {
    let mut out = String::new();
    write_header(
        &mut out,
        plan,
        "Claude Code Security Remediation Instructions",
    );
    let _ = writeln!(out, "## Claude Code Execution Guidelines\n");
    let _ = writeln!(
        out,
        "- Respect project `CLAUDE.md` guidelines alongside the security boundaries below."
    );
    let _ = writeln!(
        out,
        "- Read the exact lines around every finding before proposing or applying a fix."
    );
    let _ = writeln!(
        out,
        "- Add regression tests for each resolved vulnerability and verify via `techsoe-sentinel verify`.\n"
    );
    write_safety_section(&mut out, plan);
    write_items_markdown(&mut out, plan, false);
    write_verification_section(&mut out, plan);
    out
}

fn render_antigravity(plan: &RemediationPlan) -> String {
    let mut out = String::new();
    write_header(
        &mut out,
        plan,
        "Google Antigravity Security Remediation Workflow",
    );
    let _ = writeln!(out, "## Antigravity Execution Phases\n");
    let _ = writeln!(
        out,
        "1. **Inspect**: Read each target file and confirm surrounding business logic."
    );
    let _ = writeln!(
        out,
        "2. **Remediate**: Apply minimal, standards-based fixes per `TSS-*` rule under active mode boundaries."
    );
    let _ = writeln!(
        out,
        "3. **Test**: Implement and run the recommended regression tests."
    );
    let _ = writeln!(
        out,
        "4. **Verify**: Run `techsoe-sentinel verify` and confirm findings are resolved with zero new regressions.\n"
    );
    write_safety_section(&mut out, plan);
    write_items_markdown(&mut out, plan, false);
    write_verification_section(&mut out, plan);
    out
}

fn write_header(out: &mut String, plan: &RemediationPlan, heading: &str) {
    let _ = writeln!(out, "# {heading}\n");
    let _ = writeln!(
        out,
        "- **Generated by**: {} v{} ({})",
        plan.product, plan.sentinel_version, plan.brand
    );
    let _ = writeln!(out, "- **Website**: {}", plan.website);
    let _ = writeln!(out, "- **Project**: {}", plan.project_name);
    let _ = writeln!(
        out,
        "- **Target Agent**: {} (`{}`)",
        plan.agent.display_name(),
        plan.agent.as_str()
    );
    let _ = writeln!(out, "- **Remediation Mode**: {}", mode_label(plan.mode));
    let _ = writeln!(
        out,
        "- **Total Findings to Remediate**: {}",
        plan.total_items
    );
    let _ = writeln!(
        out,
        "- **Generated At**: {}\n",
        plan.generated_at.to_rfc3339()
    );
}

fn write_safety_section(out: &mut String, plan: &RemediationPlan) {
    let _ = writeln!(out, "## Safety & Permission Boundaries\n");
    for boundary in &plan.safety_boundaries {
        let _ = writeln!(out, "- {boundary}");
    }
    let _ = writeln!(out);
}

fn write_items_markdown(out: &mut String, plan: &RemediationPlan, cursor_at_refs: bool) {
    let _ = writeln!(out, "## Findings to Remediate\n");

    if plan.items.is_empty() {
        let _ = writeln!(
            out,
            "_No matching findings require remediation for the current filters._\n"
        );
        return;
    }

    for (idx, item) in plan.items.iter().enumerate() {
        write_single_item(out, idx + 1, item, cursor_at_refs);
    }
}

fn write_single_item(out: &mut String, index: usize, item: &RemediationItem, cursor_at_refs: bool) {
    let path_str = item.location.path.display().to_string();
    let file_ref = if cursor_at_refs {
        format!("@{path_str}:{}", item.location.start_line)
    } else {
        format!("`{path_str}:{}`", item.location.start_line)
    };

    let _ = writeln!(
        out,
        "### {}. [{}] {} — {}\n",
        index,
        item.severity.as_str().to_uppercase(),
        item.rule_id,
        item.title
    );
    let _ = writeln!(out, "- **Finding ID**: `{}`", item.finding_id);
    let _ = writeln!(out, "- **Location**: {file_ref}");
    let _ = writeln!(
        out,
        "- **Category**: `{}` | **Confidence**: `{}`",
        item.category.as_str(),
        item.confidence.as_str().to_uppercase()
    );

    let mut std_refs = Vec::new();
    if let Some(cwe) = &item.standards.cwe {
        std_refs.push(cwe.clone());
    }
    if let Some(asvs) = &item.standards.owasp_asvs {
        std_refs.push(format!("OWASP ASVS {asvs}"));
    }
    if let Some(top10) = &item.standards.owasp_top10 {
        std_refs.push(format!("OWASP Top 10 {top10}"));
    }
    if let Some(ssdf) = &item.standards.nist_ssdf {
        std_refs.push(format!("NIST SSDF {ssdf}"));
    }
    if !std_refs.is_empty() {
        let _ = writeln!(out, "- **Standards**: {}", std_refs.join(" | "));
    }

    let _ = writeln!(out, "- **Security Impact**: {}", item.security_impact);

    if let Some(evidence) = &item.evidence {
        let _ = writeln!(out, "- **Evidence**: `{evidence}`");
    }

    let _ = writeln!(out, "\n**Remediation Strategy**: `{}`\n", item.strategy);
    let _ = writeln!(out, "{}\n", item.instruction);

    let _ = writeln!(out, "**Fix Requirements**:");
    for req in &item.fix_requirements {
        let _ = writeln!(out, "- {req}");
    }

    let _ = writeln!(out, "\n**Regression Test Recommendations**:");
    for test_rec in &item.regression_test_recommendations {
        let _ = writeln!(out, "- {test_rec}");
    }

    let _ = writeln!(out, "\n**Verification Checklist**:");
    for check in &item.verification_checklist {
        let _ = writeln!(out, "- [ ] {check}");
    }

    if !item.references.is_empty() {
        let _ = writeln!(out, "\n**References**:");
        for reference in &item.references {
            let _ = writeln!(out, "- {reference}");
        }
    }

    let _ = writeln!(out);
}

fn write_verification_section(out: &mut String, plan: &RemediationPlan) {
    let _ = writeln!(out, "## Mandatory Post-Fix Verification\n");
    for step in &plan.global_verification_steps {
        let _ = writeln!(out, "- [ ] {step}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::generator::{generate_remediation_plan, RemediationOptions};
    use chrono::Utc;
    use std::path::PathBuf;
    use techsoe_sentinel_core::{
        Confidence, FileLocation, Finding, Language, ReportMetadata, RuleCategory,
        ScannerExecutionStatus, ScannerRunSummary, SecurityReport, Severity, StandardsReference,
    };
    use techsoe_sentinel_rules::RuleEngine;

    fn demo_report() -> SecurityReport {
        let meta = ReportMetadata::new(
            "demo",
            PathBuf::from("."),
            "0.1.0",
            "0.1.0",
            1,
            vec![Language::Php],
        );
        let scanners = vec![ScannerRunSummary {
            scanner: "semgrep".to_string(),
            status: ScannerExecutionStatus::Success,
            version: Some("1.90.0".to_string()),
            findings_count: 1,
            duration_ms: 10,
            message: None,
        }];
        let findings = vec![Finding {
            id: "tss-f-abc".to_string(),
            rule_id: "TSS-DB-001".to_string(),
            title: "SQL Injection Prevention".to_string(),
            description: "Concatenated SQL query.".to_string(),
            category: RuleCategory::DatabaseSecurity,
            severity: Severity::Critical,
            confidence: Confidence::High,
            scanner: "semgrep".to_string(),
            location: FileLocation {
                path: PathBuf::from("src/login.php"),
                start_line: 12,
                end_line: Some(12),
                start_column: None,
                end_column: None,
            },
            evidence: Some("$pdo->query($sql)".to_string()),
            standards: StandardsReference {
                cwe: Some("CWE-89".to_string()),
                ..Default::default()
            },
            remediation_guidance: Some("Use prepared statements.".to_string()),
            verification_status: None,
            detected_at: Utc::now(),
        }];
        SecurityReport::build(meta, scanners, findings)
    }

    #[test]
    fn renders_all_five_agent_formats_with_mandatory_verification() {
        let report = demo_report();
        let rules = RuleEngine::default();

        for agent in AiAgent::all() {
            let plan = generate_remediation_plan(
                &report,
                &rules,
                &RemediationOptions {
                    agent,
                    mode: RemediationMode::Assisted,
                    ..Default::default()
                },
            );
            let output = render_for_agent(&plan);
            assert!(output.contains("TSS-DB-001"), "missing rule ID for {agent}");
            assert!(
                output.contains("techsoe-sentinel verify"),
                "missing verify instruction for {agent}"
            );
            assert!(
                output.contains(agent.display_name()),
                "missing agent name for {agent}"
            );
        }

        // Cursor format specifically includes @file reference
        let cursor_plan = generate_remediation_plan(
            &report,
            &rules,
            &RemediationOptions {
                agent: AiAgent::Cursor,
                ..Default::default()
            },
        );
        assert!(render_for_agent(&cursor_plan).contains("@src/login.php:12"));
    }
}
