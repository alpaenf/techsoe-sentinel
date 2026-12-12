use std::fmt;
use std::str::FromStr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use techsoe_sentinel_core::{
    Confidence, FileLocation, RemediationMode, RuleCategory, Severity, StandardsReference,
};

use crate::error::RemediationError;

/// Supported AI coding agent instruction formats (PRD Section 6.4).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AiAgent {
    #[default]
    Universal,
    Codex,
    Cursor,
    ClaudeCode,
    Antigravity,
}

impl AiAgent {
    pub fn as_str(&self) -> &'static str {
        match self {
            AiAgent::Universal => "universal",
            AiAgent::Codex => "codex",
            AiAgent::Cursor => "cursor",
            AiAgent::ClaudeCode => "claude-code",
            AiAgent::Antigravity => "antigravity",
        }
    }

    pub fn display_name(&self) -> &'static str {
        match self {
            AiAgent::Universal => "Universal AI Coding Agent",
            AiAgent::Codex => "OpenAI Codex",
            AiAgent::Cursor => "Cursor",
            AiAgent::ClaudeCode => "Claude Code",
            AiAgent::Antigravity => "Google Antigravity",
        }
    }

    pub fn all() -> [AiAgent; 5] {
        [
            AiAgent::Universal,
            AiAgent::Codex,
            AiAgent::Cursor,
            AiAgent::ClaudeCode,
            AiAgent::Antigravity,
        ]
    }
}

impl fmt::Display for AiAgent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for AiAgent {
    type Err = RemediationError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "universal" | "generic" => Ok(AiAgent::Universal),
            "codex" | "openai-codex" => Ok(AiAgent::Codex),
            "cursor" => Ok(AiAgent::Cursor),
            "claude-code" | "claudecode" | "claude" => Ok(AiAgent::ClaudeCode),
            "antigravity" | "google-antigravity" => Ok(AiAgent::Antigravity),
            other => Err(RemediationError::UnsupportedAgent(other.to_string())),
        }
    }
}

/// Structured remediation specification for a single normalized finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemediationItem {
    pub finding_id: String,
    pub rule_id: String,
    pub title: String,
    pub category: RuleCategory,
    pub severity: Severity,
    pub confidence: Confidence,
    pub location: FileLocation,
    pub security_impact: String,
    pub standards: StandardsReference,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<String>,
    pub strategy: String,
    pub instruction: String,
    pub fix_requirements: Vec<String>,
    pub regression_test_recommendations: Vec<String>,
    pub verification_checklist: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub references: Vec<String>,
}

/// Complete AI remediation plan generated locally from a `SecurityReport`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemediationPlan {
    pub product: String,
    pub brand: String,
    pub website: String,
    pub sentinel_version: String,
    pub project_name: String,
    pub generated_at: DateTime<Utc>,
    pub agent: AiAgent,
    pub mode: RemediationMode,
    pub safety_boundaries: Vec<String>,
    pub total_items: usize,
    pub items: Vec<RemediationItem>,
    pub global_verification_steps: Vec<String>,
}
