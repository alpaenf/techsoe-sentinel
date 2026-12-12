//! Security rules engine, YAML schema, and validation for TechSoe Sentinel.

pub mod engine;
pub mod error;
pub mod schema;
pub mod validator;

pub use engine::{RuleEngine, RuleFilter, RULESET_VERSION};
pub use error::{Result, RuleError};
pub use schema::{
    DetectionEngine, DetectionSpec, RemediationSpec, SecurityRule, VerificationSpec,
};
pub use validator::validate_rule;
