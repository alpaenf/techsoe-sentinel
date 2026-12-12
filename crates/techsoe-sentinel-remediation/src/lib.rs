//! AI remediation instruction generator and multi-agent renderers for TechSoe Sentinel
//! (PRD Section 6.3, 6.4, and 16).

pub mod error;
pub mod generator;
pub mod model;
pub mod renderer;

pub use error::{RemediationError, Result};
pub use generator::{generate_remediation_plan, RemediationOptions};
pub use model::{AiAgent, RemediationItem, RemediationPlan};
pub use renderer::{render_for_agent, render_plan_json, save_remediation_output};
