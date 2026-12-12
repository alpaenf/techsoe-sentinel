//! Security reporting engine supporting Terminal, JSON, and SARIF 2.1.0 output (PRD Section 6.6).

pub mod error;
pub mod json;
pub mod sarif;
pub mod terminal;

pub use error::{ReportError, Result};
pub use json::{load_report_json, render_json, save_report_json};
pub use sarif::render_sarif;
pub use terminal::render_terminal;
