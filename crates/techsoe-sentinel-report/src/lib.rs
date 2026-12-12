//! Security reporting engine supporting Terminal and JSON output (PRD Section 6.6).

pub mod error;
pub mod json;
pub mod terminal;

pub use error::{ReportError, Result};
pub use json::{load_report_json, render_json, save_report_json};
pub use terminal::render_terminal;
