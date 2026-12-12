//! Verification engine for re-scanning, comparing baseline vs. post-fix findings,
//! running optional regression tests, and recording remediation history (PRD Section 6.5).

pub mod compare;
pub mod error;
pub mod history;
pub mod model;
pub mod regression;
pub mod render;

pub use compare::{compare_reports, verify_with_orchestrator};
pub use error::{Result, VerificationError};
pub use history::{
    append_history, load_history, save_verification_report, HistoryEntry, RemediationHistory,
    LATEST_VERIFICATION_FILENAME, VERIFICATION_HISTORY_FILENAME,
};
pub use model::{
    FindingDiff, RegressionTestResult, RegressionTestStatus, VerificationReport,
};
pub use regression::run_regression_command;
pub use render::{render_verification_json, render_verification_terminal};
