use std::path::Path;
use std::process::Command;
use std::time::Instant;

use crate::error::{Result, VerificationError};
use crate::model::{RegressionTestResult, RegressionTestStatus};

const MAX_OUTPUT_EXCERPT_CHARS: usize = 500;

/// Executes an explicit user-provided regression test command directly without invoking
/// a shell interpreter, preventing shell metacharacter injection (PRD Section 14.5).
pub fn run_regression_command(
    command_line: &str,
    working_dir: &Path,
) -> Result<RegressionTestResult> {
    let tokens = split_command_tokens(command_line)?;
    let (program, args) = tokens.split_first().ok_or_else(|| {
        VerificationError::InvalidTestCommand("command cannot be empty".to_string())
    })?;

    let started = Instant::now();
    let output = Command::new(program)
        .args(args)
        .current_dir(working_dir)
        .output();

    let duration_ms = started.elapsed().as_millis() as u64;

    match output {
        Ok(out) => {
            let exit_code = out.status.code();
            let status = if out.status.success() {
                RegressionTestStatus::Passed
            } else {
                RegressionTestStatus::Failed
            };

            let combined = format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            let trimmed = combined.trim();
            let excerpt = if trimmed.is_empty() {
                None
            } else {
                Some(truncate_excerpt(trimmed, MAX_OUTPUT_EXCERPT_CHARS))
            };

            Ok(RegressionTestResult {
                status,
                command: Some(command_line.to_string()),
                exit_code,
                duration_ms,
                output_excerpt: excerpt,
            })
        }
        Err(err) => Ok(RegressionTestResult {
            status: RegressionTestStatus::Failed,
            command: Some(command_line.to_string()),
            exit_code: None,
            duration_ms,
            output_excerpt: Some(format!("failed to launch '{program}': {err}")),
        }),
    }
}

fn truncate_excerpt(s: &str, max_chars: usize) -> String {
    let mut chars = s.chars();
    let collected: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{collected}...")
    } else {
        collected
    }
}

/// Minimal cross-platform argument splitter supporting single and double quotes.
pub fn split_command_tokens(input: &str) -> Result<Vec<String>> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_single = false;
    let mut in_double = false;

    for ch in input.chars() {
        match ch {
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            c if c.is_whitespace() && !in_single && !in_double => {
                if !current.is_empty() {
                    tokens.push(std::mem::take(&mut current));
                }
            }
            c => current.push(c),
        }
    }

    if in_single || in_double {
        return Err(VerificationError::InvalidTestCommand(
            "unclosed quote in regression test command".to_string(),
        ));
    }

    if !current.is_empty() {
        tokens.push(current);
    }

    if tokens.is_empty() {
        return Err(VerificationError::InvalidTestCommand(
            "command cannot be empty".to_string(),
        ));
    }

    Ok(tokens)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_quoted_arguments_safely() {
        let tokens = split_command_tokens("cargo test --workspace \"my test\"").unwrap();
        assert_eq!(tokens, vec!["cargo", "test", "--workspace", "my test"]);
        assert!(split_command_tokens("   ").is_err());
        assert!(split_command_tokens("pytest \"unclosed").is_err());
    }

    #[test]
    fn nonexistent_test_command_returns_failed_status() {
        let res = run_regression_command("nonexistent-test-runner-xyz", Path::new(".")).unwrap();
        assert_eq!(res.status, RegressionTestStatus::Failed);
        assert!(res.output_excerpt.is_some());
    }
}
