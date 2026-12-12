use thiserror::Error;

pub type Result<T> = std::result::Result<T, ScannerError>;

#[derive(Debug, Error)]
pub enum ScannerError {
    #[error("failed to parse output from scanner '{scanner}': {message}")]
    ParseOutput { scanner: String, message: String },

    #[error("scanner '{scanner}' execution error: {message}")]
    Execution { scanner: String, message: String },
}
