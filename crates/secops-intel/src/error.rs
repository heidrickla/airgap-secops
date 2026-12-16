#[derive(Debug, thiserror::Error)]
pub enum IntelError {
    /// The value cannot be an IOC of the stated type, or the input is malformed.
    #[error("invalid: {0}")]
    Invalid(String),
    #[error("intel database: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("{path}: {source}")]
    Io {
        path: String,
        source: std::io::Error,
    },
}

pub type Result<T> = std::result::Result<T, IntelError>;
