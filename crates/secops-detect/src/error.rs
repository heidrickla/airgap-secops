//! Errors for loading and compiling rules.

#[derive(Debug, thiserror::Error)]
pub enum RuleError {
    /// The YAML does not parse or does not match the rule shape.
    #[error("yaml error at line {line}, column {column}: {message}")]
    Yaml {
        line: usize,
        column: usize,
        message: String,
    },
    /// The YAML parsed but the rule makes no sense (bad condition, unknown selection, bad regex).
    #[error("rule {id}: {message}")]
    Invalid { id: String, message: String },
    #[error("{path}: {source}")]
    Io {
        path: String,
        source: std::io::Error,
    },
    #[error("duplicate rule id {0}")]
    Duplicate(String),
}

impl RuleError {
    pub(crate) fn invalid(id: &str, message: impl Into<String>) -> Self {
        RuleError::Invalid {
            id: id.to_owned(),
            message: message.into(),
        }
    }
}

impl From<serde_yaml_ng::Error> for RuleError {
    fn from(e: serde_yaml_ng::Error) -> Self {
        let (line, column) = e
            .location()
            .map(|l| (l.line(), l.column()))
            .unwrap_or((0, 0));
        RuleError::Yaml {
            line,
            column,
            message: e.to_string(),
        }
    }
}
