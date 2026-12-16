use thiserror::Error;

#[derive(Debug, Error)]
pub enum AnalystError {
    #[error("the analyst is off; an admin turns it on in the [analyst] section of config.toml")]
    Disabled,
    #[error("{0}")]
    Config(String),
    #[error("the model endpoint {0} is not in analyst.allowed_endpoints")]
    NotAllowed(String),
    #[error("the analyst is busy with other questions; try again in a moment")]
    Busy,
    #[error("you already have a question running; wait for its answer")]
    UserBusy,
    #[error("the model did not answer within the time limit")]
    Timeout,
    #[error("{0}")]
    Unreachable(String),
    #[error("the model server answered {0}: {1}")]
    Status(u16, String),
    #[error("the model server sent something unexpected: {0}")]
    BadResponse(String),
    #[error("database: {0}")]
    Db(#[from] rusqlite::Error),
}
