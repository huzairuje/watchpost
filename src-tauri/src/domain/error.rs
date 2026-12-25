use thiserror::Error;

#[derive(Debug, Error)]
pub enum WatchpostError {
    #[error("database error: {0}")]
    Database(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("platform probe error: {0}")]
    Platform(String),
}
