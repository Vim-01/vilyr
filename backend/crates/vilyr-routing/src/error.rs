use thiserror::Error;

/// Errors produced by `vilyr-routing`.
#[derive(Debug, Error)]
pub enum RoutingError {
    #[error("invalid routing pattern: {0}")]
    InvalidPattern(String),

    #[error("DNS error: {0}")]
    Dns(String),

    #[error("nftables error: {0}")]
    Nft(String),

    #[error("sysctl error: {0}")]
    Sysctl(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
