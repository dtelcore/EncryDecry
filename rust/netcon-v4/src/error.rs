use std::fmt;

/// The peer did not follow netcon version 4.
#[derive(Debug)]
pub struct ProtocolError {
    message: String,
    refused: bool,
}

impl ProtocolError {
    pub(crate) fn new(message: impl Into<String>) -> Self {
        Self { message: message.into(), refused: false }
    }

    /// True when the handshake failed the gate, a signature, or authorization.
    pub fn is_refused(&self) -> bool {
        self.refused
    }
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ProtocolError {}

/// The handshake failed the shared-key gate, the signatures, or authorization.
#[derive(Debug)]
pub struct Refused {
    message: String,
}

impl Refused {
    pub(crate) fn new(message: impl Into<String>) -> Self {
        Self { message: message.into() }
    }
}

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Refused {}

impl From<Refused> for ProtocolError {
    fn from(value: Refused) -> Self {
        Self { message: value.message, refused: true }
    }
}
