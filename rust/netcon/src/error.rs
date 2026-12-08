use std::fmt;
use std::io;

#[derive(Debug)]
pub struct NetconError {
    message: String,
}

impl NetconError {
    pub fn new(message: impl Into<String>) -> Self {
        Self { message: message.into() }
    }
}

impl fmt::Display for NetconError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for NetconError {}

impl From<io::Error> for NetconError {
    fn from(value: io::Error) -> Self {
        Self::new(value.to_string())
    }
}

impl From<netcon_v4::ProtocolError> for NetconError {
    fn from(value: netcon_v4::ProtocolError) -> Self {
        Self::new(value.to_string())
    }
}
