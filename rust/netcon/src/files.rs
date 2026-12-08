use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use base64::engine::general_purpose::URL_SAFE;
use base64::Engine;
use netcon_v4::{parse_fingerprint, CPUB_LEN};

use crate::error::NetconError;

pub fn read_text(path: &Path) -> Result<String, NetconError> {
    if !path.is_file() {
        return Err(NetconError::new(format!("No such file: {}", path.display())));
    }
    let text = fs::read_to_string(path)?;
    Ok(text.trim().to_string())
}

pub fn write_secret(path: &Path, text: &str, force: bool, mode: u32) -> Result<(), NetconError> {
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    if !force {
        options.create_new(true);
    }
    options.mode(mode);
    let mut file = match options.open(path) {
        Ok(file) => file,
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            return Err(NetconError::new(format!("{} already exists. Pass --force to replace it.", path.display())));
        }
        Err(err) => return Err(err.into()),
    };
    let mut data = text.as_bytes();
    while !data.is_empty() {
        let wrote = file.write(data)?;
        if wrote == 0 {
            return Err(NetconError::new(format!("Could not write {}.", path.display())));
        }
        data = &data[wrote..];
    }
    file.set_permissions(fs::Permissions::from_mode(mode))?;
    Ok(())
}

pub fn read_authorized(path: &Path) -> Result<Vec<Vec<u8>>, NetconError> {
    let mut found = Vec::new();
    for (number, line) in read_text(path)?.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let token = line.split_whitespace().next().unwrap_or(line);
        match parse_fingerprint("nc4", token) {
            Ok(fp) => found.push(fp),
            Err(err) => return Err(NetconError::new(format!("{} line {}: {err}", path.display(), number + 1))),
        }
    }
    if found.is_empty() {
        return Err(NetconError::new(format!("{} lists no connector fingerprints.", path.display())));
    }
    Ok(found)
}

pub fn pin_listener(known_hosts: &Path, address: &str, shown: &str) -> Result<(), NetconError> {
    if let Some(pinned) = known_key(known_hosts, address)? {
        if pinned != shown {
            return Err(NetconError::new(format!(
                "WARNING: the listener key for {address} has changed. Pinned {pinned}, the key file has {shown}. \
                 Someone may have replaced the key file or be intercepting this connection. Refusing. \
                 If the listener really has a new key, confirm its fingerprint with the operator and remove \
                 the {address} line from {}.",
                known_hosts.display()
            )));
        }
        return Ok(());
    }
    remember_key(known_hosts, address, shown)?;
    eprintln!("Pinned {shown} for {address} in {}.", known_hosts.display());
    Ok(())
}

fn known_key(path: &Path, address: &str) -> Result<Option<String>, NetconError> {
    if !path.is_file() {
        return Ok(None);
    }
    for line in fs::read_to_string(path)?.lines() {
        let mut parts = line.split_whitespace();
        if let (Some(host), Some(fp), None) = (parts.next(), parts.next(), parts.next()) {
            if host == address {
                return Ok(Some(fp.to_string()));
            }
        }
    }
    Ok(None)
}

fn remember_key(path: &Path, address: &str, shown: &str) -> Result<(), NetconError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
            fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
        }
    }
    let mut options = OpenOptions::new();
    options.create(true).append(true).mode(0o600);
    let mut file = options.open(path)?;
    file.set_permissions(fs::Permissions::from_mode(0o600))?;
    writeln!(file, "{address} {shown}")?;
    Ok(())
}

pub fn decode_connector_public(text: &str) -> Result<Vec<u8>, NetconError> {
    let body = text.trim();
    let Some(body) = body.strip_prefix("nc4.") else {
        return Err(NetconError::new("This is not a netcon version 4 public key."));
    };
    let pad = (4 - body.len() % 4) % 4;
    let mut padded = body.to_string();
    padded.extend(std::iter::repeat('=').take(pad));
    let raw = URL_SAFE
        .decode(padded)
        .map_err(|_| NetconError::new("This is not a connector public key."))?;
    if raw.len() != CPUB_LEN {
        return Err(NetconError::new("This is not a connector public key."));
    }
    Ok(raw)
}

pub fn default_known_hosts() -> PathBuf {
    let mut path = dirs_home();
    path.push(".encrydecry");
    path.push("netcon4_known_hosts");
    path
}

fn dirs_home() -> PathBuf {
    std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."))
}

pub fn split_address(address: &str) -> Result<(String, u16), NetconError> {
    let (host, port) = address.rsplit_once(':').ok_or_else(|| NetconError::new("The address must look like host:port."))?;
    if host.is_empty() || !port.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(NetconError::new("The address must look like host:port."));
    }
    let port: u16 = port.parse().map_err(|_| NetconError::new("The address must look like host:port."))?;
    Ok((host.to_string(), port))
}
