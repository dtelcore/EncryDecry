mod chat;
mod error;
mod files;
mod wire;

use std::io::{self, Write};
use std::path::PathBuf;
use std::thread;
use std::time::Duration;

use clap::{Parser, Subcommand};
use netcon_v4::{
    connector_fingerprint, connector_keygen, decode_listener_public, encode_connector_public, encode_listener_public,
    listener_keygen, new_psk, parse_psk, show_fingerprint, ConnectorHandshake, ListenerHandshake, ListenerSecret,
};

use crate::error::NetconError;
use crate::files::{
    decode_connector_public, default_known_hosts, pin_listener, read_authorized, read_text, split_address, write_secret,
};

#[derive(Parser)]
#[command(name = "netcon", about = "Encrypted chat, netcon wire version 4.")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Write a listener public key and secret key.
    KeygenListener {
        #[arg(long)]
        public: PathBuf,
        #[arg(long)]
        secret: PathBuf,
        #[arg(long)]
        force: bool,
    },
    /// Write a connector identity.
    KeygenConnector {
        #[arg(long)]
        public: PathBuf,
        #[arg(long)]
        secret: PathBuf,
        #[arg(long)]
        force: bool,
    },
    /// Write a random 256-bit shared key.
    Genpsk {
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        force: bool,
    },
    /// Show the fingerprint of a public key file.
    Fingerprint { path: PathBuf },
    /// Accept one authorized connector and open the chat.
    Listen {
        #[arg(long)]
        secret: PathBuf,
        /// File holding the 64-hex shared key. Without it, a prompt asks.
        #[arg(long)]
        shared_file: Option<PathBuf>,
        /// One nc4: fingerprint per line.
        #[arg(long)]
        authorized: PathBuf,
        #[arg(long, default_value = "127.0.0.1")]
        host: String,
        #[arg(long, default_value_t = 4701)]
        port: u16,
        /// Send this many records per second, padding when idle.
        #[arg(long)]
        rate: Option<f64>,
    },
    /// Connect to a listener and open the chat.
    Connect {
        /// host:port
        address: String,
        #[arg(long)]
        identity: PathBuf,
        #[arg(long)]
        listener_key: PathBuf,
        /// File holding the 64-hex shared key. Without it, a prompt asks.
        #[arg(long)]
        shared_file: Option<PathBuf>,
        #[arg(long, default_value = "~/.encrydecry/netcon4_known_hosts")]
        known_hosts: PathBuf,
        /// Send this many records per second, padding when idle.
        #[arg(long)]
        rate: Option<f64>,
    },
}

fn main() {
    let cli = Cli::parse();
    let result = match cli.command {
        Command::KeygenListener { public, secret, force } => keygen_listener(&public, &secret, force),
        Command::KeygenConnector { public, secret, force } => keygen_connector(&public, &secret, force),
        Command::Genpsk { out, force } => genpsk(&out, force),
        Command::Fingerprint { path } => fingerprint(&path),
        Command::Listen { secret, shared_file, authorized, host, port, rate } => {
            listen(&secret, shared_file.as_deref(), &authorized, &host, port, rate)
        }
        Command::Connect { address, identity, listener_key, shared_file, known_hosts, rate } => {
            connect(&address, &identity, &listener_key, shared_file.as_deref(), &known_hosts, rate)
        }
    };
    if let Err(err) = result {
        eprintln!("{err}");
        std::process::exit(1);
    }
}

fn keygen_listener(public: &std::path::Path, secret: &std::path::Path, force: bool) -> Result<(), NetconError> {
    let (secret_key, lpub) = listener_keygen()?;
    write_secret(secret, &format!("{}\n", secret_key.encode()), force, 0o600)?;
    if let Err(err) = write_public(public, &format!("{}\n", encode_listener_public(&lpub)?), force) {
        if !force {
            let _ = std::fs::remove_file(secret);
        }
        return Err(err);
    }
    println!("Wrote {} and {}.", secret.display(), public.display());
    println!("Listener fingerprint {}", show_fingerprint("nl4", &secret_key.fp));
    println!("Give the public file to each connector. Read them the fingerprint over a separate channel.");
    Ok(())
}

fn keygen_connector(public: &std::path::Path, secret: &std::path::Path, force: bool) -> Result<(), NetconError> {
    let secret_key = connector_keygen()?;
    let cpub = secret_key.public_bytes()?;
    write_secret(secret, &format!("{}\n", secret_key.encode()), force, 0o600)?;
    if let Err(err) = write_public(public, &format!("{}\n", encode_connector_public(&cpub)), force) {
        if !force {
            let _ = std::fs::remove_file(secret);
        }
        return Err(err);
    }
    println!("Wrote {} and {}.", secret.display(), public.display());
    println!("Connector fingerprint {}", show_fingerprint("nc4", &connector_fingerprint(&cpub)));
    println!("The listener operator adds that line to the authorized file.");
    Ok(())
}

fn write_public(path: &std::path::Path, text: &str, force: bool) -> Result<(), NetconError> {
    write_secret(path, text, force, 0o644)
}

fn genpsk(out: &std::path::Path, force: bool) -> Result<(), NetconError> {
    write_secret(out, &format!("{}\n", new_psk()?), force, 0o600)?;
    println!("Wrote {}. Both sides need the same file. Move it only over a channel you trust.", out.display());
    Ok(())
}

fn fingerprint(path: &std::path::Path) -> Result<(), NetconError> {
    let text = read_text(path)?;
    if text.starts_with("nl4.") {
        let lpub = decode_listener_public(&text)?;
        println!("{}", show_fingerprint("nl4", &netcon_v4::listener_fingerprint(&lpub)));
    } else if text.starts_with("nc4.") {
        let cpub = decode_connector_public(&text)?;
        println!("{}", show_fingerprint("nc4", &connector_fingerprint(&cpub)));
    } else {
        return Err(NetconError::new("This is not a netcon version 4 public key."));
    }
    Ok(())
}

fn listen(
    secret_path: &std::path::Path,
    shared_file: Option<&std::path::Path>,
    authorized_path: &std::path::Path,
    host: &str,
    port: u16,
    rate: Option<f64>,
) -> Result<(), NetconError> {
    check_rate(rate)?;
    let secret = ListenerSecret::decode(&read_text(secret_path)?)?;
    let fingerprint = show_fingerprint("nl4", &secret.fp);
    let psk = shared(shared_file)?;
    let authorized = read_authorized(authorized_path)?;
    let mut handshake = ListenerHandshake::new(secret, psk, authorized)?;
    let listener = wire::listen_one(host, port)?;
    println!("Listening on {host}:{port}. Waiting for one connection. Listener fingerprint {fingerprint}");
    io::stdout().flush()?;
    let mut failures = 0u32;
    loop {
        let (mut conn, addr) = listener.accept()?;
        let who = format!("{}:{}", addr.ip(), addr.port());
        match wire::accept_handshake(&mut conn, &mut handshake) {
            Ok((session, peer)) => {
                conn.set_read_timeout(None)?;
                conn.set_write_timeout(None)?;
                println!("Accepted {} from {who}. Opening the chat.", show_fingerprint("nc4", &peer));
                io::stdout().flush()?;
                let result = chat::chat_session(conn, session, rate);
                return result;
            }
            Err(err) if err.refused => {
                failures += 1;
                let wait = if failures >= 6 { 60 } else { 1u64 << failures };
                eprintln!("Refused {who}: {} Next handshake in {wait} s.", err.message);
                thread::sleep(Duration::from_secs(wait));
            }
            Err(err) => {
                eprintln!("Refused {who}: {}", err.message);
            }
        }
    }
}

fn connect(
    address: &str,
    identity_path: &std::path::Path,
    listener_key: &std::path::Path,
    shared_file: Option<&std::path::Path>,
    known_hosts: &std::path::Path,
    rate: Option<f64>,
) -> Result<(), NetconError> {
    check_rate(rate)?;
    let (host, port) = split_address(address)?;
    let identity = netcon_v4::ConnectorSecret::decode(&read_text(identity_path)?)?;
    let lpub = decode_listener_public(&read_text(listener_key)?)?;
    let psk = shared(shared_file)?;
    let shown = show_fingerprint("nl4", &netcon_v4::listener_fingerprint(&lpub));
    let known = expand_known(known_hosts);
    pin_listener(&known, &format!("{host}:{port}"), &shown)?;
    let mut handshake = ConnectorHandshake::new(identity, psk, lpub)?;
    let (conn, session) = wire::connect_handshake(&format!("{host}:{port}"), &mut handshake)?;
    conn.set_read_timeout(None)?;
    conn.set_write_timeout(None)?;
    println!("Connected to {host}:{port}. Opening the chat.");
    io::stdout().flush()?;
    chat::chat_session(conn, session, rate)
}

fn check_rate(rate: Option<f64>) -> Result<(), NetconError> {
    if let Some(rate) = rate {
        if rate <= 0.0 {
            return Err(NetconError::new("The rate must be above zero."));
        }
    }
    Ok(())
}

fn shared(path: Option<&std::path::Path>) -> Result<Vec<u8>, NetconError> {
    let text = if let Some(path) = path {
        read_text(path)?
    } else {
        rpassword::prompt_password("Shared key (64 hex characters): ")?
    };
    Ok(parse_psk(&text)?)
}

fn expand_known(path: &std::path::Path) -> std::path::PathBuf {
    if path == std::path::Path::new("~/.encrydecry/netcon4_known_hosts") {
        default_known_hosts()
    } else {
        path.to_path_buf()
    }
}
