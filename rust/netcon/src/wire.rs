use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use netcon_v4::{
    ConnectorHandshake, ListenerHandshake, ProtocolError, Session, CLOSE, CONFIRM, DATA, M1_LEN, M2_LEN, PAD, RECORD_LEN,
};

use crate::error::NetconError;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

pub struct AcceptError {
    pub message: String,
    pub refused: bool,
}

impl From<ProtocolError> for AcceptError {
    fn from(value: ProtocolError) -> Self {
        Self { refused: value.is_refused(), message: value.to_string() }
    }
}

impl From<std::io::Error> for AcceptError {
    fn from(value: std::io::Error) -> Self {
        Self { refused: false, message: value.to_string() }
    }
}

pub fn listen_one(host: &str, port: u16) -> Result<TcpListener, NetconError> {
    let addr = resolve(host, port)?;
    let socket = socket2::Socket::new(
        socket2::Domain::for_address(addr),
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )?;
    socket.set_reuse_address(true)?;
    socket.bind(&addr.into())?;
    socket.listen(1)?;
    socket.set_nonblocking(false)?;
    Ok(socket.into())
}

pub fn accept_handshake(conn: &mut TcpStream, handshake: &mut ListenerHandshake) -> Result<(Session, Vec<u8>), AcceptError> {
    conn.set_read_timeout(Some(HANDSHAKE_TIMEOUT))?;
    conn.set_write_timeout(Some(HANDSHAKE_TIMEOUT))?;
    let m1 = handshake.start(None)?;
    conn.write_all(&m1)?;
    let m2 = exact(conn, M2_LEN)?;
    let (mut session, peer) = handshake.finish(&m2)?;
    let confirm = ListenerHandshake::confirm(&mut session)?;
    conn.write_all(&confirm)?;
    Ok((session, peer))
}

pub fn connect_handshake(address: &str, handshake: &mut ConnectorHandshake) -> Result<(TcpStream, Session), NetconError> {
    let mut conn = TcpStream::connect(address)?;
    conn.set_read_timeout(Some(HANDSHAKE_TIMEOUT))?;
    conn.set_write_timeout(Some(HANDSHAKE_TIMEOUT))?;
    let m1 = exact(&mut conn, M1_LEN).map_err(|err| NetconError::new(err.message))?;
    let m2 = handshake.respond(&m1)?;
    conn.write_all(&m2)?;
    let record = exact(&mut conn, RECORD_LEN).map_err(|err| NetconError::new(err.message))?;
    let session = handshake.finish(&record)?;
    Ok((conn, session))
}

pub fn exact(stream: &mut TcpStream, count: usize) -> Result<Vec<u8>, AcceptError> {
    let mut buf = vec![0u8; count];
    let mut filled = 0;
    while filled < count {
        match stream.read(&mut buf[filled..]) {
            Ok(0) => return Err(AcceptError { refused: false, message: "The connection closed.".to_string() }),
            Ok(n) => filled += n,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err.into()),
        }
    }
    Ok(buf)
}

fn resolve(host: &str, port: u16) -> Result<SocketAddr, NetconError> {
    let mut addrs = (host, port).to_socket_addrs()?;
    addrs.next().ok_or_else(|| NetconError::new(format!("Could not resolve {host}:{port}.")))
}

pub struct Outbound {
    session: Arc<Mutex<Session>>,
    writer: Arc<Mutex<TcpStream>>,
    queue: Option<Sender<(u8, Vec<u8>)>>,
    error: Arc<Mutex<Option<String>>>,
}

impl Outbound {
    pub fn start(session: Arc<Mutex<Session>>, writer: TcpStream, rate: Option<f64>) -> Result<Self, NetconError> {
        let writer = Arc::new(Mutex::new(writer));
        let error = Arc::new(Mutex::new(None));
        if let Some(rate) = rate {
            if rate <= 0.0 {
                return Err(NetconError::new("The rate must be above zero."));
            }
            let (tx, rx) = mpsc::channel();
            let session_thread = Arc::clone(&session);
            let writer_thread = Arc::clone(&writer);
            let error_thread = Arc::clone(&error);
            thread::spawn(move || run_rate(session_thread, writer_thread, rx, error_thread, rate));
            return Ok(Self { session, writer, queue: Some(tx), error });
        }
        Ok(Self { session, writer, queue: None, error })
    }

    pub fn send(&self, kind: u8, data: &[u8]) -> Result<(), NetconError> {
        if let Some(err) = self.error.lock().expect("sender").clone() {
            return Err(NetconError::new(err));
        }
        if let Some(queue) = &self.queue {
            queue.send((kind, data.to_vec())).map_err(|_| NetconError::new("The connection closed."))?;
            return Ok(());
        }
        let record = self.session.lock().expect("session").seal(kind, data)?;
        self.writer.lock().expect("writer").write_all(&record)?;
        Ok(())
    }

    pub fn error(&self) -> Option<String> {
        self.error.lock().expect("sender").clone()
    }
}

fn run_rate(
    session: Arc<Mutex<Session>>,
    writer: Arc<Mutex<TcpStream>>,
    queue: Receiver<(u8, Vec<u8>)>,
    error: Arc<Mutex<Option<String>>>,
    rate: f64,
) {
    let interval = Duration::from_secs_f64(1.0 / rate);
    let mut due = Instant::now();
    loop {
        let (kind, data) = match queue.try_recv() {
            Ok(item) => item,
            Err(TryRecvError::Empty) => (PAD, Vec::new()),
            Err(TryRecvError::Disconnected) => return,
        };
        let record = match session.lock().expect("session").seal(kind, &data) {
            Ok(record) => record,
            Err(err) => {
                *error.lock().expect("sender") = Some(err.to_string());
                return;
            }
        };
        if let Err(err) = writer.lock().expect("writer").write_all(&record) {
            *error.lock().expect("sender") = Some(err.to_string());
            return;
        }
        if kind == CLOSE {
            return;
        }
        due += interval;
        let now = Instant::now();
        if due > now {
            thread::sleep(due - now);
        }
    }
}

pub fn spawn_reader(mut reader: TcpStream, session: Arc<Mutex<Session>>, events: Sender<ChatNote>) {
    thread::spawn(move || {
        loop {
            let record = match exact(&mut reader, RECORD_LEN) {
                Ok(record) => record,
                Err(err) => {
                    let _ = events.send(ChatNote::Error(err.message));
                    return;
                }
            };
            match session.lock().expect("session").open(&record) {
                Ok((kind, payload)) if kind == DATA => {
                    let text = String::from_utf8_lossy(&payload).into_owned();
                    let _ = events.send(ChatNote::Peer(text));
                }
                Ok((kind, _)) if kind == CLOSE => {
                    let _ = events.send(ChatNote::PeerClosed);
                    return;
                }
                Ok((kind, _)) if kind == PAD || kind == CONFIRM => {}
                Ok(_) => {
                    let _ = events.send(ChatNote::Error("A record was rejected.".to_string()));
                    return;
                }
                Err(err) => {
                    let _ = events.send(ChatNote::Error(err.to_string()));
                    return;
                }
            }
        }
    });
}

pub enum ChatNote {
    Peer(String),
    PeerClosed,
    Error(String),
}
