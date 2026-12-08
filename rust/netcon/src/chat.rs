use std::io;
use std::net::{Shutdown, TcpStream};
use std::sync::mpsc::{Receiver, TryRecvError};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use crossterm::terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen};
use crossterm::ExecutableCommand;
use netcon_v4::{Session, CLOSE, DATA};
use ratatui::layout::{Constraint, Layout};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;
use ratatui::Terminal;

use crate::error::NetconError;
use crate::wire::{spawn_reader, ChatNote, Outbound};

struct Restore;

impl Drop for Restore {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = io::stdout().execute(LeaveAlternateScreen);
    }
}

pub fn chat_session(conn: TcpStream, session: Session, rate: Option<f64>) -> Result<(), NetconError> {
    let _restore = Restore;
    let session = Arc::new(Mutex::new(session));
    let reader = conn.try_clone()?;
    let sender = Outbound::start(Arc::clone(&session), conn.try_clone()?, rate)?;
    let (tx, rx) = std::sync::mpsc::channel();
    spawn_reader(reader, session, tx);
    let mut screen = io::stdout();
    enable_raw_mode()?;
    screen.execute(EnterAlternateScreen)?;
    let backend = ratatui::backend::CrosstermBackend::new(screen);
    let mut terminal = Terminal::new(backend)?;
    run_chat(&mut terminal, &rx, &sender)?;
    drop(terminal);
    drop(_restore);
    shutdown_both(&conn);
    println!("Connection closed.");
    Ok(())
}

fn run_chat(
    terminal: &mut Terminal<ratatui::backend::CrosstermBackend<io::Stdout>>,
    events: &Receiver<ChatNote>,
    sender: &Outbound,
) -> Result<(), NetconError> {
    let mut lines: Vec<(String, String)> = Vec::new();
    let mut draft = String::new();
    let mut local_closed = false;
    let mut peer_closed = false;
    let mut forced = false;
    loop {
        if local_closed && peer_closed || forced {
            draw(terminal, &lines, &draft, local_closed, peer_closed)?;
            break;
        }
        while let Some(note) = next_note(events) {
            match note {
                ChatNote::Peer(text) => lines.push(("peer".to_string(), text)),
                ChatNote::PeerClosed => {
                    peer_closed = true;
                    lines.push(("status".to_string(), "Peer closed.".to_string()));
                }
                ChatNote::Error(text) => {
                    lines.push(("status".to_string(), text));
                    forced = true;
                }
            }
        }
        if let Some(err) = sender.error() {
            if !forced {
                lines.push(("status".to_string(), err));
                forced = true;
            }
        }
        draw(terminal, &lines, &draft, local_closed, peer_closed)?;
        if local_closed && peer_closed || forced {
            break;
        }
        if !event::poll(Duration::from_millis(100))? {
            continue;
        }
        let Event::Key(key) = event::read()? else { continue };
        if key.kind != KeyEventKind::Press {
            continue;
        }
        let control = key.modifiers.contains(KeyModifiers::CONTROL);
        if control && matches!(key.code, KeyCode::Char('c') | KeyCode::Char('C')) {
            if local_closed {
                forced = true;
            } else if let Err(err) = send_close(sender, &mut lines, &mut local_closed) {
                lines.push(("status".to_string(), err.to_string()));
                forced = true;
            }
            continue;
        }
        if key.code == KeyCode::Esc || (control && matches!(key.code, KeyCode::Char('d') | KeyCode::Char('D'))) {
            if let Err(err) = send_close(sender, &mut lines, &mut local_closed) {
                lines.push(("status".to_string(), err.to_string()));
                forced = true;
            }
            continue;
        }
        if local_closed {
            continue;
        }
        match key.code {
            KeyCode::Enter => {
                let text = draft.trim().to_string();
                draft.clear();
                if text.is_empty() {
                    continue;
                }
                if let Err(err) = sender.send(DATA, text.as_bytes()) {
                    lines.push(("status".to_string(), err.to_string()));
                    forced = true;
                    continue;
                }
                lines.push(("you".to_string(), text));
            }
            KeyCode::Backspace => {
                draft.pop();
            }
            KeyCode::Char(ch) if !control && !key.modifiers.contains(KeyModifiers::ALT) && !ch.is_control() => {
                if draft.chars().count() < 500 {
                    draft.push(ch);
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn send_close(sender: &Outbound, lines: &mut Vec<(String, String)>, local_closed: &mut bool) -> Result<(), NetconError> {
    if *local_closed {
        return Ok(());
    }
    sender.send(CLOSE, b"")?;
    *local_closed = true;
    lines.push(("status".to_string(), "You closed.".to_string()));
    Ok(())
}

fn next_note(events: &Receiver<ChatNote>) -> Option<ChatNote> {
    match events.try_recv() {
        Ok(note) => Some(note),
        Err(TryRecvError::Empty) | Err(TryRecvError::Disconnected) => None,
    }
}

fn draw(
    terminal: &mut Terminal<ratatui::backend::CrosstermBackend<io::Stdout>>,
    lines: &[(String, String)],
    draft: &str,
    local_closed: bool,
    peer_closed: bool,
) -> Result<(), NetconError> {
    terminal.draw(|frame| {
        let area = frame.area();
        if area.height < 5 || area.width < 12 {
            frame.render_widget(Paragraph::new("Window too small"), area);
            return;
        }
        let chunks = Layout::vertical([
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Min(1),
            Constraint::Length(1),
            Constraint::Length(1),
        ])
        .split(area);
        frame.render_widget(
            Paragraph::new(Span::styled("EncryDecry chat", Style::new().add_modifier(Modifier::BOLD))),
            chunks[0],
        );
        let status = if local_closed && peer_closed {
            "Both sides closed."
        } else if local_closed {
            "You closed. Waiting for the peer. Ctrl+C leaves now."
        } else if peer_closed {
            "Peer closed. Enter still sends. Ctrl+D closes your side."
        } else {
            "Enter sends. Ctrl+D closes your side."
        };
        frame.render_widget(Paragraph::new(status), chunks[1]);
        let body = chunks[2].height as usize;
        let start = lines.len().saturating_sub(body);
        let text: Vec<Line> = lines[start..]
            .iter()
            .map(|(kind, text)| {
                let shown = if kind == "you" {
                    format!("You: {text}")
                } else if kind == "peer" {
                    format!("Peer: {text}")
                } else {
                    text.clone()
                };
                Line::from(shown)
            })
            .collect();
        frame.render_widget(Paragraph::new(text), chunks[2]);
        let rule = "─".repeat(area.width as usize);
        frame.render_widget(Paragraph::new(rule), chunks[3]);
        let prompt = if local_closed { String::new() } else { format!("> {draft}") };
        frame.render_widget(Paragraph::new(prompt), chunks[4]);
    })?;
    Ok(())
}

pub fn shutdown_both(stream: &TcpStream) {
    let _ = stream.shutdown(Shutdown::Both);
}
