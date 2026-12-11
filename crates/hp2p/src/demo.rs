//! The small protocol the demo speaks over a session: ping echo and chat.
//!
//! Each application stream starts with one byte that says what it carries:
//! `p` is a ping stream (8-byte counters, echoed back), `c` is a chat stream
//! (messages as a u16 big-endian length and UTF-8 text, one way).
use anyhow::{Result, bail};
use iroh::endpoint::{RecvStream, SendStream};
use web_time::{Duration, Instant};

use crate::Session;

pub const PING: u8 = b'p';
pub const CHAT: u8 = b'c';
const MAX_CHAT: usize = 4096;

/// A stream the other side opened.
pub enum Incoming {
    Ping(SendStream, RecvStream),
    Chat(RecvStream),
}

/// Read the first byte of a stream the other side opened.
pub async fn classify(send: SendStream, mut recv: RecvStream) -> Result<Incoming> {
    let mut kind = [0u8; 1];
    recv.read_exact(&mut kind).await?;
    match kind[0] {
        PING => Ok(Incoming::Ping(send, recv)),
        CHAT => Ok(Incoming::Chat(recv)),
        k => bail!("unknown stream kind {k}"),
    }
}

/// Echo a ping stream until it closes.
pub async fn echo(mut send: SendStream, mut recv: RecvStream) {
    let mut buf = [0u8; 8];
    while recv.read_exact(&mut buf).await.is_ok() {
        if send.write_all(&buf).await.is_err() {
            break;
        }
    }
    let _ = send.finish();
}

/// One long-lived ping stream. It has to survive the move from relay to a direct path.
pub struct Pinger {
    send: SendStream,
    recv: RecvStream,
    next: u64,
}

impl Pinger {
    pub async fn open(s: &Session) -> Result<Self> {
        let (mut send, recv) = s.open().await?;
        send.write_all(&[PING]).await?;
        Ok(Self { send, recv, next: 0 })
    }

    /// Round trip over the session.
    pub async fn ping(&mut self) -> Result<Duration> {
        let i = self.next;
        self.next += 1;
        let t = Instant::now();
        self.send.write_all(&i.to_be_bytes()).await?;
        let mut buf = [0u8; 8];
        self.recv.read_exact(&mut buf).await?;
        if u64::from_be_bytes(buf) != i {
            bail!("echo mismatch");
        }
        Ok(t.elapsed())
    }

    pub fn count(&self) -> u64 {
        self.next
    }
}

/// The sending half of a chat.
pub struct ChatOut(SendStream);

impl ChatOut {
    pub async fn open(s: &Session) -> Result<Self> {
        let (mut send, _recv) = s.open().await?;
        send.write_all(&[CHAT]).await?;
        Ok(Self(send))
    }

    pub async fn send(&mut self, text: &str) -> Result<()> {
        let b = text.as_bytes();
        let b = &b[..b.len().min(MAX_CHAT)];
        self.0.write_all(&(b.len() as u16).to_be_bytes()).await?;
        self.0.write_all(b).await?;
        Ok(())
    }
}

/// Next chat message on an incoming chat stream; `None` when it closes.
pub async fn read_chat(recv: &mut RecvStream) -> Option<String> {
    let mut len = [0u8; 2];
    recv.read_exact(&mut len).await.ok()?;
    let n = u16::from_be_bytes(len) as usize;
    if n > MAX_CHAT {
        return None;
    }
    let mut buf = vec![0u8; n];
    recv.read_exact(&mut buf).await.ok()?;
    Some(String::from_utf8_lossy(&buf).into_owned())
}
