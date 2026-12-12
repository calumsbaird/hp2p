//! The small protocol the demo speaks over a session: ping echo and chat.
//!
//! Each application stream starts with one byte that says what it carries:
//! `p` is a ping stream (8-byte counters, echoed back), `c` is a chat stream
//! (messages as a u16 big-endian length and UTF-8 text, one way), and `f` is a file:
//! a u16 name length, the UTF-8 name, a u64 size, the bytes, then the receiver sends
//! back the u64 count it got. The `hp2p` daemon speaks the same file format.
use anyhow::{Result, bail};
use iroh::endpoint::{RecvStream, SendStream};
use web_time::{Duration, Instant};

use crate::Session;

pub const PING: u8 = b'p';
pub const CHAT: u8 = b'c';
pub const FILE: u8 = b'f';
const MAX_CHAT: usize = 4096;
const MAX_NAME: usize = 255;
const CHUNK: usize = 64 * 1024;
/// A file sent with this name prefix is a speed test: the receiver counts and drops it.
pub const SPEED_TEST_PREFIX: &str = ".hp2p-speedtest";

/// A stream the other side opened.
pub enum Incoming {
    Ping(SendStream, RecvStream),
    Chat(RecvStream),
    File(SendStream, RecvStream),
}

/// Read the first byte of a stream the other side opened.
pub async fn classify(send: SendStream, mut recv: RecvStream) -> Result<Incoming> {
    let mut kind = [0u8; 1];
    recv.read_exact(&mut kind).await?;
    match kind[0] {
        PING => Ok(Incoming::Ping(send, recv)),
        CHAT => Ok(Incoming::Chat(recv)),
        FILE => Ok(Incoming::File(send, recv)),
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
        Ok(Self {
            send,
            recv,
            next: 0,
        })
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

/// Send `data` as a file named `name`. `progress` gets the bytes sent so far, at most
/// every 100 ms. Returns once the other side confirms it has every byte.
pub async fn send_file(
    s: &Session,
    name: &str,
    data: &[u8],
    progress: impl FnMut(u64),
) -> Result<Duration> {
    let (_keep, never) = tokio::sync::watch::channel(false);
    send_file_pausable(s, name, data, progress, never).await
}

/// [`send_file`], held between chunks while `paused` reads true. While held, nothing more
/// goes out on the stream; the session stays up as usual, and the other side just waits.
pub async fn send_file_pausable(
    s: &Session,
    name: &str,
    data: &[u8],
    mut progress: impl FnMut(u64),
    mut paused: tokio::sync::watch::Receiver<bool>,
) -> Result<Duration> {
    let name: String = name.chars().filter(|c| !c.is_control()).collect();
    let mut name = name.as_str();
    while name.len() > MAX_NAME {
        name = &name[..name.floor_char_boundary(MAX_NAME)];
    }
    let t = Instant::now();
    let (mut send, mut recv) = s.open().await?;
    let mut head = vec![FILE];
    head.extend_from_slice(&(name.len() as u16).to_be_bytes());
    head.extend_from_slice(name.as_bytes());
    head.extend_from_slice(&(data.len() as u64).to_be_bytes());
    send.write_all(&head).await?;
    let mut last = Instant::now();
    let mut sent = 0u64;
    for c in data.chunks(CHUNK) {
        while *paused.borrow_and_update() {
            progress(sent);
            if paused.changed().await.is_err() {
                break;
            }
        }
        send.write_all(c).await?;
        sent += c.len() as u64;
        if last.elapsed() >= Duration::from_millis(100) {
            last = Instant::now();
            progress(sent);
        }
    }
    send.finish()?;
    let mut ack = [0u8; 8];
    recv.read_exact(&mut ack).await?;
    if u64::from_be_bytes(ack) != data.len() as u64 {
        bail!(
            "the other side got {} of {} bytes",
            u64::from_be_bytes(ack),
            data.len()
        );
    }
    progress(sent);
    Ok(t.elapsed())
}

/// The start of an incoming file.
pub struct FileHeader {
    pub name: String,
    pub size: u64,
}

impl FileHeader {
    pub fn is_speed_test(&self) -> bool {
        self.name.starts_with(SPEED_TEST_PREFIX)
    }
}

/// Read an incoming file's name and size (after the kind byte).
pub async fn read_file_header(recv: &mut RecvStream) -> Result<FileHeader> {
    let mut len = [0u8; 2];
    recv.read_exact(&mut len).await?;
    let n = u16::from_be_bytes(len) as usize;
    if n > MAX_NAME {
        bail!("file name too long");
    }
    let mut b = vec![0u8; n];
    recv.read_exact(&mut b).await?;
    let mut size = [0u8; 8];
    recv.read_exact(&mut size).await?;
    Ok(FileHeader {
        name: String::from_utf8_lossy(&b).into_owned(),
        size: u64::from_be_bytes(size),
    })
}

/// Read the file's bytes, keeping them unless `keep` is false (a speed test), then confirm
/// the count to the sender. `progress` gets the bytes so far, at most every 100 ms.
pub async fn receive_file(
    mut send: SendStream,
    mut recv: RecvStream,
    size: u64,
    keep: bool,
    mut progress: impl FnMut(u64),
) -> Result<(Vec<u8>, Duration)> {
    let t = Instant::now();
    let mut out = if keep {
        Vec::with_capacity(size as usize)
    } else {
        Vec::new()
    };
    let mut buf = vec![0u8; CHUNK];
    let mut got = 0u64;
    let mut last = Instant::now();
    while got < size {
        let want = ((size - got) as usize).min(CHUNK);
        let Some(n) = recv.read(&mut buf[..want]).await? else {
            break;
        };
        if keep {
            out.extend_from_slice(&buf[..n]);
        }
        got += n as u64;
        if last.elapsed() >= Duration::from_millis(100) {
            last = Instant::now();
            progress(got);
        }
    }
    if got != size {
        bail!("got {got} of {size} bytes");
    }
    send.write_all(&got.to_be_bytes()).await?;
    let _ = send.finish();
    progress(got);
    Ok((out, t.elapsed()))
}
