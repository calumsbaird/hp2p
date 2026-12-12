//! hp2p-node: the binary side of HP2P, for demos and tests.
//!
//!   hp2p-node host [--save FILE]
//!       Prints a code and an invite link, waits for the other side, then answers pings
//!       and chat. Lines typed on stdin are sent as chat.
//!   hp2p-node join CODE [--save FILE] [--secs N]
//!       Joins, then pings every 250 ms for N seconds (0 = forever) and prints the route.
//!   hp2p-node connect FILE [--secs N]
//!       Reconnects to a device paired earlier (a file written by --save), with no code.
//!
//! Common options: --worker URL (default $HP2P_WORKER, else hp2p.csbaird.com), --no-webrtc,
//! --no-iroh-direct, --proxy URL, --webrtc-timeout SECONDS, --trace (a TRACE line per ping).
use std::{sync::Arc, time::Duration};

use anyhow::{Context, Result, bail};
use hp2p::{
    Options, PairRecord, Session,
    demo::{self, ChatOut, Incoming, Pinger},
};
use tokio::io::AsyncBufReadExt;

const USAGE: &str = "hp2p-node: pair with another device through an HP2P Worker and talk to it directly.

  hp2p-node host [--save FILE]             print a pairing code and wait
  hp2p-node join CODE [--save FILE] [--secs N]
  hp2p-node connect FILE [--secs N]        reconnect to a saved pairing, no code

Options: --worker URL (or set HP2P_WORKER; default https://hp2p.csbaird.com),
         --no-webrtc, --no-iroh-direct, --proxy URL, --webrtc-timeout SECONDS,
         --trace (print every ping: ms since start, round trip, route, state)";

fn arg_value(args: &[String], name: &str) -> Option<String> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1).cloned())
}

fn save(path: &Option<String>, s: &Session) -> Result<()> {
    if let Some(p) = path {
        let json = serde_json::to_string_pretty(&s.pair_record())?;
        std::fs::write(p, json).with_context(|| format!("writing {p}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600))?;
        }
        println!("SAVED {p} (reconnect later with: hp2p-node connect {p})");
    }
    Ok(())
}

/// Print events, answer pings, print chat, and send stdin lines as chat.
fn serve(s: Arc<Session>) {
    let ev = s.clone();
    tokio::spawn(async move {
        while let Some(e) = ev.next_event().await {
            println!("[{}] {e}", ev.role);
        }
    });
    let acc = s.clone();
    tokio::spawn(async move {
        while let Some((send, recv)) = acc.accept().await {
            tokio::spawn(async move {
                match demo::classify(send, recv).await {
                    Ok(Incoming::Ping(send, recv)) => demo::echo(send, recv).await,
                    Ok(Incoming::Chat(mut recv)) => {
                        while let Some(m) = demo::read_chat(&mut recv).await {
                            println!("CHAT {m}");
                        }
                    }
                    Ok(Incoming::File(send, mut recv)) => match demo::read_file_header(&mut recv).await {
                        Ok(h) => match demo::receive_file(send, recv, h.size, false, |_| {}).await {
                            Ok((_, d)) => println!("FILE {} {} bytes in {} ms", h.name, h.size, d.as_millis()),
                            Err(e) => eprintln!("file {}: {e:#}", h.name),
                        },
                        Err(e) => eprintln!("file: {e:#}"),
                    },
                    Err(e) => eprintln!("stream: {e:#}"),
                }
            });
        }
    });
    tokio::spawn(async move {
        let mut lines = tokio::io::BufReader::new(tokio::io::stdin()).lines();
        let mut out: Option<ChatOut> = None;
        while let Ok(Some(line)) = lines.next_line().await {
            // "/speed 16" sends a 16 MB speed test instead of a chat line.
            if let Some(mb) = line.strip_prefix("/speed ").and_then(|x| x.trim().parse::<usize>().ok()) {
                let data = vec![0u8; mb << 20];
                let name = format!("{}-{mb}MB", demo::SPEED_TEST_PREFIX);
                match demo::send_file(&s, &name, &data, |_| {}).await {
                    Ok(d) => println!("SENT {mb} MB in {} ms", d.as_millis()),
                    Err(e) => eprintln!("speed: {e:#}"),
                }
                continue;
            }
            if out.is_none() {
                out = ChatOut::open(&s).await.ok();
            }
            if let Some(o) = out.as_mut() {
                if o.send(&line).await.is_err() {
                    out = None;
                }
            }
        }
    });
}

async fn ping_loop(s: &Session, secs: u64, trace: bool) -> Result<()> {
    let mut p = Pinger::open(s).await?;
    let start = std::time::Instant::now();
    while secs == 0 || start.elapsed() < Duration::from_secs(secs) {
        let rtt = p.ping().await?;
        let i = p.count() - 1;
        if trace {
            // One line a ping, for the NAT tests (test/nat): when it was answered, its round
            // trip, the route under it and the session's state.
            println!(
                "TRACE {} {:.1} {} {}",
                start.elapsed().as_millis(),
                rtt.as_secs_f64() * 1000.0,
                s.current_route().0,
                s.state().as_str()
            );
        }
        if i % 8 == 0 {
            let (route, path_rtt) = s.current_route();
            println!(
                "[join] ping {i}: {:.1} ms round trip, route {route}, path rtt {:?}",
                rtt.as_secs_f64() * 1000.0,
                path_rtt
            );
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    println!("RESULT pings={} route={} report={}", p.count(), s.current_route().0, serde_json::to_string(&s.report())?);
    Ok(())
}

async fn run_session(s: Session, secs: u64, trace: bool) -> Result<()> {
    let s = Arc::new(s);
    serve(s.clone());
    if s.role == "join" {
        ping_loop(&s, secs, trace).await
    } else {
        // The host stays up until the other side closes.
        let _ = s.conn.closed().await;
        println!("CLOSED");
        Ok(())
    }
}

fn main() {
    // Exit straight away when done: the stdin reader would otherwise keep the runtime up.
    let rt = tokio::runtime::Runtime::new().expect("runtime");
    let args: Vec<String> = std::env::args().collect();
    let code = match rt.block_on(run()) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("error: {e:#}");
            // Report it to the Worker's telemetry (see hp2p::errors; HP2P_NO_ERROR_REPORTS=1 turns it off).
            // Mistyped commands are not errors worth reporting.
            let msg = format!("{e}");
            let cmd = args.iter().skip(1).find(|a| ["host", "join", "connect"].contains(&a.as_str()));
            let Some(cmd) = cmd.filter(|_| !msg.starts_with("unknown command") && !msg.starts_with("usage")) else {
                std::process::exit(1);
            };
            let worker = arg_value(&args, "--worker")
                .or_else(|| std::env::var("HP2P_WORKER").ok().filter(|w| !w.is_empty()))
                .unwrap_or(hp2p::DEFAULT_WORKER.into());
            let stage = hp2p::errors::stage_of(&e, "local");
            let r = hp2p::errors::ErrorReport::new(&format!("node.{cmd}"), "node", stage, &e);
            let _ = rt.block_on(async { tokio::time::timeout(Duration::from_secs(3), hp2p::errors::report(&worker, r)).await });
            1
        }
    };
    std::process::exit(code);
}

async fn run() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "warn".into()))
        .with_writer(std::io::stderr)
        .init();
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        None | Some("-h" | "--help" | "help") => {
            println!("{USAGE}");
            return Ok(());
        }
        Some("-V" | "--version") => {
            println!("hp2p-node {}", env!("CARGO_PKG_VERSION"));
            return Ok(());
        }
        _ => {}
    }
    let worker = arg_value(&args, "--worker")
        .or_else(|| std::env::var("HP2P_WORKER").ok().filter(|w| !w.is_empty()))
        .unwrap_or(hp2p::DEFAULT_WORKER.into());
    let mut opts = Options::new(worker);
    opts.webrtc = !args.iter().any(|a| a == "--no-webrtc");
    opts.iroh_direct = !args.iter().any(|a| a == "--no-iroh-direct");
    opts.proxy = arg_value(&args, "--proxy");
    if let Some(t) = arg_value(&args, "--webrtc-timeout") {
        opts.webrtc_timeout = Duration::from_secs(t.parse()?);
    }
    let save_to = arg_value(&args, "--save");
    let trace = args.iter().any(|a| a == "--trace");
    let secs: u64 = arg_value(&args, "--secs").unwrap_or("25".into()).parse()?;
    match args.get(1).map(String::as_str) {
        Some("host") => {
            let base = opts.worker.trim_end_matches('/').to_string();
            let h = hp2p::host(opts).await?;
            println!("CODE {}", h.code);
            println!("LINK {base}/#{}", h.code);
            let s = h.wait().await?;
            save(&save_to, &s)?;
            run_session(s, secs, trace).await
        }
        Some("join") => {
            let Some(code) = args.get(2) else { bail!("usage: hp2p-node join CODE") };
            let s = hp2p::join(opts, code).await?;
            save(&save_to, &s)?;
            run_session(s, secs, trace).await
        }
        Some("connect") => {
            let Some(path) = args.get(2) else { bail!("usage: hp2p-node connect FILE") };
            let rec: PairRecord = serde_json::from_str(&std::fs::read_to_string(path)?)?;
            if arg_value(&args, "--worker").is_none() {
                opts.worker = rec.worker.clone();
            }
            println!("RECONNECTING as {} to {}", rec.role, &rec.peer[..8]);
            let s = hp2p::reconnect(opts, &rec).await?;
            run_session(s, secs, trace).await
        }
        _ => bail!("unknown command\n\n{USAGE}"),
    }
}
