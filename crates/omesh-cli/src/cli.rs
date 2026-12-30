//! Zero-dependency CLI argument parser and command dispatcher for `omesh`.

use std::env;
use std::io::IsTerminal;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Command as ProcessCommand, Stdio};
use std::time::Duration;

use iroh_meshd::{
    ContactRecord, DropTicket, IpcRequest, MeshConfig, MeshNode, MessageRecord, NodeStatus,
    TransferRecord, ipc_call,
};
use iroh_transport::PrivacyPolicy;

use crate::web;

pub const DEFAULT_WEB_PORT: u16 = 7474;

/// Parsed CLI command and options.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Up(UpOptions),
    Daemon(DaemonOptions),
    SwarmNode(SwarmNodeOptions),
    Ui(UiOptions),
    Status {
        socket: Option<PathBuf>,
        json: bool,
    },
    Id {
        socket: Option<PathBuf>,
        json: bool,
    },
    Contacts {
        socket: Option<PathBuf>,
        json: bool,
    },
    Send {
        peer: String,
        text: String,
        socket: Option<PathBuf>,
        json: bool,
    },
    SendFile {
        peer: String,
        file_path: PathBuf,
        socket: Option<PathBuf>,
        json: bool,
    },
    Drop {
        file_path: PathBuf,
        socket: Option<PathBuf>,
        json: bool,
    },
    Grab {
        ticket_uri: String,
        dest: Option<PathBuf>,
        socket: Option<PathBuf>,
        json: bool,
    },
    Sync {
        socket: Option<PathBuf>,
        json: bool,
    },
    Handoff {
        socket: Option<PathBuf>,
        iface: Option<String>,
        event: Option<String>,
        json: bool,
    },
    Help,
    Version,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpOptions {
    pub bind: SocketAddr,
    pub data_dir: Option<PathBuf>,
    pub socket: Option<PathBuf>,
    pub name: Option<String>,
    pub passphrase: Option<String>,
    pub swarm_node: bool,
    pub no_relay: bool,
    pub no_lan: bool,
    pub no_open: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaemonOptions {
    pub socket: Option<PathBuf>,
    pub bind: SocketAddr,
    pub no_web: bool,
    pub data_dir: Option<PathBuf>,
    pub name: Option<String>,
    pub passphrase: Option<String>,
    pub swarm_node: bool,
    pub no_relay: bool,
    pub no_lan: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwarmNodeOptions {
    pub data_dir: Option<PathBuf>,
    pub bind: Option<SocketAddr>,
    pub no_relay: bool,
    pub no_lan: bool,
    pub passphrase: Option<String>,
    pub name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UiOptions {
    pub bind: SocketAddr,
    pub uri: Option<String>,
}

pub fn default_web_bind(port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
}

/// Platform-appropriate default data directory (`$OMESH_DATA_DIR`, macOS Application Support, or
/// XDG `~/.local/share/omesh`).
pub fn default_data_dir() -> PathBuf {
    if let Ok(raw) = env::var("OMESH_DATA_DIR")
        && !raw.trim().is_empty()
    {
        return PathBuf::from(raw);
    }

    #[cfg(target_os = "macos")]
    {
        if let Ok(home) = env::var("HOME")
            && !home.is_empty()
        {
            return PathBuf::from(home)
                .join("Library")
                .join("Application Support")
                .join("omesh");
        }
    }

    #[cfg(not(target_os = "macos"))]
    {
        if let Ok(xdg) = env::var("XDG_DATA_HOME")
            && !xdg.trim().is_empty()
        {
            return PathBuf::from(xdg).join("omesh");
        }
        if let Ok(home) = env::var("HOME")
            && !home.is_empty()
        {
            return PathBuf::from(home)
                .join(".local")
                .join("share")
                .join("omesh");
        }
    }

    env::temp_dir().join("omesh")
}

/// Default downloads directory: `~/Downloads/omesh` when `~/Downloads` exists, otherwise
/// `<data_dir>/downloads`.
pub fn default_downloads_dir(data_dir: &Path) -> PathBuf {
    if let Ok(home) = env::var("HOME")
        && !home.is_empty()
    {
        let dl = PathBuf::from(home).join("Downloads");
        if dl.is_dir() {
            return dl.join("omesh");
        }
    }
    data_dir.join("downloads")
}

/// Default Unix IPC socket path (`$OMESH_SOCKET`, `$XDG_RUNTIME_DIR/omesh/meshd.sock`, or
/// `<data_dir>/meshd.sock`).
pub fn default_socket_path(data_dir: &Path) -> PathBuf {
    if let Ok(raw) = env::var("OMESH_SOCKET")
        && !raw.trim().is_empty()
    {
        return PathBuf::from(raw);
    }
    if let Ok(runtime_dir) = env::var("XDG_RUNTIME_DIR")
        && !runtime_dir.trim().is_empty()
    {
        return PathBuf::from(runtime_dir).join("omesh").join("meshd.sock");
    }
    data_dir.join("meshd.sock")
}

fn default_display_name() -> String {
    if let Ok(name) = env::var("OMESH_NAME")
        && !name.trim().is_empty()
    {
        return name.trim().to_string();
    }
    if let Ok(host) = env::var("HOSTNAME")
        && !host.trim().is_empty()
    {
        return host.trim().to_string();
    }
    if let Ok(user) = env::var("USER")
        && !user.trim().is_empty()
    {
        return format!("{user}-omesh");
    }
    "omamobile-node".to_string()
}

/// Parse CLI arguments (excluding `argv[0]`).
pub fn parse_args(args: &[String]) -> std::result::Result<Command, String> {
    if args.is_empty() {
        return Ok(Command::Help);
    }

    // Allow optional leading `--socket <path>` or `--json` before the subcommand.
    let mut global_socket: Option<PathBuf> = None;
    let mut global_json = false;
    let mut idx = 0;

    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "-h" || arg == "--help" || arg == "help" {
            return Ok(Command::Help);
        }
        if arg == "-V" || arg == "--version" || arg == "version" {
            return Ok(Command::Version);
        }
        if let Some(val) = take_opt(args, &mut idx, "--socket")? {
            global_socket = Some(PathBuf::from(val));
            continue;
        }
        if arg == "--json" {
            global_json = true;
            idx += 1;
            continue;
        }
        break;
    }

    if idx >= args.len() {
        return Ok(Command::Help);
    }

    let sub = args[idx].as_str();
    let rest = &args[idx + 1..];

    // Subcommand-level `--help` check.
    if rest.iter().any(|a| a == "-h" || a == "--help") {
        return Ok(Command::Help);
    }

    match sub {
        "up" => parse_up(rest, global_socket),
        "daemon" => parse_daemon(rest, global_socket),
        "swarm-node" => parse_swarm_node(rest),
        "ui" => parse_ui(rest),
        "status" => {
            let (socket, json) = parse_ipc_only(rest, global_socket, global_json)?;
            Ok(Command::Status { socket, json })
        }
        "id" => {
            let (socket, json) = parse_ipc_only(rest, global_socket, global_json)?;
            Ok(Command::Id { socket, json })
        }
        "contacts" => {
            let (socket, json) = parse_ipc_only(rest, global_socket, global_json)?;
            Ok(Command::Contacts { socket, json })
        }
        "send" => parse_send(rest, global_socket, global_json),
        "send-file" => parse_send_file(rest, global_socket, global_json),
        "drop" => parse_drop(rest, global_socket, global_json),
        "grab" => parse_grab(rest, global_socket, global_json),
        "sync" => {
            let (socket, json) = parse_ipc_only(rest, global_socket, global_json)?;
            Ok(Command::Sync { socket, json })
        }
        "handoff" => parse_handoff(rest, global_socket, global_json),
        other => Err(format!(
            "unknown subcommand '{other}'. Run 'omesh --help' for usage."
        )),
    }
}

/// Extract a value for `--flag value` or `--flag=value`, advancing `idx` when matched.
fn take_opt(
    args: &[String],
    idx: &mut usize,
    flag: &str,
) -> std::result::Result<Option<String>, String> {
    let cur = args[*idx].as_str();
    if cur == flag {
        let Some(val) = args.get(*idx + 1) else {
            return Err(format!("flag '{flag}' requires a value"));
        };
        *idx += 2;
        return Ok(Some(val.clone()));
    }
    if let Some(rest) = cur.strip_prefix(flag)
        && let Some(val) = rest.strip_prefix('=')
    {
        if val.is_empty() {
            return Err(format!("flag '{flag}' requires a non-empty value"));
        }
        *idx += 1;
        return Ok(Some(val.to_string()));
    }
    Ok(None)
}

fn parse_socket_addr(raw: &str, flag: &str) -> std::result::Result<SocketAddr, String> {
    raw.parse::<SocketAddr>()
        .map_err(|e| format!("invalid {flag} socket address '{raw}': {e}"))
}

fn parse_port(raw: &str) -> std::result::Result<u16, String> {
    raw.parse::<u16>()
        .map_err(|e| format!("invalid --port '{raw}': {e}"))
}

fn parse_up(args: &[String], global_socket: Option<PathBuf>) -> std::result::Result<Command, String> {
    let mut bind = default_web_bind(DEFAULT_WEB_PORT);
    let mut data_dir = None;
    let mut socket = global_socket;
    let mut name = None;
    let mut passphrase = None;
    let mut swarm_node = false;
    let mut no_relay = false;
    let mut no_lan = false;
    let mut no_open = false;

    let mut i = 0;
    while i < args.len() {
        if let Some(v) = take_opt(args, &mut i, "--bind")? {
            bind = parse_socket_addr(&v, "--bind")?;
        } else if let Some(v) = take_opt(args, &mut i, "--port")? {
            bind = default_web_bind(parse_port(&v)?);
        } else if let Some(v) = take_opt(args, &mut i, "--data-dir")? {
            data_dir = Some(PathBuf::from(v));
        } else if let Some(v) = take_opt(args, &mut i, "--socket")? {
            socket = Some(PathBuf::from(v));
        } else if let Some(v) = take_opt(args, &mut i, "--name")? {
            name = Some(v);
        } else if let Some(v) = take_opt(args, &mut i, "--passphrase")? {
            passphrase = Some(v);
        } else {
            match args[i].as_str() {
                "--swarm-node" => {
                    swarm_node = true;
                    i += 1;
                }
                "--no-relay" => {
                    no_relay = true;
                    i += 1;
                }
                "--no-lan" => {
                    no_lan = true;
                    i += 1;
                }
                "--no-open" => {
                    no_open = true;
                    i += 1;
                }
                other => return Err(format!("unknown argument for 'up': '{other}'")),
            }
        }
    }

    Ok(Command::Up(UpOptions {
        bind,
        data_dir,
        socket,
        name,
        passphrase,
        swarm_node,
        no_relay,
        no_lan,
        no_open,
    }))
}

fn parse_daemon(
    args: &[String],
    global_socket: Option<PathBuf>,
) -> std::result::Result<Command, String> {
    let mut socket = global_socket;
    let mut bind = default_web_bind(DEFAULT_WEB_PORT);
    let mut no_web = false;
    let mut data_dir = None;
    let mut name = None;
    let mut passphrase = None;
    let mut swarm_node = false;
    let mut no_relay = false;
    let mut no_lan = false;

    let mut i = 0;
    while i < args.len() {
        if let Some(v) = take_opt(args, &mut i, "--socket")? {
            socket = Some(PathBuf::from(v));
        } else if let Some(v) = take_opt(args, &mut i, "--bind")? {
            bind = parse_socket_addr(&v, "--bind")?;
        } else if let Some(v) = take_opt(args, &mut i, "--port")? {
            bind = default_web_bind(parse_port(&v)?);
        } else if let Some(v) = take_opt(args, &mut i, "--data-dir")? {
            data_dir = Some(PathBuf::from(v));
        } else if let Some(v) = take_opt(args, &mut i, "--name")? {
            name = Some(v);
        } else if let Some(v) = take_opt(args, &mut i, "--passphrase")? {
            passphrase = Some(v);
        } else {
            match args[i].as_str() {
                "--no-web" => {
                    no_web = true;
                    i += 1;
                }
                "--swarm-node" => {
                    swarm_node = true;
                    i += 1;
                }
                "--no-relay" => {
                    no_relay = true;
                    i += 1;
                }
                "--no-lan" => {
                    no_lan = true;
                    i += 1;
                }
                other => return Err(format!("unknown argument for 'daemon': '{other}'")),
            }
        }
    }

    Ok(Command::Daemon(DaemonOptions {
        socket,
        bind,
        no_web,
        data_dir,
        name,
        passphrase,
        swarm_node,
        no_relay,
        no_lan,
    }))
}

fn parse_swarm_node(args: &[String]) -> std::result::Result<Command, String> {
    let mut data_dir = None;
    let mut bind = None;
    let mut no_relay = false;
    let mut no_lan = false;
    let mut passphrase = None;
    let mut name = None;

    let mut i = 0;
    while i < args.len() {
        if let Some(v) = take_opt(args, &mut i, "--data-dir")? {
            data_dir = Some(PathBuf::from(v));
        } else if let Some(v) = take_opt(args, &mut i, "--bind")? {
            bind = Some(parse_socket_addr(&v, "--bind")?);
        } else if let Some(v) = take_opt(args, &mut i, "--passphrase")? {
            passphrase = Some(v);
        } else if let Some(v) = take_opt(args, &mut i, "--name")? {
            name = Some(v);
        } else {
            match args[i].as_str() {
                "--no-relay" => {
                    no_relay = true;
                    i += 1;
                }
                "--no-lan" => {
                    no_lan = true;
                    i += 1;
                }
                other => return Err(format!("unknown argument for 'swarm-node': '{other}'")),
            }
        }
    }

    Ok(Command::SwarmNode(SwarmNodeOptions {
        data_dir,
        bind,
        no_relay,
        no_lan,
        passphrase,
        name,
    }))
}

fn parse_ui(args: &[String]) -> std::result::Result<Command, String> {
    let mut bind = default_web_bind(DEFAULT_WEB_PORT);
    let mut uri = None;

    let mut i = 0;
    while i < args.len() {
        if let Some(v) = take_opt(args, &mut i, "--bind")? {
            bind = parse_socket_addr(&v, "--bind")?;
        } else if let Some(v) = take_opt(args, &mut i, "--port")? {
            bind = default_web_bind(parse_port(&v)?);
        } else if args[i].starts_with('-') {
            return Err(format!("unknown argument for 'ui': '{}'", args[i]));
        } else if uri.is_none() {
            uri = Some(args[i].clone());
            i += 1;
        } else {
            return Err(format!("unexpected positional argument for 'ui': '{}'", args[i]));
        }
    }

    Ok(Command::Ui(UiOptions { bind, uri }))
}

fn parse_ipc_only(
    args: &[String],
    mut socket: Option<PathBuf>,
    mut json: bool,
) -> std::result::Result<(Option<PathBuf>, bool), String> {
    let mut i = 0;
    while i < args.len() {
        if let Some(v) = take_opt(args, &mut i, "--socket")? {
            socket = Some(PathBuf::from(v));
        } else if args[i] == "--json" {
            json = true;
            i += 1;
        } else {
            return Err(format!("unexpected argument: '{}'", args[i]));
        }
    }
    Ok((socket, json))
}

fn parse_send(
    args: &[String],
    mut socket: Option<PathBuf>,
    mut json: bool,
) -> std::result::Result<Command, String> {
    let mut positional = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if let Some(v) = take_opt(args, &mut i, "--socket")? {
            socket = Some(PathBuf::from(v));
        } else if args[i] == "--json" {
            json = true;
            i += 1;
        } else if args[i] == "--" {
            positional.extend(args[i + 1..].iter().cloned());
            break;
        } else if args[i].starts_with('-') && positional.is_empty() {
            return Err(format!("unknown argument for 'send': '{}'", args[i]));
        } else {
            positional.push(args[i].clone());
            i += 1;
        }
    }
    if positional.len() < 2 {
        return Err("usage: omesh send <peer> <text...> [--socket <path>]".to_string());
    }
    let peer = positional.remove(0);
    let text = positional.join(" ");
    Ok(Command::Send {
        peer,
        text,
        socket,
        json,
    })
}

fn parse_send_file(
    args: &[String],
    mut socket: Option<PathBuf>,
    mut json: bool,
) -> std::result::Result<Command, String> {
    let mut positional = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if let Some(v) = take_opt(args, &mut i, "--socket")? {
            socket = Some(PathBuf::from(v));
        } else if args[i] == "--json" {
            json = true;
            i += 1;
        } else if args[i].starts_with('-') {
            return Err(format!("unknown argument for 'send-file': '{}'", args[i]));
        } else {
            positional.push(args[i].clone());
            i += 1;
        }
    }
    if positional.len() != 2 {
        return Err("usage: omesh send-file <peer> <file-path> [--socket <path>]".to_string());
    }
    Ok(Command::SendFile {
        peer: positional[0].clone(),
        file_path: PathBuf::from(&positional[1]),
        socket,
        json,
    })
}

fn parse_drop(
    args: &[String],
    mut socket: Option<PathBuf>,
    mut json: bool,
) -> std::result::Result<Command, String> {
    let mut file_path = None;
    let mut i = 0;
    while i < args.len() {
        if let Some(v) = take_opt(args, &mut i, "--socket")? {
            socket = Some(PathBuf::from(v));
        } else if args[i] == "--json" {
            json = true;
            i += 1;
        } else if args[i].starts_with('-') {
            return Err(format!("unknown argument for 'drop': '{}'", args[i]));
        } else if file_path.is_none() {
            file_path = Some(PathBuf::from(&args[i]));
            i += 1;
        } else {
            return Err(format!("unexpected extra argument for 'drop': '{}'", args[i]));
        }
    }
    let Some(file_path) = file_path else {
        return Err("usage: omesh drop <file-path> [--socket <path>]".to_string());
    };
    Ok(Command::Drop {
        file_path,
        socket,
        json,
    })
}

fn parse_grab(
    args: &[String],
    mut socket: Option<PathBuf>,
    mut json: bool,
) -> std::result::Result<Command, String> {
    let mut ticket_uri = None;
    let mut dest = None;
    let mut i = 0;
    while i < args.len() {
        if let Some(v) = take_opt(args, &mut i, "--socket")? {
            socket = Some(PathBuf::from(v));
        } else if let Some(v) = take_opt(args, &mut i, "--dest")? {
            dest = Some(PathBuf::from(v));
        } else if args[i] == "--json" {
            json = true;
            i += 1;
        } else if args[i].starts_with('-') {
            return Err(format!("unknown argument for 'grab': '{}'", args[i]));
        } else if ticket_uri.is_none() {
            ticket_uri = Some(args[i].clone());
            i += 1;
        } else {
            return Err(format!("unexpected extra argument for 'grab': '{}'", args[i]));
        }
    }
    let Some(ticket_uri) = ticket_uri else {
        return Err("usage: omesh grab <ticket-uri> [--dest <dir>] [--socket <path>]".to_string());
    };
    Ok(Command::Grab {
        ticket_uri,
        dest,
        socket,
        json,
    })
}

fn parse_handoff(
    args: &[String],
    mut socket: Option<PathBuf>,
    mut json: bool,
) -> std::result::Result<Command, String> {
    let mut iface = None;
    let mut event = None;
    let mut i = 0;
    while i < args.len() {
        if let Some(v) = take_opt(args, &mut i, "--socket")? {
            socket = Some(PathBuf::from(v));
        } else if let Some(v) = take_opt(args, &mut i, "--iface")? {
            iface = Some(v);
        } else if let Some(v) = take_opt(args, &mut i, "--event")? {
            event = Some(v);
        } else if args[i] == "--json" {
            json = true;
            i += 1;
        } else {
            return Err(format!("unknown argument for 'handoff': '{}'", args[i]));
        }
    }
    Ok(Command::Handoff {
        socket,
        iface,
        event,
        json,
    })
}

pub fn help_text() -> String {
    format!(
        "omesh {} — Omamobile Iroh Post-Quantum P2P Chat, File Drop & Blind Swarm CLI\n\
\n\
USAGE:\n\
    omesh <SUBCOMMAND> [OPTIONS]\n\
\n\
DAEMON & NODE SUBCOMMANDS:\n\
    up          Start MeshNode + Unix IPC + embedded Session-style dark Web UI\n\
                [--bind 127.0.0.1:7474] [--port 7474] [--data-dir <dir>]\n\
                [--socket <path>] [--name <name>] [--passphrase <p>]\n\
                [--swarm-node] [--no-relay] [--no-lan] [--no-open]\n\
    daemon      Headless/OS daemon mode (also serves Web UI unless --no-web)\n\
                [--socket /run/omesh/meshd.sock] [--bind 127.0.0.1:7474]\n\
                [--port 7474] [--no-web] [--data-dir <dir>] [--name <name>]\n\
                [--passphrase <p>] [--swarm-node] [--no-relay] [--no-lan]\n\
    swarm-node  Run a dedicated zero-knowledge blind swarm mailbox server\n\
                [--data-dir /var/lib/omesh-swarm] [--bind <iroh-udp-addr>]\n\
                [--name <name>] [--passphrase <p>] [--no-relay] [--no-lan]\n\
    ui          Open local Web UI (starts 'up' automatically if not running)\n\
                [--bind 127.0.0.1:7474] [--port 7474] [<uri>]\n\
\n\
CLIENT SUBCOMMANDS (via running daemon Unix IPC socket):\n\
    status      Show live node status, transports, LAN peers & swarm stats [--json]\n\
    id          Print local Endpoint ID and omesh://peer/... Share URI [--json]\n\
    contacts    List encrypted contacts [--json]\n\
    send        Send an E2EE text message: omesh send <peer> <text...>\n\
    send-file   Send a resumable BLAKE3 file: omesh send-file <peer> <file-path>\n\
    drop        Create a pure-Iroh file drop ticket: omesh drop <file-path>\n\
    grab        Download a verified file ticket: omesh grab <ticket-uri> [--dest <dir>]\n\
    sync        Trigger immediate blind swarm inbox sync\n\
    handoff     Trigger immediate transport cascade re-probe [--iface <if>] [--event <ev>]\n\
\n\
GLOBAL OPTIONS:\n\
    --socket <path>   Override Unix IPC socket path (or set OMESH_SOCKET)\n\
    --json            Output raw JSON for client subcommands\n\
    -h, --help        Show this help message\n\
    -V, --version     Show omesh version\n",
        env!("CARGO_PKG_VERSION")
    )
}

/// Entrypoint called by `main.rs`.
pub async fn run_from_env() -> std::result::Result<(), String> {
    let args: Vec<String> = env::args().skip(1).collect();
    let cmd = parse_args(&args)?;
    execute(cmd).await
}

pub async fn execute(cmd: Command) -> std::result::Result<(), String> {
    match cmd {
        Command::Help => {
            print!("{}", help_text());
            Ok(())
        }
        Command::Version => {
            println!("omesh {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        Command::Up(opts) => run_up(opts).await,
        Command::Daemon(opts) => run_daemon(opts).await,
        Command::SwarmNode(opts) => run_swarm_node(opts).await,
        Command::Ui(opts) => run_ui(opts).await,
        Command::Status { socket, json } => run_status(socket, json).await,
        Command::Id { socket, json } => run_id(socket, json).await,
        Command::Contacts { socket, json } => run_contacts(socket, json).await,
        Command::Send {
            peer,
            text,
            socket,
            json,
        } => run_send(peer, text, socket, json).await,
        Command::SendFile {
            peer,
            file_path,
            socket,
            json,
        } => run_send_file(peer, file_path, socket, json).await,
        Command::Drop {
            file_path,
            socket,
            json,
        } => run_drop(file_path, socket, json).await,
        Command::Grab {
            ticket_uri,
            dest,
            socket,
            json,
        } => run_grab(ticket_uri, dest, socket, json).await,
        Command::Sync { socket, json } => run_sync(socket, json).await,
        Command::Handoff {
            socket,
            iface,
            event,
            json,
        } => run_handoff(socket, iface, event, json).await,
    }
}

fn build_mesh_config(
    data_dir: PathBuf,
    socket: Option<PathBuf>,
    name: Option<&str>,
    passphrase: Option<String>,
    bind_addr: Option<SocketAddr>,
    swarm_node: bool,
    no_relay: bool,
    no_lan: bool,
) -> MeshConfig {
    let downloads_dir = default_downloads_dir(&data_dir);
    let mut cfg = MeshConfig::new(&data_dir);
    cfg.downloads_dir = downloads_dir;
    cfg.passphrase = passphrase;
    cfg.display_name = name
        .map(ToOwned::to_owned)
        .unwrap_or_else(default_display_name);
    cfg.bind_addr = bind_addr;
    cfg.enable_relay = !no_relay;
    cfg.enable_lan_discovery = !no_lan;
    cfg.enable_swarm_server = swarm_node;
    cfg.privacy_policy = PrivacyPolicy::CascadeAll;
    cfg.unix_socket = socket;
    cfg
}

async fn run_up(opts: UpOptions) -> std::result::Result<(), String> {
    let data_dir = opts.data_dir.unwrap_or_else(default_data_dir);
    let socket = opts
        .socket
        .unwrap_or_else(|| default_socket_path(&data_dir));
    let explicit_name = opts.name.clone();

    let cfg = build_mesh_config(
        data_dir.clone(),
        Some(socket.clone()),
        opts.name.as_deref(),
        opts.passphrase,
        None,
        opts.swarm_node,
        opts.no_relay,
        opts.no_lan,
    );

    let node = MeshNode::start(cfg)
        .await
        .map_err(|e| format!("failed to start omesh node: {e}"))?;
    if let Some(name) = explicit_name {
        let _ = node.set_display_name(name);
    }

    let (web_addr, _token, web_handle) = web::start_web_server(node.clone(), opts.bind)
        .await
        .map_err(|e| format!("failed to start web UI server on {}: {e}", opts.bind))?;

    let status = node.status();
    let ui_url = format!("http://{web_addr}");

    println!("Omamobile Mesh (omesh {})", env!("CARGO_PKG_VERSION"));
    println!("  Display Name : {}", status.display_name);
    println!("  Account ID   : {}", status.endpoint_id);
    println!("  Share URI    : {}", status.share_uri);
    println!("  Local UI     : {ui_url}");
    println!("  IPC Socket   : {}", socket.display());
    println!("  Data Dir     : {}", data_dir.display());
    if status.swarm_enabled {
        println!("  Blind Swarm  : enabled (zero-knowledge mailbox active)");
    }
    println!("Press Ctrl+C to stop.");

    if !opts.no_open && should_auto_open_browser() {
        try_open_url(&ui_url);
    }

    wait_for_signals_with_handoff(&node, None).await;

    web_handle.abort();
    node.shutdown().await;
    Ok(())
}

async fn run_daemon(opts: DaemonOptions) -> std::result::Result<(), String> {
    let data_dir = opts.data_dir.unwrap_or_else(default_data_dir);
    let socket = opts
        .socket
        .unwrap_or_else(|| default_socket_path(&data_dir));
    let explicit_name = opts.name.clone();

    let cfg = build_mesh_config(
        data_dir.clone(),
        Some(socket.clone()),
        opts.name.as_deref(),
        opts.passphrase,
        None,
        opts.swarm_node,
        opts.no_relay,
        opts.no_lan,
    );

    let node = MeshNode::start(cfg)
        .await
        .map_err(|e| format!("failed to start omesh daemon: {e}"))?;
    if let Some(name) = explicit_name {
        let _ = node.set_display_name(name);
    }

    let web_handle = if !opts.no_web {
        let (web_addr, _token, handle) = web::start_web_server(node.clone(), opts.bind)
            .await
            .map_err(|e| format!("failed to start web UI server on {}: {e}", opts.bind))?;
        println!("omesh daemon web UI listening at http://{web_addr}");
        Some(handle)
    } else {
        None
    };

    let status = node.status();
    println!("omesh daemon ready");
    println!("  Account ID : {}", status.endpoint_id);
    println!("  Share URI  : {}", status.share_uri);
    println!("  IPC Socket : {}", socket.display());
    println!("  Data Dir   : {}", data_dir.display());

    wait_for_signals_with_handoff(&node, None).await;

    if let Some(handle) = web_handle {
        handle.abort();
    }
    node.shutdown().await;
    Ok(())
}

async fn run_swarm_node(opts: SwarmNodeOptions) -> std::result::Result<(), String> {
    let data_dir = opts
        .data_dir
        .unwrap_or_else(|| default_data_dir().join("swarm-node"));
    let explicit_name = opts.name.clone();
    let display_name = opts
        .name
        .clone()
        .unwrap_or_else(|| "omesh-swarm-node".to_string());

    let cfg = build_mesh_config(
        data_dir.clone(),
        None,
        Some(&display_name),
        opts.passphrase,
        opts.bind,
        true,
        opts.no_relay,
        opts.no_lan,
    );

    let node = MeshNode::start(cfg)
        .await
        .map_err(|e| format!("failed to start blind swarm node: {e}"))?;
    if let Some(name) = explicit_name {
        let _ = node.set_display_name(name);
    }

    let status = node.status();
    println!("Omamobile Blind Swarm Mailbox (omesh {})", env!("CARGO_PKG_VERSION"));
    println!("  Endpoint ID : {}", status.endpoint_id);
    println!("  Share Card  : {}", status.share_uri);
    if !status.direct_addrs.is_empty() {
        println!("  Direct UDP  : {}", status.direct_addrs.join(", "));
    }
    if let Some(ref relay) = status.relay_url {
        println!("  Iroh Relay  : {relay}");
    }
    println!("  Data Dir    : {}", data_dir.display());
    println!("Add this Share Card on peer devices to enable offline zero-knowledge store-and-forward.");
    println!("Press Ctrl+C to stop.");

    wait_for_signals_with_handoff(&node, Some(Duration::from_secs(60))).await;

    node.shutdown().await;
    Ok(())
}

async fn run_ui(opts: UiOptions) -> std::result::Result<(), String> {
    let ui_url = format!("http://{}", opts.bind);
    if tokio::net::TcpStream::connect(opts.bind).await.is_ok() {
        try_open_url(&ui_url);
        return Ok(());
    }

    let up_opts = UpOptions {
        bind: opts.bind,
        data_dir: None,
        socket: None,
        name: None,
        passphrase: None,
        swarm_node: false,
        no_relay: false,
        no_lan: false,
        no_open: false,
    };
    let _ = opts.uri;
    run_up(up_opts).await
}

fn should_auto_open_browser() -> bool {
    std::io::stdout().is_terminal()
        && env::var_os("INVOCATION_ID").is_none()
        && env::var_os("SSH_CONNECTION").is_none()
        && env::var_os("CI").is_none()
}

fn try_open_url(url: &str) {
    #[cfg(target_os = "macos")]
    let _ = ProcessCommand::new("open")
        .arg(url)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();

    #[cfg(target_os = "linux")]
    let _ = ProcessCommand::new("xdg-open")
        .arg(url)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    let _ = url;
}

async fn wait_for_signals_with_handoff(node: &MeshNode, stats_interval: Option<Duration>) {
    let mut stats_ticker = stats_interval.map(|d| {
        let mut iv = tokio::time::interval(d);
        iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        iv
    });
    if let Some(ref mut iv) = stats_ticker {
        iv.tick().await; // consume initial tick
    }

    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        let mut sighup = signal(SignalKind::hangup()).ok();

        loop {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => break,
                _ = async {
                    if let Some(ref mut s) = sigterm {
                        s.recv().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => break,
                _ = async {
                    if let Some(ref mut s) = sighup {
                        s.recv().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {
                    let _ = node.on_network_handoff(None, Some("sighup")).await;
                }
                _ = async {
                    if let Some(ref mut iv) = stats_ticker {
                        iv.tick().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {
                    if let Some(stats) = node.status().swarm_stats {
                        println!(
                            "[swarm] envelopes={} stored_bytes={} uptime={}s",
                            stats.stored_envelopes, stats.stored_bytes, stats.uptime_secs
                        );
                    }
                }
            }
        }
    }

    #[cfg(not(unix))]
    {
        loop {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => break,
                _ = async {
                    if let Some(ref mut iv) = stats_ticker {
                        iv.tick().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {
                    if let Some(stats) = node.status().swarm_stats {
                        println!(
                            "[swarm] envelopes={} stored_bytes={} uptime={}s",
                            stats.stored_envelopes, stats.stored_bytes, stats.uptime_secs
                        );
                    }
                }
            }
        }
    }
}

fn resolve_client_socket(explicit: Option<PathBuf>) -> PathBuf {
    explicit.unwrap_or_else(|| {
        let data_dir = default_data_dir();
        default_socket_path(&data_dir)
    })
}

fn absolutize_path(path: &Path) -> PathBuf {
    if let Ok(canon) = std::fs::canonicalize(path) {
        return canon;
    }
    if path.is_absolute() {
        return path.to_path_buf();
    }
    env::current_dir()
        .map(|cwd| cwd.join(path))
        .unwrap_or_else(|_| path.to_path_buf())
}

async fn call_daemon(
    socket: Option<PathBuf>,
    req: IpcRequest,
) -> std::result::Result<serde_json::Value, String> {
    let sock_path = resolve_client_socket(socket);
    let resp = ipc_call(&sock_path, &req).await.map_err(|e| {
        format!(
            "failed to contact omesh daemon at {}: {e}\n(Hint: start the daemon with 'omesh up' or 'omesh daemon')",
            sock_path.display()
        )
    })?;
    if !resp.ok {
        return Err(resp
            .error
            .unwrap_or_else(|| "daemon returned an unspecified error".to_string()));
    }
    Ok(resp.data.unwrap_or(serde_json::Value::Null))
}

fn print_json(val: &serde_json::Value) -> std::result::Result<(), String> {
    let pretty = serde_json::to_string_pretty(val)
        .map_err(|e| format!("failed to format JSON: {e}"))?;
    println!("{pretty}");
    Ok(())
}

async fn run_status(socket: Option<PathBuf>, json: bool) -> std::result::Result<(), String> {
    let data = call_daemon(socket, IpcRequest::Status).await?;
    if json {
        return print_json(&data);
    }
    let st: NodeStatus =
        serde_json::from_value(data).map_err(|e| format!("invalid status payload: {e}"))?;
    let policy = match st.privacy_policy {
        PrivacyPolicy::CascadeAll => "cascade_all",
        PrivacyPolicy::RelayOnly => "relay_only",
    };
    println!("Display Name   : {}", st.display_name);
    println!("Endpoint ID    : {}", st.endpoint_id);
    println!("Share URI      : {}", st.share_uri);
    println!("Privacy Policy : {policy}");
    println!(
        "Iroh Relay     : {}",
        st.relay_url.as_deref().unwrap_or("(none)")
    );
    if !st.direct_addrs.is_empty() {
        println!("Direct Addrs   : {}", st.direct_addrs.join(", "));
    }
    println!("Outbox Pending : {}", st.outbox_pending);
    println!("Swarm Nodes    : {}", st.swarm_nodes.len());
    if let Some(stats) = st.swarm_stats {
        println!(
            "Local Swarm    : {} envelopes ({} bytes, uptime {}s)",
            stats.stored_envelopes, stats.stored_bytes, stats.uptime_secs
        );
    }
    if !st.transports.is_empty() {
        println!("Transports:");
        for t in &st.transports {
            let state = if t.available { "ready" } else { "offline" };
            let rtt = t
                .rtt_ms
                .map(|ms| format!(" ({ms} ms)"))
                .unwrap_or_default();
            println!(
                "  - {:?}: {}{} [peers={}] — {}",
                t.kind, state, rtt, t.active_peers, t.detail
            );
        }
    }
    if !st.lan_peers.is_empty() {
        println!("Nearby LAN Peers ({}):", st.lan_peers.len());
        for p in &st.lan_peers {
            println!("  - {} ({}) @ {}", p.display_name, p.endpoint_id, p.addr);
        }
    }
    Ok(())
}

async fn run_id(socket: Option<PathBuf>, json: bool) -> std::result::Result<(), String> {
    let data = call_daemon(socket, IpcRequest::Status).await?;
    let st: NodeStatus =
        serde_json::from_value(data).map_err(|e| format!("invalid status payload: {e}"))?;
    if json {
        return print_json(&serde_json::json!({
            "endpoint_id": st.endpoint_id,
            "display_name": st.display_name,
            "share_uri": st.share_uri,
        }));
    }
    println!("Endpoint ID : {}", st.endpoint_id);
    println!("Share URI   : {}", st.share_uri);
    Ok(())
}

async fn run_contacts(socket: Option<PathBuf>, json: bool) -> std::result::Result<(), String> {
    let data = call_daemon(socket, IpcRequest::Contacts).await?;
    if json {
        return print_json(&data);
    }
    let contacts: Vec<ContactRecord> =
        serde_json::from_value(data).map_err(|e| format!("invalid contacts payload: {e}"))?;
    if contacts.is_empty() {
        println!("No contacts yet.");
        return Ok(());
    }
    for c in contacts {
        let verified = if c.verified { "verified" } else { "unverified" };
        let tr = c
            .last_transport
            .map(|t| format!("{t:?}"))
            .unwrap_or_else(|| "-".to_string());
        println!(
            "{} [{}] unread={} last={} id={}",
            c.nickname, verified, c.unread_count, tr, c.endpoint_id
        );
    }
    Ok(())
}

async fn run_send(
    peer: String,
    text: String,
    socket: Option<PathBuf>,
    json: bool,
) -> std::result::Result<(), String> {
    let data = call_daemon(socket, IpcRequest::SendText { peer, text }).await?;
    if json {
        return print_json(&data);
    }
    let msg: MessageRecord =
        serde_json::from_value(data).map_err(|e| format!("invalid message payload: {e}"))?;
    let via = msg
        .transport_used
        .map(|t| format!(" via {t:?}"))
        .unwrap_or_default();
    println!("Sent message {} ({:?}{via})", msg.id, msg.status);
    Ok(())
}

async fn run_send_file(
    peer: String,
    file_path: PathBuf,
    socket: Option<PathBuf>,
    json: bool,
) -> std::result::Result<(), String> {
    let abs = absolutize_path(&file_path);
    let data = call_daemon(
        socket,
        IpcRequest::SendFile {
            peer,
            path: abs.display().to_string(),
        },
    )
    .await?;
    if json {
        return print_json(&data);
    }
    let tr: TransferRecord =
        serde_json::from_value(data).map_err(|e| format!("invalid transfer payload: {e}"))?;
    println!(
        "Transfer {} ({:?}): {} ({} bytes, blake3={})",
        tr.transfer_id, tr.state, tr.file_name, tr.size_bytes, tr.blake3_root
    );
    Ok(())
}

async fn run_drop(
    file_path: PathBuf,
    socket: Option<PathBuf>,
    json: bool,
) -> std::result::Result<(), String> {
    let abs = absolutize_path(&file_path);
    let data = call_daemon(
        socket,
        IpcRequest::Drop {
            path: abs.display().to_string(),
        },
    )
    .await?;
    if json {
        return print_json(&data);
    }
    let ticket: DropTicket =
        serde_json::from_value(data).map_err(|e| format!("invalid drop ticket payload: {e}"))?;
    println!("{}", ticket.uri);
    eprintln!(
        "Created file drop: {} ({} bytes, blake3={})",
        ticket.file_name, ticket.size_bytes, ticket.blake3_root
    );
    Ok(())
}

async fn run_grab(
    ticket_uri: String,
    dest: Option<PathBuf>,
    socket: Option<PathBuf>,
    json: bool,
) -> std::result::Result<(), String> {
    let dest_dir = dest.map(|d| absolutize_path(&d).display().to_string());
    let data = call_daemon(
        socket,
        IpcRequest::Grab {
            uri: ticket_uri,
            dest_dir,
        },
    )
    .await?;
    if json {
        return print_json(&data);
    }
    let tr: TransferRecord =
        serde_json::from_value(data).map_err(|e| format!("invalid transfer payload: {e}"))?;
    println!(
        "Downloaded {} ({} bytes, {:?}, blake3={})",
        tr.local_path.as_deref().unwrap_or(&tr.file_name),
        tr.size_bytes,
        tr.state,
        tr.blake3_root
    );
    Ok(())
}

async fn run_sync(socket: Option<PathBuf>, json: bool) -> std::result::Result<(), String> {
    let data = call_daemon(socket, IpcRequest::SyncSwarm).await?;
    if json {
        return print_json(&data);
    }
    let msgs: Vec<MessageRecord> =
        serde_json::from_value(data).map_err(|e| format!("invalid sync payload: {e}"))?;
    println!("Swarm sync complete: {} message(s) fetched.", msgs.len());
    for m in msgs {
        println!("  [{}] {}: {}", m.peer_id, m.id, m.text);
    }
    Ok(())
}

async fn run_handoff(
    socket: Option<PathBuf>,
    iface: Option<String>,
    event: Option<String>,
    json: bool,
) -> std::result::Result<(), String> {
    let data = call_daemon(
        socket,
        IpcRequest::Handoff {
            interface: iface,
            action: event,
        },
    )
    .await?;
    if json {
        return print_json(&data);
    }
    println!("Network handoff triggered: {data}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|v| (*v).to_string()).collect()
    }

    #[test]
    fn parse_up_flags_both_forms() {
        let cmd = parse_args(&s(&[
            "up",
            "--bind=127.0.0.1:8080",
            "--data-dir",
            "/tmp/omesh-data",
            "--socket=/tmp/omesh.sock",
            "--name",
            "Pixel 8a",
            "--passphrase=secret",
            "--swarm-node",
            "--no-relay",
            "--no-lan",
            "--no-open",
        ]))
        .expect("parse up");

        assert_eq!(
            cmd,
            Command::Up(UpOptions {
                bind: "127.0.0.1:8080".parse().unwrap(),
                data_dir: Some(PathBuf::from("/tmp/omesh-data")),
                socket: Some(PathBuf::from("/tmp/omesh.sock")),
                name: Some("Pixel 8a".to_string()),
                passphrase: Some("secret".to_string()),
                swarm_node: true,
                no_relay: true,
                no_lan: true,
                no_open: true,
            })
        );

        let cmd_port = parse_args(&s(&["up", "--port", "9090"])).expect("parse up --port");
        match cmd_port {
            Command::Up(o) => assert_eq!(o.bind, "127.0.0.1:9090".parse().unwrap()),
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn parse_daemon_flags() {
        let cmd = parse_args(&s(&[
            "daemon",
            "--socket",
            "/run/omesh/meshd.sock",
            "--no-web",
            "--data-dir=/var/lib/omesh",
            "--swarm-node",
        ]))
        .expect("parse daemon");

        assert_eq!(
            cmd,
            Command::Daemon(DaemonOptions {
                socket: Some(PathBuf::from("/run/omesh/meshd.sock")),
                bind: default_web_bind(DEFAULT_WEB_PORT),
                no_web: true,
                data_dir: Some(PathBuf::from("/var/lib/omesh")),
                name: None,
                passphrase: None,
                swarm_node: true,
                no_relay: false,
                no_lan: false,
            })
        );
    }

    #[test]
    fn parse_swarm_node_flags() {
        let cmd = parse_args(&s(&[
            "swarm-node",
            "--data-dir",
            "/var/lib/omesh-swarm",
            "--bind",
            "0.0.0.0:4433",
            "--no-relay",
            "--passphrase",
            "vaultpass",
        ]))
        .expect("parse swarm-node");

        assert_eq!(
            cmd,
            Command::SwarmNode(SwarmNodeOptions {
                data_dir: Some(PathBuf::from("/var/lib/omesh-swarm")),
                bind: Some("0.0.0.0:4433".parse().unwrap()),
                no_relay: true,
                no_lan: false,
                passphrase: Some("vaultpass".to_string()),
                name: None,
            })
        );
    }

    #[test]
    fn parse_handoff_send_drop_grab_and_helpers() {
        let handoff = parse_args(&s(&[
            "handoff",
            "--socket",
            "/run/omesh/meshd.sock",
            "--iface",
            "wlan0",
            "--event=up",
        ]))
        .expect("parse handoff");
        assert_eq!(
            handoff,
            Command::Handoff {
                socket: Some(PathBuf::from("/run/omesh/meshd.sock")),
                iface: Some("wlan0".to_string()),
                event: Some("up".to_string()),
                json: false,
            }
        );

        let send = parse_args(&s(&[
            "send",
            "omesh://peer/abc",
            "hello",
            "mesh",
            "world",
            "--socket=/tmp/m.sock",
        ]))
        .expect("parse send");
        assert_eq!(
            send,
            Command::Send {
                peer: "omesh://peer/abc".to_string(),
                text: "hello mesh world".to_string(),
                socket: Some(PathBuf::from("/tmp/m.sock")),
                json: false,
            }
        );

        let send_file = parse_args(&s(&[
            "send-file",
            "peer123",
            "./photo.png",
            "--json",
        ]))
        .expect("parse send-file");
        assert_eq!(
            send_file,
            Command::SendFile {
                peer: "peer123".to_string(),
                file_path: PathBuf::from("./photo.png"),
                socket: None,
                json: true,
            }
        );

        let drop_cmd = parse_args(&s(&["drop", "./capture.mp4"])).expect("parse drop");
        assert_eq!(
            drop_cmd,
            Command::Drop {
                file_path: PathBuf::from("./capture.mp4"),
                socket: None,
                json: false,
            }
        );

        let grab = parse_args(&s(&[
            "grab",
            "omesh://file/xyz",
            "--dest=/tmp/dl",
            "--socket",
            "/tmp/s.sock",
        ]))
        .expect("parse grab");
        assert_eq!(
            grab,
            Command::Grab {
                ticket_uri: "omesh://file/xyz".to_string(),
                dest: Some(PathBuf::from("/tmp/dl")),
                socket: Some(PathBuf::from("/tmp/s.sock")),
                json: false,
            }
        );

        assert_eq!(
            parse_args(&s(&["--json", "status"])).unwrap(),
            Command::Status {
                socket: None,
                json: true
            }
        );
        assert_eq!(parse_args(&s(&["--help"])).unwrap(), Command::Help);
        assert_eq!(parse_args(&s(&["--version"])).unwrap(), Command::Version);
        assert!(parse_args(&s(&["unknown-cmd"])).is_err());
        assert!(parse_args(&s(&["send", "only-peer"])).is_err());
    }
}
