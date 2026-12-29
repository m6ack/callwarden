//! `callwarden-dashboard` foreground entry point. Read-only, loopback-only,
//! no daemon mode: exits on Ctrl+C / SIGTERM. All logs go to stderr.

use std::io::Write;
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use callwarden_dashboard::{serve, validate_bind, DashboardPaths, DEFAULT_BIND};

const HELP: &str = "callwarden-dashboard — optional read-only local security dashboard\n\n\
USAGE:\n\
    callwarden-dashboard --audit <audit.jsonl> [--observe <observe.jsonl>] [--bind 127.0.0.1:8788]\n\n\
FLAGS:\n\
    --audit <path>      JSONL audit chain file to visualize (required, read-only)\n\
    --observe <path>    Optional JSONL observation log for risk-level distribution\n\
    --bind <addr:port>  Loopback listen address [default: 127.0.0.1:8788]\n\
                        Only 127.0.0.1 / ::1 / localhost are accepted\n\
    --version, -V       Print version\n\
    --help, -h          This help\n\n\
Security boundary:\n\
  - loopback-only binding (no public-exposure switch)\n\
  - read-only: GET /, GET /api/summary, GET /api/events?limit=N (other methods 405)\n\
  - foreground process only (no daemon); exits on Ctrl+C\n\
  - sanitized summaries only: no raw arguments, secrets or paths are rendered\n";

struct Options {
    audit: PathBuf,
    observe: Option<PathBuf>,
    bind: String,
}

fn parse_args(args: &[String]) -> Result<Option<Options>, String> {
    let mut audit: Option<PathBuf> = None;
    let mut observe: Option<PathBuf> = None;
    let mut bind = String::from(DEFAULT_BIND);
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => {
                println!("{HELP}");
                return Ok(None);
            }
            "--version" | "-V" => {
                println!("callwarden-dashboard {}", env!("CARGO_PKG_VERSION"));
                return Ok(None);
            }
            "--audit" | "--observe" | "--bind" => {
                let value = args
                    .get(i + 1)
                    .ok_or_else(|| format!("{} requires a value", args[i]))?
                    .clone();
                match args[i].as_str() {
                    "--audit" => audit = Some(PathBuf::from(value)),
                    "--observe" => observe = Some(PathBuf::from(value)),
                    _ => bind = value,
                }
                i += 1;
            }
            other => return Err(format!("unknown argument `{other}` (see --help)")),
        }
        i += 1;
    }
    let audit = audit.ok_or_else(|| String::from("--audit <audit.jsonl> is required"))?;
    Ok(Some(Options {
        audit,
        observe,
        bind,
    }))
}

fn fail(message: &str) -> ! {
    let _ = writeln!(std::io::stderr(), "error: {message}");
    std::process::exit(1);
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let options = match parse_args(&args) {
        Ok(Some(options)) => options,
        Ok(None) => return,
        Err(message) => fail(&message),
    };
    let address = match validate_bind(&options.bind) {
        Ok(address) => address,
        Err(message) => fail(&message),
    };
    if !options.audit.is_file() {
        fail(&format!("audit log not found: {}", options.audit.display()));
    }
    if let Some(observe) = &options.observe {
        if !observe.is_file() {
            fail(&format!("observe log not found: {}", observe.display()));
        }
    }
    let listener = match TcpListener::bind(address) {
        Ok(listener) => listener,
        Err(error) => fail(&format!("bind {address}: {error}")),
    };
    let _ = writeln!(
        std::io::stderr(),
        "[callwarden] dashboard listening: http://{address}/ (read-only, loopback only)"
    );
    let paths = Arc::new(DashboardPaths {
        audit: options.audit,
        observe: options.observe,
    });
    let stop = Arc::new(AtomicBool::new(false));
    serve(listener, paths, stop);
}
