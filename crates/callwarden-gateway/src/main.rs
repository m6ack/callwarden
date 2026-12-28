//! callwarden-gateway binary entry point: parses CLI args, loads the
//! policy/registry, and runs the MCP stdio transparent proxy until stdin
//! EOF. All logs go to stderr; stdout carries only the MCP JSON-RPC protocol.

use std::io::Write;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("proxy") {
        std::process::exit(callwarden_gateway::proxy::run(&args[1..]));
    }
    match callwarden_gateway::config::parse_args(&args) {
        Err(callwarden_gateway::config::ArgError::Help) => {
            println!("{}", callwarden_gateway::config::help_text());
        }
        Err(callwarden_gateway::config::ArgError::Version) => {
            println!("callwarden-gateway {}", env!("CARGO_PKG_VERSION"));
        }
        Err(callwarden_gateway::config::ArgError::Invalid(msg)) => {
            let _ = writeln!(std::io::stderr(), "error: {msg}");
            let _ = writeln!(
                std::io::stderr(),
                "{}",
                callwarden_gateway::config::help_text()
            );
            std::process::exit(1);
        }
        Ok(config) => {
            let client_in = Box::new(std::io::stdin());
            let client_in = Box::new(std::io::BufReader::new(client_in));
            let client_out = Box::new(std::io::stdout());
            let stderr = Box::new(std::io::stderr());
            let streams = callwarden_gateway::mcp::GatewayStreams {
                client_in,
                client_out,
                stderr,
            };
            match callwarden_gateway::mcp::run_gateway(&config, streams) {
                Ok(_) => {}
                Err(e) => {
                    let _ = writeln!(std::io::stderr(), "[callwarden] gateway error: {e}");
                    std::process::exit(1);
                }
            }
        }
    }
}
