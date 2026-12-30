//! nanowarden-gateway binary entry point: parses CLI args, loads the
//! policy/registry, and runs the MCP stdio transparent proxy until stdin
//! EOF. All logs go to stderr; stdout carries only the MCP JSON-RPC protocol.

use std::io::Write;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("proxy") {
        std::process::exit(nanowarden_gateway::proxy::run(&args[1..]));
    }
    match nanowarden_gateway::config::parse_args(&args) {
        Err(nanowarden_gateway::config::ArgError::Help) => {
            println!("{}", nanowarden_gateway::config::help_text());
        }
        Err(nanowarden_gateway::config::ArgError::Version) => {
            println!("nanowarden-gateway {}", env!("CARGO_PKG_VERSION"));
        }
        Err(nanowarden_gateway::config::ArgError::Invalid(msg)) => {
            let _ = writeln!(std::io::stderr(), "error: {msg}");
            let _ = writeln!(
                std::io::stderr(),
                "{}",
                nanowarden_gateway::config::help_text()
            );
            std::process::exit(1);
        }
        Ok(config) => {
            let client_in = Box::new(std::io::stdin());
            let client_in = Box::new(std::io::BufReader::new(client_in));
            let client_out = Box::new(std::io::stdout());
            let stderr = Box::new(std::io::stderr());
            let streams = nanowarden_gateway::mcp::GatewayStreams {
                client_in,
                client_out,
                stderr,
            };
            match nanowarden_gateway::mcp::run_gateway(&config, streams) {
                Ok(_) => {}
                Err(e) => {
                    let _ = writeln!(std::io::stderr(), "[nanowarden] gateway error: {e}");
                    std::process::exit(1);
                }
            }
        }
    }
}
