//! nanowarden-gateway — MCP stdio transparent gateway shell (ARCHITECTURE
//! §1 form 2). Wraps the deterministic core with the host-side
//! responsibilities the core forbids itself from doing: filesystem
//! realpath facts, JSONL audit persistence, OS entropy, the loopback
//! confirmation HTTP service and the client-facing stdio proxy.
//!
//! Pure `std`: no async runtime, no HTTP framework — `TcpListener` plus a
//! bounded thread model keeps the binary small and cross-platform.

#![deny(unsafe_op_in_unsafe_fn)]

pub mod alert;
pub mod audit_store;
pub mod config;
pub mod confirm;
pub mod host;
pub mod inspector;
pub mod loopback;
pub mod mcp;
pub mod observe;
pub mod proxy;
pub mod sandbox;

pub use alert::{AlertEvent, AlertFormat, AlertSink, WebhookUrl};
pub use config::{ConfirmMode, FsyncMode, GatewayConfig, SandboxConfig};
pub use confirm::{ConfirmOutcome, HoldHandle, HoldTable};
pub use host::resolve_path_facts;
pub use inspector::{InspectorClient, InspectorEndpoint, InspectorFailMode};
pub use sandbox::{SandboxError, SandboxPlan};
