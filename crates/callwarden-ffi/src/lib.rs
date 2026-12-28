//! callwarden-ffi — the stable C ABI surface (ADR-0003) and the
//! no-bypass `WardenRuntime` facade (bottom line 1: hosts never call
//! evaluate and the audit sink independently — an Allow verdict is not
//! delivered until its audit entry is in the chain).
//!
//! FFI safety fence: every `cw_*` export is wrapped in `catch_unwind`
//! (panics never cross the boundary), errors return JSON with stable
//! reason codes (no global mutable state anywhere), and Rust-allocated
//! strings are freed via `cw_free_string`.

// Note: this crate — and ONLY this crate — may use `unsafe` (raw-pointer
// FFI shims). The four core crates keep `#![forbid(unsafe_code)]`; here the
// policy is `deny(unsafe_op_in_unsafe_fn)` so every raw-pointer access is
// wrapped in an explicit `unsafe {}` block.
#![deny(unsafe_op_in_unsafe_fn)]

pub mod ffi;
pub mod render;
pub mod runtime;

// Edge shells (C ABI host, demo, future CLI) consume the scan layer
// through this crate, so the workspace dependency graph stays linear.
pub use callwarden_scan as scan;

pub use render::{render_human_summary, Language};
pub use runtime::WardenRuntime;
