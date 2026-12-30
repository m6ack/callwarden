//! Stable C ABI surface (ADR-0003): JSON-in/JSON-out, session handles,
//! no unwinding across the boundary, no global mutable state.
//!
//! FFI fence invariants:
//! 1. every export body runs inside one `unsafe { ... }` block and every
//!    crossing of the unwind boundary goes through `catch_unwind`;
//! 2. handles (`NwEngine`/`NwSession`) cross the unwind boundary as
//!    `usize` addresses (`Box<dyn AuditSink>` is not `RefUnwindSafe`) and
//!    are re-cast via explicit `unsafe` blocks INSIDE the fence;
//! 3. errors return JSON with stable reason codes — no `static mut`,
//!    no global `last_error`;
//! 4. Rust-allocated returned strings are released via `nw_free_string`;
//!    `nw_version` returns a 'static string that must NOT be freed.
//!
//! Ownership: every `*mut c_char` returned by this ABI belongs to the
//! caller and must be passed to `nw_free_string` (NULL frees nothing).

use std::ffi::{c_char, CString};
use std::panic::catch_unwind;
use std::sync::Mutex;

use nanowarden_schema::audit::AuditEntry;
use nanowarden_schema::decision::Decision;
use nanowarden_schema::event::Event;
use nanowarden_schema::reason::ReasonCode;
use nanowarden_schema::state::{CompiledBundle, EvalContext, StateSnapshot};
use nanowarden_schema::WardenError;

use crate::runtime::WardenRuntime;

/// Opaque engine handle: validated bundle + runtime (owns the audit chain
/// tail). The runtime sits behind a `Mutex` so one engine can be shared
/// across threads (`NwEngine: Send + Sync`, per ADR-0003): every
/// evaluation legitimately advances the shared audit chain tail, and the
/// lock serializes exactly that mutation. Lock poisoning is mapped to
/// `GW-015` — never a panic across the boundary.
pub struct NwEngine {
    pub runtime: Mutex<WardenRuntime>,
}

/// Opaque session handle: session-scoped state snapshot.
pub struct NwSession {
    pub state: StateSnapshot,
}

// ---------------------------------------------------------------------------
// JSON helpers (safe; no raw-pointer work)
// ---------------------------------------------------------------------------

fn error_json(code: u32, reason: ReasonCode, message: &str) -> String {
    // serde_json encodes newlines/control characters safely — a hostile
    // message can never break the returned JSON envelope.
    let safe_message = serde_json::to_string(message).unwrap_or_else(|_| String::from("\"\""));
    format!(
        "{{\"ok\":false,\"error\":{{\"code\":{},\"reason_code\":\"{}\",\"message\":{}}}}}",
        code,
        reason.as_str(),
        safe_message
    )
}

fn ok_result_json(decision: &Decision, entry: &AuditEntry) -> String {
    let decision_json = serde_json::to_string(decision).unwrap_or_else(|_| String::from("{}"));
    let entry_json = serde_json::to_string(entry).unwrap_or_else(|_| String::from("{}"));
    format!("{{\"ok\":true,\"decision\":{decision_json},\"audit_entry\":{entry_json}}}")
}

fn internal_error(message: &str) -> String {
    error_json(
        nanowarden_schema::error::codes::INTERNAL,
        ReasonCode::EngineInternalError,
        message,
    )
}

fn strict_parse_error(context: &str, message: &str) -> String {
    error_json(
        nanowarden_schema::error::codes::STRICT_PARSE,
        ReasonCode::ParameterSchemaViolation,
        &format!("{context}: {message}"),
    )
}

/// Read `len` bytes from a caller pointer (empty slice for null + len 0).
///
/// # Safety
/// `ptr` must reference at least `len` readable bytes when non-null.
unsafe fn read_bytes(ptr: *const c_char, len: usize) -> Result<Vec<u8>, String> {
    unsafe {
        if ptr.is_null() {
            if len == 0 {
                return Ok(Vec::new());
            }
            return Err(String::from("null pointer with non-zero length"));
        }
        let slice = std::slice::from_raw_parts(ptr as *const u8, len);
        Ok(slice.to_vec())
    }
}

fn to_c_string(json: String) -> *mut c_char {
    let cleaned = json.replace('\u{0}', "\\u0000");
    match CString::new(cleaned) {
        Ok(s) => s.into_raw(),
        Err(_) => CString::new("{\"ok\":false}").map_or(std::ptr::null_mut(), |s| s.into_raw()),
    }
}

fn build_bundle_from_bytes(bytes: &[u8]) -> Result<CompiledBundle, WardenError> {
    // Bundle JSON: {"policies":[policy-v1...],"registry":{"active":[...],
    // "disabled":[...]}} — every layer validated bottom-up.
    let value = nanowarden_schema::parse_strict_json(bytes)?;
    let policies_value = value
        .get("policies")
        .and_then(|v| v.as_array())
        .ok_or_else(|| {
            WardenError::PolicyInvalid(String::from("bundle JSON requires a policies array"))
        })?;
    let mut policies = Vec::with_capacity(policies_value.len());
    for p in policies_value {
        let bytes = serde_json::to_vec(p)
            .map_err(|e| WardenError::PolicyInvalid(format!("policy serialize: {e}")))?;
        policies.push(nanowarden_schema::parse_and_validate_policy(&bytes)?);
    }
    let registry_fixture = value
        .get("registry")
        .cloned()
        .unwrap_or(serde_json::Value::Null);
    // Fail-closed: every active entry must parse AND validate — an
    // illegal manifest is rejected outright, never silently dropped
    // (bottom line 3 posture on the registry surface).
    let mut active = Vec::new();
    if let Some(items) = registry_fixture.get("active").and_then(|v| v.as_array()) {
        for c in items {
            let bytes = serde_json::to_vec(c).map_err(|e| {
                WardenError::CapabilityInvalid(format!("capability serialize: {e}"))
            })?;
            active.push(nanowarden_schema::parse_and_validate_capability(&bytes)?);
        }
    }
    if active.is_empty() {
        return Err(WardenError::CapabilityInvalid(String::from(
            "bundle registry requires at least one active capability",
        )));
    }
    let disabled: Vec<String> = registry_fixture
        .get("disabled")
        .and_then(|v| v.as_array())
        .map(|items| {
            items
                .iter()
                .filter_map(|t| t.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    let registry = nanowarden_schema::capability::CapabilityRegistry::from_parts(active, disabled)?;
    Ok(CompiledBundle::layered(policies, registry))
}

/// Outcome of one fenced ABI call: an owned JSON string or a panic that
/// was converted into an internal-error JSON by the wrapper.
type FfiJson = Result<String, String>;

// ---------------------------------------------------------------------------
// Exported C ABI
// ---------------------------------------------------------------------------

/// Static engine version string (never freed by the caller).
#[no_mangle]
pub extern "C" fn nw_version() -> *const c_char {
    concat!(env!("CARGO_PKG_VERSION"), "\0").as_ptr() as *const c_char
}

/// Free a string returned by any `nw_*` function (NULL is a no-op).
///
/// # Safety
/// `ptr` must be a pointer previously returned by this ABI (or NULL);
/// never free `nw_version`'s return value — it is static.
#[no_mangle]
pub unsafe extern "C" fn nw_free_string(ptr: *mut c_char) {
    unsafe {
        if !ptr.is_null() {
            drop(CString::from_raw(ptr));
        }
    }
}

/// Build an engine from a bundle JSON document. On failure writes an
/// error JSON to `*out_err_json` and returns NULL.
///
/// # Safety
/// `bundle_json` must reference `bundle_len` readable bytes; `out_err_json`
/// must be a valid pointer to a `*mut c_char` slot.
#[no_mangle]
pub unsafe extern "C" fn nw_engine_new(
    bundle_json: *const c_char,
    bundle_len: usize,
    out_err_json: *mut *mut c_char,
) -> *mut NwEngine {
    let bundle_ptr = bundle_json as usize;
    let result: Result<NwEngine, String> = unsafe {
        catch_unwind(move || {
            (|| {
                let bytes = read_bytes(bundle_ptr as *const c_char, bundle_len)?;
                let bundle = build_bundle_from_bytes(&bytes).map_err(|e| e.to_string())?;
                // Entries travel back inside the evaluate result JSON; the
                // NullSink keeps the ABI free of global state while
                // WardenRuntime preserves the no-bypass chain bookkeeping.
                let runtime =
                    WardenRuntime::new(bundle, Box::new(NullSink), env!("CARGO_PKG_VERSION"));
                Ok(NwEngine {
                    runtime: Mutex::new(runtime),
                })
            })()
        })
        .unwrap_or_else(|_| Err(String::from("panic contained in nw_engine_new")))
    };
    match result {
        Ok(engine) => {
            if !out_err_json.is_null() {
                unsafe {
                    *out_err_json = std::ptr::null_mut();
                }
            }
            Box::into_raw(Box::new(engine))
        }
        Err(msg) => {
            if !out_err_json.is_null() {
                unsafe {
                    *out_err_json = to_c_string(error_json(
                        nanowarden_schema::error::codes::POLICY_INVALID,
                        ReasonCode::PolicyInvalid,
                        &msg,
                    ));
                }
            }
            std::ptr::null_mut()
        }
    }
}

/// Free an engine handle (NULL is a no-op).
///
/// # Safety
/// `engine` must be a handle from `nw_engine_new` not yet freed.
#[no_mangle]
pub unsafe extern "C" fn nw_engine_free(engine: *mut NwEngine) {
    unsafe {
        if !engine.is_null() {
            drop(Box::from_raw(engine));
        }
    }
}

/// Create a session under an engine.
///
/// # Safety
/// `engine` must be a live handle; `session_id` references
/// `session_id_len` readable bytes.
#[no_mangle]
pub unsafe extern "C" fn nw_session_new(
    engine: *const NwEngine,
    session_id: *const c_char,
    session_id_len: usize,
    out_err_json: *mut *mut c_char,
) -> *mut NwSession {
    // Handles are converted to plain `usize` BEFORE crossing the unwind
    // boundary: raw pointers to non-RefUnwindSafe types are not
    // UnwindSafe, but integers are.
    let engine_addr = engine as usize;
    let sid_ptr = session_id as usize;
    let result: Result<NwSession, String> = unsafe {
        catch_unwind(move || {
            (|| {
                if engine_addr == 0 {
                    return Err(String::from("null engine handle"));
                }
                let id_bytes = read_bytes(sid_ptr as *const c_char, session_id_len)?;
                String::from_utf8(id_bytes)
                    .map_err(|_| String::from("invalid UTF-8 in session_id"))?;
                Ok(NwSession {
                    state: StateSnapshot {
                        session: String::from("c-ffi"),
                        ..StateSnapshot::default()
                    },
                })
            })()
        })
        .unwrap_or_else(|_| Err(String::from("panic contained in nw_session_new")))
    };
    match result {
        Ok(session) => {
            if !out_err_json.is_null() {
                unsafe {
                    *out_err_json = std::ptr::null_mut();
                }
            }
            Box::into_raw(Box::new(session))
        }
        Err(msg) => {
            if !out_err_json.is_null() {
                unsafe {
                    *out_err_json = to_c_string(internal_error(&msg));
                }
            }
            std::ptr::null_mut()
        }
    }
}

/// Free a session handle (NULL is a no-op).
///
/// # Safety
/// `session` must be a live handle not yet freed.
#[no_mangle]
pub unsafe extern "C" fn nw_session_free(session: *mut NwSession) {
    unsafe {
        if !session.is_null() {
            drop(Box::from_raw(session));
        }
    }
}

/// Evaluate one event under the session state; atomically audits via the
/// engine's runtime. Returns a result JSON (caller frees):
/// `{"ok":true,"decision":...,"audit_entry":...}` on success, or
/// `{"ok":false,"error":{code,reason_code,message}}` on any failure.
///
/// # Safety
/// `session`/`engine` must be live handles; `ctx_json`/`event_json` must
/// reference their `*_len` readable bytes. The engine handle is declared
/// `*mut` because evaluation advances the audit chain tail.
#[no_mangle]
pub unsafe extern "C" fn nw_session_evaluate(
    session: *mut NwSession,
    engine: *const NwEngine,
    ctx_json: *const c_char,
    ctx_len: usize,
    event_json: *const c_char,
    event_len: usize,
) -> *mut c_char {
    // Handles are converted to plain `usize` BEFORE crossing the unwind
    // boundary; re-cast inside explicit unsafe blocks.
    let session_addr = session as usize;
    let engine_addr = engine as usize;
    let ctx_ptr = ctx_json as usize;
    let event_ptr = event_json as usize;
    let result: FfiJson = unsafe {
        catch_unwind(move || {
            (|| -> Result<String, String> {
                if session_addr == 0 || engine_addr == 0 {
                    return Err(internal_error("null session/engine handle"));
                }
                let ctx_bytes = read_bytes(ctx_ptr as *const c_char, ctx_len)
                    .map_err(|e| internal_error(&format!("ctx read: {e}")))?;
                let event_bytes = read_bytes(event_ptr as *const c_char, event_len)
                    .map_err(|e| internal_error(&format!("event read: {e}")))?;
                let ctx_value = nanowarden_schema::parse_strict_json(&ctx_bytes)
                    .map_err(|e| strict_parse_error("ctx", &e.to_string()))?;
                let ctx: EvalContext = serde_json::from_value(ctx_value)
                    .map_err(|e| strict_parse_error("ctx shape", &e.to_string()))?;
                let event_value = nanowarden_schema::parse_strict_json(&event_bytes)
                    .map_err(|e| strict_parse_error("event", &e.to_string()))?;
                let event: Event = serde_json::from_value(event_value)
                    .map_err(|e| strict_parse_error("event shape", &e.to_string()))?;

                // SAFETY: both addresses were validated non-null above
                // (inside this fn's outer unsafe block).
                let session_ref: &mut NwSession = &mut *(session_addr as *mut NwSession);
                let engine_ref = &*(engine_addr as *const NwEngine);
                // A poisoned lock means a prior evaluation panicked while
                // holding the chain tail — fail closed with GW-015.
                let mut runtime = match engine_ref.runtime.lock() {
                    Ok(guard) => guard,
                    Err(_) => {
                        return Err(internal_error("engine runtime lock poisoned — fail closed"))
                    }
                };
                let state = &mut session_ref.state;
                match runtime.evaluate_and_audit(state, &ctx, &event) {
                    Ok((decision, _delta, entry)) => Ok(ok_result_json(&decision, &entry)),
                    Err(e) => Ok(error_json(e.code_u32(), e.reason_code(), &e.to_string())),
                }
            })()
        })
        .unwrap_or_else(|_| Err(internal_error("panic contained in nw_session_evaluate")))
    };
    to_c_string(result.unwrap_or_else(|e| e))
}

/// Export the session state as JSON (caller frees).
///
/// # Safety
/// `session` must be a live handle.
#[no_mangle]
pub unsafe extern "C" fn nw_session_export_json(session: *const NwSession) -> *mut c_char {
    let session_addr = session as usize;
    let result: FfiJson = unsafe {
        catch_unwind(move || {
            if session_addr == 0 {
                return Err(String::from("null session handle"));
            }
            // SAFETY: address validated non-null above; this closure runs
            // inside the fn's unsafe block.
            let state = &(*(session_addr as *const NwSession)).state;
            serde_json::to_string(state).map_err(|e| format!("state serialize: {e}"))
        })
        .unwrap_or_else(|_| Err(internal_error("panic contained in nw_session_export_json")))
    };
    to_c_string(result.unwrap_or_else(|e| internal_error(&e)))
}

/// Import a state snapshot JSON as a fresh session (resume a persisted
/// session).
///
/// # Safety
/// `engine` must be a live handle; `state_json` references `state_len`
/// readable bytes.
#[no_mangle]
pub unsafe extern "C" fn nw_session_import_json(
    _engine: *const NwEngine,
    state_json: *const c_char,
    state_len: usize,
    out_err_json: *mut *mut c_char,
) -> *mut NwSession {
    let state_ptr = state_json as usize;
    let result: Result<NwSession, String> = unsafe {
        catch_unwind(move || {
            (|| {
                let bytes = read_bytes(state_ptr as *const c_char, state_len)?;
                let value =
                    nanowarden_schema::parse_strict_json(&bytes).map_err(|e| e.to_string())?;
                let state: StateSnapshot =
                    serde_json::from_value(value).map_err(|e| e.to_string())?;
                Ok(NwSession { state })
            })()
        })
        .unwrap_or_else(|_| Err(String::from("panic contained in nw_session_import_json")))
    };
    match result {
        Ok(session) => {
            if !out_err_json.is_null() {
                unsafe {
                    *out_err_json = std::ptr::null_mut();
                }
            }
            Box::into_raw(Box::new(session))
        }
        Err(msg) => {
            if !out_err_json.is_null() {
                unsafe {
                    *out_err_json = to_c_string(strict_parse_error("state", &msg));
                }
            }
            std::ptr::null_mut()
        }
    }
}

/// Verify an audit-entry chain JSON array. Returns (caller frees):
/// `{"ok":true,"chain_valid":true}` or
/// `{"ok":true,"chain_valid":false,"broken_at":N}`.
///
/// # Safety
/// `entries_json` references `entries_len` readable bytes.
#[no_mangle]
pub unsafe extern "C" fn nw_replay_verify(
    entries_json: *const c_char,
    entries_len: usize,
) -> *mut c_char {
    // Caller pointers also cross as usize for the same UnwindSafe reason.
    let entries_ptr = entries_json as usize;
    let result: FfiJson = unsafe {
        catch_unwind(move || {
            (|| -> Result<String, String> {
                if entries_ptr == 0 {
                    return Err(String::from("null entries pointer"));
                }
                // SAFETY: caller contract guarantees `entries_len` readable
                // bytes at this address (closure inside unsafe block).
                let bytes =
                    std::slice::from_raw_parts(entries_ptr as *const u8, entries_len).to_vec();
                let value =
                    nanowarden_schema::parse_strict_json(&bytes).map_err(|e| e.to_string())?;
                let entries: Vec<AuditEntry> =
                    serde_json::from_value(value).map_err(|e| e.to_string())?;
                Ok(match nanowarden_audit::chain::verify_chain(&entries) {
                    nanowarden_audit::chain::ChainVerification::Valid => {
                        String::from("{\"ok\":true,\"chain_valid\":true}")
                    }
                    nanowarden_audit::chain::ChainVerification::Broken { index } => {
                        format!("{{\"ok\":true,\"chain_valid\":false,\"broken_at\":{index}}}")
                    }
                })
            })()
        })
        .unwrap_or_else(|_| Err(String::from("panic contained in nw_replay_verify")))
    };
    to_c_string(result.unwrap_or_else(|e| internal_error(&e)))
}

/// Zero-persistence sink used by the FFI shell: entries travel back inside
/// the evaluate result JSON; durable persistence stays the host's job via
/// the injected seam (ARCHITECTURE §2).
struct NullSink;

impl nanowarden_schema::audit::AuditSink for NullSink {
    fn append(&self, _entry: &AuditEntry) {
        // Intentionally empty — see type docs.
    }
}
