/*
 * CallWarden C ABI (v0.1, ADR-0003).
 *
 * Conventions:
 *  - JSON-in / JSON-out. Every returned `char*` is NUL-terminated UTF-8
 *    ALLOCATED BY RUST and must be released with `cw_free_string`.
 *    `cw_version` returns a static string — never free it.
 *  - Errors are reported in-band as
 *      {"ok":false,"error":{"code":<u32>,"reason_code":"GW-NNN","message":"..."}}
 *    There is no global last-error state; handle NULL results from
 *    `cw_engine_new` / `cw_session_new` / `cw_session_import_json` by
 *    reading `*out_err_json` (then free it).
 *  - Handles are opaque; pass them back only to CallWarden functions.
 *  - Thread safety: CallWarden has no global mutable state. Each
 *    `cw_session_evaluate` call mutates ONLY the session it is given, so
 *    distinct sessions may be used from distinct threads; calls sharing
 *    one session must be serialized by the caller.
 *  - Panics never cross the boundary (fenced internally, GW-015 on fault).
 */

#ifndef CALLWARDEN_H
#define CALLWARDEN_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Opaque handles. */
typedef struct CwEngine CwEngine;
typedef struct CwSession CwSession;

/* Static version string (SemVer). DO NOT free. */
const char *cw_version(void);

/* Free any `char*` returned by this ABI. NULL is a no-op. */
void cw_free_string(char *ptr);

/*
 * Build an engine from a bundle document:
 *   {"policies":[ <policy-v1> ... ],
 *    "registry":{"active":[ <capability-v1> ... ],"disabled":["tool", ...]}}
 * Returns NULL on failure and writes an error JSON to *out_err_json
 * (caller frees with cw_free_string).
 */
CwEngine *cw_engine_new(const char *bundle_json, size_t bundle_len,
                        char **out_err_json);

/* Free an engine. NULL is a no-op. */
void cw_engine_free(CwEngine *engine);

/*
 * Create a session under an engine. Returns NULL on failure (error JSON
 * written to *out_err_json). The session id is informational.
 */
CwSession *cw_session_new(const CwEngine *engine, const char *session_id,
                          size_t session_id_len, char **out_err_json);

/* Free a session. NULL is a no-op. */
void cw_session_free(CwSession *session);

/*
 * Evaluate one event under the session state; atomically appends the
 * audit entry to the engine's chain.
 *   ctx_json:   {"now_ms":<u64 ms>,"nonce_hex":"<32 hex>","session_key_hex":"<hex>"}
 *   event_json: canonical Event encoding (ARCHITECTURE.md section 3.1)
 * Returns a JSON string the caller must free:
 *   {"ok":true,"decision":{...},"audit_entry":{...}}
 *   {"ok":false,"error":{"code":...,"reason_code":"GW-...","message":"..."}}
 */
char *cw_session_evaluate(CwSession *session, const CwEngine *engine,
                          const char *ctx_json, size_t ctx_len,
                          const char *event_json, size_t event_len);

/* Export session state as JSON (caller frees). NULL on null session. */
char *cw_session_export_json(const CwSession *session);

/*
 * Import a state snapshot JSON as a fresh session (resume a persisted
 * session). Returns NULL on failure with *out_err_json set.
 */
CwSession *cw_session_import_json(const CwEngine *engine,
                                  const char *state_json, size_t state_len,
                                  char **out_err_json);

/*
 * Verify an audit-entry chain array. Returns (caller frees):
 *   {"ok":true,"chain_valid":true}
 *   {"ok":true,"chain_valid":false,"broken_at":<index>}
 */
char *cw_replay_verify(const char *entries_json, size_t entries_len);

#ifdef __cplusplus
}
#endif

#endif /* CALLWARDEN_H */
