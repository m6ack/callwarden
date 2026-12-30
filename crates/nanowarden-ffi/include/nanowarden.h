/*
 * NanoWarden C ABI (v0.1, ADR-0003).
 *
 * Conventions:
 *  - JSON-in / JSON-out. Every returned `char*` is NUL-terminated UTF-8
 *    ALLOCATED BY RUST and must be released with `nw_free_string`.
 *    `nw_version` returns a static string — never free it.
 *  - Errors are reported in-band as
 *      {"ok":false,"error":{"code":<u32>,"reason_code":"GW-NNN","message":"..."}}
 *    There is no global last-error state; handle NULL results from
 *    `nw_engine_new` / `nw_session_new` / `nw_session_import_json` by
 *    reading `*out_err_json` (then free it).
 *  - Handles are opaque; pass them back only to NanoWarden functions.
 *  - Thread safety: NanoWarden has no global mutable state. Each
 *    `nw_session_evaluate` call mutates ONLY the session it is given, so
 *    distinct sessions may be used from distinct threads; calls sharing
 *    one session must be serialized by the caller.
 *  - Panics never cross the boundary (fenced internally, GW-015 on fault).
 */

#ifndef NANOWARDEN_H
#define NANOWARDEN_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Opaque handles. */
typedef struct NwEngine NwEngine;
typedef struct NwSession NwSession;

/* Static version string (SemVer). DO NOT free. */
const char *nw_version(void);

/* Free any `char*` returned by this ABI. NULL is a no-op. */
void nw_free_string(char *ptr);

/*
 * Build an engine from a bundle document:
 *   {"policies":[ <policy-v1> ... ],
 *    "registry":{"active":[ <capability-v1> ... ],"disabled":["tool", ...]}}
 * Returns NULL on failure and writes an error JSON to *out_err_json
 * (caller frees with nw_free_string).
 */
NwEngine *nw_engine_new(const char *bundle_json, size_t bundle_len,
                        char **out_err_json);

/* Free an engine. NULL is a no-op. */
void nw_engine_free(NwEngine *engine);

/*
 * Create a session under an engine. Returns NULL on failure (error JSON
 * written to *out_err_json). The session id is informational.
 */
NwSession *nw_session_new(const NwEngine *engine, const char *session_id,
                          size_t session_id_len, char **out_err_json);

/* Free a session. NULL is a no-op. */
void nw_session_free(NwSession *session);

/*
 * Evaluate one event under the session state; atomically appends the
 * audit entry to the engine's chain.
 *   ctx_json:   {"now_ms":<u64 ms>,"nonce_hex":"<32 hex>","session_key_hex":"<hex>"}
 *   event_json: canonical Event encoding (ARCHITECTURE.md section 3.1)
 * Returns a JSON string the caller must free:
 *   {"ok":true,"decision":{...},"audit_entry":{...}}
 *   {"ok":false,"error":{"code":...,"reason_code":"GW-...","message":"..."}}
 */
char *nw_session_evaluate(NwSession *session, const NwEngine *engine,
                          const char *ctx_json, size_t ctx_len,
                          const char *event_json, size_t event_len);

/* Export session state as JSON (caller frees). NULL on null session. */
char *nw_session_export_json(const NwSession *session);

/*
 * Import a state snapshot JSON as a fresh session (resume a persisted
 * session). Returns NULL on failure with *out_err_json set.
 */
NwSession *nw_session_import_json(const NwEngine *engine,
                                  const char *state_json, size_t state_len,
                                  char **out_err_json);

/*
 * Verify an audit-entry chain array. Returns (caller frees):
 *   {"ok":true,"chain_valid":true}
 *   {"ok":true,"chain_valid":false,"broken_at":<index>}
 */
char *nw_replay_verify(const char *entries_json, size_t entries_len);

#ifdef __cplusplus
}
#endif

#endif /* NANOWARDEN_H */
