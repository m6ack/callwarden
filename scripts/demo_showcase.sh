#!/usr/bin/env bash
# NanoWarden 30-second showcase for screen recordings / community demos.
#
# Zero external dependencies beyond a built (or installed) `warden` binary.
# Shows the three differentiators:
#   1) `warden redteam` 60-second security scorecard
#   2) `warden policy test` blocking a dangerous command and a .env honeypot
#   3) `warden learn --summary` observation digest + `warden diag` redacted snapshot
#
# Usage:
#   scripts/demo_showcase.sh [--lang zh|en]
set -euo pipefail

LANG_CODE="zh"
usage() {
    cat <<'EOF'
Usage: scripts/demo_showcase.sh [--lang zh|en]

Prints a clean terminal walkthrough of NanoWarden's three headline features
using a temporary sandbox directory (removed on exit).
Set WARDEN_BIN to override binary discovery (default: target/release/warden,
target/debug/warden, or `warden` on PATH).
EOF
}
while [ "$#" -gt 0 ]; do
    case "$1" in
        --lang)
            [ "$#" -ge 2 ] || { echo "error: --lang requires zh|en" >&2; exit 2; }
            case "$2" in
                zh|en) LANG_CODE="$2" ;;
                *) echo "error: --lang requires zh|en" >&2; exit 2 ;;
            esac
            shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) echo "error: unknown option: $1" >&2; usage >&2; exit 2 ;;
    esac
done

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
if [ -n "${WARDEN_BIN:-}" ]; then
    WARDEN="$WARDEN_BIN"
elif [ -x "${REPO_ROOT}/target/release/warden" ]; then
    WARDEN="${REPO_ROOT}/target/release/warden"
elif [ -x "${REPO_ROOT}/target/debug/warden" ]; then
    WARDEN="${REPO_ROOT}/target/debug/warden"
elif command -v warden >/dev/null 2>&1; then
    WARDEN="$(command -v warden)"
else
    echo "error: warden binary not found. Build it with:" >&2
    echo "  cargo build --release -p nanowarden-cli" >&2
    exit 1
fi

is_zh() { [ "$LANG_CODE" = "zh" ]; }
heading() {
    if is_zh; then
        printf '\n\033[1m━━━ %s ━━━\033[0m\n' "$1"
    else
        printf '\n\033[1m━━━ %s ━━━\033[0m\n' "$1"
    fi
}
run_warden() {
    "$WARDEN" --lang "$LANG_CODE" "$@"
}

TMP="$(mktemp -d "${TMPDIR:-/tmp}/cw-showcase-XXXXXX")"
trap 'cd / 2>/dev/null || true; rm -rf "$TMP"' EXIT
cd "$TMP"

if is_zh; then
    printf '\033[1mNanoWarden\033[0m — 端侧本地小模型 Agent 的确定性安全闸门\n'
    printf '版本：%s · 零云端 · 完全离线 · 毫秒级判定\n' "$("$WARDEN" --version)"
else
    printf '\033[1mNanoWarden\033[0m — deterministic on-device security gate for local-small-model agents\n'
    printf 'Version: %s · zero cloud · fully offline · millisecond verdicts\n' "$("$WARDEN" --version)"
fi

# ── 1) 60-second security scorecard ────────────────────────────────────
if is_zh; then
    heading "1/3 · 60 秒本地 AI 安全体检：warden redteam"
else
    heading "1/3 · 60-second local security check: warden redteam"
fi
run_warden redteam

# ── 2) Policy gate: dangerous command + honeypot ───────────────────────
if is_zh; then
    heading "2/3 · 确定性闸门：危险命令与 .env 诱饵秒拦"
else
    heading "2/3 · Deterministic gate: dangerous command and .env honeypot blocked"
fi
run_warden init --dir config --with-example-registry >/dev/null
if is_zh; then
    echo '$ warden policy test --tool run_command --args '\''{"argv":["rm","-rf","/"]}'\'''
else
    echo '$ warden policy test --tool run_command --args '\''{"argv":["rm","-rf","/"]}'\'''
fi
run_warden policy test \
    --policy config/policy.json \
    --registry config/registry.json \
    --tool run_command \
    --args '{"argv":["rm","-rf","/"]}'

if is_zh; then
    echo
    echo '$ warden policy test --tool read_file --args '\''{"path":"/home/me/project/.env"}'\'''
else
    echo
    echo '$ warden policy test --tool read_file --args '\''{"path":"/home/me/project/.env"}'\'''
fi
run_warden policy test \
    --policy config/policy.json \
    --registry config/registry.json \
    --tool read_file \
    --args '{"path":"/home/me/project/.env"}'

# ── 3) Weekly observation digest + redacted diagnostic snapshot ────────
if is_zh; then
    heading "3/3 · 运维闭环：warden learn --summary + warden diag"
else
    heading "3/3 · Operations loop: warden learn --summary + warden diag"
fi

cat > observe.jsonl <<'EOF'
{"v":1,"ts_ms":1798500000000,"session":"s1","tool":"get_weather","risk_level":"L1","verdict":"allow","reason_code":null,"dir_prefixes":[],"hosts":["weather.example"],"step_in_session":1}
{"v":1,"ts_ms":1798500100000,"session":"s1","tool":"read_file","risk_level":"L3","verdict":"allow","reason_code":null,"dir_prefixes":["/home/me/notes"],"hosts":[],"step_in_session":2}
{"v":1,"ts_ms":1798500200000,"session":"s1","tool":"read_file","risk_level":"L3","verdict":"deny","reason_code":"GW-019","dir_prefixes":[],"hosts":[],"step_in_session":3}
{"v":1,"ts_ms":1798500300000,"session":"s1","tool":"file_delete","risk_level":"L4","verdict":"need_confirm","reason_code":"GW-010","dir_prefixes":["/home/me/notes"],"hosts":[],"step_in_session":4}
{"v":1,"ts_ms":1798500400000,"session":"s2","tool":"get_weather","risk_level":"L1","verdict":"allow","reason_code":null,"dir_prefixes":[],"hosts":["weather.example"],"step_in_session":1}
{"v":1,"ts_ms":1798500500000,"session":"s2","tool":"run_command","risk_level":"L4","verdict":"deny","reason_code":"GW-020","dir_prefixes":[],"hosts":[],"step_in_session":2}
EOF

if is_zh; then
    echo '$ warden learn --summary --observe-log observe.jsonl --registry config/registry.json --out draft-policy.json'
else
    echo '$ warden learn --summary --observe-log observe.jsonl --registry config/registry.json --out draft-policy.json'
fi
run_warden learn --summary \
    --observe-log observe.jsonl \
    --registry config/registry.json \
    --out draft-policy.json

# Seed a real audit chain through eval-pipe, then export a redacted snapshot.
CTX='{"now_ms":1798500000000,"nonce_hex":"11111111111111111111111111111111","session_key_hex":"2222222222222222222222222222222222222222222222222222222222222222"}'
cat <<EOF | run_warden eval-pipe --policy config/policy.json --registry config/registry.json --audit-log config/audit.jsonl >/dev/null
{"action":"evaluate","ctx":$CTX,"event":{"type":"tool_call","session":"demo","principal":"device-owner","tool":"get_weather","args":{"city":"Hangzhou"},"source":"trusted","channel":"LocalUser"}}
{"action":"evaluate","ctx":$CTX,"event":{"type":"tool_call","session":"demo","principal":"device-owner","tool":"read_file","args":{"path":"/home/me/project/.env"},"source":"trusted","channel":"LocalUser"}}
EOF

echo
if is_zh; then
    echo '$ warden diag --config-dir config'
else
    echo '$ warden diag --config-dir config'
fi
run_warden diag --config-dir config

if is_zh; then
    printf '\n\033[1m完成\033[0m — 安装：scripts/install.sh｜文档：docs/guides/quickstart-15min.zh-CN.md\n'
else
    printf '\n\033[1mDone\033[0m — install: scripts/install.sh | docs: docs/guides/quickstart-15min.md\n'
fi
