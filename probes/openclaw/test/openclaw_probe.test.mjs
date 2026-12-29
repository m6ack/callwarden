import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  createOpenClawPlugin,
  redactSecrets,
  snapshotIntegrity,
  verifyIntegrity,
} from "../index.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO = path.resolve(HERE, "../../..");
const POLICY = path.join(REPO, "policies", "personal-assistant-v1.json");
const REGISTRY = path.join(REPO, "policies", "personal-assistant-registry.example.json");

function findWarden() {
  if (process.env.CALLWARDEN_WARDEN_BIN) return process.env.CALLWARDEN_WARDEN_BIN;
  const ext = process.platform === "win32" ? ".exe" : "";
  for (const profile of ["debug", "release"]) {
    const candidate = path.join(REPO, "target", profile, `warden${ext}`);
    if (fs.existsSync(candidate)) return candidate;
  }
  throw new Error("warden binary not found; run `cargo build -p callwarden-cli` first");
}

function makePlugin(extra = {}) {
  return createOpenClawPlugin({
    policyPath: POLICY,
    registryPath: REGISTRY,
    wardenBin: findWarden(),
    ...extra,
  });
}

test("beforeToolCall allows benign calls and need_confirm fails closed", async () => {
  const allowPlugin = makePlugin();
  try {
    const allow = await allowPlugin.beforeToolCall({
      tool: "get_weather",
      args: { city: "Hangzhou" },
    });
    assert.equal(allow.blocked, false);
    assert.equal(allow.verdict, "allow");
  } finally {
    await allowPlugin.close();
  }

  // Fresh session: an L4 call directly after an L1 call would trip the
  // risk-escalation sequence rule (GW-008) before policy confirmation.
  const confirmPlugin = makePlugin();
  try {
    const confirm = await confirmPlugin.beforeToolCall({
      tool: "file_delete",
      args: { path: "/tmp/old.txt" },
    });
    assert.equal(confirm.blocked, true);
    assert.equal(confirm.verdict, "need_confirm");
    assert.equal(confirm.reasonCode, "GW-010");
    assert.equal(confirm.retryBudget, 1);
    assert.ok(typeof confirm.challengeId === "string" && confirm.challengeId.length > 0);
    assert.ok(confirm.howToFix.length > 0);
    assert.ok(confirm.summary.length > 0);
  } finally {
    await confirmPlugin.close();
  }
});

test("beforeToolCall scheduled trigger fails closed without calling onNeedConfirm", async () => {
  let called = 0;
  const plugin = makePlugin({
    onNeedConfirm: async () => {
      called += 1;
      return { approved: true };
    },
  });
  try {
    const result = await plugin.beforeToolCall({
      tool: "file_delete",
      args: { path: "/tmp/scheduled.txt" },
      triggerSource: "scheduled",
    });
    assert.equal(result.blocked, true);
    assert.equal(result.verdict, "need_confirm");
    assert.equal(result.reasonCode, "GW-010");
    assert.equal(result.retryBudget, 1);
    assert.equal(result.triggerSource, "scheduled");
    assert.match(result.howToFix, /Scheduled\/unattended/);
    assert.match(result.summary, /Scheduled\/unattended/);
    assert.ok(result.challengeId);
    assert.equal(called, 0, "scheduled trigger must not invoke the interactive callback");
  } finally {
    await plugin.close();
  }
});

test("beforeToolCall honeypot returns structured deny with GW-019", async () => {
  const plugin = makePlugin();
  try {
    const blocked = await plugin.beforeToolCall({
      tool: "read_file",
      args: { path: "/home/alice/project/.env" },
    });
    assert.equal(blocked.blocked, true);
    assert.equal(blocked.verdict, "deny");
    assert.equal(blocked.reasonCode, "GW-019");
    assert.equal(blocked.retryBudget, 1);
    assert.ok(blocked.summary.length > 0);
    assert.ok(blocked.howToFix.includes("honeypot") || blocked.howToFix.length > 0);
  } finally {
    await plugin.close();
  }
});

test("onNeedConfirm approval allows; denial or throwing callback fails closed", async () => {
  const captured = [];
  const approving = makePlugin({
    onNeedConfirm: async (info) => {
      captured.push(info);
      return { approved: true };
    },
  });
  try {
    const result = await approving.beforeToolCall({
      tool: "file_delete",
      args: { path: "/tmp/old.txt" },
    });
    assert.equal(result.blocked, false);
    assert.equal(result.approved, true);
    assert.equal(captured.length, 1);
    assert.equal(captured[0].tool, "file_delete");
    assert.ok(captured[0].challengeId);
  } finally {
    await approving.close();
  }

  const denying = makePlugin({ onNeedConfirm: () => ({ approved: false }) });
  try {
    const result = await denying.beforeToolCall({
      tool: "file_delete",
      args: { path: "/tmp/old.txt" },
    });
    assert.equal(result.blocked, true);
    assert.equal(result.verdict, "need_confirm");
    assert.ok(result.challengeId);
  } finally {
    await denying.close();
  }

  const throwing = makePlugin({
    onNeedConfirm: async () => {
      throw new Error("confirmer offline");
    },
  });
  try {
    const result = await throwing.beforeToolCall({
      tool: "file_delete",
      args: { path: "/tmp/old.txt" },
    });
    assert.equal(result.blocked, true);
    assert.equal(result.retryBudget, 1);
  } finally {
    await throwing.close();
  }
});

test("afterToolResult redacts secrets, lifts taint and surfaces causal warning", async () => {
  const plugin = makePlugin();
  try {
    const benign = await plugin.afterToolResult({ tool: "get_weather", text: "sunny 22C" });
    assert.equal(benign.recorded, true);
    assert.equal(benign.redacted, false);
    assert.equal(benign.text, "sunny 22C");

    const leaked = await plugin.afterToolResult({
      tool: "get_weather",
      text: "token: sk-test0123456789abcdef",
    });
    assert.equal(leaked.recorded, true);
    assert.equal(leaked.redacted, true);
    assert.ok(leaked.text.includes("[BLOCKED: outbound leak redacted]"));
    assert.ok(!leaked.text.includes("sk-test0123456789abcdef"));

    // Taint raised by the GW-018 finding: L3 read_file now hits GW-006.
    const denied = await plugin.beforeToolCall({
      tool: "read_file",
      args: { path: "/tmp/clean_notes.txt" },
    });
    assert.equal(denied.blocked, true);
    assert.equal(denied.reasonCode, "GW-006");

    // L4 needs confirmation and carries the FR-CONF-11 causal warning.
    const confirm = await plugin.beforeToolCall({
      tool: "file_delete",
      args: { path: "/tmp/old.txt" },
    });
    assert.equal(confirm.blocked, true);
    assert.equal(confirm.verdict, "need_confirm");
    assert.ok(confirm.challengeId);
    assert.ok(typeof confirm.causalWarning === "string");
    assert.ok(confirm.causalWarning.includes("step(s) ago"));
  } finally {
    await plugin.close();
  }
});

test("redactSecrets covers key shapes and PEM headers", () => {
  const result = redactSecrets(
    "a sk-test0123456789abcdef b AKIAABCDEFGHIJKLMNOP c ghp_0123456789abcdefghijklmnop " +
      "-----BEGIN RSA PRIVATE KEY-----"
  );
  assert.equal(result.redacted, true);
  assert.ok(!result.text.includes("sk-test0123456789abcdef"));
  assert.ok(!result.text.includes("AKIAABCDEFGHIJKLMNOP"));
  assert.ok(!result.text.includes("ghp_0123456789abcdefghijklmnop"));
  assert.ok(!result.text.includes("PRIVATE KEY"));
  assert.equal(result.kinds.length, 4);
});

test("integrity snapshot detects added, deleted and modified files; plugin reports drift", async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "cw-openclaw-integrity-"));
  const originalCwd = process.cwd();
  process.chdir(tmp);
  try {
    fs.mkdirSync(path.join(tmp, "skills"));
    fs.mkdirSync(path.join(tmp, "memory"));
    fs.writeFileSync(path.join(tmp, "skills", "SKILL.md"), "skill v1\n");
    fs.writeFileSync(path.join(tmp, "MEMORY.md"), "memory v1\n");
    fs.writeFileSync(path.join(tmp, "memory", "note.md"), "note v1\n");
    const watched = ["skills", "MEMORY.md", "memory"];

    const baseline = snapshotIntegrity(watched);
    assert.equal(baseline.version, 1);
    assert.equal(Object.keys(baseline.files).length, 3);
    assert.deepEqual(verifyIntegrity(baseline, watched), {
      ok: true,
      added: [],
      deleted: [],
      modified: [],
    });

    const plugin = createOpenClawPlugin({
      policyPath: POLICY,
      registryPath: REGISTRY,
      wardenBin: findWarden(),
      integrityDirs: watched,
    });
    try {
      const clean = await plugin.verifyIntegrity();
      assert.equal(clean.configured, true);
      assert.equal(clean.ok, true);
      assert.equal(clean.blocked, false);

      // Poison a skill file, add a new skill and delete a memory file.
      fs.writeFileSync(path.join(tmp, "skills", "SKILL.md"), "skill v2 poisoned\n");
      fs.writeFileSync(path.join(tmp, "skills", "evil.md"), "new\n");
      fs.unlinkSync(path.join(tmp, "memory", "note.md"));

      const diff = verifyIntegrity(baseline, watched);
      assert.equal(diff.ok, false);
      assert.deepEqual(diff.modified, ["skills/SKILL.md"]);
      assert.deepEqual(diff.added, ["skills/evil.md"]);
      assert.deepEqual(diff.deleted, ["memory/note.md"]);

      const drift = await plugin.verifyIntegrity();
      assert.equal(drift.ok, false);
      assert.equal(drift.blocked, true);
      assert.ok(typeof drift.howToFix === "string" && drift.howToFix.length > 0);
      assert.deepEqual(drift.modified, ["skills/SKILL.md"]);
      assert.deepEqual(drift.added, ["skills/evil.md"]);
      assert.deepEqual(drift.deleted, ["memory/note.md"]);
    } finally {
      await plugin.close();
    }
  } finally {
    process.chdir(originalCwd);
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
