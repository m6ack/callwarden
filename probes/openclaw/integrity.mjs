// Integrity monitoring for agent skill/memory files (FR-TRACE-02).
// Pure Node `fs` + `crypto`: no third-party dependencies. The baseline maps
// each normalized relative path (relative to process.cwd()) to a SHA-256
// hex digest of the file contents (symlinks hash their link target text).

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

export const INTEGRITY_VERSION = 1;

function sha256(buffer) {
  return crypto.createHash("sha256").update(buffer).digest("hex");
}

/** Normalize an absolute path into a cwd-relative POSIX key. */
export function integrityKey(absPath) {
  const relative = path.relative(process.cwd(), absPath).split(path.sep).join("/");
  return relative === "" ? "." : relative;
}

function walk(targetAbs, files) {
  let stat;
  try {
    stat = fs.lstatSync(targetAbs);
  } catch {
    return;
  }
  if (stat.isDirectory()) {
    let entries;
    try {
      entries = fs.readdirSync(targetAbs, { withFileTypes: true });
    } catch {
      return;
    }
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      walk(path.join(targetAbs, entry.name), files);
    }
  } else if (stat.isSymbolicLink()) {
    try {
      const target = fs.readlinkSync(targetAbs);
      files[integrityKey(targetAbs)] = sha256(Buffer.from(`symlink:${target}`, "utf8"));
    } catch {
      // unreadable link: skipped
    }
  } else if (stat.isFile()) {
    try {
      files[integrityKey(targetAbs)] = sha256(fs.readFileSync(targetAbs));
    } catch {
      // unreadable file: skipped
    }
  }
}

/**
 * Snapshot the watched skill/memory files into a SHA-256 baseline.
 * @param {string[]} paths files or directories (relative or absolute)
 */
export function snapshotIntegrity(paths = []) {
  const collected = {};
  for (const entry of paths) {
    if (typeof entry !== "string" || entry.length === 0) continue;
    walk(path.resolve(entry), collected);
  }
  const files = {};
  for (const key of Object.keys(collected).sort()) {
    files[key] = collected[key];
  }
  return { version: INTEGRITY_VERSION, generated_at_ms: Date.now(), files };
}

/**
 * Recompute the watched paths and diff against a baseline.
 * @returns {{ok: boolean, added: string[], deleted: string[], modified: string[]}}
 */
export function verifyIntegrity(baseline, paths = []) {
  const baseFiles = baseline && baseline.files ? baseline.files : {};
  const current = snapshotIntegrity(paths).files;
  const added = [];
  const deleted = [];
  const modified = [];
  for (const key of Object.keys(current)) {
    if (!(key in baseFiles)) added.push(key);
    else if (baseFiles[key] !== current[key]) modified.push(key);
  }
  for (const key of Object.keys(baseFiles)) {
    if (!(key in current)) deleted.push(key);
  }
  added.sort();
  deleted.sort();
  modified.sort();
  return {
    ok: added.length === 0 && deleted.length === 0 && modified.length === 0,
    added,
    deleted,
    modified,
  };
}
