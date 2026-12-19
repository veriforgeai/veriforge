import { constants as fsConstants } from "node:fs";
import { lstat, open, readdir, realpath } from "node:fs/promises";
import type { FileHandle } from "node:fs/promises";
import path from "node:path";

import type { AuditFileInput } from "./types.js";

export const MAX_AUDIT_FILES = 500;
export const MAX_AUDIT_BODY_BYTES = 8 * 1024 * 1024;
export const MAX_AUDIT_SINGLE_FILE_BYTES = 2 * 1024 * 1024;
const MAX_AUDIT_PATH_CHARS = 512;
/** Reserve envelope bytes for repository/ref/ecosystem/wait JSON keys + array punctuation. */
const AUDIT_BODY_ENVELOPE_RESERVE_BYTES = 2048;
const ENCODED_TRAVERSAL_RE = /%(?:2e|2f|5c|00)/i;
const SKIPPED_DIR_NAMES = new Set([".git", "node_modules"]);

export class AuditBundleError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "AuditBundleError";
  }
}

export interface AuditBundleCollection {
  files: AuditFileInput[];
  totalBodyBytes: number;
  skippedIgnoredDirs: number;
  skippedBinary: number;
  skippedOversize: number;
  skippedSpecial: number;
  skippedOutsideRoot: number;
  skippedInvalidPath: number;
  skippedFileCap: number;
  skippedBodyCap: number;
  skippedUnreadable: number;
}

export interface CollectAuditBundleOptions {
  maxFiles?: number;
  maxBodyBytes?: number;
  maxSingleFileBytes?: number;
}

/**
 * Mirrors server validateAuditPath rules in services/platform-go/audit.go.
 */
export function validateAuditPath(raw: string): string | null {
  if (!raw) {
    return "file path must not be empty";
  }
  if ([...raw].length > MAX_AUDIT_PATH_CHARS) {
    return `file path exceeds maximum length of ${MAX_AUDIT_PATH_CHARS} characters`;
  }
  if (raw.includes("\\")) {
    return "file path must use forward slashes";
  }
  if (raw.startsWith("/") || raw.endsWith("/") || raw.startsWith("./")) {
    return "file path must be a clean relative path";
  }
  if (ENCODED_TRAVERSAL_RE.test(raw)) {
    return "file path must not contain percent-encoded traversal or separator characters";
  }
  for (let i = 0; i < raw.length; i += 1) {
    const code = raw.charCodeAt(i);
    if (code < 0x20 || code === 0x7f || code === 0x2028 || code === 0x2029) {
      return "file path must not contain control characters";
    }
  }
  for (const seg of raw.split("/")) {
    if (seg === "" || seg === "." || seg === "..") {
      return "file path must not contain empty, '.', or '..' traversal segments";
    }
  }
  return null;
}

function isRealPathStrictlyInside(realRoot: string, realTarget: string): boolean {
  const rel = path.relative(realRoot, realTarget);
  return rel.length > 0 && rel !== ".." && !rel.startsWith(`..${path.sep}`) && !path.isAbsolute(rel);
}

const UTF8_STRICT_DECODER = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

async function isOpenHandleInsideRoot(
  realRoot: string,
  absPath: string,
  handle: FileHandle,
  handleStat: { dev: number; ino: number },
): Promise<boolean> {
  // Prefer direct kernel fd-to-path resolution on Linux (/proc/self/fd).
  try {
    const procReal = await realpath(`/proc/self/fd/${handle.fd}`);
    return isRealPathStrictlyInside(realRoot, procReal);
  } catch {
    // Non-Linux (e.g. macOS): verify canonical path is inside realRoot AND
    // matches the already-opened O_NOFOLLOW handle's (dev, ino) identity.
  }
  try {
    const [realTarget, pathStat] = await Promise.all([realpath(absPath), lstat(absPath)]);
    if (!pathStat.isFile() || pathStat.isSymbolicLink()) {
      return false;
    }
    if (pathStat.dev !== handleStat.dev || pathStat.ino !== handleStat.ino) {
      return false;
    }
    return isRealPathStrictlyInside(realRoot, realTarget);
  } catch {
    return false;
  }
}

async function readRegularFileSafely(
  absPath: string,
  realRoot: string,
  maxBytes: number,
): Promise<
  | { kind: "ok"; buffer: Buffer }
  | { kind: "oversize" }
  | { kind: "special" }
  | { kind: "outside" }
  | { kind: "unreadable" }
> {
  const flags = fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0) | (fsConstants.O_NONBLOCK ?? 0);
  let handle: FileHandle;
  try {
    handle = await open(absPath, flags);
  } catch (error) {
    const code = (error as NodeJS.ErrnoException)?.code;
    if (code === "ELOOP") {
      return { kind: "special" };
    }
    return { kind: "unreadable" };
  }

  try {
    const st = await handle.stat();
    if (!st.isFile()) {
      return { kind: "special" };
    }
    if (st.size > maxBytes) {
      return { kind: "oversize" };
    }
    if (!(await isOpenHandleInsideRoot(realRoot, absPath, handle, st))) {
      return { kind: "outside" };
    }
    const chunks: Buffer[] = [];
    let total = 0;
    const chunkBuf = Buffer.allocUnsafe(64 * 1024);
    for (;;) {
      const { bytesRead } = await handle.read(chunkBuf, 0, chunkBuf.length, null);
      if (bytesRead === 0) {
        break;
      }
      total += bytesRead;
      if (total > maxBytes) {
        return { kind: "oversize" };
      }
      chunks.push(Buffer.from(chunkBuf.subarray(0, bytesRead)));
    }
    return { kind: "ok", buffer: Buffer.concat(chunks, total) };
  } catch {
    return { kind: "unreadable" };
  } finally {
    await handle.close().catch(() => {});
  }
}

export async function collectAuditBundle(
  targetDir: string,
  options: CollectAuditBundleOptions = {},
): Promise<AuditBundleCollection> {
  const maxFiles = options.maxFiles ?? MAX_AUDIT_FILES;
  const maxBodyBytes = options.maxBodyBytes ?? MAX_AUDIT_BODY_BYTES;
  const maxSingleFileBytes = options.maxSingleFileBytes ?? MAX_AUDIT_SINGLE_FILE_BYTES;

  let realRoot: string;
  try {
    realRoot = await realpath(targetDir);
  } catch {
    throw new AuditBundleError(`audit directory does not exist or is unreadable: ${targetDir}`);
  }
  const rootStat = await lstat(realRoot).catch(() => null);
  if (!rootStat || !rootStat.isDirectory()) {
    throw new AuditBundleError(`audit target is not a directory: ${targetDir}`);
  }

  const result: AuditBundleCollection = {
    files: [],
    totalBodyBytes: AUDIT_BODY_ENVELOPE_RESERVE_BYTES,
    skippedIgnoredDirs: 0,
    skippedBinary: 0,
    skippedOversize: 0,
    skippedSpecial: 0,
    skippedOutsideRoot: 0,
    skippedInvalidPath: 0,
    skippedFileCap: 0,
    skippedBodyCap: 0,
    skippedUnreadable: 0,
  };

  const stack: Array<{ absDir: string; relDir: string }> = [{ absDir: realRoot, relDir: "" }];

  while (stack.length > 0) {
    const current = stack.pop()!;
    let entries: string[];
    try {
      entries = (await readdir(current.absDir)).sort();
    } catch {
      result.skippedUnreadable += 1;
      continue;
    }

    const subdirs: Array<{ absDir: string; relDir: string }> = [];

    for (const name of entries) {
      const absPath = path.join(current.absDir, name);
      const relPath = current.relDir ? `${current.relDir}/${name}` : name;

      let st;
      try {
        st = await lstat(absPath);
      } catch {
        result.skippedUnreadable += 1;
        continue;
      }

      if (st.isSymbolicLink()) {
        result.skippedSpecial += 1;
        continue;
      }

      if (st.isDirectory()) {
        if (SKIPPED_DIR_NAMES.has(name)) {
          result.skippedIgnoredDirs += 1;
          continue;
        }
        subdirs.push({ absDir: absPath, relDir: relPath });
        continue;
      }

      if (!st.isFile()) {
        result.skippedSpecial += 1;
        continue;
      }

      if (validateAuditPath(relPath) !== null) {
        result.skippedInvalidPath += 1;
        continue;
      }

      if (result.files.length >= maxFiles) {
        result.skippedFileCap += 1;
        continue;
      }

      const remainingBodyBudget = maxBodyBytes - result.totalBodyBytes;
      if (remainingBodyBudget <= 0) {
        result.skippedBodyCap += 1;
        continue;
      }

      const fileLimit = Math.min(maxSingleFileBytes, remainingBodyBudget);
      const readRes = await readRegularFileSafely(absPath, realRoot, fileLimit);
      if (readRes.kind === "oversize") {
        if (st.size > maxSingleFileBytes) {
          result.skippedOversize += 1;
        } else {
          result.skippedBodyCap += 1;
        }
        continue;
      }
      if (readRes.kind === "special") {
        result.skippedSpecial += 1;
        continue;
      }
      if (readRes.kind === "outside") {
        result.skippedOutsideRoot += 1;
        continue;
      }
      if (readRes.kind === "unreadable") {
        result.skippedUnreadable += 1;
        continue;
      }

      if (readRes.buffer.includes(0)) {
        result.skippedBinary += 1;
        continue;
      }

      let content: string;
      try {
        content = UTF8_STRICT_DECODER.decode(readRes.buffer);
      } catch {
        result.skippedBinary += 1;
        continue;
      }
      const entryBytes = Buffer.byteLength(JSON.stringify({ path: relPath, content }), "utf8") + 1;
      if (result.totalBodyBytes + entryBytes > maxBodyBytes) {
        result.skippedBodyCap += 1;
        continue;
      }

      result.files.push({ path: relPath, content });
      result.totalBodyBytes += entryBytes;
    }

    // Push subdirectories in reverse lexical order so pop() traverses in sorted order.
    for (let i = subdirs.length - 1; i >= 0; i -= 1) {
      stack.push(subdirs[i]!);
    }
  }

  return result;
}

export function formatAuditBundleWarnings(collection: AuditBundleCollection): string[] {
  const warnings: string[] = [];
  if (collection.skippedIgnoredDirs > 0) {
    warnings.push(`skipped ${collection.skippedIgnoredDirs} ignored directory/directories (.git, node_modules)`);
  }
  if (collection.skippedBinary > 0) {
    warnings.push(`skipped ${collection.skippedBinary} binary or invalid UTF-8 file(s); non-UTF-8 content is not sent for audit`);
  }
  if (collection.skippedOversize > 0) {
    warnings.push(`skipped ${collection.skippedOversize} oversized file(s) larger than ${MAX_AUDIT_SINGLE_FILE_BYTES} bytes`);
  }
  if (collection.skippedSpecial > 0) {
    warnings.push(`skipped ${collection.skippedSpecial} symlink or special file(s)`);
  }
  if (collection.skippedOutsideRoot > 0) {
    warnings.push(`skipped ${collection.skippedOutsideRoot} file(s) resolving outside the target directory`);
  }
  if (collection.skippedInvalidPath > 0) {
    warnings.push(`skipped ${collection.skippedInvalidPath} file(s) with disallowed path characters`);
  }
  if (collection.skippedFileCap > 0) {
    warnings.push(`skipped ${collection.skippedFileCap} file(s) exceeding the ${MAX_AUDIT_FILES}-file audit bundle limit`);
  }
  if (collection.skippedBodyCap > 0) {
    warnings.push(`skipped ${collection.skippedBodyCap} file(s) exceeding the ${MAX_AUDIT_BODY_BYTES}-byte audit bundle limit`);
  }
  if (collection.skippedUnreadable > 0) {
    warnings.push(`skipped ${collection.skippedUnreadable} unreadable file(s) or directory/directories`);
  }
  return warnings;
}

export function deriveDefaultRepositoryName(targetDir: string): string {
  const base = path.basename(path.resolve(targetDir)) || "bundle";
  const cleaned = base.replace(/[^A-Za-z0-9._/@:-]+/g, "-").replace(/^-+|-+$/g, "") || "bundle";
  return `local/${cleaned}`.slice(0, 200);
}
