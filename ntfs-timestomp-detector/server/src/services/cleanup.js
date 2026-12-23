import fs from "node:fs";
import path from "node:path";
import config from "../config.js";

const SWEEP_INTERVAL_MS = 10 * 60 * 1000; // check every 10 minutes
let timerId = null;

/**
 * Remove orphaned temp upload directories/files inside UPLOAD_DIR older than ttlMs.
 */
export async function sweepOrphanUploads(ttlMs = config.orphanUploadTtlMs) {
  const baseDir = path.resolve(config.uploadDir);
  let removed = 0;

  let entries = [];
  try {
    entries = await fs.promises.readdir(baseDir, { withFileTypes: true });
  } catch {
    return removed;
  }

  const cutoff = Date.now() - ttlMs;
  for (const entry of entries) {
    const target = path.resolve(baseDir, entry.name);
    if (!target.startsWith(baseDir + path.sep)) continue;
    try {
      const stat = await fs.promises.stat(target);
      if (stat.mtimeMs < cutoff) {
        await fs.promises.rm(target, { recursive: true, force: true });
        removed += 1;
      }
    } catch {
      // ignore files concurrently deleted by active worker
    }
  }

  if (removed > 0) {
    console.log(`[cleanup] Removed ${removed} orphaned upload item(s) from tmp_uploads.`);
  }
  return removed;
}

export function startCleanupTimer() {
  if (timerId) return;
  sweepOrphanUploads().catch(() => {});
  timerId = setInterval(() => {
    sweepOrphanUploads().catch((err) => {
      console.error("[cleanup] sweep failed:", err.message);
    });
  }, SWEEP_INTERVAL_MS);
  timerId.unref?.();
}

export function stopCleanupTimer() {
  if (timerId) {
    clearInterval(timerId);
    timerId = null;
  }
}

