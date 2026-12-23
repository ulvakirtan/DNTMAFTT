import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

/**
 * Compute SHA-256 hex digest of a file on disk using streams (safe for large $MFT/$UsnJrnl files).
 */
export function sha256File(filePath) {
  return new Promise((resolve, reject) => {
    const hash = crypto.createHash("sha256");
    const stream = fs.createReadStream(filePath);
    stream.on("data", (chunk) => hash.update(chunk));
    stream.on("error", reject);
    stream.on("end", () => resolve(hash.digest("hex")));
  });
}

/**
 * Strip directory segments and control characters from client-supplied original filenames.
 * Keeps legitimate NTFS names such as "$MFT", "$LogFile", "$UsnJrnl:$J", and "sample_mft.csv".
 */
export function sanitizeOriginalName(rawName) {
  const withoutControls = String(rawName || "artifact").replace(/[\x00-\x1f\x7f]/g, "");
  const base = path.win32.basename(path.posix.basename(withoutControls));
  const cleaned = base.replace(/[/\\<>?"|*]/g, "_").trim();
  return cleaned.slice(0, 180) || "artifact";
}

