import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import multer from "multer";
import config from "../config.js";

const ALLOWED_EXTENSIONS = new Set(["", ".csv", ".tsv", ".bin", ".raw", ".log", ".txt"]);

const storage = multer.diskStorage({
  destination(req, _file, cb) {
    if (!req.scanJobId) {
      req.scanJobId = crypto.randomUUID();
      req.scanTempDir = path.join(config.uploadDir, req.scanJobId);
    }
    fs.mkdir(req.scanTempDir, { recursive: true }, (err) => {
      cb(err, req.scanTempDir);
    });
  },
  filename(_req, _file, cb) {
    // Strictly UUID-based filename with no user-controlled path segments or extensions
    cb(null, crypto.randomUUID());
  },
});

function fileFilter(_req, file, cb) {
  const baseName = path.basename(String(file.originalname || ""));
  const ext = path.extname(baseName).toLowerCase();

  // Accept extensionless files (e.g. $MFT, $LogFile, $J, $UsnJrnl:$J) and allowed data extensions
  if (ALLOWED_EXTENSIONS.has(ext) || baseName.startsWith("$")) {
    return cb(null, true);
  }

  const err = new Error(
    `Unsupported file extension "${ext}". Accepted: extensionless raw NTFS files ($MFT, $UsnJrnl:$J, $LogFile) or .csv, .tsv, .bin, .raw, .log, .txt.`
  );
  err.status = 400;
  err.code = "UNSUPPORTED_EXTENSION";
  return cb(err);
}

export const uploadArtifacts = multer({
  storage,
  fileFilter,
  limits: {
    files: config.maxFiles,
    fileSize: config.maxFileSizeBytes,
  },
}).array("files", config.maxFiles);

export async function cleanupTempDir(tempDir) {
  if (!tempDir) return;
  const resolvedBase = path.resolve(config.uploadDir);
  const resolvedTarget = path.resolve(tempDir);
  if (!resolvedTarget.startsWith(resolvedBase + path.sep)) return;
  await fs.promises.rm(resolvedTarget, { recursive: true, force: true }).catch(() => {});
}
