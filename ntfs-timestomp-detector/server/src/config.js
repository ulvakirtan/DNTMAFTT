import dotenv from "dotenv";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const SERVER_ROOT = path.resolve(__dirname, "..");

dotenv.config({ path: path.join(SERVER_ROOT, ".env") });

function resolveFromServer(value, fallback) {
  const target = value && value.trim() ? value.trim() : fallback;
  return path.isAbsolute(target) ? path.normalize(target) : path.resolve(SERVER_ROOT, target);
}

function parsePositiveInt(value, fallback) {
  const n = Number.parseInt(value, 10);
  return Number.isFinite(n) && n > 0 ? n : fallback;
}

const defaultPython = process.platform === "win32" ? "python" : "python3";
const maxFileSizeMb = parsePositiveInt(process.env.MAX_FILE_SIZE_MB, 500);

export const config = {
  serverRoot: SERVER_ROOT,
  port: parsePositiveInt(process.env.PORT, 5000),
  mongoUri: process.env.MONGO_URI || "mongodb://127.0.0.1:27017/ntfs_detector",
  clientOrigin: process.env.CLIENT_ORIGIN || "http://localhost:5173",
  pythonBin: process.env.PYTHON_BIN || defaultPython,
  maxFileSizeMb,
  maxFileSizeBytes: maxFileSizeMb * 1024 * 1024,
  maxFiles: parsePositiveInt(process.env.MAX_FILES, 3),
  scanTimeoutMs: parsePositiveInt(process.env.SCAN_TIMEOUT_MS, 300000),
  maxConcurrentScans: parsePositiveInt(process.env.MAX_CONCURRENT_SCANS, 2),
  orphanUploadTtlMs: parsePositiveInt(process.env.ORPHAN_UPLOAD_TTL_MS, 60 * 60 * 1000),
  engineScript: resolveFromServer(process.env.ENGINE_SCRIPT, "../engine/run_scan.py"),
  sampleDir: resolveFromServer(process.env.SAMPLE_DIR, "../sample_data"),
  uploadDir: resolveFromServer(process.env.UPLOAD_DIR, "./tmp_uploads"),
  outputDir: resolveFromServer(process.env.OUTPUT_DIR, "./scan_jobs"),
};

export default config;
