import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { Router } from "express";
import { rateLimit } from "express-rate-limit";
import config from "../config.js";
import Scan from "../models/Scan.js";
import Finding from "../models/Finding.js";
import { cleanupTempDir, uploadArtifacts } from "../middleware/upload.js";
import { sanitizeOriginalName, sha256File } from "../services/hasher.js";
import { enqueueScan } from "../services/queue.js";

const router = Router();

// Stricter rate limit on scan creation endpoints
const createScanLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 30,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: "Too many scan uploads from this IP. Please wait a minute and retry." },
});

// Relaxed rate limit for status polling
const pollScanLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 240,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: "Too many status requests. Please slow down polling." },
});

const SAMPLE_FILES = ["sample_mft.csv", "sample_usn.csv", "sample_logfile.csv"];
const VALID_SEVERITIES = new Set(["Clean", "Low", "Medium", "High", "Critical"]);

const EXPORT_MAP = new Map([
  ["csv", { diskName: "findings.csv", ext: "csv", mime: "text/csv; charset=utf-8" }],
  ["json", { diskName: "results.json", ext: "json", mime: "application/json; charset=utf-8" }],
  ["html", { diskName: "report.html", ext: "html", mime: "text/html; charset=utf-8" }],
  ["manifest", { diskName: "manifest.json", ext: "manifest.json", mime: "application/json; charset=utf-8" }],
]);

function escapeRegex(value) {
  return String(value).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function isSafeJobId(jobId) {
  return /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(String(jobId || ""));
}

function resolveInsideOutputDir(targetPath) {
  const base = path.resolve(config.outputDir);
  const resolved = path.resolve(targetPath);
  if (resolved === base || !resolved.startsWith(base + path.sep)) {
    return null;
  }
  return resolved;
}

function formatScanResponse(doc) {
  return {
    jobId: doc.jobId,
    status: doc.status,
    progress: doc.progress,
    stageMessage: doc.stageMessage,
    files: doc.files || [],
    coverage: doc.coverage ?? null,
    coverageNotes: doc.coverageNotes || [],
    mitreTag: doc.mitreTag || "T1070.006",
    usnWindow: doc.usnWindow || { earliest: null, latest: null, totalEvents: 0 },
    logfileStats: doc.logfileStats ?? null,
    summary: doc.summary || {
      totalRecords: 0,
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
      clean: 0,
    },
    findingsCount: doc.findingsCount ?? 0,
    engineVersion: doc.engineVersion ?? null,
    processingMs: doc.processingMs ?? 0,
    isSample: Boolean(doc.isSample),
    errorMessage: doc.errorMessage ?? null,
    createdAt: doc.createdAt,
    completedAt: doc.completedAt ?? null,
  };
}

// POST /api/scans — Upload 1–3 NTFS artifact files
router.post("/", createScanLimiter, uploadArtifacts, async (req, res, next) => {
  const files = Array.isArray(req.files) ? req.files : [];
  const jobId = req.scanJobId || crypto.randomUUID();
  const tempDir = req.scanTempDir || path.join(config.uploadDir, jobId);

  if (files.length === 0) {
    await cleanupTempDir(tempDir);
    return res.status(400).json({
      error: `Upload between 1 and ${config.maxFiles} NTFS artifact files using form field "files".`,
    });
  }

  // Reject 0-byte files immediately before queueing worker
  const emptyFile = files.find((f) => !f.size || f.size === 0);
  if (emptyFile) {
    await cleanupTempDir(tempDir);
    return res.status(400).json({
      error: `Uploaded file "${sanitizeOriginalName(emptyFile.originalname)}" is empty (0 bytes).`,
    });
  }

  try {
    const uploadedFiles = [];
    for (const file of files) {
      const digest = await sha256File(file.path);
      uploadedFiles.push({
        tempPath: file.path,
        originalName: sanitizeOriginalName(file.originalname),
        sizeBytes: file.size,
        sha256: digest,
      });
    }

    const jobOutDir = path.join(config.outputDir, jobId);

    await Scan.create({
      jobId,
      status: "queued",
      progress: 0,
      stageMessage: "Queued for analysis",
      files: uploadedFiles.map((f) => ({
        originalName: f.originalName,
        detectedType: "pending",
        sizeBytes: f.sizeBytes,
        sha256: f.sha256,
      })),
      mitreTag: "T1070.006",
      isSample: false,
      outputDir: jobOutDir,
    });

    enqueueScan({ jobId, uploadedFiles, tempDir, jobOutDir });

    return res.status(202).json({ jobId, status: "queued" });
  } catch (err) {
    await cleanupTempDir(tempDir);
    return next(err);
  }
});

// POST /api/scans/sample — Run the built-in 3-file sample CSV dataset
router.post("/sample", createScanLimiter, async (_req, res, next) => {
  if (!fs.existsSync(config.sampleDir)) {
    return res.status(404).json({
      error:
        "Sample dataset directory was not found. Run: python engine/make_sample_csv.py --out-dir sample_data",
    });
  }

  const missing = SAMPLE_FILES.filter((name) => !fs.existsSync(path.join(config.sampleDir, name)));
  if (missing.length > 0) {
    return res.status(404).json({
      error: `Missing sample file(s): ${missing.join(", ")}. Run: python engine/make_sample_csv.py --out-dir sample_data`,
    });
  }

  const jobId = crypto.randomUUID();
  const tempDir = path.join(config.uploadDir, jobId);
  const jobOutDir = path.join(config.outputDir, jobId);

  try {
    await fs.promises.mkdir(tempDir, { recursive: true });
    const uploadedFiles = [];

    for (const sampleName of SAMPLE_FILES) {
      const srcPath = path.join(config.sampleDir, sampleName);
      const destPath = path.join(tempDir, crypto.randomUUID());
      await fs.promises.copyFile(srcPath, destPath);
      const stat = await fs.promises.stat(destPath);
      const digest = await sha256File(destPath);
      uploadedFiles.push({
        tempPath: destPath,
        originalName: sampleName,
        sizeBytes: stat.size,
        sha256: digest,
      });
    }

    await Scan.create({
      jobId,
      status: "queued",
      progress: 0,
      stageMessage: "Queued sample dataset for analysis",
      files: uploadedFiles.map((f) => ({
        originalName: f.originalName,
        detectedType: "pending",
        sizeBytes: f.sizeBytes,
        sha256: f.sha256,
      })),
      mitreTag: "T1070.006",
      isSample: true,
      outputDir: jobOutDir,
    });

    enqueueScan({ jobId, uploadedFiles, tempDir, jobOutDir });

    return res.status(202).json({ jobId });
  } catch (err) {
    await cleanupTempDir(tempDir);
    return next(err);
  }
});

// GET /api/scans — Paginated scan history (newest first, omitting heavy fields)
router.get("/", async (req, res, next) => {
  try {
    const page = Math.max(1, Number.parseInt(req.query.page, 10) || 1);
    const limit = Math.min(100, Math.max(1, Number.parseInt(req.query.limit, 10) || 20));
    const skip = (page - 1) * limit;

    const projection = {
      _id: 0,
      coverageNotes: 0,
      usnWindow: 0,
      logfileStats: 0,
      outputDir: 0,
    };

    const [items, total] = await Promise.all([
      Scan.find({}, projection).sort({ createdAt: -1 }).skip(skip).limit(limit).lean(),
      Scan.countDocuments(),
    ]);

    return res.json({
      items,
      total,
      page,
      limit,
      totalPages: Math.max(1, Math.ceil(total / limit)),
    });
  } catch (err) {
    return next(err);
  }
});

// GET /api/scans/:jobId — Full scan metadata, summary counts, coverage notes, hashes
router.get("/:jobId", pollScanLimiter, async (req, res, next) => {
  try {
    const { jobId } = req.params;
    if (!isSafeJobId(jobId)) {
      return res.status(400).json({ error: "Invalid jobId format." });
    }

    const scan = await Scan.findOne({ jobId }).lean();
    if (!scan) {
      return res.status(404).json({ error: "Scan job not found." });
    }

    return res.json(formatScanResponse(scan));
  } catch (err) {
    return next(err);
  }
});

// GET /api/scans/:jobId/findings — Paginated, filterable, sortable findings
router.get("/:jobId/findings", async (req, res, next) => {
  try {
    const { jobId } = req.params;
    if (!isSafeJobId(jobId)) {
      return res.status(400).json({ error: "Invalid jobId format." });
    }

    const exists = await Scan.exists({ jobId });
    if (!exists) {
      return res.status(404).json({ error: "Scan job not found." });
    }

    const page = Math.max(1, Number.parseInt(req.query.page, 10) || 1);
    const limit = Math.min(200, Math.max(1, Number.parseInt(req.query.limit, 10) || 50));
    const skip = (page - 1) * limit;

    const filter = { scanId: jobId };

    if (req.query.severity && String(req.query.severity) !== "All") {
      const requested = String(req.query.severity)
        .split(",")
        .map((s) => s.trim())
        .filter((s) => VALID_SEVERITIES.has(s));
      if (requested.length === 1) {
        filter.severity = requested[0];
      } else if (requested.length > 1) {
        filter.severity = { $in: requested };
      } else {
        return res.json({ items: [], total: 0, page, limit, totalPages: 1 });
      }
    }

    if (req.query.rule && String(req.query.rule) !== "All") {
      const ruleId = String(req.query.rule).trim().toUpperCase();
      if (/^(R[1-7]|B1)$/.test(ruleId)) {
        filter["rulesTriggered.id"] = ruleId;
      } else {
        return res.json({ items: [], total: 0, page, limit, totalPages: 1 });
      }
    }

    if (req.query.search && String(req.query.search).trim()) {
      const cappedSearch = String(req.query.search).trim().slice(0, 120);
      const rx = new RegExp(escapeRegex(cappedSearch), "i");
      filter.$or = [{ fileName: rx }, { filePath: rx }, { entryRef: rx }];
    }

    const sortParam = String(req.query.sort || "score_desc");
    const sortMap = {
      score_desc: { score: -1, entryRef: 1 },
      score_asc: { score: 1, entryRef: 1 },
      entry: { entryRef: 1 },
    };
    const sortSpec = sortMap[sortParam] || sortMap.score_desc;

    const [items, total] = await Promise.all([
      Finding.find(filter, { _id: 0 }).sort(sortSpec).skip(skip).limit(limit).lean(),
      Finding.countDocuments(filter),
    ]);

    return res.json({
      items,
      total,
      page,
      limit,
      totalPages: Math.max(1, Math.ceil(total / limit)),
    });
  } catch (err) {
    return next(err);
  }
});

// GET /api/scans/:jobId/export/:fmt — Download csv, json, html, or manifest
router.get("/:jobId/export/:fmt", async (req, res, next) => {
  try {
    const { jobId, fmt } = req.params;
    if (!isSafeJobId(jobId)) {
      return res.status(400).json({ error: "Invalid jobId format." });
    }

    const spec = EXPORT_MAP.get(String(fmt).toLowerCase());
    if (!spec) {
      return res.status(400).json({
        error: "Invalid export format. Allowed formats: csv, json, html, manifest.",
      });
    }

    const scan = await Scan.findOne({ jobId }).lean();
    if (!scan) {
      return res.status(404).json({ error: "Scan job not found." });
    }
    if (scan.status !== "completed") {
      return res.status(409).json({ error: "Exports are only available for completed scans." });
    }

    const safeJobDir = resolveInsideOutputDir(scan.outputDir || path.join(config.outputDir, jobId));
    if (!safeJobDir) {
      return res.status(400).json({ error: "Invalid scan output path." });
    }

    const resolvedFile = resolveInsideOutputDir(path.join(safeJobDir, spec.diskName));
    if (!resolvedFile || !resolvedFile.startsWith(safeJobDir + path.sep)) {
      return res.status(400).json({ error: "Invalid export file path." });
    }

    try {
      await fs.promises.access(resolvedFile, fs.constants.R_OK);
    } catch {
      return res.status(404).json({ error: `Export file (${spec.diskName}) is missing on disk.` });
    }

    res.setHeader("Content-Type", spec.mime);
    res.setHeader("Content-Disposition", `attachment; filename="ntfs-report-${jobId}.${spec.ext}"`);

    const stream = fs.createReadStream(resolvedFile);
    stream.on("error", (err) => {
      console.error(`[export ${jobId}/${fmt}] stream error:`, err);
      if (!res.headersSent) {
        res.status(500).json({ error: "Failed to stream export file." });
      }
    });
    return stream.pipe(res);
  } catch (err) {
    return next(err);
  }
});

// DELETE /api/scans/:jobId — Remove Scan doc, Finding docs, and scan_jobs/<jobId>/
router.delete("/:jobId", async (req, res, next) => {
  try {
    const { jobId } = req.params;
    if (!isSafeJobId(jobId)) {
      return res.status(400).json({ error: "Invalid jobId format." });
    }

    const scan = await Scan.findOneAndDelete({ jobId }).lean();
    if (!scan) {
      return res.status(404).json({ error: "Scan job not found." });
    }

    await Finding.deleteMany({ scanId: jobId });

    const safeJobDir = resolveInsideOutputDir(scan.outputDir || path.join(config.outputDir, jobId));
    if (safeJobDir) {
      await fs.promises.rm(safeJobDir, { recursive: true, force: true });
    }

    // Also ensure no lingering temp upload dir remains
    await cleanupTempDir(path.join(config.uploadDir, jobId));

    return res.json({ deleted: true, jobId });
  } catch (err) {
    return next(err);
  }
});

export default router;
