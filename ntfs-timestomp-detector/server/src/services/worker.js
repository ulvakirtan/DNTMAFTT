import { spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import config from "../config.js";
import Scan from "../models/Scan.js";
import Finding from "../models/Finding.js";

const VALID_STAGES = new Set(["hashing", "parsing", "analyzing", "reporting", "completed"]);
const PROGRESS_THROTTLE_MS = 200;
const INSERT_CHUNK_SIZE = 1000;

function terminateProcessTree(child) {
  if (!child || child.exitCode !== null || !child.pid) return;
  if (process.platform === "win32") {
    try {
      const killer = spawn("taskkill", ["/pid", String(child.pid), "/T", "/F"], {
        windowsHide: true,
        stdio: "ignore",
      });
      killer.on("error", () => {
        try {
          child.kill();
        } catch {
          // ignore
        }
      });
    } catch {
      try {
        child.kill();
      } catch {
        // ignore
      }
    }
  } else {
    try {
      child.kill("SIGKILL");
    } catch {
      // ignore
    }
  }
}

async function readErrorJsonMessage(jobOutDir) {
  const errPath = path.join(jobOutDir, "error.json");
  try {
    const raw = await fs.promises.readFile(errPath, "utf8");
    const parsed = JSON.parse(raw);
    if (parsed && typeof parsed.error === "string" && parsed.error.trim()) {
      return parsed.error.trim().slice(0, 500);
    }
  } catch {
    // ignore missing or malformed error.json
  }
  return null;
}

function mapUploadedFiles(uploadedFiles, engineFiles) {
  const remainingEngine = Array.isArray(engineFiles) ? [...engineFiles] : [];
  const usedIdx = new Set();

  return uploadedFiles.map((uf, uploadIndex) => {
    const ufHash = String(uf.sha256 || "").toLowerCase();

    // 1. Primary match: SHA-256
    let matchIdx = remainingEngine.findIndex(
      (ef, i) => !usedIdx.has(i) && String(ef?.sha256 || "").toLowerCase() === ufHash
    );
    // 2. Fallback match: upload order
    if (matchIdx === -1 && uploadIndex < remainingEngine.length && !usedIdx.has(uploadIndex)) {
      matchIdx = uploadIndex;
    }

    const ef = matchIdx !== -1 ? remainingEngine[matchIdx] : null;
    if (matchIdx !== -1) usedIdx.add(matchIdx);

    return {
      originalName: uf.originalName,
      detectedType: ef?.detectedType || "unknown",
      sizeBytes: uf.sizeBytes,
      sha256: uf.sha256,
    };
  });
}

async function bulkInsertFindings(jobId, findings) {
  await Finding.deleteMany({ scanId: jobId });
  if (!Array.isArray(findings) || findings.length === 0) return;

  for (let i = 0; i < findings.length; i += INSERT_CHUNK_SIZE) {
    const docs = findings.slice(i, i + INSERT_CHUNK_SIZE).map((f) => ({
      scanId: jobId,
      entryRef: String(f.entryRef || ""),
      fileName: String(f.fileName || ""),
      filePath: String(f.filePath || ""),
      score: Number(f.score) || 0,
      severity: f.severity || "Clean",
      timestamps: {
        siCreated: f.timestamps?.siCreated ?? null,
        fnCreated: f.timestamps?.fnCreated ?? null,
        siModified: f.timestamps?.siModified ?? null,
        fnModified: f.timestamps?.fnModified ?? null,
        siMftChanged: f.timestamps?.siMftChanged ?? null,
        fnMftChanged: f.timestamps?.fnMftChanged ?? null,
      },
      usnEvents: Array.isArray(f.usnEvents) ? f.usnEvents : [],
      rulesTriggered: Array.isArray(f.rulesTriggered) ? f.rulesTriggered : [],
      coverageNotes: Array.isArray(f.coverageNotes) ? f.coverageNotes : [],
    }));
    await Finding.insertMany(docs, { ordered: false });
  }
}

/**
 * Run engine/run_scan.py asynchronously for a scan job.
 * Guarantees cleanup of temporary uploaded files in `finally`.
 *
 * @param {object} opts
 * @param {string} opts.jobId
 * @param {Array<{tempPath: string, originalName: string, sizeBytes: number, sha256: string}>} opts.uploadedFiles
 * @param {string} opts.tempDir
 * @param {string} opts.jobOutDir
 */
export async function runScanWorker({ jobId, uploadedFiles, tempDir, jobOutDir }) {
  const tempPaths = uploadedFiles.map((f) => f.tempPath);
  let lastProgressWrite = 0;
  let lastStage = "";
  let progressChain = Promise.resolve();

  const queueProgressUpdate = (stage, percent, message) => {
    const now = Date.now();
    const isImportant = stage !== lastStage || percent >= 100 || stage === "completed";
    if (!isImportant && now - lastProgressWrite < PROGRESS_THROTTLE_MS) {
      return;
    }
    lastProgressWrite = now;
    lastStage = stage;

    const status = VALID_STAGES.has(stage) ? stage : undefined;
    // Keep "completed" reserved until results.json and findings are persisted to MongoDB
    const safeStatus = status === "completed" ? "reporting" : status;
    const update = {
      progress: Math.max(0, Math.min(99, Number(percent) || 0)),
      stageMessage: String(message || "").slice(0, 300),
    };
    if (safeStatus) {
      update.status = safeStatus;
    }

    progressChain = progressChain
      .then(() => Scan.updateOne({ jobId, status: { $nin: ["completed", "failed"] } }, { $set: update }))
      .catch((err) => {
        console.error(`[worker ${jobId}] progress update failed:`, err.message);
      });
  };

  try {
    await fs.promises.mkdir(jobOutDir, { recursive: true });

    await Scan.updateOne(
      { jobId },
      { $set: { status: "hashing", progress: 5, stageMessage: "Starting forensic analysis engine" } }
    );

    const args = [
      config.engineScript,
      "--inputs",
      ...tempPaths,
      "--out-dir",
      jobOutDir,
      "--job-id",
      jobId,
      "--progress-json",
    ];

    let stdoutBuffer = "";
    let stderrLog = "";
    let timedOut = false;
    let spawnError = null;
    let exitCode = null;

    await new Promise((resolve) => {
      const child = spawn(config.pythonBin, args, {
        cwd: path.dirname(config.engineScript),
        shell: false,
        windowsHide: true,
        env: { ...process.env, PYTHONUNBUFFERED: "1" },
      });

      const timer = setTimeout(() => {
        timedOut = true;
        console.error(`[worker ${jobId}] timeout after ${config.scanTimeoutMs} ms; terminating pid=${child.pid}`);
        terminateProcessTree(child);
      }, config.scanTimeoutMs);

      const handleLine = (line) => {
        const trimmed = line.trim();
        if (!trimmed) return;
        try {
          const event = JSON.parse(trimmed);
          if (event && event.type === "progress") {
            queueProgressUpdate(String(event.stage || ""), Number(event.percent), event.message);
          }
        } catch {
          // Ignore non-JSON stdout noise
        }
      };

      child.stdout.on("data", (chunk) => {
        stdoutBuffer += chunk.toString("utf8");
        const lines = stdoutBuffer.split(/\r?\n/);
        stdoutBuffer = lines.pop() ?? "";
        for (const line of lines) {
          handleLine(line);
        }
      });

      child.stderr.on("data", (chunk) => {
        if (stderrLog.length < 32768) {
          stderrLog += chunk.toString("utf8");
        }
      });

      child.on("error", (err) => {
        clearTimeout(timer);
        spawnError = err;
        resolve();
      });

      child.on("close", (code) => {
        clearTimeout(timer);
        if (stdoutBuffer.trim()) {
          handleLine(stdoutBuffer);
          stdoutBuffer = "";
        }
        exitCode = code;
        resolve();
      });
    });

    await progressChain;

    if (spawnError) {
      console.error(`[worker ${jobId}] spawn error:`, spawnError);
      await Scan.updateOne(
        { jobId },
        {
          $set: {
            status: "failed",
            progress: 100,
            stageMessage: "Analysis engine failed to start",
            errorMessage: "Unable to launch the Python forensic engine on the server.",
            completedAt: new Date(),
          },
        }
      );
      return;
    }

    if (timedOut) {
      await Scan.updateOne(
        { jobId },
        {
          $set: {
            status: "failed",
            progress: 100,
            stageMessage: "Scan timed out",
            errorMessage: `Scan exceeded the maximum allowed duration (${Math.round(config.scanTimeoutMs / 1000)} s).`,
            completedAt: new Date(),
          },
        }
      );
      return;
    }

    if (exitCode !== 0) {
      if (stderrLog.trim()) {
        console.error(`[worker ${jobId}] engine stderr (exit ${exitCode}):\n${stderrLog.trim()}`);
      }
      const friendlyFromJson = await readErrorJsonMessage(jobOutDir);
      const userMessage =
        friendlyFromJson ||
        (exitCode === 2
          ? "No supported NTFS artifacts detected. Upload a raw $MFT, $UsnJrnl:$J, $LogFile, or compatible CSV."
          : "Forensic analysis failed while processing the uploaded artifact(s). Check server logs for details.");

      let errorInputs = null;
      try {
        const errObj = JSON.parse(await fs.promises.readFile(path.join(jobOutDir, "error.json"), "utf8"));
        errorInputs = errObj.inputs || null;
      } catch {
        // ignore
      }

      await Scan.updateOne(
        { jobId },
        {
          $set: {
            status: "failed",
            progress: 100,
            stageMessage: exitCode === 2 ? "Unsupported artifacts" : "Analysis failed",
            errorMessage: userMessage,
            files: mapUploadedFiles(uploadedFiles, errorInputs),
            completedAt: new Date(),
          },
        }
      );
      return;
    }

    // Success (exit code 0)
    const resultsPath = path.join(jobOutDir, "results.json");
    const rawResults = await fs.promises.readFile(resultsPath, "utf8");
    const results = JSON.parse(rawResults);

    const mappedFiles = mapUploadedFiles(uploadedFiles, results.files);
    const findings = Array.isArray(results.findings) ? results.findings : [];

    await bulkInsertFindings(jobId, findings);

    await Scan.updateOne(
      { jobId },
      {
        $set: {
          status: "completed",
          progress: 100,
          stageMessage: `Completed in ${results.processingMs ?? 0} ms (${findings.length} findings)`,
          files: mappedFiles,
          coverage: results.coverage || null,
          coverageNotes: Array.isArray(results.coverageNotes) ? results.coverageNotes : [],
          mitreTag: results.mitreTag || "T1070.006",
          usnWindow: results.usnWindow || { earliest: null, latest: null, totalEvents: 0 },
          logfileStats: results.logfileStats ?? null,
          summary: results.summary || {
            totalRecords: 0,
            critical: 0,
            high: 0,
            medium: 0,
            low: 0,
            clean: 0,
          },
          findingsCount: results.findingsCount ?? findings.length,
          engineVersion: results.engineVersion || null,
          processingMs: Number(results.processingMs) || 0,
          errorMessage: null,
          completedAt: new Date(),
        },
      }
    );
  } catch (err) {
    console.error(`[worker ${jobId}] unexpected failure:`, err);
    await Scan.updateOne(
      { jobId },
      {
        $set: {
          status: "failed",
          progress: 100,
          stageMessage: "Analysis failed",
          errorMessage: "An internal error occurred while finalizing scan results.",
          completedAt: new Date(),
        },
      }
    ).catch(() => {});
  } finally {
    // Always delete temporary uploaded raw files once Python exits; keep scan_jobs/<jobId>/
    if (tempDir) {
      const resolvedUploadBase = path.resolve(config.uploadDir);
      const resolvedTemp = path.resolve(tempDir);
      if (resolvedTemp.startsWith(resolvedUploadBase + path.sep)) {
        await fs.promises.rm(resolvedTemp, { recursive: true, force: true }).catch((cleanupErr) => {
          console.error(`[worker ${jobId}] failed to clean tempDir:`, cleanupErr.message);
        });
      }
    }
  }
}

