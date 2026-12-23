import fs from "node:fs";
import cors from "cors";
import express from "express";
import helmet from "helmet";
import mongoose from "mongoose";
import multer from "multer";
import config from "./config.js";
import scansRouter from "./routes/scans.js";
import { cleanupTempDir } from "./middleware/upload.js";
import { startCleanupTimer, stopCleanupTimer } from "./services/cleanup.js";
import { getQueueStats } from "./services/queue.js";

// Ensure runtime working directories exist outside any static middleware folder
fs.mkdirSync(config.uploadDir, { recursive: true });
fs.mkdirSync(config.outputDir, { recursive: true });

const app = express();
app.disable("x-powered-by");

app.use(
  helmet({
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        scriptSrc: ["'self'", "'unsafe-inline'"],
        styleSrc: ["'self'", "'unsafe-inline'"],
        imgSrc: ["'self'", "data:"],
        connectSrc: ["'self'"],
        frameAncestors: ["'none'"],
        baseUri: ["'self'"],
      },
    },
    crossOriginEmbedderPolicy: false,
  })
);
app.use(
  cors({
    origin: config.clientOrigin.split(",").map((s) => s.trim()),
    methods: ["GET", "POST", "DELETE", "OPTIONS"],
  })
);
app.use(express.json({ limit: "2mb" }));

// Health check
app.get("/api/health", (_req, res) => {
  const states = ["disconnected", "connected", "connecting", "disconnecting"];
  const mongodb = states[mongoose.connection.readyState] || "unknown";
  const engineScriptExists = fs.existsSync(config.engineScript);
  const ok = mongodb === "connected" && engineScriptExists;

  res.status(ok ? 200 : 503).json({
    status: ok ? "ok" : "degraded",
    mongodb,
    engineScriptExists,
    mitreTag: "T1070.006",
    queue: getQueueStats(),
  });
});

// Fail fast with 503 JSON if MongoDB disconnects rather than hanging requests
app.use("/api/scans", (_req, res, next) => {
  if (mongoose.connection.readyState !== 1) {
    return res.status(503).json({
      error: "Database is temporarily unavailable. Please try again shortly.",
    });
  }
  return next();
});

// Mount scan routes (no static middleware exposing tmp_uploads/ or scan_jobs/)
app.use("/api/scans", scansRouter);

// 404 fallback
app.use((_req, res) => {
  res.status(404).json({ error: "API route not found." });
});

// Structured error handling (Multer + app errors)
app.use(async (err, req, res, _next) => {
  if (req?.scanTempDir) {
    await cleanupTempDir(req.scanTempDir);
  }

  if (err instanceof multer.MulterError) {
    if (err.code === "LIMIT_FILE_SIZE") {
      return res.status(413).json({
        error: `Uploaded file exceeds the ${config.maxFileSizeMb} MB limit.`,
      });
    }
    if (err.code === "LIMIT_FILE_COUNT" || err.code === "LIMIT_UNEXPECTED_FILE") {
      return res.status(400).json({
        error: `Upload between 1 and ${config.maxFiles} files using form field "files".`,
      });
    }
    return res.status(400).json({ error: `Upload error: ${err.message}` });
  }

  if (err?.code === "UNSUPPORTED_EXTENSION") {
    return res.status(400).json({ error: err.message });
  }

  console.error("[server error]", err);
  const status = Number.isInteger(err?.status) ? err.status : 500;
  return res.status(status).json({
    error: status >= 500 ? "Internal server error." : err.message || "Request failed.",
  });
});

let httpServer = null;

async function shutdown(signal) {
  console.log(`[server] Received ${signal}; shutting down gracefully...`);
  stopCleanupTimer();
  if (httpServer) {
    await new Promise((resolve) => httpServer.close(resolve));
  }
  await mongoose.connection.close().catch(() => {});
  process.exit(0);
}

process.on("SIGINT", () => shutdown("SIGINT"));
process.on("SIGTERM", () => shutdown("SIGTERM"));

async function start() {
  try {
    await mongoose.connect(config.mongoUri, { serverSelectionTimeoutMS: 10000 });
    console.log(`[db] Connected to MongoDB: ${config.mongoUri}`);

    startCleanupTimer();

    httpServer = app.listen(config.port, () => {
      console.log(`[api] Listening on http://localhost:${config.port}`);
      console.log(`[engine] ${config.pythonBin} ${config.engineScript}`);
      console.log(`[paths] uploads=${config.uploadDir} outputs=${config.outputDir}`);
    });
  } catch (err) {
    console.error("[startup] Failed to start server:", err);
    process.exit(1);
  }
}

start();
