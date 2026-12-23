import config from "../config.js";
import Scan from "../models/Scan.js";
import { runScanWorker } from "./worker.js";

const pending = [];
let activeCount = 0;

async function updateQueuedMessage(jobId, position) {
  await Scan.updateOne(
    { jobId, status: "queued" },
    { $set: { stageMessage: `Queued for analysis (position ${position})` } }
  ).catch(() => {});
}

function drainQueue() {
  while (activeCount < config.maxConcurrentScans && pending.length > 0) {
    const task = pending.shift();
    activeCount += 1;

    runScanWorker(task)
      .catch((err) => {
        console.error(`[queue] worker error for ${task.jobId}:`, err);
      })
      .finally(() => {
        activeCount -= 1;
        // Refresh queue position labels for remaining waiting jobs
        pending.forEach((item, idx) => {
          updateQueuedMessage(item.jobId, idx + 1);
        });
        drainQueue();
      });
  }
}

export function enqueueScan(task) {
  pending.push(task);
  const position = pending.length;
  if (activeCount >= config.maxConcurrentScans) {
    updateQueuedMessage(task.jobId, position);
  }
  drainQueue();
  return { activeCount, queuedCount: pending.length };
}

export function getQueueStats() {
  return {
    active: activeCount,
    queued: pending.length,
    maxConcurrent: config.maxConcurrentScans,
  };
}

