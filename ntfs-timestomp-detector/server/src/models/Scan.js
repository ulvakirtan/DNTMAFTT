import mongoose from "mongoose";

const FileEntrySchema = new mongoose.Schema(
  {
    originalName: { type: String, required: true },
    detectedType: { type: String, default: "pending" },
    sizeBytes: { type: Number, required: true },
    sha256: { type: String, required: true },
  },
  { _id: false }
);

const ScanSchema = new mongoose.Schema(
  {
    jobId: { type: String, required: true, unique: true, index: true },
    status: {
      type: String,
      enum: ["queued", "hashing", "parsing", "analyzing", "reporting", "completed", "failed"],
      default: "queued",
      index: true,
    },
    progress: { type: Number, default: 0, min: 0, max: 100 },
    stageMessage: { type: String, default: "Queued for analysis" },

    files: { type: [FileEntrySchema], default: [] },
    coverage: { type: String, default: null },
    coverageNotes: { type: [String], default: [] },
    mitreTag: { type: String, default: "T1070.006" },

    usnWindow: {
      type: new mongoose.Schema(
        {
          earliest: { type: String, default: null },
          latest: { type: String, default: null },
          totalEvents: { type: Number, default: 0 },
        },
        { _id: false }
      ),
      default: () => ({ earliest: null, latest: null, totalEvents: 0 }),
    },
    logfileStats: {
      type: new mongoose.Schema(
        {
          mode: { type: String, default: null },
          pageCount: { type: Number, default: 0 },
          validRcrdPages: { type: Number, default: 0 },
          hasRstr: { type: Boolean, default: false },
          minLsn: { type: Number, default: null },
          maxLsn: { type: Number, default: null },
        },
        { _id: false }
      ),
      default: null,
    },
    summary: {
      type: new mongoose.Schema(
        {
          totalRecords: { type: Number, default: 0 },
          critical: { type: Number, default: 0 },
          high: { type: Number, default: 0 },
          medium: { type: Number, default: 0 },
          low: { type: Number, default: 0 },
          clean: { type: Number, default: 0 },
        },
        { _id: false }
      ),
      default: () => ({
        totalRecords: 0,
        critical: 0,
        high: 0,
        medium: 0,
        low: 0,
        clean: 0,
      }),
    },

    findingsCount: { type: Number, default: 0 },
    engineVersion: { type: String, default: null },
    processingMs: { type: Number, default: 0 },
    isSample: { type: Boolean, default: false },
    outputDir: { type: String, required: true },
    errorMessage: { type: String, default: null },
    createdAt: { type: Date, default: Date.now, index: true },
    completedAt: { type: Date, default: null },
  },
  { versionKey: false }
);

export const Scan = mongoose.model("Scan", ScanSchema);
export default Scan;
