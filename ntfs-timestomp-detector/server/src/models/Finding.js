import mongoose from "mongoose";

const FindingSchema = new mongoose.Schema(
  {
    scanId: { type: String, required: true, index: true },
    entryRef: { type: String, required: true },
    fileName: { type: String, default: "" },
    filePath: { type: String, default: "" },
    score: { type: Number, required: true },
    severity: {
      type: String,
      enum: ["Clean", "Low", "Medium", "High", "Critical"],
      required: true,
    },
    timestamps: {
      siCreated: { type: String, default: null },
      fnCreated: { type: String, default: null },
      siModified: { type: String, default: null },
      fnModified: { type: String, default: null },
      siMftChanged: { type: String, default: null },
      fnMftChanged: { type: String, default: null },
    },
    usnEvents: { type: [mongoose.Schema.Types.Mixed], default: [] },
    rulesTriggered: { type: [mongoose.Schema.Types.Mixed], default: [] },
    coverageNotes: { type: [String], default: [] },
  },
  { versionKey: false }
);

FindingSchema.index({ scanId: 1, severity: 1, score: -1 });
FindingSchema.index({ scanId: 1, fileName: 1 });

export const Finding = mongoose.model("Finding", FindingSchema);
export default Finding;
