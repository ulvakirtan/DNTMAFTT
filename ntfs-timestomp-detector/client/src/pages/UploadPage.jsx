import React, { useState } from "react";
import { useNavigate } from "react-router-dom";
import { Beaker } from "lucide-react";
import DropZone from "../components/DropZone";
import { startSampleScan, uploadScan } from "../api/scansApi";

export default function UploadPage() {
  const navigate = useNavigate();
  const [files, setFiles] = useState([]);
  const [submitting, setSubmitting] = useState(false);
  const [sampleLoading, setSampleLoading] = useState(false);
  const [error, setError] = useState("");

  const handleAnalyse = async () => {
    if (!files.length) {
      setError("Select at least one NTFS log or metadata file.");
      return;
    }
    setSubmitting(true);
    setError("");
    try {
      const { jobId } = await uploadScan(files);
      navigate(`/scans/${encodeURIComponent(jobId)}`);
    } catch (err) {
      setError(err.message || "Failed to upload files.");
    } finally {
      setSubmitting(false);
    }
  };

  const handleSample = async () => {
    setSampleLoading(true);
    setError("");
    try {
      const { jobId } = await startSampleScan();
      navigate(`/scans/${encodeURIComponent(jobId)}`);
    } catch (err) {
      setError(err.message || "Failed to start sample dataset scan.");
    } finally {
      setSampleLoading(false);
    }
  };

  return (
    <div className="flex flex-1 flex-col items-center justify-center px-4 py-12 sm:py-16">
      <DropZone
        files={files}
        onFilesChange={setFiles}
        onAnalyse={handleAnalyse}
        submitting={submitting || sampleLoading}
        validationError={error}
        onValidationError={setError}
      />

      <button
        type="button"
        onClick={handleSample}
        disabled={submitting || sampleLoading}
        className="mt-4 inline-flex items-center gap-1.5 rounded-lg border border-transparent px-3 py-1.5 text-sm font-medium text-slate-600 transition-colors hover:border-slate-200 hover:bg-white hover:text-slate-900 disabled:cursor-not-allowed disabled:opacity-50"
      >
        <Beaker className="h-4 w-4 text-slate-500" />
        {sampleLoading ? "Starting sample scan…" : "Try sample dataset"}
      </button>

      <p className="mt-6 max-w-lg text-center text-xs leading-relaxed text-slate-500">
        Analysis runs locally with no blockchain or external uploads. Single-artifact scans skip
        cross-artifact checks and cannot conclusively prove a file is clean.
      </p>
    </div>
  );
}

