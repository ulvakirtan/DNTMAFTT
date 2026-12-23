import React from "react";
import { AlertCircle, ArrowLeft, Check, Loader2 } from "lucide-react";

const STEPS = [
  { id: 0, label: "Uploading & Hashing (SHA-256)" },
  { id: 1, label: "Detecting Artifact Format" },
  { id: 2, label: "Parsing & Correlating Records" },
  { id: 3, label: "Scoring & Generating Reports" },
];

function resolveActiveStep(status, progress) {
  switch (status) {
    case "queued":
    case "hashing":
      return progress >= 20 ? 1 : 0;
    case "parsing":
      return progress >= 50 ? 2 : 1;
    case "analyzing":
      return 2;
    case "reporting":
      return 3;
    case "completed":
      return 4;
    default:
      return 0;
  }
}

export default function ScanStepper({ scan, elapsedSeconds, onBack }) {
  const status = scan?.status || "queued";
  const failed = status === "failed";
  const progress = Math.max(0, Math.min(100, Number(scan?.progress) || 0));
  const activeStep = resolveActiveStep(status, progress);

  return (
    <div className="w-full max-w-xl rounded-2xl border border-slate-200 bg-white p-6 shadow-sm sm:p-8">
      <div className="flex items-start justify-between gap-4">
        <div className="min-w-0">
          <p className="font-mono text-[11px] uppercase tracking-wider text-slate-500">
            Scan Job {scan?.jobId ? scan.jobId.slice(0, 8) : "…"}
          </p>
          <h1 className="mt-1 text-xl font-semibold tracking-tight text-slate-900">
            {failed ? "Analysis Failed" : "Analysing NTFS Artifacts"}
          </h1>
          <p className="mt-1 text-sm text-slate-600">
            {failed
              ? "The engine could not complete this scan."
              : scan?.stageMessage || "Preparing forensic worker…"}
          </p>
        </div>

        <span className="shrink-0 rounded-md border border-slate-200 bg-slate-50 px-2.5 py-1 font-mono text-xs text-slate-600">
          {elapsedSeconds}s
        </span>
      </div>

      {/* Progress bar */}
      <div className="mt-6">
        <div className="mb-1.5 flex items-center justify-between text-xs">
          <span className={failed ? "font-medium text-red-700" : "font-medium text-slate-700"}>
            {failed ? "Stopped" : status.charAt(0).toUpperCase() + status.slice(1)}
          </span>
          <span className="font-mono text-slate-500">{progress}%</span>
        </div>
        <div className="h-2 w-full overflow-hidden rounded-full bg-slate-100">
          <div
            className={`h-full rounded-full transition-all duration-300 ${
              failed ? "bg-red-500" : "bg-slate-900"
            }`}
            style={{ width: `${Math.max(progress, failed ? 100 : 4)}%` }}
          />
        </div>
      </div>

      {/* 4-step list */}
      <ol className="mt-6 divide-y divide-slate-100 rounded-xl border border-slate-200 bg-slate-50/50">
        {STEPS.map((step) => {
          const done = !failed && activeStep > step.id;
          const current = !failed && activeStep === step.id;

          return (
            <li
              key={step.id}
              className="flex items-center gap-3 px-4 py-3 text-sm"
            >
              <span
                className={`flex h-6 w-6 shrink-0 items-center justify-center rounded-full border text-xs font-medium ${
                  done
                    ? "border-emerald-600 bg-emerald-600 text-white"
                    : current
                    ? "border-slate-900 bg-slate-900 text-white"
                    : failed && activeStep === step.id
                    ? "border-red-500 bg-red-50 text-red-600"
                    : "border-slate-300 bg-white text-slate-400"
                }`}
              >
                {done ? (
                  <Check className="h-3.5 w-3.5" />
                ) : current ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                ) : failed && activeStep === step.id ? (
                  <AlertCircle className="h-3.5 w-3.5" />
                ) : (
                  step.id + 1
                )}
              </span>
              <span
                className={
                  done
                    ? "font-medium text-slate-900"
                    : current
                    ? "font-semibold text-slate-900"
                    : "text-slate-500"
                }
              >
                {step.label}
              </span>
            </li>
          );
        })}
      </ol>

      {scan?.files?.length > 0 && (
        <div className="mt-5 rounded-lg border border-slate-200 bg-slate-50 px-3.5 py-2.5">
          <p className="mb-1.5 text-[11px] font-medium uppercase tracking-wide text-slate-500">
            Input Baseline
          </p>
          <ul className="space-y-1">
            {scan.files.map((f, idx) => (
              <li
                key={`${f.originalName}-${idx}`}
                className="flex flex-wrap items-center justify-between gap-2 text-xs"
              >
                <span className="truncate font-mono font-medium text-slate-800">
                  {f.originalName}
                </span>
                <span className="font-mono text-[11px] text-slate-500">
                  {f.sha256 ? `${f.sha256.slice(0, 12)}…` : "pending"}
                </span>
              </li>
            ))}
          </ul>
        </div>
      )}

      {failed && (
        <div className="mt-5 space-y-4">
          <div
            role="alert"
            className="flex items-start gap-2.5 rounded-lg border border-red-200 bg-red-50 px-3.5 py-3 text-sm text-red-700"
          >
            <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />
            <span>{scan?.errorMessage || "Analysis failed due to an unexpected error."}</span>
          </div>

          <button
            type="button"
            onClick={onBack}
            className="inline-flex w-full items-center justify-center gap-2 rounded-lg bg-slate-900 px-4 py-2.5 text-sm font-medium text-white transition-colors hover:bg-slate-800"
          >
            <ArrowLeft className="h-4 w-4" />
            Back to Upload
          </button>
        </div>
      )}
    </div>
  );
}

