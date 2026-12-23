import React, { useRef, useState } from "react";
import { AlertTriangle, FileText, UploadCloud, X } from "lucide-react";

const MAX_FILES = 3;
const MAX_BYTES = 500 * 1024 * 1024;
const FORMAT_CHIPS = ["$MFT", "$LogFile", "$UsnJrnl:$J", "MFTECmd CSV"];

export function formatFileSize(bytes) {
  if (!Number.isFinite(bytes) || bytes < 0) return "—";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export default function DropZone({
  files,
  onFilesChange,
  onAnalyse,
  submitting,
  validationError,
  onValidationError,
}) {
  const inputRef = useRef(null);
  const [isDragging, setIsDragging] = useState(false);

  const mergeIncomingFiles = (incomingList) => {
    const incoming = Array.from(incomingList || []);
    if (!incoming.length) return;

    const next = [...files];
    const warnings = [];

    for (const file of incoming) {
      const duplicate = next.some(
        (existing) =>
          existing.name === file.name &&
          existing.size === file.size &&
          existing.lastModified === file.lastModified
      );
      if (duplicate) continue;

      if (file.size === 0) {
        warnings.push(`"${file.name}" is empty (0 bytes) and cannot be analysed.`);
        continue;
      }
      if (file.size > MAX_BYTES) {
        warnings.push(`"${file.name}" exceeds the 500 MB per-file limit.`);
        continue;
      }
      if (next.length >= MAX_FILES) {
        warnings.push(`You can upload up to ${MAX_FILES} files per scan.`);
        break;
      }
      next.push(file);
    }

    onValidationError(warnings.join(" "));
    onFilesChange(next);
  };

  const handleRemove = (index) => {
    onValidationError("");
    onFilesChange(files.filter((_, i) => i !== index));
  };

  const handleDragOver = (e) => {
    e.preventDefault();
    e.stopPropagation();
    if (!isDragging) setIsDragging(true);
  };

  const handleDragLeave = (e) => {
    e.preventDefault();
    e.stopPropagation();
    if (e.currentTarget === e.target || !e.currentTarget.contains(e.relatedTarget)) {
      setIsDragging(false);
    }
  };

  const handleDrop = (e) => {
    e.preventDefault();
    e.stopPropagation();
    setIsDragging(false);
    mergeIncomingFiles(e.dataTransfer.files);
  };

  const openPicker = () => {
    inputRef.current?.click();
  };

  return (
    <div className="w-full max-w-xl rounded-2xl border border-slate-200 bg-white p-6 shadow-sm sm:p-8">
      <div
        onDragOver={handleDragOver}
        onDragLeave={handleDragLeave}
        onDrop={handleDrop}
        className={`flex flex-col items-center rounded-xl border-2 border-dashed px-6 py-10 text-center transition-colors sm:py-12 ${
          isDragging
            ? "border-slate-900 bg-slate-100/80"
            : "border-slate-300 bg-slate-50/60 hover:border-slate-400"
        }`}
      >
        <input
          ref={inputRef}
          type="file"
          multiple
          className="hidden"
          onChange={(e) => {
            mergeIncomingFiles(e.target.files);
            e.target.value = "";
          }}
        />

        <div
          className={`mb-4 flex h-12 w-12 items-center justify-center rounded-xl border transition-colors ${
            isDragging
              ? "border-slate-900 bg-slate-900 text-white"
              : "border-slate-200 bg-white text-slate-700 shadow-xs"
          }`}
        >
          <UploadCloud className="h-6 w-6" />
        </div>

        <h1 className="text-xl font-semibold tracking-tight text-slate-900 sm:text-2xl">
          Upload NTFS Log or Metadata File
        </h1>
        <p className="mt-2 max-w-md text-sm leading-relaxed text-slate-600">
          Drop 1 to 3 artifacts here for single- or multi-artifact timestamp correlation.
        </p>

        <button
          type="button"
          onClick={openPicker}
          disabled={submitting}
          className="mt-5 rounded-lg border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-800 shadow-xs transition-colors hover:border-slate-400 hover:bg-slate-50 disabled:cursor-not-allowed disabled:opacity-50"
        >
          Browse Files
        </button>

        <div className="mt-5 flex flex-wrap items-center justify-center gap-1.5">
          {FORMAT_CHIPS.map((chip) => (
            <span
              key={chip}
              className="rounded-md border border-slate-200 bg-white px-2.5 py-0.5 font-mono text-[11px] font-medium text-slate-600"
            >
              {chip}
            </span>
          ))}
        </div>
      </div>

      {files.length > 0 && (
        <div className="mt-5 space-y-2">
          <div className="flex items-center justify-between text-xs text-slate-500">
            <span className="font-medium">
              Selected ({files.length}/{MAX_FILES})
            </span>
            <button
              type="button"
              disabled={submitting}
              onClick={() => {
                onValidationError("");
                onFilesChange([]);
              }}
              className="font-medium text-slate-500 transition-colors hover:text-slate-900 disabled:opacity-50"
            >
              Clear
            </button>
          </div>

          <ul className="space-y-2">
            {files.map((file, idx) => (
              <li
                key={`${file.name}-${file.size}-${file.lastModified}`}
                className="flex items-center justify-between gap-3 rounded-lg border border-slate-200 bg-slate-50 px-3 py-2"
              >
                <div className="flex min-w-0 items-center gap-2.5">
                  <FileText className="h-4 w-4 shrink-0 text-slate-500" />
                  <span className="truncate font-mono text-xs font-medium text-slate-800">
                    {file.name}
                  </span>
                </div>
                <div className="flex shrink-0 items-center gap-2">
                  <span className="font-mono text-[11px] text-slate-500">
                    {formatFileSize(file.size)}
                  </span>
                  <button
                    type="button"
                    disabled={submitting}
                    onClick={() => handleRemove(idx)}
                    aria-label={`Remove ${file.name}`}
                    className="rounded p-0.5 text-slate-400 transition-colors hover:bg-slate-200 hover:text-slate-700 disabled:opacity-50"
                  >
                    <X className="h-4 w-4" />
                  </button>
                </div>
              </li>
            ))}
          </ul>
        </div>
      )}

      {validationError && (
        <div
          role="alert"
          className="mt-4 flex items-start gap-2 rounded-lg border border-red-200 bg-red-50 px-3 py-2.5 text-xs leading-relaxed text-red-700"
        >
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
          <span>{validationError}</span>
        </div>
      )}

      {files.length > 0 && (
        <button
          type="button"
          onClick={onAnalyse}
          disabled={submitting}
          className="mt-5 flex w-full items-center justify-center gap-2 rounded-lg bg-slate-900 px-4 py-2.5 text-sm font-medium text-white transition-colors hover:bg-slate-800 disabled:cursor-not-allowed disabled:bg-slate-400"
        >
          {submitting ? (
            <>
              <span className="h-4 w-4 animate-spin rounded-full border-2 border-white/30 border-t-white" />
              Uploading…
            </>
          ) : (
            "Analyse File"
          )}
        </button>
      )}
    </div>
  );
}

