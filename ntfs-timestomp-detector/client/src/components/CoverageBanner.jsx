import React from "react";
import { AlertTriangle, Clock, Database } from "lucide-react";

export default function CoverageBanner({ coverage, coverageNotes = [], usnWindow, logfileStats }) {
  const isPartial = coverage !== "full_multi_artifact";
  const hasNotes = Array.isArray(coverageNotes) && coverageNotes.length > 0;
  const hasUsnWindow = Boolean(usnWindow?.earliest || usnWindow?.latest || usnWindow?.totalEvents);
  const hasLogfileRange = Boolean(
    logfileStats && (logfileStats.minLsn !== null || logfileStats.maxLsn !== null || logfileStats.pageCount > 0)
  );

  const showAmberCallout = isPartial || hasNotes;

  if (!showAmberCallout && !hasUsnWindow && !hasLogfileRange) {
    return null;
  }

  return (
    <div className="space-y-2.5">
      {showAmberCallout && (
        <div
          role="status"
          className="rounded-xl border border-amber-200 bg-amber-50/90 px-4 py-3 text-sm text-amber-950"
        >
          <div className="flex items-start gap-2.5">
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-600" />
            <div className="min-w-0 space-y-1.5">
              <p className="font-medium">
                {coverage === "partial_logfile_header_only"
                  ? "Raw $LogFile header scan only — no row-level alerts produced."
                  : "Partial forensic coverage — absence of alerts does not prove a file is clean."}
              </p>

              {coverage === "partial_logfile_header_only" && (
                <p className="text-xs leading-relaxed text-amber-900">
                  Raw $LogFile header scans verify RSTR/RCRD page integrity and LSN range, but
                  require a parsed $LogFile CSV or $MFT upload to evaluate file-level timestamp
                  manipulations.
                </p>
              )}

              {hasNotes && (
                <ul className="list-inside list-disc space-y-0.5 text-xs leading-relaxed text-amber-900">
                  {coverageNotes.map((note, idx) => (
                    <li key={`${idx}-${note.slice(0, 24)}`}>{note}</li>
                  ))}
                </ul>
              )}
            </div>
          </div>
        </div>
      )}

      {(hasUsnWindow || hasLogfileRange) && (
        <div className="flex flex-wrap items-center gap-x-6 gap-y-2 rounded-xl border border-slate-200 bg-white px-4 py-2.5 text-xs text-slate-600">
          {hasUsnWindow && (
            <div className="flex flex-wrap items-center gap-2">
              <Clock className="h-3.5 w-3.5 text-slate-400" />
              <span className="font-medium text-slate-700">$UsnJrnl window (UTC):</span>
              <span className="font-mono text-slate-800">
                {usnWindow.earliest || "—"} → {usnWindow.latest || "—"}
              </span>
              <span className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-[11px] text-slate-600">
                {usnWindow.totalEvents ?? 0} events
              </span>
            </div>
          )}

          {hasLogfileRange && (
            <div className="flex flex-wrap items-center gap-2">
              <Database className="h-3.5 w-3.5 text-slate-400" />
              <span className="font-medium text-slate-700">$LogFile LSN range:</span>
              <span className="font-mono text-slate-800">
                {logfileStats.minLsn ?? "—"} → {logfileStats.maxLsn ?? "—"}
              </span>
              {logfileStats.mode === "raw_header_scan" && (
                <span className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-[11px] text-slate-600">
                  {logfileStats.validRcrdPages}/{logfileStats.pageCount} valid RCRD pages
                </span>
              )}
            </div>
          )}
        </div>
      )}
    </div>
  );
}

