import React, { useEffect } from "react";
import { AlertTriangle, Clock, ListChecks, ScrollText, X } from "lucide-react";
import {
  FINDING_NOTE_LABELS,
  SEVERITY_STYLES,
  computeDeltaLabel,
  formatRuleChipClass,
  hasZeroSubseconds,
} from "../utils/formatters";

export default function DiffDrawer({ finding, onClose }) {
  useEffect(() => {
    if (!finding) return undefined;
    const handleKeyDown = (e) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, [finding, onClose]);

  if (!finding) return null;

  const style = SEVERITY_STYLES[finding.severity] || SEVERITY_STYLES.Clean;
  const ts = finding.timestamps || {};
  const rules = Array.isArray(finding.rulesTriggered) ? finding.rulesTriggered : [];
  const rawSum = rules.reduce((acc, r) => acc + (Number(r.weight) || 0), 0);
  const clampedScore = Math.max(0, Math.min(100, Number(finding.score) || 0));
  const benignRule = rules.find((r) => r.id === "B1" || Number(r.weight) < 0);

  const compareRows = [
    { label: "Created", si: ts.siCreated, fn: ts.fnCreated },
    { label: "Modified", si: ts.siModified, fn: ts.fnModified },
    { label: "MFT Changed", si: ts.siMftChanged, fn: ts.fnMftChanged },
  ];

  return (
    <div
      className="fixed inset-0 z-50 flex justify-end bg-slate-900/40 backdrop-blur-[1px]"
      onClick={onClose}
      role="dialog"
      aria-modal="true"
      aria-label="Finding timestamp diff details"
    >
      <aside
        className="flex h-full w-full max-w-2xl flex-col bg-white shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Header */}
        <div className="flex items-start justify-between gap-4 border-b border-slate-200 px-6 py-5">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <span
                className={`inline-flex items-center rounded-full px-2.5 py-0.5 text-xs font-semibold ${style.badge}`}
              >
                {finding.severity} ({clampedScore}/100)
              </span>
              <span className="rounded border border-slate-200 bg-slate-50 px-2 py-0.5 font-mono text-xs text-slate-600">
                MFT {finding.entryRef}
              </span>
            </div>
            <h2 className="mt-2 truncate text-lg font-semibold text-slate-900">
              {finding.fileName || "(unnamed entry)"}
            </h2>
            <p className="mt-0.5 break-all font-mono text-xs text-slate-500">
              {finding.filePath || "—"}
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close drawer"
            className="rounded-lg p-1.5 text-slate-400 transition-colors hover:bg-slate-100 hover:text-slate-700"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        {/* Body */}
        <div className="flex-1 space-y-6 overflow-y-auto px-6 py-5">
          {/* Record-level coverage notes */}
          {finding.coverageNotes?.length > 0 && (
            <div className="rounded-xl border border-amber-200 bg-amber-50 px-4 py-3 text-xs text-amber-900">
              <div className="mb-1 flex items-center gap-1.5 font-semibold">
                <AlertTriangle className="h-3.5 w-3.5 text-amber-600" />
                Record Coverage Notes
              </div>
              <ul className="space-y-1">
                {finding.coverageNotes.map((note, idx) => (
                  <li key={`${note}-${idx}`}>
                    <span className="mr-1.5 rounded bg-amber-100 px-1.5 py-0.5 font-mono text-[11px]">
                      {note}
                    </span>
                    {FINDING_NOTE_LABELS[note] || ""}
                  </li>
                ))}
              </ul>
            </div>
          )}

          {/* Side-by-side timestamp comparison */}
          <section>
            <h3 className="mb-2.5 flex items-center gap-2 text-sm font-semibold text-slate-900">
              <Clock className="h-4 w-4 text-slate-500" />
              Timestamp Comparison — $SI (0x10) vs $FN (0x30)
            </h3>
            <div className="overflow-x-auto rounded-xl border border-slate-200">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-200 bg-slate-50 text-[11px] font-semibold uppercase tracking-wide text-slate-500">
                  <tr>
                    <th className="px-3 py-2">Field</th>
                    <th className="px-3 py-2">$SI (0x10) UTC</th>
                    <th className="px-3 py-2">$FN (0x30) UTC</th>
                    <th className="px-3 py-2">Delta</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {compareRows.map((row) => {
                    const mismatch = Boolean(row.si && row.fn && row.si !== row.fn);
                    const siZero = hasZeroSubseconds(row.si);
                    const fnZero = hasZeroSubseconds(row.fn);
                    const delta = computeDeltaLabel(row.si, row.fn);

                    return (
                      <tr
                        key={row.label}
                        className={mismatch ? "bg-red-50/50" : "bg-white"}
                      >
                        <td className="whitespace-nowrap px-3 py-2.5 font-medium text-slate-800">
                          <div>{row.label}</div>
                          {mismatch && (
                            <span className="mt-0.5 inline-block text-[10px] font-semibold text-red-700">
                              mismatch
                            </span>
                          )}
                        </td>
                        <td className="px-3 py-2.5 font-mono text-slate-800">
                          <div>{row.si || "—"}</div>
                          {siZero && (
                            <span className="mt-1 inline-block rounded border border-amber-200 bg-amber-50 px-1.5 py-0.5 font-sans text-[10px] font-medium text-amber-800">
                              .0000000 zeroed sub-sec
                            </span>
                          )}
                        </td>
                        <td className="px-3 py-2.5 font-mono text-slate-700">
                          <div>{row.fn || "—"}</div>
                          {fnZero && (
                            <span className="mt-1 inline-block rounded border border-slate-200 bg-slate-100 px-1.5 py-0.5 font-sans text-[10px] font-medium text-slate-600">
                              .0000000
                            </span>
                          )}
                        </td>
                        <td className="whitespace-nowrap px-3 py-2.5">
                          {delta ? (
                            <span
                              className={`inline-block rounded-full px-2 py-0.5 font-mono text-[11px] font-semibold ${
                                delta.backdated
                                  ? "bg-red-100 text-red-700"
                                  : "bg-slate-100 text-slate-600"
                              }`}
                            >
                              {delta.label}
                            </span>
                          ) : (
                            <span className="text-slate-400">—</span>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </section>

          {/* Rule breakdown */}
          <section>
            <div className="mb-2.5 flex flex-wrap items-center justify-between gap-2">
              <h3 className="flex items-center gap-2 text-sm font-semibold text-slate-900">
                <ListChecks className="h-4 w-4 text-slate-500" />
                Rule Breakdown ({rules.length})
              </h3>
              <span className="font-mono text-xs text-slate-600">
                Raw sum: {rawSum >= 0 ? `+${rawSum}` : rawSum} → Clamped:{" "}
                <strong className="text-slate-900">{clampedScore}/100</strong>
              </span>
            </div>

            <div className="space-y-2">
              {rules.map((rule, idx) => {
                const signedWeight = rule.weight > 0 ? `+${rule.weight}` : String(rule.weight);
                return (
                  <div
                    key={`${rule.id}-${idx}`}
                    className={`rounded-lg border px-3.5 py-2.5 ${
                      rule.weight < 0
                        ? "border-emerald-200 bg-emerald-50/70"
                        : "border-slate-200 bg-slate-50"
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span
                        className={`rounded border px-1.5 py-0.5 font-mono text-[11px] font-semibold ${formatRuleChipClass(rule)}`}
                      >
                        {rule.id}
                      </span>
                      <span
                        className={`font-mono text-xs font-semibold ${
                          rule.weight < 0 ? "text-emerald-700" : "text-red-700"
                        }`}
                      >
                        {signedWeight}
                      </span>
                    </div>
                    <p className="mt-1.5 text-xs leading-relaxed text-slate-700">{rule.detail}</p>
                  </div>
                );
              })}
            </div>

            <p className="mt-2.5 rounded-lg border border-slate-200 bg-white px-3 py-2 text-xs text-slate-600">
              {benignRule ? (
                <>
                  Benign modifier <span className="font-mono font-semibold">B1</span> adjusted the
                  raw rule sum by{" "}
                  <span className="font-mono font-semibold">{benignRule.weight}</span> points
                  (net {rawSum} → final clamped score {clampedScore}/100).
                </>
              ) : (
                <>
                  No benign <span className="font-mono font-semibold">B1</span> deduction applied.
                  Final score is clamped to 0–100 (raw sum {rawSum} → {clampedScore}/100).
                </>
              )}
            </p>
          </section>

          {/* USN Event Timeline */}
          <section>
            <h3 className="mb-2.5 flex items-center gap-2 text-sm font-semibold text-slate-900">
              <ScrollText className="h-4 w-4 text-slate-500" />
              $UsnJrnl Event Timeline ({finding.usnEvents?.length || 0})
            </h3>

            {finding.usnEvents?.length > 0 ? (
              <ol className="relative space-y-2.5 border-l border-slate-200 pl-4">
                {finding.usnEvents.map((ev, idx) => (
                  <li
                    key={`${ev.usn}-${idx}`}
                    className="relative rounded-lg border border-slate-200 bg-slate-50/70 p-3"
                  >
                    <span className="absolute -left-[21px] top-4 h-2 w-2 rounded-full border-2 border-white bg-slate-600" />
                    <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                      <span className="font-mono font-semibold text-slate-800">USN {ev.usn}</span>
                      <span className="font-mono text-[11px] text-slate-500">
                        {ev.timestamp || "—"}
                      </span>
                    </div>
                    <div className="mt-2 flex flex-wrap gap-1.5">
                      {(ev.reasons || []).map((reason) => {
                        const isBasic = reason === "BASIC_INFO_CHANGE";
                        const isCreate = reason === "FILE_CREATE";
                        const badgeClass = isBasic
                          ? "border-orange-200 bg-orange-100 text-orange-800"
                          : isCreate
                          ? "border-sky-200 bg-sky-100 text-sky-800"
                          : "border-slate-200 bg-white text-slate-700";
                        return (
                          <span
                            key={reason}
                            className={`rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold ${badgeClass}`}
                          >
                            {reason}
                          </span>
                        );
                      })}
                    </div>
                    {ev.file_name && (
                      <p className="mt-1.5 text-[11px] text-slate-500">
                        Entry name: <span className="font-mono text-slate-700">{ev.file_name}</span>
                      </p>
                    )}
                  </li>
                ))}
              </ol>
            ) : (
              <div className="rounded-xl border border-dashed border-slate-300 bg-slate-50 px-4 py-4 text-xs text-slate-500">
                No $UsnJrnl events were recorded for this MFT entry in the uploaded journal window.
              </div>
            )}
          </section>
        </div>
      </aside>
    </div>
  );
}

