import React from "react";
import { ChevronLeft, ChevronRight, Search, X } from "lucide-react";
import { SEVERITY_STYLES, formatRuleChipClass } from "../utils/formatters";

const RULE_OPTIONS = ["All", "R1", "R2", "R3", "R4", "R5", "R6", "R7", "B1"];
const SEVERITY_OPTIONS = ["All", "Critical", "High", "Medium", "Low", "Clean"];

export default function FindingsTable({
  items = [],
  total = 0,
  page = 1,
  limit = 50,
  totalPages = 1,
  totalFindingsCount = 0,
  loading = false,
  error = "",
  searchValue = "",
  severityFilter = "All",
  ruleFilter = "All",
  sortBy = "score_desc",
  selectedEntryKey = "",
  onSearchChange,
  onSeverityChange,
  onRuleChange,
  onSortChange,
  onPageChange,
  onSelectFinding,
  onResetFilters,
}) {
  const hasActiveFilter =
    Boolean(searchValue.trim()) || severityFilter !== "All" || ruleFilter !== "All";

  const startIdx = total === 0 ? 0 : (page - 1) * limit + 1;
  const endIdx = Math.min(page * limit, total);

  return (
    <div className="rounded-xl border border-slate-200 bg-white shadow-xs">
      {/* Toolbar */}
      <div className="flex flex-col gap-3 border-b border-slate-200 p-4 lg:flex-row lg:items-center lg:justify-between">
        <div className="relative flex-1 lg:max-w-sm">
          <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400" />
          <input
            type="text"
            value={searchValue}
            onChange={(e) => onSearchChange(e.target.value)}
            placeholder="Search filename or path…"
            aria-label="Search findings by filename or path"
            className="w-full rounded-lg border border-slate-200 bg-slate-50 py-2 pl-9 pr-8 text-sm text-slate-800 placeholder:text-slate-400 focus:border-slate-400 focus:bg-white focus:outline-none focus:ring-2 focus:ring-slate-900/10"
          />
          {searchValue && (
            <button
              type="button"
              onClick={() => onSearchChange("")}
              aria-label="Clear search"
              className="absolute right-2.5 top-1/2 -translate-y-1/2 rounded p-0.5 text-slate-400 hover:bg-slate-200 hover:text-slate-700"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <select
            value={severityFilter}
            onChange={(e) => onSeverityChange(e.target.value)}
            aria-label="Filter by severity"
            className="rounded-lg border border-slate-200 bg-white px-3 py-2 text-xs font-medium text-slate-700 focus:border-slate-400 focus:outline-none"
          >
            {SEVERITY_OPTIONS.map((opt) => (
              <option key={opt} value={opt}>
                Severity: {opt}
              </option>
            ))}
          </select>

          <select
            value={ruleFilter}
            onChange={(e) => onRuleChange(e.target.value)}
            aria-label="Filter by rule"
            className="rounded-lg border border-slate-200 bg-white px-3 py-2 text-xs font-medium text-slate-700 focus:border-slate-400 focus:outline-none"
          >
            {RULE_OPTIONS.map((opt) => (
              <option key={opt} value={opt}>
                Rule: {opt}
              </option>
            ))}
          </select>

          <select
            value={sortBy}
            onChange={(e) => onSortChange(e.target.value)}
            aria-label="Sort findings"
            className="rounded-lg border border-slate-200 bg-white px-3 py-2 text-xs font-medium text-slate-700 focus:border-slate-400 focus:outline-none"
          >
            <option value="score_desc">Score: High to Low</option>
            <option value="score_asc">Score: Low to High</option>
            <option value="entry">MFT Entry</option>
          </select>

          {hasActiveFilter && (
            <button
              type="button"
              onClick={onResetFilters}
              className="rounded-lg border border-slate-200 bg-slate-50 px-2.5 py-2 text-xs font-medium text-slate-600 hover:bg-slate-100 hover:text-slate-900"
            >
              Reset
            </button>
          )}
        </div>
      </div>

      {error && (
        <div
          role="alert"
          className="m-4 rounded-lg border border-red-200 bg-red-50 px-3.5 py-2.5 text-xs text-red-700"
        >
          {error}
        </div>
      )}

      {/* Table */}
      <div className="overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead className="border-b border-slate-200 bg-slate-50 text-[11px] font-semibold uppercase tracking-wide text-slate-500">
            <tr>
              <th className="whitespace-nowrap px-4 py-3">Severity</th>
              <th className="whitespace-nowrap px-4 py-3">MFT Ref</th>
              <th className="px-4 py-3">File Name &amp; Path</th>
              <th className="whitespace-nowrap px-4 py-3">$SI Created (UTC)</th>
              <th className="whitespace-nowrap px-4 py-3">$FN Created (UTC)</th>
              <th className="px-4 py-3">Rules</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {loading ? (
              Array.from({ length: 5 }).map((_, idx) => (
                <tr key={`skeleton-${idx}`} aria-hidden="true" className="animate-pulse">
                  <td className="px-4 py-3.5">
                    <div className="h-5 w-20 rounded-full bg-slate-200" />
                  </td>
                  <td className="px-4 py-3.5">
                    <div className="h-4 w-14 rounded bg-slate-200" />
                  </td>
                  <td className="px-4 py-3.5">
                    <div className="h-4 w-32 rounded bg-slate-200" />
                    <div className="mt-1.5 h-3 w-48 rounded bg-slate-100" />
                  </td>
                  <td className="px-4 py-3.5">
                    <div className="h-4 w-40 rounded bg-slate-200" />
                  </td>
                  <td className="px-4 py-3.5">
                    <div className="h-4 w-40 rounded bg-slate-200" />
                  </td>
                  <td className="px-4 py-3.5">
                    <div className="flex gap-1">
                      <div className="h-4 w-7 rounded bg-slate-200" />
                      <div className="h-4 w-7 rounded bg-slate-200" />
                    </div>
                  </td>
                </tr>
              ))
            ) : items.length === 0 ? (
              <tr>
                <td colSpan={6} className="px-4 py-12 text-center">
                  <p className="text-sm font-medium text-slate-700">
                    {totalFindingsCount === 0
                      ? "No suspicious anomalies above threshold"
                      : "No findings match this filter"}
                  </p>
                  {hasActiveFilter && totalFindingsCount > 0 && (
                    <button
                      type="button"
                      onClick={onResetFilters}
                      className="mt-2 text-xs font-medium text-slate-600 underline underline-offset-2 hover:text-slate-900"
                    >
                      Clear filters
                    </button>
                  )}
                </td>
              </tr>
            ) : (
              items.map((finding) => {
                const key = `${finding.entryRef}-${finding.fileName}`;
                const selected = key === selectedEntryKey;
                const style = SEVERITY_STYLES[finding.severity] || SEVERITY_STYLES.Clean;
                return (
                  <tr
                    key={key}
                    onClick={() => onSelectFinding(finding)}
                    className={`cursor-pointer transition-colors ${
                      selected
                        ? "bg-slate-100/90 ring-1 ring-inset ring-slate-300"
                        : "hover:bg-slate-50"
                    }`}
                  >
                    <td className="whitespace-nowrap px-4 py-3">
                      <span
                        className={`inline-flex items-center rounded-full px-2.5 py-0.5 text-[11px] font-semibold ${style.badge}`}
                      >
                        {finding.severity} ({finding.score})
                      </span>
                    </td>
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-slate-700">
                      {finding.entryRef}
                    </td>
                    <td className="max-w-xs px-4 py-3">
                      <div className="truncate font-medium text-slate-900">
                        {finding.fileName || "(unnamed)"}
                      </div>
                      <div className="truncate font-mono text-[11px] text-slate-500">
                        {finding.filePath || "—"}
                      </div>
                    </td>
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-slate-700">
                      {finding.timestamps?.siCreated || "—"}
                    </td>
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-slate-700">
                      {finding.timestamps?.fnCreated || "—"}
                    </td>
                    <td className="px-4 py-3">
                      <div className="flex flex-wrap gap-1">
                        {(finding.rulesTriggered || []).map((rule, idx) => (
                          <span
                            key={`${rule.id}-${idx}`}
                            title={`${rule.id} (${rule.weight > 0 ? `+${rule.weight}` : rule.weight}): ${rule.detail}`}
                            className={`rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold ${formatRuleChipClass(rule)}`}
                          >
                            {rule.id}
                          </span>
                        ))}
                      </div>
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>

      {/* Pagination */}
      <div className="flex flex-col items-center justify-between gap-2 border-t border-slate-200 px-4 py-3 text-xs text-slate-600 sm:flex-row">
        <span>
          Showing{" "}
          <span className="font-mono font-medium text-slate-800">
            {startIdx}–{endIdx}
          </span>{" "}
          of <span className="font-mono font-medium text-slate-800">{total}</span> finding
          {total === 1 ? "" : "s"}
        </span>

        <div className="flex items-center gap-2">
          <button
            type="button"
            disabled={page <= 1 || loading}
            onClick={() => onPageChange(page - 1)}
            className="inline-flex items-center gap-1 rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 font-medium text-slate-700 hover:bg-slate-50 disabled:cursor-not-allowed disabled:opacity-40"
          >
            <ChevronLeft className="h-3.5 w-3.5" />
            Previous
          </button>
          <span className="font-mono text-slate-500">
            Page {page} of {totalPages}
          </span>
          <button
            type="button"
            disabled={page >= totalPages || loading}
            onClick={() => onPageChange(page + 1)}
            className="inline-flex items-center gap-1 rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 font-medium text-slate-700 hover:bg-slate-50 disabled:cursor-not-allowed disabled:opacity-40"
          >
            Next
            <ChevronRight className="h-3.5 w-3.5" />
          </button>
        </div>
      </div>
    </div>
  );
}

