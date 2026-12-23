import React, { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import {
  AlertCircle,
  ChevronLeft,
  ChevronRight,
  Clock,
  ExternalLink,
  Trash2,
} from "lucide-react";
import { deleteScan, listScans } from "../api/scansApi";
import { COVERAGE_LABELS, formatLocalDateTime } from "../utils/formatters";

const PAGE_LIMIT = 20;

const STATUS_BADGE = {
  completed: "border-emerald-200 bg-emerald-50 text-emerald-700",
  failed: "border-red-200 bg-red-50 text-red-700",
  queued: "border-slate-200 bg-slate-100 text-slate-600",
  hashing: "border-sky-200 bg-sky-50 text-sky-700",
  parsing: "border-sky-200 bg-sky-50 text-sky-700",
  analyzing: "border-sky-200 bg-sky-50 text-sky-700",
  reporting: "border-sky-200 bg-sky-50 text-sky-700",
};

export default function HistoryPage() {
  const [data, setData] = useState({ items: [], total: 0, page: 1, totalPages: 1 });
  const [page, setPage] = useState(1);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [confirmDeleteId, setConfirmDeleteId] = useState("");
  const [deletingId, setDeletingId] = useState("");

  const loadHistory = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const res = await listScans(page, PAGE_LIMIT);
      setData(res);
    } catch (err) {
      setError(err.message || "Failed to load scan history.");
    } finally {
      setLoading(false);
    }
  }, [page]);

  useEffect(() => {
    loadHistory();
  }, [loadHistory]);

  const handleConfirmDelete = async (jobId) => {
    setDeletingId(jobId);
    setError("");
    try {
      await deleteScan(jobId);
      setConfirmDeleteId("");
      const remaining = data.items.filter((item) => item.jobId !== jobId);
      if (remaining.length === 0 && page > 1) {
        setPage((p) => p - 1);
      } else {
        await loadHistory();
      }
    } catch (err) {
      setError(err.message || "Failed to delete scan.");
    } finally {
      setDeletingId("");
    }
  };

  return (
    <div className="mx-auto w-full max-w-6xl space-y-5 px-4 py-7 sm:px-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-slate-900 sm:text-2xl">
            Scan History
          </h1>
          <p className="mt-0.5 text-sm text-slate-600">
            Reopen past forensic reports or delete stored MongoDB records and disk exports.
          </p>
        </div>

        <Link
          to="/"
          className="rounded-lg bg-slate-900 px-3.5 py-2 text-xs font-medium text-white hover:bg-slate-800"
        >
          New Scan
        </Link>
      </div>

      {error && (
        <div
          role="alert"
          className="flex items-start gap-2 rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-xs text-red-700"
        >
          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {loading ? (
        <div
          aria-busy="true"
          aria-label="Loading scan history"
          className="overflow-hidden rounded-xl border border-slate-200 bg-white shadow-xs"
        >
          <div className="divide-y divide-slate-100">
            {Array.from({ length: 5 }).map((_, idx) => (
              <div key={`hist-skel-${idx}`} className="flex animate-pulse items-center justify-between gap-4 px-4 py-4">
                <div className="h-4 w-32 rounded bg-slate-200" />
                <div className="h-4 w-48 rounded bg-slate-200" />
                <div className="h-5 w-28 rounded-full bg-slate-100" />
                <div className="h-5 w-20 rounded-full bg-slate-200" />
                <div className="h-6 w-28 rounded bg-slate-100" />
              </div>
            ))}
          </div>
        </div>
      ) : data.items.length === 0 ? (
        <div className="rounded-2xl border border-slate-200 bg-white px-6 py-14 text-center shadow-xs">
          <div className="mx-auto mb-3 flex h-11 w-11 items-center justify-center rounded-xl border border-slate-200 bg-slate-50 text-slate-500">
            <Clock className="h-5 w-5" />
          </div>
          <h2 className="text-base font-semibold text-slate-900">No scans yet</h2>
          <p className="mt-1 text-sm text-slate-600">
            Upload NTFS log or metadata files to generate your first report.
          </p>
          <Link
            to="/"
            className="mt-5 inline-flex items-center rounded-lg bg-slate-900 px-4 py-2 text-sm font-medium text-white hover:bg-slate-800"
          >
            Start a Scan
          </Link>
        </div>
      ) : (
        <div className="rounded-xl border border-slate-200 bg-white shadow-xs">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-200 bg-slate-50 text-[11px] font-semibold uppercase tracking-wide text-slate-500">
                <tr>
                  <th className="whitespace-nowrap px-4 py-3">Timestamp</th>
                  <th className="px-4 py-3">Files</th>
                  <th className="whitespace-nowrap px-4 py-3">Coverage</th>
                  <th className="whitespace-nowrap px-4 py-3">Status</th>
                  <th className="whitespace-nowrap px-4 py-3">Findings (C/H/M/L)</th>
                  <th className="whitespace-nowrap px-4 py-3 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {data.items.map((scan) => {
                  const s = scan.summary || {};
                  const covLabel = scan.coverage
                    ? COVERAGE_LABELS[scan.coverage] || scan.coverage
                    : "—";
                  const statusClass = STATUS_BADGE[scan.status] || STATUS_BADGE.queued;
                  const confirming = confirmDeleteId === scan.jobId;
                  const busyDeleting = deletingId === scan.jobId;

                  return (
                    <tr key={scan.jobId} className="hover:bg-slate-50">
                      <td
                        className="whitespace-nowrap px-4 py-3 text-slate-700"
                        title={scan.createdAt ? new Date(scan.createdAt).toISOString() : ""}
                      >
                        {formatLocalDateTime(scan.createdAt)}
                      </td>
                      <td className="max-w-xs px-4 py-3">
                        <div className="truncate font-mono font-medium text-slate-800">
                          {(scan.files || []).map((f) => f.originalName).join(", ") || "—"}
                        </div>
                        <div className="mt-0.5 font-mono text-[10px] text-slate-400">
                          {scan.jobId}
                        </div>
                      </td>
                      <td className="whitespace-nowrap px-4 py-3">
                        {scan.coverage ? (
                          <span
                            className={`rounded-full border px-2 py-0.5 text-[11px] font-medium ${
                              scan.coverage === "full_multi_artifact"
                                ? "border-emerald-200 bg-emerald-50 text-emerald-700"
                                : "border-amber-200 bg-amber-50 text-amber-800"
                            }`}
                          >
                            {covLabel}
                          </span>
                        ) : (
                          <span className="text-slate-400">—</span>
                        )}
                      </td>
                      <td className="whitespace-nowrap px-4 py-3">
                        <span
                          className={`rounded-full border px-2 py-0.5 text-[11px] font-medium capitalize ${statusClass}`}
                        >
                          {scan.status}
                        </span>
                      </td>
                      <td className="whitespace-nowrap px-4 py-3 font-mono text-[11px]">
                        {scan.status === "completed" ? (
                          <div className="flex items-center gap-1.5">
                            <span className="rounded bg-red-50 px-1.5 py-0.5 font-semibold text-red-700">
                              {s.critical ?? 0}C
                            </span>
                            <span className="rounded bg-orange-50 px-1.5 py-0.5 font-semibold text-orange-700">
                              {s.high ?? 0}H
                            </span>
                            <span className="rounded bg-amber-50 px-1.5 py-0.5 font-semibold text-amber-800">
                              {s.medium ?? 0}M
                            </span>
                            <span className="rounded bg-sky-50 px-1.5 py-0.5 font-semibold text-sky-700">
                              {s.low ?? 0}L
                            </span>
                          </div>
                        ) : (
                          <span className="text-slate-400">—</span>
                        )}
                      </td>
                      <td className="whitespace-nowrap px-4 py-3 text-right">
                        {confirming ? (
                          <div className="inline-flex items-center gap-1.5">
                            <button
                              type="button"
                              disabled={busyDeleting}
                              onClick={() => handleConfirmDelete(scan.jobId)}
                              className="rounded-md bg-red-600 px-2 py-1 text-[11px] font-medium text-white hover:bg-red-700 disabled:opacity-50"
                            >
                              {busyDeleting ? "Deleting…" : "Confirm"}
                            </button>
                            <button
                              type="button"
                              disabled={busyDeleting}
                              onClick={() => setConfirmDeleteId("")}
                              className="rounded-md border border-slate-200 bg-white px-2 py-1 text-[11px] font-medium text-slate-600 hover:bg-slate-100"
                            >
                              Cancel
                            </button>
                          </div>
                        ) : (
                          <div className="inline-flex items-center gap-2">
                            <Link
                              to={`/scans/${encodeURIComponent(scan.jobId)}`}
                              className="inline-flex items-center gap-1 rounded-md border border-slate-200 bg-white px-2.5 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-50"
                            >
                              Open
                              <ExternalLink className="h-3 w-3" />
                            </Link>
                            <button
                              type="button"
                              onClick={() => setConfirmDeleteId(scan.jobId)}
                              aria-label={`Delete scan ${scan.jobId}`}
                              className="inline-flex items-center gap-1 rounded-md border border-slate-200 bg-white px-2 py-1 text-[11px] font-medium text-slate-500 hover:border-red-200 hover:bg-red-50 hover:text-red-700"
                            >
                              <Trash2 className="h-3 w-3" />
                              Delete
                            </button>
                          </div>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>

          <div className="flex flex-col items-center justify-between gap-2 border-t border-slate-200 px-4 py-3 text-xs text-slate-600 sm:flex-row">
            <span>
              Total scans:{" "}
              <span className="font-mono font-medium text-slate-800">{data.total}</span>
            </span>
            <div className="flex items-center gap-2">
              <button
                type="button"
                disabled={page <= 1}
                onClick={() => setPage((p) => Math.max(1, p - 1))}
                className="inline-flex items-center gap-1 rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 font-medium text-slate-700 hover:bg-slate-50 disabled:cursor-not-allowed disabled:opacity-40"
              >
                <ChevronLeft className="h-3.5 w-3.5" />
                Previous
              </button>
              <span className="font-mono text-slate-500">
                Page {page} of {data.totalPages}
              </span>
              <button
                type="button"
                disabled={page >= data.totalPages}
                onClick={() => setPage((p) => Math.min(data.totalPages, p + 1))}
                className="inline-flex items-center gap-1 rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 font-medium text-slate-700 hover:bg-slate-50 disabled:cursor-not-allowed disabled:opacity-40"
              >
                Next
                <ChevronRight className="h-3.5 w-3.5" />
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
