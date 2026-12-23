import React, { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import {
  Check,
  ChevronDown,
  ChevronUp,
  Copy,
  Download,
  FileJson,
  FileSpreadsheet,
  FileText,
  Plus,
  ShieldCheck,
} from "lucide-react";
import { getExportUrl, getFindings } from "../api/scansApi";
import CoverageBanner from "../components/CoverageBanner";
import FindingsTable from "../components/FindingsTable";
import DiffDrawer from "../components/DiffDrawer";
import {
  COVERAGE_LABELS,
  FILE_TYPE_LABELS,
  SEVERITY_STYLES,
  formatBytes,
  formatDuration,
  truncateHash,
} from "../utils/formatters";

const PAGE_LIMIT = 50;

const KPI_CARDS = [
  { key: "All", label: "Total Records", field: "totalRecords", interactive: true },
  { key: "Critical", label: "Critical", field: "critical", interactive: true },
  { key: "High", label: "High", field: "high", interactive: true },
  { key: "Medium", label: "Medium", field: "medium", interactive: true },
  { key: "Low", label: "Low", field: "low", interactive: true },
  { key: "Clean", label: "Clean", field: "clean", interactive: false },
];

export default function ResultsPage({ scan }) {
  const [showHashes, setShowHashes] = useState(false);
  const [copiedHash, setCopiedHash] = useState("");
  const [toast, setToast] = useState("");

  const [severityFilter, setSeverityFilter] = useState("All");
  const [ruleFilter, setRuleFilter] = useState("All");
  const [searchInput, setSearchInput] = useState("");
  const [searchQuery, setSearchQuery] = useState("");
  const [sortBy, setSortBy] = useState("score_desc");
  const [page, setPage] = useState(1);

  const [findingsData, setFindingsData] = useState({
    items: [],
    total: 0,
    page: 1,
    limit: PAGE_LIMIT,
    totalPages: 1,
  });
  const [loading, setLoading] = useState(false);
  const [findingsError, setFindingsError] = useState("");
  const [selectedFinding, setSelectedFinding] = useState(null);

  // Debounce search (~300 ms)
  useEffect(() => {
    const timer = setTimeout(() => {
      setSearchQuery(searchInput);
      setPage(1);
    }, 300);
    return () => clearTimeout(timer);
  }, [searchInput]);

  // Reset table state when switching scans
  useEffect(() => {
    setSeverityFilter("All");
    setRuleFilter("All");
    setSearchInput("");
    setSearchQuery("");
    setSortBy("score_desc");
    setPage(1);
    setSelectedFinding(null);
  }, [scan.jobId]);

  const loadFindings = useCallback(async () => {
    setLoading(true);
    setFindingsError("");
    try {
      const data = await getFindings(scan.jobId, {
        page,
        limit: PAGE_LIMIT,
        severity: severityFilter,
        rule: ruleFilter,
        search: searchQuery,
        sort: sortBy,
      });
      setFindingsData(data);
    } catch (err) {
      setFindingsError(err.message || "Failed to load findings.");
    } finally {
      setLoading(false);
    }
  }, [scan.jobId, page, severityFilter, ruleFilter, searchQuery, sortBy]);

  useEffect(() => {
    loadFindings();
  }, [loadFindings]);

  const handleCopyHash = (hash) => {
    if (!hash) return;
    navigator.clipboard
      ?.writeText(hash)
      .then(() => {
        setCopiedHash(hash);
        setToast("SHA-256 hash copied to clipboard");
        setTimeout(() => {
          setCopiedHash("");
          setToast("");
        }, 1800);
      })
      .catch(() => {});
  };

  const handleKpiClick = (key) => {
    if (key === "All") {
      setSeverityFilter("All");
    } else {
      setSeverityFilter((prev) => (prev === key ? "All" : key));
    }
    setPage(1);
  };

  const handleResetFilters = () => {
    setSeverityFilter("All");
    setRuleFilter("All");
    setSearchInput("");
    setSearchQuery("");
    setSortBy("score_desc");
    setPage(1);
  };

  const summary = scan.summary || {};
  const files = Array.isArray(scan.files) ? scan.files : [];
  const coverageLabel = COVERAGE_LABELS[scan.coverage] || scan.coverage || "Unknown coverage";
  const isFullCoverage = scan.coverage === "full_multi_artifact";
  const selectedKey = selectedFinding
    ? `${selectedFinding.entryRef}-${selectedFinding.fileName}`
    : "";

  return (
    <div className="mx-auto w-full max-w-6xl space-y-5 px-4 py-7 sm:px-6">
      {/* Header Card */}
      <div className="rounded-2xl border border-slate-200 bg-white p-5 shadow-xs sm:p-6">
        <div className="flex flex-col gap-4 lg:flex-row lg:items-start lg:justify-between">
          <div className="min-w-0 space-y-2">
            <div className="flex flex-wrap items-center gap-2">
              <span
                className={`inline-flex items-center rounded-full border px-2.5 py-0.5 text-xs font-medium ${
                  isFullCoverage
                    ? "border-emerald-200 bg-emerald-50 text-emerald-800"
                    : "border-amber-200 bg-amber-50 text-amber-800"
                }`}
              >
                {coverageLabel}
              </span>
              <span className="rounded-full border border-slate-200 bg-slate-100 px-2.5 py-0.5 font-mono text-[11px] font-medium text-slate-700">
                {scan.mitreTag || "T1070.006"}
              </span>
              <span className="font-mono text-xs text-slate-500">
                {formatDuration(scan.processingMs)}
                {scan.engineVersion ? ` · engine v${scan.engineVersion}` : ""}
              </span>
            </div>

            <h1 className="text-xl font-semibold tracking-tight text-slate-900 sm:text-2xl">
              {files.length > 0 ? files.map((f) => f.originalName).join(", ") : "Scan Results"}
            </h1>

            <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-slate-500">
              <span className="font-mono">Job: {scan.jobId}</span>
              <button
                type="button"
                onClick={() => setShowHashes((prev) => !prev)}
                className="inline-flex items-center gap-1 font-medium text-slate-700 hover:text-slate-900"
              >
                <ShieldCheck className="h-3.5 w-3.5 text-slate-500" />
                SHA-256 Hashes ({files.length})
                {showHashes ? (
                  <ChevronUp className="h-3.5 w-3.5" />
                ) : (
                  <ChevronDown className="h-3.5 w-3.5" />
                )}
              </button>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {[
              { fmt: "html", label: "HTML Report", icon: FileText },
              { fmt: "csv", label: "CSV", icon: FileSpreadsheet },
              { fmt: "json", label: "JSON", icon: FileJson },
              { fmt: "manifest", label: "SHA-256 Manifest", icon: Download },
            ].map(({ fmt, label, icon: Icon }) => (
              <a
                key={fmt}
                href={getExportUrl(scan.jobId, fmt)}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-slate-50 px-3 py-1.5 text-xs font-medium text-slate-700 transition-colors hover:border-slate-300 hover:bg-slate-100 hover:text-slate-900"
              >
                <Icon className="h-3.5 w-3.5" />
                {label}
              </a>
            ))}

            <Link
              to="/"
              className="inline-flex items-center gap-1.5 rounded-lg bg-slate-900 px-3 py-1.5 text-xs font-medium text-white transition-colors hover:bg-slate-800"
            >
              <Plus className="h-3.5 w-3.5" />
              New Scan
            </Link>
          </div>
        </div>

        {/* Collapsible SHA-256 strip */}
        {showHashes && (
          <div className="mt-4 overflow-x-auto rounded-xl border border-slate-200 bg-slate-50">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-200 text-[11px] font-semibold uppercase tracking-wide text-slate-500">
                <tr>
                  <th className="px-3 py-2">File Name</th>
                  <th className="px-3 py-2">Detected Type</th>
                  <th className="px-3 py-2">Size</th>
                  <th className="px-3 py-2">SHA-256</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200/70">
                {files.map((file, idx) => (
                  <tr key={`${file.originalName}-${idx}`}>
                    <td className="px-3 py-2 font-mono font-medium text-slate-800">
                      {file.originalName}
                    </td>
                    <td className="px-3 py-2 text-slate-600">
                      {FILE_TYPE_LABELS[file.detectedType] || file.detectedType}
                    </td>
                    <td className="whitespace-nowrap px-3 py-2 font-mono text-slate-600">
                      {formatBytes(file.sizeBytes)}
                    </td>
                    <td className="px-3 py-2">
                      <button
                        type="button"
                        onClick={() => handleCopyHash(file.sha256)}
                        title={file.sha256}
                        className="inline-flex items-center gap-1.5 rounded border border-slate-200 bg-white px-2 py-0.5 font-mono text-[11px] text-slate-700 hover:border-slate-300 hover:text-slate-900"
                      >
                        {truncateHash(file.sha256)}
                        {copiedHash === file.sha256 ? (
                          <Check className="h-3 w-3 text-emerald-600" />
                        ) : (
                          <Copy className="h-3 w-3 text-slate-400" />
                        )}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Honest Coverage Banner */}
      <CoverageBanner
        coverage={scan.coverage}
        coverageNotes={scan.coverageNotes}
        usnWindow={scan.usnWindow}
        logfileStats={scan.logfileStats}
      />

      {/* 6 Interactive KPI Cards */}
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6">
        {KPI_CARDS.map((card) => {
          const count = summary[card.field] ?? 0;
          const isActive = severityFilter === card.key && card.key !== "All";
          const sevStyle = SEVERITY_STYLES[card.key];
          const numColor = sevStyle ? sevStyle.num : "text-slate-900";

          return (
            <button
              key={card.key}
              type="button"
              disabled={!card.interactive}
              onClick={() => handleKpiClick(card.key)}
              className={`rounded-xl border bg-white p-4 text-left shadow-xs transition-all ${
                isActive && sevStyle
                  ? sevStyle.ring
                  : card.key === "All" && severityFilter === "All"
                  ? "border-slate-300"
                  : card.interactive
                  ? "border-slate-200 hover:border-slate-300"
                  : "cursor-default border-slate-200"
              }`}
            >
              <div className="text-xs font-medium text-slate-500">{card.label}</div>
              <div className={`mt-1 font-mono text-2xl font-semibold ${numColor}`}>{count}</div>
            </button>
          );
        })}
      </div>

      {/* Paginated Findings Table */}
      <FindingsTable
        items={findingsData.items}
        total={findingsData.total}
        page={findingsData.page}
        limit={findingsData.limit}
        totalPages={findingsData.totalPages}
        totalFindingsCount={scan.findingsCount ?? 0}
        loading={loading}
        error={findingsError}
        searchValue={searchInput}
        severityFilter={severityFilter}
        ruleFilter={ruleFilter}
        sortBy={sortBy}
        selectedEntryKey={selectedKey}
        onSearchChange={setSearchInput}
        onSeverityChange={(value) => {
          setSeverityFilter(value);
          setPage(1);
        }}
        onRuleChange={(value) => {
          setRuleFilter(value);
          setPage(1);
        }}
        onSortChange={(value) => {
          setSortBy(value);
          setPage(1);
        }}
        onPageChange={setPage}
        onSelectFinding={setSelectedFinding}
        onResetFilters={handleResetFilters}
      />

      {/* Timestamp Diff Slide-Over */}
      <DiffDrawer finding={selectedFinding} onClose={() => setSelectedFinding(null)} />

      {/* Copy toast */}
      {toast && (
        <div
          role="status"
          className="fixed bottom-5 right-5 z-50 inline-flex items-center gap-2 rounded-lg bg-slate-900 px-3.5 py-2 text-xs font-medium text-white shadow-lg"
        >
          <Check className="h-3.5 w-3.5 text-emerald-400" />
          {toast}
        </div>
      )}
    </div>
  );
}
