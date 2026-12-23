export const COVERAGE_LABELS = {
  full_multi_artifact: "Full Multi-Artifact",
  partial_mft_usn: "Partial: $MFT + $UsnJrnl",
  partial_mft_only: "Partial: $MFT only",
  partial_usn_only: "Partial: $UsnJrnl only",
  partial_logfile_header_only: "Partial: $LogFile header only",
};

export const FILE_TYPE_LABELS = {
  mft_raw: "Raw $MFT",
  mft_csv: "$MFT CSV",
  usn_raw: "Raw $UsnJrnl:$J",
  usn_csv: "USN CSV",
  logfile_raw: "Raw $LogFile",
  logfile_csv: "$LogFile CSV",
  unknown: "Unrecognized",
  pending: "Pending",
};

export const SEVERITY_STYLES = {
  Critical: {
    badge: "bg-red-700 text-white",
    soft: "bg-red-50 text-red-700 border-red-200",
    ring: "border-red-500 ring-2 ring-red-500/20",
    num: "text-red-700",
  },
  High: {
    badge: "bg-orange-700 text-white",
    soft: "bg-orange-50 text-orange-800 border-orange-200",
    ring: "border-orange-500 ring-2 ring-orange-500/20",
    num: "text-orange-700",
  },
  Medium: {
    badge: "bg-amber-700 text-white",
    soft: "bg-amber-50 text-amber-900 border-amber-200",
    ring: "border-amber-500 ring-2 ring-amber-500/20",
    num: "text-amber-800",
  },
  Low: {
    badge: "bg-sky-700 text-white",
    soft: "bg-sky-50 text-sky-800 border-sky-200",
    ring: "border-sky-500 ring-2 ring-sky-500/20",
    num: "text-sky-700",
  },
  Clean: {
    badge: "bg-emerald-700 text-white",
    soft: "bg-emerald-50 text-emerald-800 border-emerald-200",
    ring: "border-emerald-500 ring-2 ring-emerald-500/20",
    num: "text-emerald-700",
  },
};

export const FINDING_NOTE_LABELS = {
  usn_no_file_create_for_entry: "No USN FILE_CREATE event found for this entry in the captured window.",
  usn_rolled_over_or_missing_entry: "No matching USN events (journal rollover or predates capture).",
  partial_usn_only_no_mft: "Evaluated in USN-only mode without $MFT correlation.",
};

export function formatBytes(bytes) {
  if (!Number.isFinite(bytes) || bytes < 0) return "—";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

export function formatDuration(ms) {
  if (!Number.isFinite(ms)) return "—";
  if (ms < 1000) return `${ms} ms`;
  return `${(ms / 1000).toFixed(2)} s`;
}

export function truncateHash(hash, head = 10, tail = 8) {
  if (!hash) return "—";
  if (hash.length <= head + tail + 3) return hash;
  return `${hash.slice(0, head)}…${hash.slice(-tail)}`;
}

export function hasZeroSubseconds(iso) {
  if (!iso) return false;
  return /\.0{7}Z$/.test(iso);
}

export function formatLocalDateTime(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString(undefined, {
    year: "numeric",
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

export function formatRuleChipClass(rule) {
  if (rule.weight < 0) {
    return "border-emerald-200 bg-emerald-50 text-emerald-800";
  }
  if (rule.weight >= 25) {
    return "border-red-200 bg-red-50 text-red-700";
  }
  return "border-amber-200 bg-amber-50 text-amber-800";
}

export function computeDeltaLabel(siIso, fnIso) {
  if (!siIso || !fnIso) return null;
  const siMs = Date.parse(siIso);
  const fnMs = Date.parse(fnIso);
  if (Number.isNaN(siMs) || Number.isNaN(fnMs)) return null;
  const diffMs = siMs - fnMs;
  const absMs = Math.abs(diffMs);
  if (absMs < 1) return { label: "0 ms", backdated: false };
  const sign = diffMs < 0 ? "−" : "+";
  const backdated = diffMs < -1;
  const sec = absMs / 1000;
  if (sec < 1) return { label: `${sign}${Math.round(absMs)} ms`, backdated };
  if (sec < 60) return { label: `${sign}${sec.toFixed(1)} s`, backdated };
  const min = sec / 60;
  if (min < 60) return { label: `${sign}${min.toFixed(1)} min`, backdated };
  const hr = min / 60;
  if (hr < 48) return { label: `${sign}${hr.toFixed(1)} hr`, backdated };
  const days = hr / 24;
  if (days < 365) return { label: `${sign}${days.toFixed(1)} d`, backdated };
  return { label: `${sign}${(days / 365.25).toFixed(2)} yr`, backdated };
}

