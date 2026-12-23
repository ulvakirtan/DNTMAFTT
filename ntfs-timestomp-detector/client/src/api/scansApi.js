const API_BASE = (import.meta.env.VITE_API_BASE_URL || "").replace(/\/$/, "");

function buildUrl(path) {
  return `${API_BASE}${path}`;
}

async function parseErrorMessage(res) {
  const fallback = `Request failed (HTTP ${res.status})`;
  try {
    const text = await res.text();
    if (!text) return fallback;
    try {
      const json = JSON.parse(text);
      return json.error || json.errorMessage || json.message || fallback;
    } catch {
      return text.slice(0, 240);
    }
  } catch {
    return fallback;
  }
}

async function requestJson(path, options = {}) {
  const res = await fetch(buildUrl(path), options);
  if (!res.ok) {
    throw new Error(await parseErrorMessage(res));
  }
  return res.json();
}

export async function uploadScan(files) {
  const formData = new FormData();
  for (const file of files) {
    formData.append("files", file);
  }
  return requestJson("/api/scans", {
    method: "POST",
    body: formData,
  });
}

export async function startSampleScan() {
  return requestJson("/api/scans/sample", {
    method: "POST",
  });
}

export async function getScan(jobId) {
  return requestJson(`/api/scans/${encodeURIComponent(jobId)}`);
}

export async function listScans(page = 1, limit = 20) {
  const qs = new URLSearchParams({
    page: String(page),
    limit: String(limit),
  });
  return requestJson(`/api/scans?${qs.toString()}`);
}

export async function getFindings(jobId, params = {}) {
  const qs = new URLSearchParams();
  if (params.page) qs.set("page", String(params.page));
  if (params.limit) qs.set("limit", String(params.limit));
  if (params.severity && params.severity !== "All") qs.set("severity", params.severity);
  if (params.rule && params.rule !== "All") qs.set("rule", params.rule);
  if (params.search && params.search.trim()) qs.set("search", params.search.trim());
  if (params.sort) qs.set("sort", params.sort);

  const query = qs.toString();
  const suffix = query ? `?${query}` : "";
  return requestJson(`/api/scans/${encodeURIComponent(jobId)}/findings${suffix}`);
}

export async function deleteScan(jobId) {
  return requestJson(`/api/scans/${encodeURIComponent(jobId)}`, {
    method: "DELETE",
  });
}

export function getExportUrl(jobId, fmt) {
  return buildUrl(`/api/scans/${encodeURIComponent(jobId)}/export/${encodeURIComponent(fmt)}`);
}

