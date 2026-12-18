import type {
  AlertItem,
  AlertStatus,
  AlertSummary,
  DnsEventItem,
  HealthData,
  OverviewData,
  PipelineStatus,
  SavedViewItem,
  SearchFilters,
  SearchResponse,
} from "./types";

export const API_URL = import.meta.env.VITE_API_URL ?? "http://localhost:8000";

async function getJson<T>(path: string): Promise<T> {
  const res = await fetch(`${API_URL}${path}`);
  if (!res.ok) {
    const text = await res.text();
    throw new Error(text || `HTTP ${res.status}`);
  }
  return (await res.json()) as T;
}

export function fetchHealth(): Promise<HealthData> {
  return getJson<HealthData>("/health");
}

export function fetchPipelineStatus(): Promise<PipelineStatus> {
  return getJson<PipelineStatus>("/api/pipeline/status");
}

export function fetchOverview(range: string, interval: string): Promise<OverviewData> {
  const params = new URLSearchParams({ range, interval });
  return getJson<OverviewData>(`/api/v1/analytics/overview?${params.toString()}`);
}

function buildFilterParams(filters: Partial<SearchFilters>): URLSearchParams {
  const params = new URLSearchParams();
  if (filters.client_ip) params.set("client_ip", filters.client_ip);
  if (filters.domain) {
    params.set("domain", filters.domain);
    params.set("domain_match", filters.domain_match ?? "prefix");
  }
  if (filters.qtype) params.set("qtype", filters.qtype);
  if (filters.rcode) params.set("rcode", filters.rcode);
  if (filters.min_latency_ms) params.set("min_latency_ms", filters.min_latency_ms);
  if (filters.max_latency_ms) params.set("max_latency_ms", filters.max_latency_ms);
  return params;
}

export function searchEvents(
  filters: Partial<SearchFilters>,
  limit = 50,
  offset = 0,
): Promise<SearchResponse> {
  const params = buildFilterParams(filters);
  params.set("limit", String(limit));
  params.set("offset", String(offset));
  return getJson<SearchResponse>(`/api/v1/events/search?${params.toString()}`);
}

export function fetchEventDetail(eventId: string): Promise<DnsEventItem> {
  return getJson<DnsEventItem>(`/api/v1/events/${encodeURIComponent(eventId)}`);
}

export function buildExportUrl(filters: Partial<SearchFilters>, format: "csv" | "json"): string {
  const params = buildFilterParams(filters);
  params.set("format", format);
  return `${API_URL}/api/v1/events/export?${params.toString()}`;
}

export function listSavedViews(): Promise<SavedViewItem[]> {
  return getJson<SavedViewItem[]>("/api/v1/views");
}

export async function createSavedView(
  name: string,
  filters: Partial<SearchFilters>,
): Promise<SavedViewItem> {
  const res = await fetch(`${API_URL}/api/v1/views`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ name, filters }),
  });
  if (!res.ok) {
    const text = await res.text();
    throw new Error(text || `HTTP ${res.status}`);
  }
  return (await res.json()) as SavedViewItem;
}

export async function deleteSavedView(id: number): Promise<void> {
  const res = await fetch(`${API_URL}/api/v1/views/${id}`, { method: "DELETE" });
  if (!res.ok) {
    throw new Error(`HTTP ${res.status}`);
  }
}

export function fetchAlerts(paramsObj: {
  status?: string;
  detector_id?: string;
  min_severity?: string;
  limit?: number;
  offset?: number;
}): Promise<{ items: AlertItem[]; total: number; limit: number; offset: number }> {
  const params = new URLSearchParams();
  if (paramsObj.status) params.set("status", paramsObj.status);
  if (paramsObj.detector_id) params.set("detector_id", paramsObj.detector_id);
  if (paramsObj.min_severity) params.set("min_severity", paramsObj.min_severity);
  params.set("limit", String(paramsObj.limit ?? 50));
  params.set("offset", String(paramsObj.offset ?? 0));
  return getJson(`/api/v1/alerts?${params.toString()}`);
}

export function fetchAlertSummary(): Promise<AlertSummary> {
  return getJson<AlertSummary>("/api/v1/alerts/summary");
}

export async function updateAlertStatus(
  alertId: number,
  status: AlertStatus,
  addToAllowlist = false,
): Promise<AlertItem> {
  const res = await fetch(`${API_URL}/api/v1/alerts/${alertId}/status`, {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      status,
      updated_by: "analyst",
      add_to_allowlist: addToAllowlist,
      allowlist_target: "domain",
    }),
  });
  if (!res.ok) {
    throw new Error(`HTTP ${res.status}`);
  }
  return (await res.json()) as AlertItem;
}

export async function bulkUpdateAlertStatus(
  alertIds: number[],
  status: AlertStatus,
): Promise<{ updated: number }> {
  const res = await fetch(`${API_URL}/api/v1/alerts/bulk-status`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ alert_ids: alertIds, status, updated_by: "analyst" }),
  });
  if (!res.ok) {
    throw new Error(`HTTP ${res.status}`);
  }
  return (await res.json()) as { updated: number };
}
