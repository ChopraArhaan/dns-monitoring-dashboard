import type {
  AlertItem,
  AlertStatus,
  AlertSummary,
  DetectorInfo,
  DeviceDiff,
  DeviceItem,
  DnsEventItem,
  GraphResponse,
  HealthData,
  HuntJobItem,
  IncidentItem,
  IntelProviderItem,
  MitreCoverage,
  OverviewData,
  PassiveDnsRow,
  PipelineStatus,
  ProtectedBrandItem,
  ReputationResult,
  SavedViewItem,
  SearchFilters,
  SearchResponse,
  ThreatFeedItem,
  TimeTravelSnapshot,
  WatchlistIocItem,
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

export function fetchDevices(): Promise<DeviceItem[]> {
  return getJson<DeviceItem[]>("/api/v1/devices");
}

export function fetchDeviceDiff(deviceKey: string): Promise<DeviceDiff> {
  return getJson<DeviceDiff>(`/api/v1/devices/${encodeURIComponent(deviceKey)}/diff`);
}

export async function backfillDevices(): Promise<{ processed_events: number }> {
  const res = await fetch(`${API_URL}/api/v1/devices/backfill`, { method: "POST" });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return (await res.json()) as { processed_events: number };
}

export async function updateDevice(
  deviceKey: string,
  payload: { display_name?: string; peer_group?: string },
): Promise<DeviceItem> {
  const res = await fetch(`${API_URL}/api/v1/devices/${encodeURIComponent(deviceKey)}`, {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return (await res.json()) as DeviceItem;
}

export async function resetDevice(deviceKey: string): Promise<DeviceItem> {
  const res = await fetch(`${API_URL}/api/v1/devices/${encodeURIComponent(deviceKey)}/reset`, {
    method: "POST",
  });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return (await res.json()) as DeviceItem;
}

export async function markDeviceExpected(
  deviceKey: string,
  domain: string,
  note: string,
): Promise<DeviceItem> {
  const res = await fetch(`${API_URL}/api/v1/devices/${encodeURIComponent(deviceKey)}/expected`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ domain, note, approved_by: "analyst" }),
  });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return (await res.json()) as DeviceItem;
}

export async function deleteDevice(deviceKey: string): Promise<void> {
  const res = await fetch(`${API_URL}/api/v1/devices/${encodeURIComponent(deviceKey)}`, {
    method: "DELETE",
  });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
}

export function fetchDetectors(): Promise<DetectorInfo[]> {
  return getJson<DetectorInfo[]>("/api/v1/detectors");
}

export async function toggleDetector(id: string, enabled: boolean): Promise<void> {
  const res = await fetch(`${API_URL}/api/v1/detectors/${encodeURIComponent(id)}`, {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ enabled }),
  });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
}

export async function reloadDetectors(): Promise<void> {
  const res = await fetch(`${API_URL}/api/v1/detectors/reload`, { method: "POST" });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
}

export function fetchBrands(): Promise<ProtectedBrandItem[]> {
  return getJson<ProtectedBrandItem[]>("/api/v1/brands");
}

export async function addBrand(domain: string, label: string): Promise<ProtectedBrandItem> {
  const res = await fetch(`${API_URL}/api/v1/brands`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ domain, label }),
  });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return (await res.json()) as ProtectedBrandItem;
}

export async function deleteBrand(id: number): Promise<void> {
  const res = await fetch(`${API_URL}/api/v1/brands/${id}`, { method: "DELETE" });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
}

export function fetchIntelProviders(): Promise<IntelProviderItem[]> {
  return getJson<IntelProviderItem[]>("/api/v1/intel/providers");
}

export function fetchThreatFeeds(): Promise<ThreatFeedItem[]> {
  return getJson<ThreatFeedItem[]>("/api/v1/intel/feeds");
}

export function fetchWatchlist(): Promise<WatchlistIocItem[]> {
  return getJson<WatchlistIocItem[]>("/api/v1/intel/watchlist");
}

export async function addWatchlistIoc(payload: {
  ioc_type: string;
  value: string;
  notes?: string;
  run_hunt?: boolean;
}): Promise<{ id: number; hunt?: { hit_count: number; scanned_events: number } | null }> {
  const res = await fetch(`${API_URL}/api/v1/intel/watchlist`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return (await res.json()) as {
    id: number;
    hunt?: { hit_count: number; scanned_events: number } | null;
  };
}

export async function deleteWatchlistIoc(id: number): Promise<void> {
  const res = await fetch(`${API_URL}/api/v1/intel/watchlist/${id}`, { method: "DELETE" });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
}

export function fetchHunts(): Promise<HuntJobItem[]> {
  return getJson<HuntJobItem[]>("/api/v1/intel/hunts");
}

export function fetchDomainReputation(domain: string): Promise<ReputationResult> {
  return getJson<ReputationResult>(`/api/v1/intel/reputation/${encodeURIComponent(domain)}`);
}

export function fetchGraphNeighbors(params: {
  node?: string;
  hideHubs?: boolean;
  groupEtld1?: boolean;
}): Promise<GraphResponse> {
  const qs = new URLSearchParams();
  if (params.node) qs.set("node", params.node);
  qs.set("hide_hubs", String(params.hideHubs ?? true));
  qs.set("group_etld1", String(params.groupEtld1 ?? true));
  return getJson<GraphResponse>(`/api/v1/investigation/graph/neighbors?${qs.toString()}`);
}

export function fetchPassiveDnsDomain(domain: string): Promise<PassiveDnsRow[]> {
  return getJson<PassiveDnsRow[]>(
    `/api/v1/investigation/passive-dns/domain/${encodeURIComponent(domain)}`,
  );
}

export function fetchPassiveDnsIp(ip: string): Promise<PassiveDnsRow[]> {
  return getJson<PassiveDnsRow[]>(`/api/v1/investigation/passive-dns/ip/${encodeURIComponent(ip)}`);
}

export function fetchTimeTravel(atIso: string): Promise<TimeTravelSnapshot> {
  return getJson<TimeTravelSnapshot>(
    `/api/v1/investigation/time-travel?at=${encodeURIComponent(atIso)}`,
  );
}

export function fetchIncidents(): Promise<IncidentItem[]> {
  return getJson<IncidentItem[]>("/api/v1/investigation/incidents");
}

export async function runCorrelation(): Promise<{ incident_count: number }> {
  const res = await fetch(`${API_URL}/api/v1/investigation/incidents/correlate`, {
    method: "POST",
  });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return (await res.json()) as { incident_count: number };
}

export function fetchMitreCoverage(): Promise<MitreCoverage> {
  return getJson<MitreCoverage>("/api/v1/investigation/mitre");
}
