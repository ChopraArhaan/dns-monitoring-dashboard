export type ThemeMode = "dark" | "light" | "system";
export type ActiveTab =
  | "overview"
  | "alerts"
  | "devices"
  | "intel"
  | "investigation"
  | "response"
  | "ai"
  | "detectors"
  | "live"
  | "search";

export interface GraphNode {
  id: string;
  kind: string;
  label: string;
  is_hub: boolean;
  alerted: boolean;
}

export interface GraphEdge {
  source: string;
  target: string;
  relation: string;
  count: number;
  rtypes: string[];
  first_seen: string;
  last_seen: string;
}

export interface GraphResponse {
  nodes: GraphNode[];
  edges: GraphEdge[];
  truncated: boolean;
  limits: { max_nodes: number; max_edges: number; hops: number };
}

export interface PassiveDnsRow {
  rrname: string;
  rrtype: string;
  rdata: string;
  count: number;
  first_seen: string;
  last_seen: string;
  sensor_id: string;
}

export interface TimeTravelSnapshot {
  at_time: string;
  outside_retention: boolean;
  retention_cutoff: string;
  event_count: number;
  top_domains: CountItem[];
  top_clients: CountItem[];
  open_alerts: Array<{ id: number; detector: string; severity: number; title: string }>;
}

export interface IncidentItem {
  id: number;
  title: string;
  status: string;
  severity: number;
  confidence: number;
  primary_client: string | null;
  entities: string[];
  finding_ids: number[];
  mitre_techniques: string[];
  reasons: string[];
  timeline: Array<{
    alert_id: number;
    detector: string;
    severity: number;
    title: string;
    timestamp: string;
  }>;
  tags: string[];
  first_seen: string;
  last_seen: string;
}

export interface MitreCoverage {
  metadata: { source?: string; version?: string; pinned_date?: string; license?: string };
  techniques: Record<string, { name: string; tactic: string; kill_chain_order: number }>;
  mappings: Record<string, string[]>;
  unknown_ids: string[];
}

export interface IntelProviderItem {
  name: string;
  subject_types: string[];
  privacy_level: string;
  data_sent: string;
  cost_tier: string;
  rate_per_minute: number;
  ttl_seconds: number;
  configured: boolean;
  circuit_open: boolean;
}

export interface ThreatFeedItem {
  id: number;
  name: string;
  feed_type: string;
  url: string;
  license_note: string;
  attribution: string;
  enabled: boolean;
  entry_count: number;
  last_success_at: string | null;
  last_error: string | null;
}

export interface WatchlistIocItem {
  id: number;
  ioc_type: string;
  value: string;
  source: string;
  tags: string[];
  notes: string | null;
  enabled: boolean;
  created_at: string;
}

export interface HuntJobItem {
  id: number;
  ioc_type: string;
  ioc_value: string;
  status: string;
  lookback_days: number;
  scanned_events: number;
  hit_count: number;
  matched_clients: string[];
  created_at: string;
}

export interface ReputationSignal {
  signal: string;
  status: "known" | "unknown";
  value: unknown;
  weight: number;
  contribution: number;
  note: string;
}

export interface ReputationResult {
  domain: string;
  score: number;
  confidence: number;
  freshness: string;
  is_probability: boolean;
  breakdown: ReputationSignal[];
}

export interface DeviceItem {
  id: number;
  device_key: string;
  identity_source: string;
  display_name: string | null;
  peer_group: string;
  is_pseudonymized: boolean;
  is_forwarder: boolean;
  profile_status: "learning" | "ready" | "stale";
  event_count: number;
  nxdomain_count: number;
  first_seen: string;
  last_seen: string;
  active_hours: Record<string, number>;
  qtype_counts: Record<string, number>;
  tld_counts: Record<string, number>;
  domain_counts: Record<string, number>;
  baseline_hourly_volume: { ewma?: number; mad?: number };
  expected_behaviors: Array<{
    domain: string;
    note: string;
    approved_by: string;
    approved_at: string;
  }>;
  reset_count: number;
  alert_count: number;
}

export interface DeviceDiff {
  device_key: string;
  recent_event_count: number;
  new_domains: string[];
  new_tlds: string[];
  new_qtypes: string[];
}

export interface DetectorInfo {
  id: string;
  name: string;
  description: string;
  mitre_technique: string | null;
  enabled: boolean;
  status: string;
  config: Record<string, unknown>;
}

export interface ProtectedBrandItem {
  id: number;
  domain: string;
  label: string | null;
  created_at: string;
}

export type AlertStatus = "new" | "investigating" | "resolved" | "false_positive";

export interface AlertItem {
  id: number;
  created_at: string;
  detector_id: string;
  severity: number;
  confidence: number;
  status: AlertStatus;
  title: string;
  client_ip: string | null;
  domain: string | null;
  reasons: string[];
  features: Record<string, unknown>;
  evidence_event_ids: string[];
  occurrence_count: number;
  first_seen: string;
  last_seen: string;
  window_seconds: number;
  mitre_technique: string | null;
  updated_by: string | null;
  updated_at: string | null;
}

export interface AlertSummary {
  total_open: number;
  highest_severity: number;
  by_status: Record<string, number>;
}

export interface HealthData {
  status: "ok" | "degraded";
  database: "connected" | "error";
  service: string;
  version: string;
}

export interface PipelineStatus {
  queue_depth: number;
  queue_maxsize: number;
  received: number;
  parsed: number;
  dropped: number;
  inserted: number;
  deduplicated: number;
  errors: number;
  lag_seconds: number;
}

export interface CountItem {
  key: string;
  count: number;
}

export interface RollupBucket {
  bucket_start: string;
  event_count: number;
  nxdomain_count: number;
  p50_latency_ms: number | null;
  p95_latency_ms: number | null;
  p99_latency_ms: number | null;
}

export interface OverviewData {
  range: string;
  interval: string;
  total_queries: number;
  unique_clients: number;
  unique_domains: number;
  nxdomain_count: number;
  nxdomain_rate: number;
  p50_latency_ms: number | null;
  p95_latency_ms: number | null;
  p99_latency_ms: number | null;
  top_domains: CountItem[];
  top_clients: CountItem[];
  top_tlds: CountItem[];
  qtype_distribution: CountItem[];
  rcode_distribution: CountItem[];
  series: RollupBucket[];
  geo_available: boolean;
  geo_asn: CountItem[];
}

export interface DnsEventItem {
  sse_id?: number;
  id?: number;
  event_id: string;
  timestamp: string;
  client_ip: string;
  client_port?: number | null;
  server_ip?: string | null;
  server_port?: number | null;
  qname: string;
  qname_raw?: string;
  qname_norm?: string;
  qtype: string;
  rcode: string;
  txid?: number | null;
  protocol: string;
  latency_ms: number | null;
  answers?: Array<{ rtype: string; value: string; ttl: number }>;
  flags?: Record<string, boolean>;
  edns0?: Record<string, unknown> | null;
  packet_size?: number;
  ttl_min?: number | null;
  status: string;
  sensor_id: string;
}

export interface SearchFilters {
  client_ip: string;
  domain: string;
  domain_match: "prefix" | "exact" | "regex";
  qtype: string;
  rcode: string;
  min_latency_ms: string;
  max_latency_ms: string;
}

export interface SearchResponse {
  items: DnsEventItem[];
  total: number;
  limit: number;
  offset: number;
}

export interface SavedViewItem {
  id: number;
  name: string;
  description: string | null;
  filters: Partial<SearchFilters>;
  created_at: string;
}
