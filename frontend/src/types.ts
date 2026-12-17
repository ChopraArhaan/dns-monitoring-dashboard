export type ThemeMode = "dark" | "light" | "system";
export type ActiveTab = "overview" | "live" | "search";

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
