// SPDX-License-Identifier: Apache-2.0
// Realistic mixed k6 load test for dns-monitoring-dashboard (#81).
// Usage: k6 run -e BASE_URL=http://localhost:8000 bench/load_k6_realistic.js
import http from "k6/http";
import { check, sleep } from "k6";
import { Trend } from "k6/metrics";

const BASE_URL = __ENV.BASE_URL || "http://localhost:8000";
const API_KEY = __ENV.API_INGEST_KEY || "dev-sensor-key-change-me";

const searchDuration = new Trend("ep_search_ms", true);
const overviewDuration = new Trend("ep_overview_ms", true);
const ingestDuration = new Trend("ep_ingest_ms", true);
const healthDuration = new Trend("ep_health_ms", true);

export const options = {
  stages: [
    { duration: "10s", target: 10 },
    { duration: "25s", target: 25 },
    { duration: "10s", target: 0 },
  ],
  thresholds: {
    http_req_failed: ["rate<0.01"],
  },
};

export default function () {
  const r = Math.random();
  if (r < 0.1) {
    const res = http.get(`${BASE_URL}/health`, { tags: { endpoint: "health" } });
    healthDuration.add(res.timings.duration);
    check(res, { "health 200": (x) => x.status === 200 });
  } else if (r < 0.55) {
    const q =
      r < 0.35
        ? `${BASE_URL}/api/v1/events/search?limit=50&rcode=NXDOMAIN`
        : `${BASE_URL}/api/v1/events/search?limit=50&client_ip=10.0.0.10`;
    const res = http.get(q, { tags: { endpoint: "search" } });
    searchDuration.add(res.timings.duration);
    check(res, { "search 200": (x) => x.status === 200 });
  } else if (r < 0.8) {
    const res = http.get(`${BASE_URL}/api/v1/analytics/overview?range=1h&interval=1m`, {
      tags: { endpoint: "overview" },
    });
    overviewDuration.add(res.timings.duration);
    check(res, { "overview 200": (x) => x.status === 200 });
  } else {
    const now = new Date().toISOString();
    const id = `k6-${__VU}-${__ITER}-${Date.now()}`;
    const body = JSON.stringify([
      {
        event_id: id,
        timestamp: now,
        client_ip: `10.0.1.${(__VU % 200) + 1}`,
        qname: `load-${__ITER % 500}.example.test`,
        qtype: "A",
        rcode: __ITER % 7 === 0 ? "NXDOMAIN" : "NOERROR",
        protocol: "UDP",
        latency_ms: 12.5,
      },
    ]);
    const res = http.post(`${BASE_URL}/api/v1/ingest/events`, body, {
      headers: {
        "Content-Type": "application/json",
        "X-API-Key": API_KEY,
      },
      tags: { endpoint: "ingest" },
    });
    ingestDuration.add(res.timings.duration);
    check(res, { "ingest 202": (x) => x.status === 202 });
  }
  sleep(0.1);
}
