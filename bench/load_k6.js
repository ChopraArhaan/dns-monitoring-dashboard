// SPDX-License-Identifier: Apache-2.0
// k6 load test for dns-monitoring-dashboard API (#81).
// Usage: k6 run -e BASE_URL=http://localhost:8000 bench/load_k6.js
import http from "k6/http";
import { check, sleep } from "k6";

const BASE_URL = __ENV.BASE_URL || "http://localhost:8000";

export const options = {
  stages: [
    { duration: "15s", target: 10 },
    { duration: "30s", target: 25 },
    { duration: "15s", target: 0 },
  ],
  thresholds: {
    http_req_failed: ["rate<0.01"],
    http_req_duration: ["p(95)<250"],
  },
};

export default function () {
  const health = http.get(`${BASE_URL}/health`);
  check(health, { "health 200": (r) => r.status === 200 });

  const search = http.get(`${BASE_URL}/api/v1/events/search?limit=50`);
  check(search, { "search 200 or 401": (r) => r.status === 200 || r.status === 401 });

  const overview = http.get(`${BASE_URL}/api/v1/analytics/overview?range=1h&interval=1m`);
  check(overview, { "overview 200 or 401": (r) => r.status === 200 || r.status === 401 });

  sleep(0.2);
}
