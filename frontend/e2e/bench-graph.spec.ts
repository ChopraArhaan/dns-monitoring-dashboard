// SPDX-License-Identifier: Apache-2.0
// Playwright benchmark + screenshot + axe check for the 2,000-node relationship graph.
import { expect, test } from "@playwright/test";
import fs from "node:fs";
import path from "node:path";

function makeSyntheticGraph(nodeCount = 2000) {
  const nodes = [];
  const edges = [];
  const clusters = 20;
  for (let i = 0; i < nodeCount; i++) {
    const cluster = i % clusters;
    const isClient = i < 40;
    const isAsn = i >= 40 && i < 100;
    const isIp = i >= 100 && i < 700;
    const kind = isClient ? "client" : isAsn ? "asn" : isIp ? "ip" : "domain";
    nodes.push({
      id: `${kind}-${i}`,
      label: isClient
        ? `10.0.${cluster}.${i}`
        : isAsn
          ? `AS${64500 + i}`
          : isIp
            ? `198.51.${cluster}.${i % 250}`
            : `svc-${cluster}-${i}.example.test`,
      kind,
      alerted: i % 19 === 0,
      is_hub: i < 8,
    });
  }
  for (let i = 40; i < nodeCount; i++) {
    const cluster = i % clusters;
    const srcIdx = cluster; // connect to cluster client hub
    edges.push({
      source: nodes[srcIdx].id,
      target: nodes[i].id,
      relation: i < 700 ? "resolved_to" : "queried",
      count: 1 + (i % 40),
      rtypes: ["A"],
    });
    if (i > 700 && i % 3 === 0) {
      edges.push({
        source: nodes[i].id,
        target: nodes[100 + (i % 600)].id,
        relation: "resolved_to",
        count: 1 + (i % 15),
        rtypes: ["A"],
      });
    }
  }
  return {
    nodes,
    edges,
    truncated: false,
    limits: { max_nodes: nodeCount, max_edges: edges.length },
  };
}

test("2000-node graph render, frame-rate trace, screenshots & accessibility", async ({
  page,
  context,
}) => {
  test.skip(
    !process.env.RUN_GRAPH_BENCH,
    "Run via Phase 13b benchmark workflow (RUN_GRAPH_BENCH=1)",
  );
  test.setTimeout(120_000);
  const outDir = path.resolve(process.cwd(), "graph-bench-out");
  fs.mkdirSync(outDir, { recursive: true });
  const payload = makeSyntheticGraph(2000);

  const consoleErrors: string[] = [];
  page.on("pageerror", (err) => consoleErrors.push(`pageerror: ${err.message}`));
  page.on("console", (msg) => {
    if (msg.type() === "error") consoleErrors.push(`console.error: ${msg.text()}`);
  });

  const corsHeaders = {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Headers": "*",
    "Access-Control-Allow-Methods": "GET,POST,OPTIONS",
  };
  const fulfillJson = (route: import("@playwright/test").Route, body: unknown) => {
    if (route.request().method() === "OPTIONS") {
      return route.fulfill({ status: 204, headers: corsHeaders });
    }
    return route.fulfill({
      status: 200,
      contentType: "application/json",
      headers: corsHeaders,
      body: JSON.stringify(body),
    });
  };
  // Register catch-all FIRST because Playwright matches routes LIFO (last wins).
  await page.route("**/api/v1/**", (route) => fulfillJson(route, { items: [], total: 0 }));
  await page.route("**/health", (route) =>
    fulfillJson(route, {
      status: "ok",
      database: "connected",
      service: "dns-monitoring-dashboard",
      version: "0.1.0",
    }),
  );
  await page.route("**/api/v1/investigation/incidents", (route) => fulfillJson(route, []));
  await page.route("**/api/v1/investigation/mitre", (route) =>
    fulfillJson(route, {
      metadata: {
        source: "MITRE ATT&CK Enterprise",
        version: "16.1",
        pinned_date: "2026-12-01",
        license: "Apache-2.0",
      },
      techniques: {
        "T1071.004": { name: "DNS", tactic: "Command and Control" },
      },
    }),
  );
  await page.route("**/api/v1/investigation/graph/neighbors**", (route) =>
    fulfillJson(route, payload),
  );

  await page.goto("/");
  await page.getByRole("tab", { name: "Investigation" }).click();

  const t0 = Date.now();
  try {
    await expect(page.getByText(/2000 nodes/i)).toBeVisible({ timeout: 30_000 });
  } catch (err) {
    await page.screenshot({ path: path.join(outDir, "graph-debug-failure.png"), fullPage: true });
    const bodyText = await page.locator("body").innerText();
    fs.writeFileSync(
      path.join(outDir, "graph-debug.txt"),
      `CONSOLE:\n${consoleErrors.join("\n")}\n\nBODY:\n${bodyText.slice(0, 2000)}`,
    );
    throw err;
  }
  const canvas = page.locator("canvas").first();
  await expect(canvas).toBeVisible({ timeout: 15_000 });
  const initialRenderMs = Date.now() - t0;

  await page.waitForTimeout(300);
  await page.screenshot({ path: path.join(outDir, "graph-2000-nodes.png"), fullPage: true });

  // Measure pan/zoom frame rate using Chromium Tracing + rAF sampling
  const cdp = await context.newCDPSession(page);
  await cdp.send("Tracing.start", {
    categories: "devtools.timeline,blink.user_timing,disabled-by-default-devtools.timeline.frame",
    transferMode: "ReturnAsStream",
  });
  const box = await canvas.boundingBox();
  if (!box) throw new Error("Graph canvas has no bounding box");

  const rafPromise = page.evaluate(async () => {
    return await new Promise<{ frames: number; durationMs: number; avgFps: number }>((resolve) => {
      let frames = 0;
      const start = performance.now();
      const tick = () => {
        frames += 1;
        const elapsed = performance.now() - start;
        if (elapsed >= 2000) {
          resolve({
            frames,
            durationMs: Math.round(elapsed),
            avgFps: Number(((frames * 1000) / elapsed).toFixed(2)),
          });
          return;
        }
        requestAnimationFrame(tick);
      };
      requestAnimationFrame(tick);
    });
  });

  // Perform pan + zoom interactions during measurement window
  const cx = box.x + box.width / 2;
  const cy = box.y + box.height / 2;
  await page.mouse.move(cx, cy);
  await page.mouse.down();
  for (let s = 1; s <= 10; s++) {
    await page.mouse.move(cx + s * 15, cy + s * 5);
  }
  await page.mouse.up();
  await page.getByRole("button", { name: "Zoom +" }).click();
  await page.getByRole("button", { name: "Zoom −" }).click();
  await page.getByRole("button", { name: "Fit" }).click();

  const rafStats = await rafPromise;
  await cdp.send("Tracing.end");

  // Run axe-core if installed via CI temp script
  let axeSummary: unknown = { status: "not_run" };
  const axePath = path.resolve(process.cwd(), "node_modules/axe-core/axe.min.js");
  if (fs.existsSync(axePath)) {
    await page.addScriptTag({ path: axePath });
    axeSummary = await page.evaluate(async () => {
      // @ts-expect-error injected by axe-core
      const res = await window.axe.run(document);
      return {
        violations: res.violations.map((v: { id: string; impact: string; nodes: unknown[] }) => ({
          id: v.id,
          impact: v.impact,
          nodeCount: v.nodes.length,
        })),
        passCount: res.passes.length,
      };
    });
  }

  // Toggle accessible table view & screenshot
  await page.getByRole("button", { name: /Accessible Table View/i }).click();
  await expect(page.getByRole("table").first()).toBeVisible();
  await page.screenshot({ path: path.join(outDir, "graph-table-fallback.png"), fullPage: true });

  const report = {
    nodeCount: payload.nodes.length,
    edgeCount: payload.edges.length,
    initialRenderMs,
    rafStats,
    consoleErrors,
    axe: axeSummary,
  };
  fs.writeFileSync(path.join(outDir, "graph-bench.json"), JSON.stringify(report, null, 2));
  console.log("GRAPH BENCH:", JSON.stringify(report));
  expect(consoleErrors.filter((e) => /Content Security Policy/i.test(e))).toEqual([]);
});
