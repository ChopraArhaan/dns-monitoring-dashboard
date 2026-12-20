import { expect, test } from "@playwright/test";

test("overview -> drill-down -> query detail, live stream, and dark/light themes", async ({
  page,
}) => {
  await page.goto("/");
  await expect(page.getByRole("heading", { name: "DNS Monitoring Dashboard" })).toBeVisible();
  await expect(page.getByText(/API: OK/i)).toBeVisible({ timeout: 10_000 });

  // Capture Overview (dark theme)
  await page.screenshot({ path: "e2e/screenshots/01-overview-dark.png", fullPage: true });

  // Switch to Light theme and capture
  await page.getByLabel("Theme:").selectOption("light");
  await expect(page.locator("html")).toHaveAttribute("data-theme", "light");
  await page.screenshot({ path: "e2e/screenshots/02-overview-light.png", fullPage: true });

  // Switch back to Dark and check Live Stream
  await page.getByLabel("Theme:").selectOption("dark");
  await page.getByRole("tab", { name: "Live Stream" }).click();
  await expect(page.getByRole("button", { name: /Pause Stream/i })).toBeVisible();
  await page.screenshot({ path: "e2e/screenshots/03-live-stream.png", fullPage: true });

  // Navigate to Search & Export (or drill down from Overview)
  await page.getByRole("tab", { name: "Overview" }).click();
  const firstDomainBtn = page.locator("table button.link-btn").first();
  if ((await firstDomainBtn.count()) > 0) {
    await firstDomainBtn.click();
  } else {
    await page.getByRole("tab", { name: "Search & Export" }).click();
  }

  await expect(page.getByLabel("Domain filter")).toBeVisible();
  await page.screenshot({ path: "e2e/screenshots/04-search.png", fullPage: true });

  // Click first search row to open Query Detail drawer (3rd click)
  const firstRow = page.locator("tbody tr.clickable").first();
  if ((await firstRow.count()) > 0) {
    await firstRow.click();
    await expect(page.getByRole("dialog")).toBeVisible();
    await page.screenshot({ path: "e2e/screenshots/05-query-detail.png", fullPage: true });
    await page.getByRole("button", { name: "Close query detail" }).click();
  }

  // Alerts tab: inspect alert explainability and triage status
  await page.getByRole("tab", { name: "Alerts" }).click();
  await expect(page.getByLabel("Status:")).toBeVisible();
  await page.screenshot({ path: "e2e/screenshots/06-alerts.png", fullPage: true });

  const firstAlertRow = page.locator("tbody tr.clickable").first();
  if ((await firstAlertRow.count()) > 0) {
    await firstAlertRow.click();
    await expect(page.getByRole("dialog")).toBeVisible();
    await expect(page.getByText("Why This Fired (Explainability)")).toBeVisible();
    await page.screenshot({ path: "e2e/screenshots/07-alert-detail.png", fullPage: true });
    await page.getByRole("button", { name: "Investigating" }).click();
    await page.getByRole("button", { name: "Close alert detail" }).click();
    await expect(page.locator("tbody tr.clickable").first()).toContainText("investigating");
  }

  // Devices tab: backfill profiles & inspect 24x7 heatmap
  await page.getByRole("tab", { name: "Devices" }).click();
  await page.getByRole("button", { name: /Backfill Profiles/i }).click();
  await page.waitForTimeout(500);
  await page.screenshot({ path: "e2e/screenshots/08-devices.png", fullPage: true });

  const firstDev = page.locator("tbody tr.clickable").first();
  if ((await firstDev.count()) > 0) {
    await firstDev.click();
    await expect(page.getByLabel("24 by 7 activity heatmap")).toBeVisible();
    await page.screenshot({ path: "e2e/screenshots/09-device-detail.png", fullPage: true });
    await page.getByRole("button", { name: "Close" }).click();
  }

  // Detectors tab: verify all 14 detectors & protected brands UI
  await page.getByRole("tab", { name: "Detectors" }).click();
  await expect(page.getByText(/Detectors \(14\)/i)).toBeVisible();
  await page.screenshot({ path: "e2e/screenshots/10-detectors.png", fullPage: true });
});
