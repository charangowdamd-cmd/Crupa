import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "../..");
const SCREENSHOTS_DIR = process.env.E2E_OUTPUT_DIR || path.join(os.tmpdir(), "crupa-e2e");
const SAMPLE_LOG = path.join(ROOT, "sample_logs", "suspicious.log");
const BASE_URL = process.env.FRONTEND_URL || "http://localhost:5173";

fs.mkdirSync(SCREENSHOTS_DIR, { recursive: true });

async function main() {
  const browser = await chromium.launch({ headless: true });
  const context = await browser.newContext({
    viewport: { width: 1440, height: 900 },
    acceptDownloads: true,
  });
  const page = await context.newPage();

  const consoleErrors = [];
  const pageErrors = [];
  page.on("console", (msg) => {
    if (msg.type() === "error" && !msg.text().includes("status of 422")) {
      consoleErrors.push(msg.text());
    }
  });
  page.on("pageerror", (err) => pageErrors.push(err.message));

  try {
    // 1. Log Analyzer: invalid extension, oversized file, Stepper flow through real scan
    await page.goto(`${BASE_URL}/analyze`, { waitUntil: "networkidle" });
    const fileInput = page.locator("#log-file-input");

    await fileInput.setInputFiles({
      name: "malware.exe",
      mimeType: "application/octet-stream",
      buffer: Buffer.from("hello"),
    });
    await page.getByRole("alert").waitFor({ state: "visible" });
    assert((await page.getByRole("alert").innerText()).includes("Only .log and .txt"));

    await fileInput.setInputFiles({
      name: "huge.log",
      mimeType: "text/plain",
      buffer: Buffer.alloc(10 * 1024 * 1024 + 1, "a"),
    });
    assert((await page.getByRole("alert").innerText()).includes("10 MB"));

    await fileInput.setInputFiles(SAMPLE_LOG);
    await page.getByRole("button", { name: "Upload & Scan" }).click();
    await page.getByText(/Scan #\d+ Complete/).waitFor({ state: "visible" });
    await page.waitForTimeout(300);
    await page.screenshot({ path: path.join(SCREENSHOTS_DIR, "log-analyzer-stepper.png"), fullPage: true });

    // 2. Overview: verify Magic Bento cards and chart after scan
    await page.getByRole("link", { name: "Dashboard" }).click();
    await page.getByText("Events reviewed").waitFor({ state: "visible" });
    await page.getByText("Signals by severity").waitFor({ state: "visible" });
    await page.getByText("Scan activity over time").waitFor({ state: "visible" });
    await page.waitForTimeout(400);
    await page.screenshot({ path: path.join(SCREENSHOTS_DIR, "overview.png"), fullPage: true });

    // 3. Detection Results: filters, CSV/PDF export downloads, detail panel, Open in Automata Lab
    await page.getByRole("link", { name: /Threats/ }).click();
    await page.getByText("R1 — Brute Force Login").first().waitFor({ state: "visible" });

    // Test severity + rule filter
    await page.locator("#sev-filter").selectOption("High");
    await page.locator("#rule-filter").fill("R1");
    await page.waitForTimeout(300);
    await page.getByText("R1 — Brute Force Login").first().click();
    await page.getByRole("button", { name: /Open in Automata Lab/ }).waitFor({ state: "visible" });
    await page.screenshot({ path: path.join(SCREENSHOTS_DIR, "detection-results.png"), fullPage: true });

    // Test CSV and PDF downloads
    const [csvDl] = await Promise.all([
      page.waitForEvent("download"),
      page.getByRole("button", { name: "Export CSV" }).click(),
    ]);
    assert(csvDl.suggestedFilename().endsWith(".csv"), "Expected CSV download");

    const [pdfDl] = await Promise.all([
      page.waitForEvent("download"),
      page.getByRole("button", { name: "Export PDF" }).click(),
    ]);
    assert(pdfDl.suggestedFilename().endsWith(".pdf"), "Expected PDF download");
    const [blocklistDl] = await Promise.all([
      page.waitForEvent("download"),
      page.getByRole("button", { name: "Export blocklist" }).click(),
    ]);
    assert(blocklistDl.suggestedFilename().endsWith(".conf"), "Expected blocklist download");

    // Clear filters and open R1 in Automata Lab
    await page.getByRole("button", { name: /Open in Automata Lab/ }).click();
    await page.waitForURL(/\/lab\?/);

    // 4. Automata Lab - R1 (DFA): Step, Back, Play, Reset, speed slider, screenshot
    await page.getByText(/Step 0 \//).waitFor({ state: "visible" });
    await page.getByRole("button", { name: "Step", exact: true }).click();
    await page.getByText(/Step 1 \//).waitFor({ state: "visible" });
    await page.getByRole("button", { name: "Back", exact: true }).click();
    await page.getByText(/Step 0 \//).waitFor({ state: "visible" });

    // Step to 4 (entering q3 on 3rd F) and capture R1 mid-run screenshot
    for (let i = 0; i < 4; i++) {
      await page.getByRole("button", { name: "Step", exact: true }).click();
    }
    await page.getByText(/Accepted! Automaton entered accepting state/).waitFor({ state: "visible" });
    await page.screenshot({ path: path.join(SCREENSHOTS_DIR, "automata-lab-r1.png"), fullPage: true });

    await page.getByRole("button", { name: "Reset", exact: true }).click();
    await page.getByText(/Step 0 \//).waitFor({ state: "visible" });
    await page.getByLabel("Playback speed").fill("250");
    await page.getByRole("button", { name: "Play", exact: true }).click();
    await page.waitForFunction(() => !document.body.innerText.includes("Step 0 /"), { timeout: 5000 });
    await page.getByRole("button", { name: "Reset", exact: true }).click();

    // 5. Automata Lab - R3 (NFA): Try Your Own Input with FNND -> state SET highlight & screenshot
    await page.getByRole("button", { name: "Try Your Own Input" }).click();
    await page.locator("#lab-rule").selectOption("R3");
    await page.locator("#lab-custom-input").fill("FNND");
    await page.getByRole("button", { name: "Simulate" }).click();
    await page.getByRole("button", { name: "Step", exact: true }).click();
    const stateSetText = await page.getByText(/State:/).innerText();
    assert(stateSetText.includes("q0, q1"), `Expected NFA state set {q0, q1}, got: ${stateSetText}`);
    await page.screenshot({ path: path.join(SCREENSHOTS_DIR, "automata-lab-r3.png"), fullPage: true });

    // 6. Automata Lab - R5 (Regex): Scan Trace for 10.0.0.9
    await page.getByRole("button", { name: "Scan Trace" }).click();
    await page.locator("#lab-rule").selectOption("R5");
    await page.locator("#lab-ip").fill("10.0.0.9");
    await page.waitForTimeout(300);
    await page.getByText("Synced Log Lines").waitFor({ state: "visible" });

    // Invalid symbol string in Try Your Own Input -> 422 error
    await page.getByRole("button", { name: "Try Your Own Input" }).click();
    await page.locator("#lab-rule").selectOption("R1");
    await page.locator("#lab-custom-input").fill("FX");
    await page.getByRole("button", { name: "Simulate" }).click();
    await page.getByRole("alert").waitFor({ state: "visible" });
    assert((await page.getByRole("alert").innerText()).includes("not in alphabet"));

    // 7. Rules Manager: invalid rule 422, create, toggle, edit, delete
    const testRuleId = `R_E2E_${Date.now().toString().slice(-4)}`;
    await page.getByRole("link", { name: "Detection rules" }).click();
    await page.getByText("Brute Force Login", { exact: true }).waitFor({ state: "visible" });

    // Invalid regex -> 422 inline error
    await page.getByPlaceholder("e.g. R7").fill(testRuleId);
    await page.locator("form").filter({ hasText: "Create New Rule" }).locator("input").nth(1).fill("Bad Rule");
    await page.getByPlaceholder("e.g. (select\\s+\\*|passwd)").fill("(unclosed");
    await page.getByRole("button", { name: "Create Rule" }).click();
    await page.getByRole("alert").waitFor({ state: "visible" });
    assert((await page.getByRole("alert").innerText()).includes("Unclosed"));

    // Valid create -> toggle -> edit -> delete
    await page.getByPlaceholder("e.g. (select\\s+\\*|passwd)").fill("e2e_test_kw");
    await page.getByRole("button", { name: "Create Rule" }).click();
    await page.getByText(testRuleId, { exact: true }).first().waitFor({ state: "visible" });

    const testRow = page.locator("div.p-4").filter({ hasText: testRuleId }).filter({ hasText: "Bad Rule" });
    await testRow.getByRole("button", { name: "Enabled" }).click();
    await testRow.getByRole("button", { name: "Disabled" }).waitFor({ state: "visible" });

    await testRow.getByRole("button", { name: "Edit" }).click();
    await page.getByRole("button", { name: "Save Changes" }).click();
    await page.getByText(`Edit Rule ${testRuleId}`).waitFor({ state: "hidden" });

    page.once("dialog", (dialog) => dialog.accept());
    await testRow.getByRole("button", { name: "Delete" }).click();
    await testRow.waitFor({ state: "detached" });

    // 8. History & Comparison: scan history + benchmark table populated
    await page.getByRole("link", { name: "History & benchmarks" }).click();
    await page.getByText("DFA vs NFA Comparison").waitFor({ state: "visible" });
    await page.getByText("Subset DFA").first().waitFor({ state: "visible" });

    // 9. Mobile viewport smoke test (375x812)
    await page.setViewportSize({ width: 375, height: 812 });
    await page.getByRole("link", { name: "Dashboard" }).click();
    await page.getByText("Events reviewed").waitFor({ state: "visible" });

    // 10. Response settings: persist an allowlist edit and render sink status.
    await page.setViewportSize({ width: 1440, height: 900 });
    await page.getByRole("link", { name: "Response settings" }).click();
    await page.getByRole("heading", { name: "Allowlist" }).waitFor({ state: "visible" });
    await page.getByLabel("Users").fill("e2e-fixture-user");
    await page.getByRole("button", { name: "Save allowlist" }).click();
    await page.getByRole("status").getByText(/Allowlist saved/).waitFor({ state: "visible" });
    await page.getByText("Alert sink status").waitFor({ state: "visible" });

    assert.equal(pageErrors.length, 0, `Page errors: ${pageErrors.join("; ")}`);
    assert.equal(consoleErrors.length, 0, `Console errors: ${consoleErrors.join("; ")}`);
    console.log("PLAYWRIGHT E2E FULL AUDIT PASSED.");
  } finally {
    await browser.close();
  }
}

main().catch((err) => {
  console.error("PLAYWRIGHT E2E FAILED:", err);
  process.exit(1);
});
