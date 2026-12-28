import { spawn } from "node:child_process";
import { mkdir, writeFile } from "node:fs/promises";
import path from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { chromium } from "../app/desktop/frontend/node_modules/playwright/index.mjs";

const baseURL = "http://127.0.0.1:4173";
const outputDir = path.resolve("test-results/ui-screenshots");
const preview = spawn(process.execPath, ["node_modules/vite/bin/vite.js", "preview", "--host", "127.0.0.1", "--port", "4173", "--strictPort"], {
  cwd: path.resolve("app/desktop/frontend"),
  stdio: "ignore",
});
let browser;

try {
  await mkdir(outputDir, { recursive: true });
  let ready = false;
  for (let attempt = 0; attempt < 80; attempt += 1) {
    try {
      const response = await fetch(baseURL);
      ready = response.ok;
      if (ready) break;
    } catch {}
    await delay(250);
  }
  if (!ready) throw new Error("Vite preview did not become ready");

  browser = await chromium.launch({ headless: true });
  for (const language of ["en", "hi"]) {
    const page = await browser.newPage({ viewport: { width: 1440, height: 1120 }, deviceScaleFactor: 1 });
    await page.addInitScript((initialLanguage) => {
      localStorage.setItem("parakh.language", initialLanguage);
      const listeners = new Map();
      let paused = false;
      const result = {
        result: {
          file_name: "invoice.pdf",
          verdict: "dont_open",
          message: "A Windows program is pretending to be a document.",
          reasons: [{ code: "program-disguised-as-document", message: "The file content is a Windows program, not a PDF document." }],
          checks_complete_for_type: true,
          detected_type: { kind: "windows-program", label: "Windows executable", confidence: "PE signature" },
          sha256: "12a4395a6fc00899fb8e78e97bdfad5c5b1df9277b16f80d11da5da942860f9b",
          signature: "unsigned",
        },
        history_id: 23,
        history_saved: true,
      };
      const event = (name, value) => (listeners.get(name) || []).forEach((callback) => callback({ data: value }));
      window.__PARAKH_PREVIEW__ = {
        on(name, callback) {
          listeners.set(name, [...(listeners.get(name) || []), callback]);
        },
        emit: event,
        service: {
          async SetLanguage() {},
          async ChooseAndCheck() { return result; },
          async CheckTarget() { return { results: [result], skipped: 0, limited: false }; },
          async ChooseFolderAndCheck() { return { results: [result], skipped: 0, limited: false }; },
          async ChooseWatchFolder() {},
          async RemoveWatchFolder() {},
          async DeleteHistory() {},
          async ExportReport() { return "parakh-report.txt"; },
          async SetStartAtLogin() {},
          async SetWatchPaused(value) { paused = value; event("parakh:watch-state-changed", paused); },
          async Settings() { return { startup_supported: true, startup_error: false, start_at_login: false, watch_paused: paused }; },
          async WatchState() { return { active: true, paused, folders: [{ path: "C:\\Users\\Trial\\Downloads" }] }; },
          async History() {
            return [{ id: 23, created_at: new Date().toISOString(), result: result.result }];
          },
        },
      };
    }, language);
    await page.goto(baseURL, { waitUntil: "networkidle" });
    await page.waitForSelector("#recent-list .recent-row");
    await page.waitForTimeout(450);
    await page.screenshot({ path: path.join(outputDir, `home-${language}.png`), fullPage: true });

    await page.locator("#choose-file").click();
    await page.waitForSelector("#result-card:not(.is-hidden)");
    await page.waitForTimeout(450);
    await page.screenshot({ path: path.join(outputDir, `result-${language}.png`), fullPage: true });

    await page.locator('[data-page="history"]').click();
    await page.waitForSelector("#history-list .history-row");
    await page.waitForTimeout(450);
    await page.screenshot({ path: path.join(outputDir, `history-${language}.png`), fullPage: true });

    await page.locator('[data-page="settings"]').click();
    await page.waitForSelector("#settings-page.is-visible");
    await page.waitForTimeout(450);
    await page.screenshot({ path: path.join(outputDir, `settings-${language}.png`), fullPage: true });
    await page.locator("#watch-pause-toggle").click();
    await page.waitForSelector("#settings-watch-state.is-paused");
    await page.waitForTimeout(450);
    await page.screenshot({ path: path.join(outputDir, `settings-paused-${language}.png`), fullPage: true });
    await page.close();
  }
  await writeFile(path.join(outputDir, "manifest.txt"), `commit=${process.env.GITHUB_SHA || "local-worktree"}\nmethod=Playwright Chromium browser preview with mocked Wails service\nnot_native_windows_ui=true\nscreens=home,result,history,settings,settings-paused\nlanguages=en,hi\n`);
} finally {
  if (browser) await browser.close();
  preview.kill();
}
