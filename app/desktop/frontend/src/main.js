import { Events } from "@wailsio/runtime";
import { DesktopService } from "../bindings/github.com/ashrexon/parakh/app/desktop";
import en from "../../../../locales/en.json";
import hi from "../../../../locales/hi.json";
import "./style.css";

const preview = window.__PARAKH_PREVIEW__;
const desktopService = preview?.service ?? DesktopService;
const onEvent = preview?.on ?? Events.On;
const app = document.querySelector(".app-frame");
const resultCard = document.querySelector("#result-card");
const resultNotice = document.querySelector("#result-notice");
const details = document.querySelector("#technical-details");
const toast = document.querySelector("#toast");
let activeRecordID = 0;
let busy = false;
let toastTimer;
let language = localStorage.getItem("parakh.language") === "hi" ? "hi" : "en";
let lastResponse;
let lastCheckedAt;
let lastBatch;

const catalogs = { en, hi };

function t(key, values = {}) {
  let message = catalogs[language][key] || catalogs.en[key] || key;
  for (const [name, value] of Object.entries(values)) message = message.replaceAll(`{${name}}`, String(value));
  return message;
}

function applyLocale() {
  document.documentElement.lang = language;
  document.title = t("app.title");
  document.querySelector("#language-select").value = language;
  document.querySelectorAll("[data-i18n]").forEach((node) => { node.textContent = t(node.dataset.i18n); });
  document.querySelectorAll("[data-i18n-aria]").forEach((node) => { node.setAttribute("aria-label", t(node.dataset.i18nAria)); });
  document.querySelectorAll("[data-i18n-title]").forEach((node) => { node.title = t(node.dataset.i18nTitle); });
  if (lastBatch) showBatch(lastBatch);
  else if (lastResponse) showResult(lastResponse, lastCheckedAt);
  refreshRecent();
  refreshWatchState();
  refreshSettings();
  desktopService.SetLanguage(language).catch(() => {});
  if (document.querySelector("#history-page").classList.contains("is-visible")) showHistory();
}

const verdictText = (verdict) => t(`verdict.${verdict || "could_not_check"}`);

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function showToast(message, alert = false) {
  toast.textContent = message;
  toast.classList.toggle("is-alert", alert);
  toast.classList.add("is-visible");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => toast.classList.remove("is-visible"), 3600);
}

function setBusy(value, label = t("action.checkingFile")) {
  busy = value;
  app.classList.toggle("busy", value);
  const choose = document.querySelector("#choose-file");
  choose.disabled = value;
  document.querySelector("#language-select").disabled = value;
  choose.querySelector(".button-icon").textContent = value ? "···" : "↗";
  document.querySelector("#choose-folder").disabled = value;
  if (value) {
    resultCard.className = "result-card verdict-could_not_check";
    resultCard.dataset.pending = "true";
    document.querySelector("#result-label").textContent = t("result.inProgress");
    document.querySelector("#result-time").textContent = "";
    document.querySelector("#verdict-title").textContent = label;
    document.querySelector("#result-file").textContent = t("result.pendingFile");
    document.querySelector("#result-message").textContent = t("result.pendingMessage");
    document.querySelector("#reason-list").replaceChildren();
    document.querySelector("#batch-results").replaceChildren();
    document.querySelector("#batch-results").classList.add("is-hidden");
    document.querySelector("#result-notice").classList.add("is-hidden");
    document.querySelector("#report-button").classList.add("is-hidden");
    document.querySelector("#verdict-mark").textContent = "…";
    details.classList.add("is-hidden");
    document.querySelector("#details-toggle").setAttribute("aria-expanded", "false");
    setDetailsToggle(false);
    resultCard.classList.remove("is-hidden");
  } else if (resultCard.dataset.pending === "true") {
    resultCard.classList.add("is-hidden");
    delete resultCard.dataset.pending;
  }
}

function makeLocalFailure(message) {
  return {
    result: {
      file_name: t("result.selectedFile"),
      verdict: "could_not_check",
      message: t("summary.could_not_check"),
      reasons: [{ code: "worker-failed", message }],
      checks_complete_for_type: false,
    },
    history_saved: false,
  };
}

function showResult(response, checkedAt = new Date(), preserveBatch = false) {
  const result = response.result;
  lastResponse = response;
  lastCheckedAt = checkedAt;
  delete resultCard.dataset.pending;
  const title = verdictText(result.verdict);
  resultCard.className = `result-card verdict-${result.verdict}`;
  resultCard.classList.remove("is-hidden");
  document.querySelector("#result-label").textContent = t("result.checkResult");
  document.querySelector("#result-time").textContent = checkedAt.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
  document.querySelector("#verdict-title").textContent = title;
  document.querySelector("#result-file").textContent = result.file_name || t("result.selectedFile");
  document.querySelector("#result-message").textContent = t(`summary.${result.verdict || "could_not_check"}`);
  document.querySelector("#verdict-mark").textContent = result.verdict === "dont_open" ? "!" : result.verdict === "be_careful" ? "?" : result.verdict === "no_warning_signs_found" ? "·" : "×";
  const reasonList = document.querySelector("#reason-list");
  reasonList.replaceChildren();
  for (const reason of result.reasons || []) reasonList.append(el("li", "", translatedReason(reason, result)));
  const batchList = document.querySelector("#batch-results");
  if (!preserveBatch) {
    batchList.replaceChildren();
    batchList.classList.add("is-hidden");
  }
  resultNotice.textContent = response.notice_code ? translateNotice(response) : (response.notice || "");
  resultNotice.classList.toggle("is-hidden", !response.notice_code && !response.notice);
  activeRecordID = response.history_id || 0;
  document.querySelector("#report-button").classList.toggle("is-hidden", !activeRecordID);
  details.setAttribute("aria-label", `${t("result.technicalDetails")} · ${result.file_name || t("result.selectedFile")}`);
  details.replaceChildren();
  const type = typeTranslation(result.detected_type);
  addDetail(details, t("result.detectedType"), type ? `${type.label} · ${type.confidence}` : t("result.notIdentified"));
  addDetail(details, "SHA-256", result.sha256 || t("result.hashUnavailable"), true);
  addDetail(details, t("result.signature"), signatureTranslation(result.signature));
  addDetail(details, t("result.checks"), result.checks_complete_for_type ? t("result.complete") : t("result.incomplete"));
  if (result.archive_entries) addDetail(details, t("result.archiveContents"), t("result.entriesExpanded", { count: result.archive_entries, size: formatBytes(result.archive_unpacked_bytes || 0) }));
  if (result.rule_matches?.length) addDetail(details, t("result.localMatches"), result.rule_matches.join(", "), true);
  const toggle = document.querySelector("#details-toggle");
  toggle.setAttribute("aria-expanded", "false");
  setDetailsToggle(false);
  details.classList.add("is-hidden");
  resultCard.scrollIntoView({ block: "nearest", behavior: "smooth" });
}

function setDetailsToggle(expanded) {
  const toggle = document.querySelector("#details-toggle");
  toggle.replaceChildren(document.createTextNode(`${t(expanded ? "result.hideDetails" : "result.showDetails")} `), el("span", "", expanded ? "−" : "＋"));
}

function translatedReason(reason, result) {
  const code = reason?.code || "generic";
  const values = {};
  if (code === "yara-x-match") values.matches = result.rule_matches?.join(", ") || "";
  return t(`reason.${code}`, values);
}

function translateNotice(response) {
  const values = { count: response.results?.length || 0, skipped: response.skipped || 0 };
  return t(`notice.${response.notice_code}`, values);
}

function typeTranslation(info) {
  if (!info?.kind) return null;
  const keyByKind = {
    "pdf-document": "pdf_document", "ole-document": "ole_document", "zip-archive": "zip_archive",
    "7z-archive": "seven_zip", "rar-archive": "rar_archive", "gzip-archive": "gzip_archive",
    "png-image": "png_image", "jpeg-image": "jpeg_image", "gif-image": "gif_image",
    "windows-shortcut": "shortcut", "iso-image": "iso_image", "elf-program": "elf_program",
    "macho-program": "macho_program", "windows-program": "windows_program", "text-script": "script",
    "plain-text": "plain_text", unknown: info.label?.startsWith("possible") ? "unknown_program" : "unknown",
  };
  const key = keyByKind[info.kind];
  if (!key) return null;
  return { label: t(`type.${key}`), confidence: confidenceTranslation(info.confidence) };
}

function confidenceTranslation(value) {
  const keys = { signature: "signature", "PE signature": "pe", "MZ header only": "mz", "interpreter line": "interpreter", "text content and extension": "textExtension", "text heuristic": "text", none: "none" };
  return t(`details.confidence.${keys[value] || "none"}`);
}

function signatureTranslation(value) {
  if (!value) return t("result.notAssessed");
  const keys = { trusted: "signatureTrusted", unsigned: "signatureUnsigned", invalid: "signatureInvalid", unavailable: "signatureUnavailable", present_but_not_verified: "signaturePresentUnverified" };
  return t(`result.${keys[value] || "notAssessed"}`);
}

function showBatch(batch) {
  lastBatch = batch;
  const results = Array.isArray(batch?.results) ? batch.results : [];
  if (results.length === 0) {
    const failure = makeLocalFailure(batch?.notice_code ? translateNotice(batch) : t("batch.noFiles"));
    showResult(failure);
    if (batch?.notice_code) {
      resultNotice.textContent = translateNotice(batch);
      resultNotice.classList.remove("is-hidden");
    }
    return;
  }
  showResult(results[results.length - 1]);
  const notice = document.querySelector("#result-notice");
  if (batch.notice_code || batch.notice) {
    notice.textContent = batch.notice_code ? translateNotice(batch) : batch.notice;
    notice.classList.remove("is-hidden");
  }
  if (results.length < 2) return;
  const list = document.querySelector("#batch-results");
  list.classList.remove("is-hidden");
  list.append(el("p", "batch-heading", t("batch.heading", { count: results.length })));
  for (const response of results) {
    const item = document.createElement("button");
    item.type = "button";
    item.className = "batch-item";
    item.append(
      el("span", "batch-name", response.result?.file_name || t("batch.checkedFile")),
      el("span", `batch-verdict ${response.result?.verdict || "could_not_check"}`, verdictText(response.result?.verdict)),
    );
    item.addEventListener("click", () => showResult(response, new Date(), true));
    list.append(item);
  }
}

function addDetail(parent, label, value, full = false) {
  const field = el("div", `detail-field${full ? " full" : ""}`);
  field.append(el("span", "detail-label", label), el("span", "detail-value", String(value)));
  parent.append(field);
}

function formatBytes(value) {
  if (value < 1024) return `${value} B`;
  if (value < 1024 * 1024) return `${(value / 1024).toFixed(1)} KB`;
  return `${(value / (1024 * 1024)).toFixed(1)} MB`;
}

async function chooseAndCheck() {
  if (busy) return;
  lastBatch = null;
  setBusy(true, t("action.chooseFile"));
  try {
    const response = await desktopService.ChooseAndCheck(language);
    if (response?.result) {
      showResult(response);
      await refreshRecent();
    }
  } catch {
    showResult(makeLocalFailure("native file chooser or checking worker failed"));
    showToast(t("toast.checkFailed"), true);
  } finally {
    setBusy(false);
  }
}

async function checkDropped(paths) {
  if (busy || !Array.isArray(paths) || paths.length === 0) return;
  if (paths.length > 10) {
    showToast(t("toast.tooManyFiles"), true);
    return;
  }
  lastBatch = null;
  for (let index = 0; index < paths.length; index += 1) {
    if (typeof paths[index] !== "string") continue;
    setBusy(true, paths.length > 1 ? t("action.checkingCount", { current: index + 1, total: paths.length }) : t("action.checkingFile"));
    try {
      const response = await desktopService.CheckTarget(paths[index]);
      if (response?.results) showBatch(response);
      else showResult(makeLocalFailure("worker response was incomplete"));
    } catch {
      showResult(makeLocalFailure("checking worker failed"));
    } finally {
      setBusy(false);
      await refreshRecent();
    }
  }
  if (paths.length > 1) showToast(t("toast.finishedFiles", { count: paths.length }));
}

async function chooseFolderAndCheck() {
  if (busy) return;
  lastBatch = null;
  setBusy(true, t("action.chooseFolder"));
  try {
    const response = await desktopService.ChooseFolderAndCheck(language);
    if (response?.results) showBatch(response);
    await refreshRecent();
  } catch {
    showResult(makeLocalFailure("folder chooser or checking worker failed"));
    showToast(t("toast.checkFailed"), true);
  } finally {
    setBusy(false);
  }
}

function renderRecent(records) {
  const list = document.querySelector("#recent-list");
  list.replaceChildren();
  if (!records.length) {
    list.append(el("div", "empty-row", t("recent.empty")));
    return;
  }
  for (const record of records.slice(0, 4)) {
    const row = el("div", "recent-row");
    row.append(
      el("span", "recent-file", record.result?.file_name || t("batch.checkedFile")),
      el("span", "recent-date", formatDate(record.created_at)),
      el("span", `verdict-pill ${record.result?.verdict || "could_not_check"}`, verdictText(record.result?.verdict)),
    );
    list.append(row);
  }
}

async function refreshRecent() {
  try {
    renderRecent(await desktopService.History());
  } catch {
    const list = document.querySelector("#recent-list");
    list.replaceChildren(el("div", "empty-row", t("recent.unavailable")));
  }
}

async function refreshWatchState() {
  try {
    renderWatchState(await desktopService.WatchState());
  } catch {
    renderWatchState({ active: false, folders: [] });
  }
}

function renderWatchState(state) {
  const list = document.querySelector("#watch-list");
  const status = document.querySelector("#watch-status");
  const add = document.querySelector("#watch-add");
  list.replaceChildren();
  add.disabled = !state?.active;
  const paused = Boolean(state?.active && state?.paused);
  status.textContent = t(!state?.active ? "watch.inactive" : paused ? "watch.paused" : "watch.active");
  status.classList.toggle("is-paused", paused);
  const settingsState = document.querySelector("#settings-watch-state");
  if (settingsState) {
    settingsState.textContent = t(!state?.active ? "watch.inactive" : paused ? "watch.paused" : "watch.active");
    settingsState.classList.toggle("is-paused", paused);
    const toggle = document.querySelector("#watch-pause-toggle");
    toggle.disabled = !state?.active;
    toggle.textContent = t(paused ? "watch.resumeAction" : "watch.pauseAction");
  }
  if (!state?.folders?.length) {
    list.append(el("div", "empty-row", t("watch.empty")));
    return;
  }
  for (const folder of state.folders) {
    const row = el("div", "watch-folder-row");
    const name = folderDisplayName(folder.path);
    row.append(el("span", "watch-folder-name", name));
    const remove = el("button", "watch-remove", t("watch.remove"));
    remove.type = "button";
    remove.setAttribute("aria-label", t("watch.removeAria", { folder: name }));
    remove.addEventListener("click", async () => {
      try {
        await desktopService.RemoveWatchFolder(folder.path);
        await refreshWatchState();
      } catch {
        showToast(t("watch.removeFailed"), true);
      }
    });
    row.append(remove);
    list.append(row);
  }
}

async function refreshSettings() {
  try {
    const settings = await desktopService.Settings();
    const toggle = document.querySelector("#startup-toggle");
    toggle.checked = Boolean(settings.startup_supported && !settings.startup_error && settings.start_at_login);
    toggle.disabled = !settings.startup_supported || settings.startup_error;
    document.querySelector("#startup-status").textContent = settings.startup_error ? t("settings.startupReadFailed") : settings.startup_supported ? "" : t("settings.startupUnavailable");
    const state = await desktopService.WatchState();
    renderWatchState(state);
  } catch {
    document.querySelector("#startup-status").textContent = t("settings.settingsUnavailable");
  }
}

async function showSettings() {
  setPage("settings");
  await refreshSettings();
}

function folderDisplayName(path) {
  const parts = String(path || "").split(/[\\/]/).filter(Boolean);
  return parts.at(-1) || t("watch.title");
}

async function addWatchFolder() {
  try {
    await desktopService.ChooseWatchFolder(language);
    await refreshWatchState();
  } catch {
    showToast(t("watch.addFailed"), true);
  }
}

async function showHistory() {
  setPage("history");
  const list = document.querySelector("#history-list");
  list.replaceChildren(el("div", "empty-row", t("history.loading")));
  try {
    const records = await desktopService.History();
    renderHistory(records);
  } catch {
    list.replaceChildren(el("div", "empty-row", t("history.unavailable")));
  }
}

function renderHistory(records) {
  const list = document.querySelector("#history-list");
  list.replaceChildren();
  if (!records.length) {
    list.append(el("div", "empty-row", t("history.empty")));
    return;
  }
  for (const record of records) {
    const row = el("article", "history-row");
    const main = el("div", "history-main");
    main.append(el("h2", "history-name", record.result?.file_name || t("batch.checkedFile")), el("p", "history-summary", t(`summary.${record.result?.verdict || "could_not_check"}`)));
    row.append(main, el("time", "history-date", formatDate(record.created_at)));
    const actions = el("div", "history-actions");
    const review = el("button", "small-action", t("history.review"));
    review.type = "button";
    review.addEventListener("click", () => {
      lastBatch = null;
      showResult({ result: record.result, history_id: record.id, history_saved: true }, new Date(record.created_at));
      setPage("home");
    });
    const report = el("button", "small-action", t("history.report"));
    report.type = "button";
    report.addEventListener("click", () => exportReport(record.id));
    const remove = el("button", "small-action remove", t("history.remove"));
    remove.type = "button";
    remove.setAttribute("aria-label", t("history.removeAria", { file: record.result?.file_name || t("batch.checkedFile") }));
    remove.addEventListener("click", async () => {
      try {
        await desktopService.DeleteHistory(record.id);
        await showHistory();
        await refreshRecent();
      } catch {
        showToast(t("toast.removeFailed"), true);
      }
    });
    actions.append(review, report, remove);
    row.append(actions);
    list.append(row);
  }
}

function formatDate(value) {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return t("history.dateUnavailable");
  return date.toLocaleString(language === "hi" ? "hi-IN" : "en-US", { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
}

function setPage(page) {
  document.querySelectorAll(".page").forEach((node) => node.classList.toggle("is-visible", node.id === `${page}-page`));
  document.querySelectorAll(".rail-button").forEach((node) => node.classList.toggle("is-active", node.dataset.page === page));
}

async function exportReport(id) {
  try {
    const savedAs = await desktopService.ExportReport(id, language);
    if (savedAs) showToast(t("toast.reportSaved", { file: savedAs }));
  } catch {
    showToast(t("toast.reportFailed"), true);
  }
}

document.querySelector("#choose-file").addEventListener("click", chooseAndCheck);
document.querySelector("#choose-folder").addEventListener("click", chooseFolderAndCheck);
document.querySelector("#view-history").addEventListener("click", showHistory);
document.querySelector("#back-to-check").addEventListener("click", () => setPage("home"));
document.querySelector("#settings-back").addEventListener("click", () => setPage("home"));
document.querySelectorAll(".rail-button").forEach((button) => button.addEventListener("click", () => {
  if (button.dataset.page === "history") showHistory();
  else if (button.dataset.page === "settings") showSettings();
  else setPage("home");
}));
document.querySelector("#details-toggle").addEventListener("click", (event) => {
  const expanded = event.currentTarget.getAttribute("aria-expanded") === "true";
  event.currentTarget.setAttribute("aria-expanded", String(!expanded));
  setDetailsToggle(!expanded);
  details.classList.toggle("is-hidden", expanded);
});
document.querySelector("#report-button").addEventListener("click", () => exportReport(activeRecordID));
document.querySelector("#watch-add").addEventListener("click", addWatchFolder);
document.querySelector("#language-select").addEventListener("change", (event) => {
  language = event.currentTarget.value === "hi" ? "hi" : "en";
  localStorage.setItem("parakh.language", language);
  applyLocale();
});
document.querySelector("#startup-toggle").addEventListener("change", async (event) => {
  const checkbox = event.currentTarget;
  checkbox.disabled = true;
  try {
    await desktopService.SetStartAtLogin(checkbox.checked);
    document.querySelector("#startup-status").textContent = t(checkbox.checked ? "settings.startupEnabled" : "settings.startupDisabled");
  } catch {
    checkbox.checked = !checkbox.checked;
    document.querySelector("#startup-status").textContent = t("settings.startupChangeFailed");
  } finally {
    checkbox.disabled = false;
  }
});
document.querySelector("#watch-pause-toggle").addEventListener("click", async () => {
  const button = document.querySelector("#watch-pause-toggle");
  button.disabled = true;
  try {
    const state = await desktopService.WatchState();
    await desktopService.SetWatchPaused(!state.paused);
    await refreshWatchState();
  } catch {
    showToast(t("watch.pauseChangeFailed"), true);
  } finally {
    button.disabled = false;
  }
});
onEvent("parakh:files-dropped", (event) => checkDropped(event.data));
onEvent("parakh:drop-rejected", () => showToast(t("toast.tooManyFiles"), true));
onEvent("parakh:watch-result", (event) => {
  const response = event.data;
  if (!response?.result) {
    showToast(t("watch.worker-failed"), true);
    return;
  }
  const verdict = response.result.verdict || "could_not_check";
  if (verdict === "no_warning_signs_found") {
    refreshRecent();
    return;
  }
  const alert = verdict !== "no_warning_signs_found";
  showToast(t("watch.checked", { file: response.result.file_name || t("batch.checkedFile"), verdict: verdictText(verdict) }), alert);
  refreshRecent();
  if (document.querySelector("#history-page").classList.contains("is-visible")) showHistory();
});
onEvent("parakh:open-watch-result", (event) => {
  lastBatch = null;
  showResult(event.data);
  setPage("home");
  refreshRecent();
});
onEvent("parakh:watch-state-changed", () => refreshWatchState());
onEvent("parakh:watch-notice", (event) => showToast(t(`watch.${event.data}`), true));
onEvent("parakh:watch-error", (event) => showToast(t(`watch.${event.data}`), true));

applyLocale();
refreshRecent();
