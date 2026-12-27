import { Events } from "@wailsio/runtime";
import { DesktopService } from "../bindings/github.com/ashrexon/parakh/app/desktop";
import "./style.css";

const app = document.querySelector(".app-frame");
const resultCard = document.querySelector("#result-card");
const resultNotice = document.querySelector("#result-notice");
const details = document.querySelector("#technical-details");
const toast = document.querySelector("#toast");
let activeRecordID = 0;
let busy = false;
let toastTimer;

const verdictText = {
  dont_open: "Don’t open",
  be_careful: "Be careful",
  could_not_check: "Couldn’t check",
  no_warning_signs_found: "No warning signs found",
};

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

function setBusy(value, label = "Checking…") {
  busy = value;
  app.classList.toggle("busy", value);
  const choose = document.querySelector("#choose-file");
  choose.disabled = value;
  choose.querySelector(".button-icon").textContent = value ? "···" : "↗";
  document.querySelector("#choose-folder").disabled = value;
  if (value) {
    resultCard.className = "result-card verdict-could_not_check";
    resultCard.dataset.pending = "true";
    document.querySelector("#result-label").textContent = "IN PROGRESS";
    document.querySelector("#result-time").textContent = "";
    document.querySelector("#verdict-title").textContent = label;
    document.querySelector("#result-file").textContent = "The file is being checked in a separate worker.";
    document.querySelector("#result-message").textContent = "Please wait. If a check cannot finish, Parakh will say so instead of showing a clean result.";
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
      file_name: "Selected file",
      verdict: "could_not_check",
      message: "Couldn’t check this file. The app could not complete the request to its checking worker.",
      reasons: [{ code: "worker-failed", message }],
      checks_complete_for_type: false,
    },
    history_saved: false,
  };
}

function showResult(response, checkedAt = new Date(), preserveBatch = false) {
  const result = response.result;
  delete resultCard.dataset.pending;
  const title = verdictText[result.verdict] || verdictText.could_not_check;
  resultCard.className = `result-card verdict-${result.verdict}`;
  resultCard.classList.remove("is-hidden");
  document.querySelector("#result-label").textContent = "CHECK RESULT";
  document.querySelector("#result-time").textContent = checkedAt.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
  document.querySelector("#verdict-title").textContent = title;
  document.querySelector("#result-file").textContent = result.file_name || "Selected file";
  document.querySelector("#result-message").textContent = result.message || "Couldn't check this file. The result was incomplete.";
  document.querySelector("#verdict-mark").textContent = result.verdict === "dont_open" ? "!" : result.verdict === "be_careful" ? "?" : result.verdict === "no_warning_signs_found" ? "·" : "×";
  const reasonList = document.querySelector("#reason-list");
  reasonList.replaceChildren();
  for (const reason of result.reasons || []) reasonList.append(el("li", "", reason.message || reason.code || "A warning signal was reported."));
  const batchList = document.querySelector("#batch-results");
  if (!preserveBatch) {
    batchList.replaceChildren();
    batchList.classList.add("is-hidden");
  }
  resultNotice.textContent = response.notice || "";
  resultNotice.classList.toggle("is-hidden", !response.notice);
  activeRecordID = response.history_id || 0;
  document.querySelector("#report-button").classList.toggle("is-hidden", !activeRecordID);
  details.setAttribute("aria-label", `Technical details for ${result.file_name || "the checked file"}`);
  details.replaceChildren();
  addDetail(details, "Detected type", result.detected_type?.label ? `${result.detected_type.label} · ${result.detected_type.confidence || ""}` : "Not identified");
  addDetail(details, "SHA-256", result.sha256 || "Unavailable", true);
  addDetail(details, "Signature", result.signature || "Not assessed");
  addDetail(details, "Checks", result.checks_complete_for_type ? "Required checks completed" : "One or more checks were incomplete");
  if (result.archive_entries) addDetail(details, "Archive contents", `${result.archive_entries} entries · ${formatBytes(result.archive_unpacked_bytes || 0)} expanded`);
  if (result.rule_matches?.length) addDetail(details, "Local rule matches", result.rule_matches.join(", "), true);
  const toggle = document.querySelector("#details-toggle");
  toggle.setAttribute("aria-expanded", "false");
  setDetailsToggle(false);
  details.classList.add("is-hidden");
  resultCard.scrollIntoView({ block: "nearest", behavior: "smooth" });
}

function setDetailsToggle(expanded) {
  const toggle = document.querySelector("#details-toggle");
  toggle.replaceChildren(document.createTextNode(expanded ? "Hide technical details " : "Show technical details "), el("span", "", expanded ? "−" : "＋"));
}

function showBatch(batch) {
  const results = Array.isArray(batch?.results) ? batch.results : [];
  if (results.length === 0) {
    const failure = makeLocalFailure(batch?.notice || "No regular files were available to check.");
    showResult(failure);
    return;
  }
  showResult(results[results.length - 1]);
  const notice = document.querySelector("#result-notice");
  if (batch.notice) {
    notice.textContent = batch.notice;
    notice.classList.remove("is-hidden");
  }
  if (results.length < 2) return;
  const list = document.querySelector("#batch-results");
  list.classList.remove("is-hidden");
  list.append(el("p", "batch-heading", `${results.length} SEPARATE FILE RESULTS · SELECT AN ITEM TO REVIEW`));
  for (const response of results) {
    const item = document.createElement("button");
    item.type = "button";
    item.className = "batch-item";
    item.append(
      el("span", "batch-name", response.result?.file_name || "Checked file"),
      el("span", `batch-verdict ${response.result?.verdict || "could_not_check"}`, verdictText[response.result?.verdict] || verdictText.could_not_check),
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
  setBusy(true, "Choose a file…");
  try {
    const response = await DesktopService.ChooseAndCheck();
    if (response?.result) {
      showResult(response);
      await refreshRecent();
    }
  } catch {
    showResult(makeLocalFailure("The native file chooser or checking worker could not complete."));
    showToast("Parakh couldn’t complete that check.", true);
  } finally {
    setBusy(false);
  }
}

async function checkDropped(paths) {
  if (busy || !Array.isArray(paths) || paths.length === 0) return;
  if (paths.length > 10) {
    showToast("Choose up to 10 files at a time.", true);
    return;
  }
  for (let index = 0; index < paths.length; index += 1) {
    if (typeof paths[index] !== "string") continue;
    setBusy(true, paths.length > 1 ? `Checking ${index + 1} of ${paths.length}…` : "Checking file…");
    try {
      const response = await DesktopService.CheckTarget(paths[index]);
      if (response?.results) showBatch(response);
      else showResult(makeLocalFailure("The worker did not provide a complete response."));
    } catch {
      showResult(makeLocalFailure("The checking worker could not complete the request."));
    } finally {
      setBusy(false);
      await refreshRecent();
    }
  }
  if (paths.length > 1) showToast(`Finished checking ${paths.length} separate items. Review each entry in history.`);
}

async function chooseFolderAndCheck() {
  if (busy) return;
  setBusy(true, "Choose a folder…");
  try {
    const response = await DesktopService.ChooseFolderAndCheck();
    if (response?.results) showBatch(response);
    await refreshRecent();
  } catch {
    showResult(makeLocalFailure("The folder chooser or checking worker could not complete."));
    showToast("Parakh couldn’t complete that folder check.", true);
  } finally {
    setBusy(false);
  }
}

function renderRecent(records) {
  const list = document.querySelector("#recent-list");
  list.replaceChildren();
  if (!records.length) {
    list.append(el("div", "empty-row", "Your recent checks will appear here."));
    return;
  }
  for (const record of records.slice(0, 4)) {
    const row = el("div", "recent-row");
    row.append(
      el("span", "recent-file", record.result?.file_name || "Checked file"),
      el("span", "recent-date", formatDate(record.created_at)),
      el("span", `verdict-pill ${record.result?.verdict || "could_not_check"}`, verdictText[record.result?.verdict] || verdictText.could_not_check),
    );
    list.append(row);
  }
}

async function refreshRecent() {
  try {
    renderRecent(await DesktopService.History());
  } catch {
    const list = document.querySelector("#recent-list");
    list.replaceChildren(el("div", "empty-row", "Local history is unavailable. A check can still run without being saved."));
  }
}

async function showHistory() {
  setPage("history");
  const list = document.querySelector("#history-list");
  list.replaceChildren(el("div", "empty-row", "Loading local history…"));
  try {
    const records = await DesktopService.History();
    renderHistory(records);
  } catch {
    list.replaceChildren(el("div", "empty-row", "Local history could not be loaded. You can still check files from the main screen."));
  }
}

function renderHistory(records) {
  const list = document.querySelector("#history-list");
  list.replaceChildren();
  if (!records.length) {
    list.append(el("div", "empty-row", "No checks have been saved on this device yet."));
    return;
  }
  for (const record of records) {
    const row = el("article", "history-row");
    const main = el("div", "history-main");
    main.append(el("h2", "history-name", record.result?.file_name || "Checked file"), el("p", "history-summary", record.result?.message || "Result details unavailable."));
    row.append(main, el("time", "history-date", formatDate(record.created_at)));
    const actions = el("div", "history-actions");
    const review = el("button", "small-action", "Review");
    review.type = "button";
    review.addEventListener("click", () => {
      showResult({ result: record.result, history_id: record.id, history_saved: true }, new Date(record.created_at));
      setPage("home");
    });
    const report = el("button", "small-action", "Report");
    report.type = "button";
    report.addEventListener("click", () => exportReport(record.id));
    const remove = el("button", "small-action remove", "Remove");
    remove.type = "button";
    remove.setAttribute("aria-label", `Remove history for ${record.result?.file_name || "checked file"}`);
    remove.addEventListener("click", async () => {
      try {
        await DesktopService.DeleteHistory(record.id);
        await showHistory();
        await refreshRecent();
      } catch {
        showToast("That history entry could not be removed.", true);
      }
    });
    actions.append(review, report, remove);
    row.append(actions);
    list.append(row);
  }
}

function formatDate(value) {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "Date unavailable";
  return date.toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
}

function setPage(page) {
  document.querySelectorAll(".page").forEach((node) => node.classList.toggle("is-visible", node.id === `${page}-page`));
  document.querySelectorAll(".rail-button").forEach((node) => node.classList.toggle("is-active", node.dataset.page === page));
}

async function exportReport(id) {
  try {
    const savedAs = await DesktopService.ExportReport(id);
    if (savedAs) showToast(`Report saved as ${savedAs}.`);
  } catch {
    showToast("The text report could not be saved.", true);
  }
}

document.querySelector("#choose-file").addEventListener("click", chooseAndCheck);
document.querySelector("#choose-folder").addEventListener("click", chooseFolderAndCheck);
document.querySelector("#view-history").addEventListener("click", showHistory);
document.querySelector("#back-to-check").addEventListener("click", () => setPage("home"));
document.querySelectorAll(".rail-button").forEach((button) => button.addEventListener("click", () => button.dataset.page === "history" ? showHistory() : setPage("home")));
document.querySelector("#details-toggle").addEventListener("click", (event) => {
  const expanded = event.currentTarget.getAttribute("aria-expanded") === "true";
  event.currentTarget.setAttribute("aria-expanded", String(!expanded));
  setDetailsToggle(!expanded);
  details.classList.toggle("is-hidden", expanded);
});
document.querySelector("#report-button").addEventListener("click", () => exportReport(activeRecordID));
Events.On("parakh:files-dropped", (event) => checkDropped(event.data));
Events.On("parakh:drop-rejected", (event) => showToast(event.data || "Choose up to 10 files at a time.", true));

refreshRecent();
