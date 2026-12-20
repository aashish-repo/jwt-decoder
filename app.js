const { formatError, decodeJwt } = window.JwtTools;

const input = document.getElementById("jwtInput");
const decodeBtn = document.getElementById("decodeBtn");
const clearBtn = document.getElementById("clearBtn");
const copyPayloadBtn = document.getElementById("copyPayloadBtn");
const copyHeaderBtn = document.getElementById("copyHeaderBtn");
const statusText = document.getElementById("statusText");
const metaText = document.getElementById("metaText");
const editorShell = document.querySelector(".editor-shell");
const headerOut = document.getElementById("headerOut");
const payloadOut = document.getElementById("payloadOut");
const signatureOut = document.getElementById("signatureOut");
const claimsPanel = document.getElementById("claimsPanel");
const results = document.getElementById("results");

let lastDecode = null;

function setStatus(message, type = "neutral") {
  statusText.textContent = message;
  statusText.classList.remove("is-ok", "is-error", "is-warn");
  editorShell.classList.remove("is-error");

  if (type === "ok") statusText.classList.add("is-ok");
  if (type === "warn") statusText.classList.add("is-warn");
  if (type === "error") {
    statusText.classList.add("is-error");
    editorShell.classList.add("is-error");
  }
}

function renderClaims(insights) {
  if (!insights.length) {
    claimsPanel.hidden = true;
    claimsPanel.innerHTML = "";
    return;
  }

  const items = insights
    .map((item) => {
      const flags = [];
      if (item.expired) flags.push('<span class="claim-flag is-bad">expired</span>');
      if (item.notYetValid)
        flags.push('<span class="claim-flag is-warn">not yet valid</span>');

      return `
        <div class="claim-row">
          <div class="claim-key">${escapeHtml(item.claim)}</div>
          <div class="claim-body">
            <div class="claim-relative">${escapeHtml(item.relative)} ${flags.join(" ")}</div>
            <div class="claim-meta">${escapeHtml(item.local)} · ${escapeHtml(item.iso)}</div>
          </div>
        </div>
      `;
    })
    .join("");

  claimsPanel.innerHTML = `
    <h3 class="panel-title">Time claims</h3>
    <div class="claim-list">${items}</div>
  `;
  claimsPanel.hidden = false;
}

function escapeHtml(value) {
  return String(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function clearOutputs() {
  lastDecode = null;
  headerOut.textContent = "";
  payloadOut.textContent = "";
  signatureOut.textContent = "";
  claimsPanel.hidden = true;
  claimsPanel.innerHTML = "";
  results.hidden = true;
  metaText.textContent = "";
}

function decode() {
  try {
    const decoded = decodeJwt(input.value);
    lastDecode = decoded;

    headerOut.textContent = decoded.header.pretty;
    payloadOut.textContent = decoded.payload.pretty;
    signatureOut.textContent = decoded.signature.present
      ? decoded.signature.segment
      : "(none — unsigned / missing signature segment)";

    renderClaims(decoded.insights);
    results.hidden = false;
    metaText.textContent = decoded.stats;

    const bad = decoded.insights.find((i) => i.expired || i.notYetValid);
    if (bad?.expired) {
      setStatus("Decoded — token is expired", "warn");
    } else if (bad?.notYetValid) {
      setStatus("Decoded — token not yet valid (nbf)", "warn");
    } else {
      setStatus("Decoded", "ok");
    }
  } catch (error) {
    clearOutputs();
    setStatus(formatError(error), "error");
  }
}

function clearAll() {
  input.value = "";
  clearOutputs();
  setStatus("Cleared");
  input.focus();
}

async function copyText(value, label) {
  if (!value || !String(value).trim()) {
    setStatus(`Nothing to copy (${label}).`, "error");
    return;
  }

  try {
    await navigator.clipboard.writeText(value);
    setStatus(`Copied ${label}`, "ok");
  } catch {
    setStatus("Copy failed — select the text manually.", "error");
  }
}

decodeBtn.addEventListener("click", decode);
clearBtn.addEventListener("click", clearAll);
copyPayloadBtn.addEventListener("click", () =>
  copyText(lastDecode?.payload?.pretty, "payload")
);
copyHeaderBtn.addEventListener("click", () =>
  copyText(lastDecode?.header?.pretty, "header")
);

input.addEventListener("input", () => {
  if (statusText.classList.contains("is-error")) {
    setStatus("Ready");
  }
});

input.addEventListener("keydown", (event) => {
  if ((event.metaKey || event.ctrlKey) && event.key === "Enter") {
    event.preventDefault();
    decode();
  }
});

// Auto-decode if the field already has a token (e.g. refreshed paste)
if (input.value.trim()) {
  decode();
}
