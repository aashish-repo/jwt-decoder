const {
  formatError,
  decodeJwt,
  verifyJwt,
  buildShareHash,
  readShareHash,
} = window.JwtTools;

const input = document.getElementById("jwtInput");
const decodeBtn = document.getElementById("decodeBtn");
const clearBtn = document.getElementById("clearBtn");
const copyPayloadBtn = document.getElementById("copyPayloadBtn");
const copyHeaderBtn = document.getElementById("copyHeaderBtn");
const copyBearerBtn = document.getElementById("copyBearerBtn");
const shareBtn = document.getElementById("shareBtn");
const verifyBtn = document.getElementById("verifyBtn");
const keyInput = document.getElementById("keyInput");
const validAtInput = document.getElementById("validAtInput");
const statusText = document.getElementById("statusText");
const metaText = document.getElementById("metaText");
const editorShell = document.querySelector(".editor-shell");
const headerOut = document.getElementById("headerOut");
const payloadOut = document.getElementById("payloadOut");
const signatureOut = document.getElementById("signatureOut");
const claimsPanel = document.getElementById("claimsPanel");
const segmentsOut = document.getElementById("segmentsOut");
const auditOut = document.getElementById("auditOut");
const timelineOut = document.getElementById("timelineOut");
const verifyStatus = document.getElementById("verifyStatus");
const validityOut = document.getElementById("validityOut");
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

function setVerifyStatus(message, type = "neutral") {
  verifyStatus.textContent = message;
  verifyStatus.classList.remove("is-ok", "is-error", "is-warn");
  if (type === "ok") verifyStatus.classList.add("is-ok");
  if (type === "warn") verifyStatus.classList.add("is-warn");
  if (type === "error") verifyStatus.classList.add("is-error");
}

function escapeHtml(value) {
  return String(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function getAtSec() {
  if (!validAtInput.value) return undefined;
  const ms = Date.parse(validAtInput.value);
  if (Number.isNaN(ms)) return undefined;
  return Math.floor(ms / 1000);
}

function renderSegments(decoded) {
  const { header, payload, signature } = decoded.segments;
  segmentsOut.innerHTML = `
    <h3 class="panel-title">Color-coded token</h3>
    <p class="segment-legend">
      <span class="leg leg-h">header</span>
      <span class="leg leg-p">payload</span>
      <span class="leg leg-s">signature</span>
    </p>
    <pre class="segment-pre" aria-label="JWT parts"><span class="seg-h">${escapeHtml(header)}</span><span class="seg-dot">.</span><span class="seg-p">${escapeHtml(payload)}</span><span class="seg-dot">.</span><span class="seg-s">${escapeHtml(signature || "(none)")}</span></pre>
  `;
}

function renderAudit(findings) {
  const items = findings
    .map((f) => {
      return `
        <div class="audit-row level-${escapeHtml(f.level)}">
          <div class="audit-badge">${escapeHtml(f.level)}</div>
          <div>
            <div class="audit-title">${escapeHtml(f.title)}</div>
            <div class="audit-detail">${escapeHtml(f.detail)}</div>
          </div>
        </div>
      `;
    })
    .join("");

  auditOut.innerHTML = `
    <h3 class="panel-title">Security audit</h3>
    <div class="audit-list">${items}</div>
  `;
}

function renderTimeline(lifetime, validity) {
  if (!lifetime) {
    timelineOut.hidden = true;
    timelineOut.innerHTML = "";
    validityOut.textContent = "";
    return;
  }

  const m = lifetime.markers;
  const ticks = [];
  if (m.iatPct != null) {
    ticks.push(
      `<span class="tl-tick" style="left:${m.iatPct}%" title="iat"><em>iat</em></span>`
    );
  }
  if (m.nbfPct != null) {
    ticks.push(
      `<span class="tl-tick" style="left:${m.nbfPct}%" title="nbf"><em>nbf</em></span>`
    );
  }
  if (m.expPct != null) {
    ticks.push(
      `<span class="tl-tick" style="left:${m.expPct}%" title="exp"><em>exp</em></span>`
    );
  }

  timelineOut.innerHTML = `
    <h3 class="panel-title">Lifetime</h3>
    <div class="tl-track" role="img" aria-label="Token lifetime timeline">
      <div class="tl-fill" style="width:${m.nowPct}%"></div>
      <span class="tl-now" style="left:${m.nowPct}%" title="now"></span>
      ${ticks.join("")}
    </div>
    <div class="tl-labels">
      <span>${escapeHtml(lifetime.labels.start || "")}</span>
      <span>now · ${escapeHtml(lifetime.labels.now || "")}</span>
      <span>${escapeHtml(lifetime.labels.end || "")}</span>
    </div>
  `;
  timelineOut.hidden = false;

  if (validity.valid) {
    validityOut.textContent = "Time-valid at selected moment (nbf/exp).";
    validityOut.className = "validity-text is-ok";
  } else {
    validityOut.textContent = `Not time-valid: ${validity.reasons.join("; ")}`;
    validityOut.className = "validity-text is-warn";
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
      if (item.expired)
        flags.push('<span class="claim-flag is-bad">expired</span>');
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

function clearOutputs() {
  lastDecode = null;
  headerOut.textContent = "";
  payloadOut.textContent = "";
  signatureOut.textContent = "";
  claimsPanel.hidden = true;
  claimsPanel.innerHTML = "";
  segmentsOut.innerHTML = "";
  auditOut.innerHTML = "";
  timelineOut.hidden = true;
  timelineOut.innerHTML = "";
  validityOut.textContent = "";
  validityOut.className = "validity-text";
  setVerifyStatus("Paste a secret (HS*) or PEM public key (RS*/ES*/PS*), then Verify.");
  results.hidden = true;
  metaText.textContent = "";
}

function decode() {
  try {
    const decoded = decodeJwt(input.value, { atSec: getAtSec() });
    lastDecode = decoded;

    headerOut.textContent = decoded.header.pretty;
    payloadOut.textContent = decoded.payload.pretty;
    signatureOut.textContent = decoded.signature.present
      ? decoded.signature.segment
      : "(none — unsigned / missing signature segment)";

    renderSegments(decoded);
    renderAudit(decoded.findings);
    renderTimeline(decoded.lifetime, decoded.validity);
    renderClaims(decoded.insights);
    results.hidden = false;
    metaText.textContent = decoded.stats;

    const critical = decoded.findings.some((f) => f.level === "critical");
    if (!decoded.validity.valid) {
      setStatus(`Decoded — ${decoded.validity.reasons[0]}`, "warn");
    } else if (critical) {
      setStatus("Decoded — security issues found", "warn");
    } else {
      setStatus("Decoded", "ok");
    }
  } catch (error) {
    clearOutputs();
    setStatus(formatError(error), "error");
  }
}

async function verify() {
  if (!input.value.trim()) {
    setVerifyStatus("Paste a JWT first.", "error");
    return;
  }
  if (!keyInput.value.trim()) {
    setVerifyStatus("Enter a secret or PEM public key.", "error");
    return;
  }

  setVerifyStatus("Verifying…");
  try {
    const result = await verifyJwt(input.value, keyInput.value);
    setVerifyStatus(result.message, result.ok ? "ok" : "error");
    if (result.ok) setStatus("Signature verified", "ok");
    else setStatus("Signature invalid", "error");
  } catch (error) {
    setVerifyStatus(formatError(error), "error");
  }
}

function clearAll() {
  input.value = "";
  keyInput.value = "";
  validAtInput.value = "";
  if (location.hash.includes("jwt=")) {
    history.replaceState(null, "", location.pathname + location.search);
  }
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

async function shareLink() {
  if (!lastDecode?.token) {
    setStatus("Decode a token first.", "error");
    return;
  }
  const url = `${location.origin}${location.pathname}${buildShareHash(lastDecode.token)}`;
  history.replaceState(null, "", buildShareHash(lastDecode.token));
  await copyText(url, "share link");
}

decodeBtn.addEventListener("click", decode);
clearBtn.addEventListener("click", clearAll);
verifyBtn.addEventListener("click", verify);
copyPayloadBtn.addEventListener("click", () =>
  copyText(lastDecode?.payload?.pretty, "payload")
);
copyHeaderBtn.addEventListener("click", () =>
  copyText(lastDecode?.header?.pretty, "header")
);
copyBearerBtn.addEventListener("click", () =>
  copyText(
    lastDecode?.token ? `Authorization: Bearer ${lastDecode.token}` : "",
    "Bearer header"
  )
);
shareBtn.addEventListener("click", shareLink);

input.addEventListener("input", () => {
  if (statusText.classList.contains("is-error")) {
    setStatus("Ready");
  }
});

validAtInput.addEventListener("change", () => {
  if (input.value.trim()) decode();
});

input.addEventListener("keydown", (event) => {
  if ((event.metaKey || event.ctrlKey) && event.key === "Enter") {
    event.preventDefault();
    decode();
  }
});

keyInput.addEventListener("keydown", (event) => {
  if ((event.metaKey || event.ctrlKey) && event.key === "Enter") {
    event.preventDefault();
    verify();
  }
});

const fromHash = readShareHash(location.hash);
if (fromHash) {
  input.value = fromHash;
}

if (input.value.trim()) {
  decode();
} else {
  setVerifyStatus(
    "Paste a secret (HS*) or PEM public key (RS*/ES*/PS*), then Verify."
  );
}
