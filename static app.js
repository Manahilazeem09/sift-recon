"use strict";

const targetInput = document.getElementById("targetInput");
const lockBtn = document.getElementById("lockBtn");
const topStatus = document.getElementById("topStatus");
const feedMessage = document.getElementById("feedMessage");
const subList = document.getElementById("subList");
const subCount = document.getElementById("subCount");

let activeController = null;

function createSubItem(codeText, hostText, ipText) {
  const row = document.createElement("div");
  row.className = "sub-item";

  const left = document.createElement("div");
  left.className = "sub-left";

  const code = document.createElement("span");
  code.className = "sub-code";
  code.textContent = codeText;

  const host = document.createElement("span");
  host.className = "sub-host";
  host.textContent = hostText;

  left.appendChild(code);
  left.appendChild(host);
  row.appendChild(left);

  if (ipText) {
    const ip = document.createElement("span");
    ip.className = "sub-ip";
    ip.textContent = ipText;
    row.appendChild(ip);
  }

  return row;
}

function setWhoisFields(w, domainFallback) {
  document.getElementById("wDomain").textContent = w.domain || domainFallback || "N/A";
  document.getElementById("wIp").textContent = w.resolved_ip || "N/A";
  document.getElementById("wRegistrar").textContent = w.registrar || "N/A";
  document.getElementById("wOrg").textContent = w.org || "N/A";
  document.getElementById("wCountry").textContent = w.country || "N/A";
  document.getElementById("wCreated").textContent = w.created || "N/A";
  document.getElementById("wUpdated").textContent = w.updated || "N/A";
  document.getElementById("wExpires").textContent = w.expires || "N/A";
  document.getElementById("wNs").textContent = w.nameservers || "N/A";
  document.getElementById("wStatus").textContent = w.status || "N/A";
  document.getElementById("rawWhois").textContent = w.raw || "No raw WHOIS text returned.";
}

async function lockTarget() {
  if (window.location.protocol === "file:") {
    topStatus.textContent = "INVALID ORIGIN";
    feedMessage.textContent = "ERROR — OPEN VIA http://127.0.0.1:5000/ (DO NOT OPEN AS file://)";
    return;
  }

  const target = targetInput.value.trim();
  if (!target) {
    feedMessage.textContent = "ERROR — ENTER A DOMAIN FIRST";
    return;
  }

  if (activeController) {
    activeController.abort();
  }
  activeController = new AbortController();

  lockBtn.disabled = true;
  lockBtn.textContent = "SCANNING";
  topStatus.textContent = "DEEP SCANNING...";
  feedMessage.textContent = `RUNNING DEEP WHOIS & SUBFINDER ON ${target}...`;

  try {
    const res = await fetch(`/api/domain?target=${encodeURIComponent(target)}`, {
      method: "GET",
      signal: activeController.signal,
    });

    const contentType = res.headers.get("content-type") || "";
    const data = contentType.includes("application/json") ? await res.json() : {};

    if (!res.ok) {
      const msg = data.error || `Request failed (HTTP ${res.status})`;
      if (res.status === 429) {
        topStatus.textContent = "RATE LIMITED";
      } else if (res.status === 400 || res.status === 403) {
        topStatus.textContent = "TARGET REJECTED";
      } else {
        topStatus.textContent = `HTTP ${res.status}`;
      }
      feedMessage.textContent = `ERROR — ${msg}`;
      return;
    }

    const w = data.whois || {};
    const resolvedDomain = String(data.domain || target);
    setWhoisFields(w, resolvedDomain);

    const subs = Array.isArray(data.subdomains) ? data.subdomains : [];
    const total = data.total_subdomains ?? subs.length;
    subCount.textContent = `[SECTOR 32 // ${total}]`;

    const fragment = document.createDocumentFragment();
    if (subs.length === 0) {
      fragment.appendChild(
        createSubItem("00", `No subdomains found for ${resolvedDomain}`, "")
      );
    } else {
      subs.forEach((item, idx) => {
        const code = `SUB ${String(idx + 1).padStart(2, "0")}`;
        const host = typeof item === "string" ? item : String(item.host || "");
        const ip = typeof item === "string" ? "" : String(item.ip || "");
        fragment.appendChild(createSubItem(code, host, ip));
      });
    }
    subList.replaceChildren(fragment);

    topStatus.textContent = `LOCKED // ${resolvedDomain.toUpperCase()}`;
    feedMessage.textContent = `DEEP RECON COMPLETE — ${total} SUBDOMAINS + WHOIS LOADED FOR ${resolvedDomain}`;
  } catch (err) {
    if (err.name === "AbortError") {
      return;
    }
    topStatus.textContent = "BACKEND OFFLINE";
    feedMessage.textContent = "ERROR — Backend unreachable (Ensure python app.py is running on 127.0.0.1:5000)";
  } finally {
    lockBtn.disabled = false;
    lockBtn.textContent = "LOCK";
    activeController = null;
  }
}

lockBtn.addEventListener("click", lockTarget);
targetInput.addEventListener("keydown", (event) => {
  if (event.key === "Enter") {
    lockTarget();
  }
});
