"use strict";

const targetInput = document.getElementById("targetInput");
const lockBtn = document.getElementById("lockBtn");
const authCheckbox = document.getElementById("authCheckbox");
const authGate = document.getElementById("authGate");
const exportMdBtn = document.getElementById("exportMdBtn");
const exportJsonBtn = document.getElementById("exportJsonBtn");

const topStatus = document.getElementById("topStatus");
const feedMessage = document.getElementById("feedMessage");
const subList = document.getElementById("subList");
const subCount = document.getElementById("subCount");
const findingsList = document.getElementById("findingsList");
const findingsBadge = document.getElementById("findingsBadge");
const emailModeBadge = document.getElementById("emailModeBadge");
const emailSpecificBox = document.getElementById("emailSpecificBox");

const radarGridLayer = document.getElementById("radarGridLayer");
const radarEdgesLayer = document.getElementById("radarEdgesLayer");
const radarNodesLayer = document.getElementById("radarNodesLayer");
const inspTitle = document.getElementById("inspTitle");
const inspDetail = document.getElementById("inspDetail");

const graphFilterBtns = document.querySelectorAll("[data-graph-filter]");
const subFilterBtns = document.querySelectorAll("[data-sub-filter]");

const SVG_NS = "http://www.w3.org/2000/svg";
const CX = 460;
const CY = 190;

let activeController = null;
let lastScanData = null;
let graphFilter = "all";
let subFilter = "all";
let selectedNodeId = "root";

function svgEl(tag, attrs = {}) {
  const el = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) {
    el.setAttribute(k, String(v));
  }
  return el;
}

function drawStaticRadarGrid() {
  radarGridLayer.replaceChildren();
  const rings = [86, 158];
  rings.forEach((r) => {
    radarGridLayer.appendChild(
      svgEl("ellipse", {
        cx: CX,
        cy: CY,
        rx: Math.round(r * 2.0),
        ry: Math.round(r * 1.02),
        fill: "none",
        stroke: "rgba(255, 36, 78, 0.25)",
        "stroke-width": "1",
        "stroke-dasharray": "4 5",
      })
    );
  });

  // Subtle radial spider-web spokes
  for (let deg = 0; deg < 360; deg += 30) {
    const rad = (deg * Math.PI) / 180;
    radarGridLayer.appendChild(
      svgEl("line", {
        x1: CX,
        y1: CY,
        x2: CX + Math.cos(rad) * 365,
        y2: CY + Math.sin(rad) * 180,
        stroke: "rgba(255, 36, 78, 0.12)",
        "stroke-width": "1",
      })
    );
  }
}

function buildGraphNodes(data) {
  const domain = data.domain || "target";
  const w = data.whois || {};
  const ep = data.email_posture || {};
  const ws = data.web_security || {};
  const subs = Array.isArray(data.subdomains) ? data.subdomains : [];

  const nodes = [
    {
      id: "root",
      label: data.target || domain,
      x: CX,
      y: CY,
      kind: "root",
      detail: `Target (${data.mode?.toUpperCase() || "DOMAIN"}) • IP: ${w.resolved_ip || "N/A"} • Grade: ${ws.grade || "N/A"}`,
    },
    {
      id: "ip",
      label: `IP: ${w.resolved_ip || "N/A"}`,
      angle: -145,
      r: 86,
      kind: "core",
      detail: `Primary IP: ${w.resolved_ip || "N/A"} • Country: ${w.country || "N/A"}`,
    },
    {
      id: "mail",
      label: `DMARC: ${ep.dmarc_policy || "N/A"}`,
      angle: -35,
      r: 86,
      kind: "core",
      detail: `Spoofing Risk: ${ep.spoofing_risk || "N/A"} • SPF: ${ep.spf_status || "N/A"}`,
    },
    {
      id: "reg",
      label: `REG: ${(w.registrar || "N/A").slice(0, 16)}`,
      angle: 35,
      r: 86,
      kind: "core",
      detail: `Registrar: ${w.registrar || "N/A"} • Expires: ${w.expires || "N/A"}`,
    },
    {
      id: "tls",
      label: `GRADE ${ws.grade || "N/A"} • ${ws.tls_version || "TLS"}`,
      angle: 145,
      r: 86,
      kind: "core",
      detail: `Web Score: ${ws.score ?? 0}/100 • TLS Issuer: ${ws.tls_issuer || "N/A"}`,
    },
  ];

  // Pick up to 10 prioritized subdomains so outer spider-web ring stays crisp and readable
  const outerItems = subs.slice(0, 10);
  const count = outerItems.length;
  outerItems.forEach((s, idx) => {
    const angle = -165 + (330 / Math.max(1, count)) * idx;
    const isHigh = s.tag === "HIGH-VALUE" || s.tag === "DEV/STAGING";
    const shortLabel = s.host.length > 22 ? `${s.host.slice(0, 19)}...` : s.host;
    nodes.push({
      id: `sub-${idx}`,
      label: shortLabel,
      angle,
      r: 158,
      kind: isHigh ? "high" : "sub",
      detail: `${s.host} • IP: ${s.ip} • Tag: ${s.tag || "STANDARD"}`,
    });
  });

  return nodes;
}

function nodePos(n) {
  if (n.kind === "root") return { x: n.x, y: n.y };
  const rad = (n.angle * Math.PI) / 180;
  return {
    x: CX + Math.cos(rad) * (n.r * 2.0),
    y: CY + Math.sin(rad) * (n.r * 1.02),
  };
}

function renderRadarGraph(data) {
  drawStaticRadarGrid();
  radarEdgesLayer.replaceChildren();
  radarNodesLayer.replaceChildren();

  if (!data) {
    return;
  }

  const allNodes = buildGraphNodes(data);
  const visible = allNodes.filter((n) => {
    if (n.kind === "root") return true;
    if (graphFilter === "all") return true;
    if (graphFilter === "high") return n.kind === "high";
    if (graphFilter === "core") return n.kind === "core";
    return true;
  });

  visible.forEach((n) => {
    if (n.kind === "root") return;
    const pos = nodePos(n);
    const isSelected = n.id === selectedNodeId;
    radarEdgesLayer.appendChild(
      svgEl("line", {
        x1: CX,
        y1: CY,
        x2: pos.x,
        y2: pos.y,
        stroke: n.kind === "high" ? "#ff244e" : n.kind === "core" ? "#dc143c" : "#8b4b5c",
        "stroke-opacity": isSelected ? "0.98" : n.kind === "high" ? "0.75" : "0.5",
        "stroke-width": isSelected ? "2.2" : "1.2",
      })
    );
  });

  visible.forEach((n) => {
    const pos = nodePos(n);
    const g = svgEl("g", { transform: `translate(${pos.x}, ${pos.y})` });
    g.style.cursor = "pointer";

    const pillW = Math.max(96, n.label.length * 7.5 + 20);
    const pillH = n.kind === "root" ? 32 : 24;
    const isSelected = n.id === selectedNodeId;

    let fill = "#14080c";
    let stroke = "rgba(255, 36, 78, 0.45)";
    let textFill = "#f5e6ea";

    if (n.kind === "root") {
      fill = "#ff244e";
      stroke = "#ffffff";
      textFill = "#ffffff";
    } else if (n.kind === "high") {
      fill = "#2d0913";
      stroke = "#ff244e";
      textFill = "#ffffff";
    } else if (n.kind === "core") {
      fill = "#190a10";
      stroke = "#dc143c";
      textFill = "#ffffff";
    }

    g.appendChild(
      svgEl("rect", {
        x: -pillW / 2,
        y: -pillH / 2,
        width: pillW,
        height: pillH,
        rx: n.kind === "root" ? 16 : 6,
        fill,
        stroke: isSelected ? "#ffffff" : stroke,
        "stroke-width": isSelected ? "2" : "1.3",
      })
    );

    const txt = svgEl("text", {
      x: 0,
      y: 4,
      "text-anchor": "middle",
      "font-size": "12",
      "font-weight": n.kind === "root" || n.kind === "high" ? "700" : "500",
      fill: textFill,
    });
    txt.textContent = n.label;
    g.appendChild(txt);

    const onSelect = () => {
      selectedNodeId = n.id;
      inspTitle.textContent = n.label.toUpperCase();
      inspDetail.textContent = n.detail;
      renderRadarGraph(lastScanData);
    };
    g.addEventListener("mouseenter", onSelect);
    g.addEventListener("click", onSelect);

    radarNodesLayer.appendChild(g);
  });
}

function createSubItem(idx, item) {
  const hostText = typeof item === "string" ? item : String(item.host || "");
  const ipText = typeof item === "string" ? "" : String(item.ip || "");
  const tagText = typeof item === "string" ? "STANDARD" : String(item.tag || "STANDARD");

  const row = document.createElement("div");
  row.className = "sub-item";
  if (tagText === "HIGH-VALUE") {
    row.classList.add("high-value");
  } else if (tagText === "DEV/STAGING") {
    row.classList.add("dev-staging");
  }

  const left = document.createElement("div");
  left.className = "sub-left";

  const code = document.createElement("span");
  code.className = "sub-code";
  code.textContent = `SUB ${String(idx + 1).padStart(2, "0")}`;
  left.appendChild(code);

  if (tagText !== "STANDARD") {
    const tag = document.createElement("span");
    tag.className = tagText === "DEV/STAGING" ? "sub-tag dev" : "sub-tag";
    tag.textContent = `[${tagText}]`;
    left.appendChild(tag);
  }

  const host = document.createElement("span");
  host.className = "sub-host";
  host.textContent = hostText;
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

function renderSubdomains() {
  const subs = Array.isArray(lastScanData?.subdomains) ? lastScanData.subdomains : [];
  const filtered = subs.filter((s) => {
    if (subFilter === "all") return true;
    if (subFilter === "high") return s.tag === "HIGH-VALUE" || s.tag === "DEV/STAGING";
    if (subFilter === "resolved") return s.ip !== "UNRESOLVED" && s.ip !== "TIMEOUT";
    return true;
  });

  subCount.textContent = `[SECTOR 32 // ${filtered.length}/${subs.length}]`;
  const fragment = document.createDocumentFragment();

  if (filtered.length === 0) {
    const row = document.createElement("div");
    row.className = "sub-item";
    const left = document.createElement("div");
    left.className = "sub-left";
    const code = document.createElement("span");
    code.className = "sub-code";
    code.textContent = "00";
    const host = document.createElement("span");
    host.className = "sub-host";
    host.textContent = `No subdomains matched filter for ${lastScanData?.domain || "target"}`;
    left.appendChild(code);
    left.appendChild(host);
    row.appendChild(left);
    fragment.appendChild(row);
  } else {
    filtered.forEach((item, idx) => {
      fragment.appendChild(createSubItem(idx, item));
    });
  }

  subList.replaceChildren(fragment);
}

function renderFindings(findings) {
  const list = Array.isArray(findings) ? findings : [];
  findingsBadge.textContent = `[${list.length} FINDINGS]`;

  const fragment = document.createDocumentFragment();
  if (list.length === 0) {
    const empty = document.createElement("div");
    empty.className = "finding-item info";
    empty.textContent = "No findings generated.";
    fragment.appendChild(empty);
  } else {
    list.forEach((f) => {
      const sev = String(f.severity || "INFO").toLowerCase();
      const cls = sev === "high" ? "high" : sev === "medium" ? "medium" : "info";

      const item = document.createElement("div");
      item.className = `finding-item ${cls}`;

      const badge = document.createElement("span");
      badge.className = `sev-badge ${cls}`;
      badge.textContent = String(f.severity || "INFO").toUpperCase();

      const body = document.createElement("div");
      body.className = "finding-body";

      const title = document.createElement("div");
      title.className = "finding-title";
      title.textContent = String(f.title || "");

      const detail = document.createElement("div");
      detail.className = "finding-detail";
      detail.textContent = String(f.detail || "");

      body.appendChild(title);
      body.appendChild(detail);
      item.appendChild(badge);
      item.appendChild(body);
      fragment.appendChild(item);
    });
  }
  findingsList.replaceChildren(fragment);
}

function renderScanResults(data) {
  const w = data.whois || {};
  const ep = data.email_posture || {};
  const ws = data.web_security || {};

  // Executive Posture Tiles
  document.getElementById("pGrade").textContent =
    ws.grade && ws.grade !== "N/A" ? `${ws.grade} (${ws.score}/100)` : "N/A";
  document.getElementById("pSpoof").textContent = ep.spoofing_risk || "N/A";
  document.getElementById("pTls").textContent =
    ws.tls_days_left !== null && ws.tls_days_left !== undefined
      ? `${ws.tls_version} • ${ws.tls_days_left}d left`
      : ws.tls_version || "N/A";
  document.getElementById("pExposure").textContent = `${data.high_value_subdomains || 0} HIGH-VAL / ${data.total_subdomains || 0} SUBS`;

  // Findings + TLS/Headers
  renderFindings(data.findings);
  document.getElementById("tTlsInfo").textContent = `${ws.tls_version || "N/A"} • ${ws.tls_issuer || "N/A"} (${ws.tls_expires || "N/A"})`;
  document.getElementById("tHeadersOk").textContent = (ws.headers_present || []).join(", ") || "None";
  document.getElementById("tHeadersMiss").textContent = (ws.headers_missing || []).join(", ") || "None";

  // Email Posture + Email OSINT
  document.getElementById("eSpoofRisk").textContent = ep.spoofing_risk || "N/A";
  document.getElementById("eMx").textContent = (ep.mx_records || []).join(", ") || "None";
  document.getElementById("eSpf").textContent = `${ep.spf_status || "MISSING"} (${ep.spf || "None"})`;
  document.getElementById("eDmarc").textContent = `${ep.dmarc_policy || "MISSING"} (${ep.dmarc || "None"})`;
  document.getElementById("eDnssec").textContent = ep.dnssec ? "ENABLED" : "NOT DETECTED";

  const et = ep.email_target;
  if (et) {
    emailModeBadge.textContent = "[EMAIL + DOMAIN OSINT]";
    emailSpecificBox.classList.remove("hidden");
    document.getElementById("eAddr").textContent = et.email || "N/A";
    const flags = [];
    if (et.is_disposable) flags.push("DISPOSABLE");
    if (et.is_role_based) flags.push("ROLE-BASED");
    document.getElementById("eFlags").textContent = flags.length ? flags.join(", ") : "Standard Address";
    document.getElementById("eGravatar").textContent = et.gravatar || "Not Found";
    document.getElementById("ePgp").textContent = et.openpgp || "Not Found";
  } else {
    emailModeBadge.textContent = "[DOMAIN POSTURE]";
    emailSpecificBox.classList.add("hidden");
  }

  // WHOIS
  document.getElementById("wDomain").textContent = w.domain || data.domain || "N/A";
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

  selectedNodeId = "root";
  inspTitle.textContent = (data.target || data.domain || "TARGET").toUpperCase();
  inspDetail.textContent = `Target IP: ${w.resolved_ip || "N/A"} • Web Grade: ${ws.grade || "N/A"} • Hover/click any node`;

  renderRadarGraph(data);
  renderSubdomains();
}

function buildMarkdownReport(data) {
  const w = data.whois || {};
  const ep = data.email_posture || {};
  const ws = data.web_security || {};
  const lines = [
    `# SIFT v2.0 Passive Reconnaissance Report`,
    ``,
    `- **Target:** \`${data.target || data.domain}\` (${data.mode || "domain"})`,
    `- **Domain:** \`${data.domain}\``,
    `- **Scanned At:** ${data.scanned_at || "N/A"}`,
    `- **Web Security Grade:** ${ws.grade || "N/A"} (${ws.score ?? 0}/100)`,
    `- **Email Spoofing Risk:** ${ep.spoofing_risk || "N/A"}`,
    `- **Exposure Surface:** ${data.high_value_subdomains || 0} High-Value / ${data.total_subdomains || 0} Total Subdomains`,
    ``,
    `## 1. Prioritized Findings`,
  ];

  (data.findings || []).forEach((f) => {
    lines.push(`- **[${f.severity}] ${f.title}:** ${f.detail}`);
  });

  lines.push(
    ``,
    `## 2. Web & TLS Security Audit`,
    `- **TLS Version:** ${ws.tls_version || "N/A"}`,
    `- **TLS Issuer:** ${ws.tls_issuer || "N/A"}`,
    `- **TLS Expires:** ${ws.tls_expires || "N/A"} (${ws.tls_days_left ?? "N/A"} days left)`,
    `- **Headers Present:** ${(ws.headers_present || []).join(", ") || "None"}`,
    `- **Headers Missing:** ${(ws.headers_missing || []).join(", ") || "None"}`,
    ``,
    `## 3. Email Posture & OSINT`,
    `- **MX Records:** ${(ep.mx_records || []).join(", ") || "None"}`,
    `- **SPF:** ${ep.spf_status || "MISSING"} — \`${ep.spf || "None"}\``,
    `- **DMARC:** ${ep.dmarc_policy || "MISSING"} — \`${ep.dmarc || "None"}\``,
    `- **DNSSEC:** ${ep.dnssec ? "Enabled" : "Not Detected"}`
  );

  if (ep.email_target) {
    const et = ep.email_target;
    lines.push(
      `- **Email Target:** \`${et.email}\``,
      `- **Disposable Domain:** ${et.is_disposable ? "Yes" : "No"}`,
      `- **Role-Based Address:** ${et.is_role_based ? "Yes" : "No"}`,
      `- **Gravatar:** ${et.gravatar}`,
      `- **OpenPGP:** ${et.openpgp}`
    );
  }

  lines.push(
    ``,
    `## 4. WHOIS Intelligence`,
    `- **Resolved IP:** ${w.resolved_ip || "N/A"}`,
    `- **Registrar:** ${w.registrar || "N/A"}`,
    `- **Organization:** ${w.org || "N/A"}`,
    `- **Country:** ${w.country || "N/A"}`,
    `- **Created / Updated / Expires:** ${w.created} / ${w.updated} / ${w.expires}`,
    `- **Nameservers:** ${w.nameservers || "N/A"}`,
    ``,
    `## 5. Discovered Subdomains (${data.total_subdomains || 0})`,
    `| Host | IP | Tag |`,
    `|---|---|---|`
  );

  (data.subdomains || []).forEach((s) => {
    lines.push(`| ${s.host} | ${s.ip} | ${s.tag || "STANDARD"} |`);
  });

  return lines.join("\n");
}

function downloadFile(filename, content, mimeType) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

async function lockTarget() {
  if (window.location.protocol === "file:") {
    topStatus.textContent = "INVALID ORIGIN";
    feedMessage.textContent = "ERROR — OPEN VIA http://127.0.0.1:5000/ (DO NOT OPEN AS file://)";
    return;
  }

  if (!authCheckbox.checked) {
    authGate.classList.add("needs-auth");
    topStatus.textContent = "AUTH REQUIRED";
    feedMessage.textContent = "ERROR — CONFIRM AUTHORIZED SCOPE CHECKBOX BEFORE SCANNING";
    return;
  }
  authGate.classList.remove("needs-auth");

  const target = targetInput.value.trim();
  if (!target) {
    feedMessage.textContent = "ERROR — ENTER A DOMAIN OR EMAIL FIRST";
    return;
  }

  if (activeController) {
    activeController.abort();
  }
  activeController = new AbortController();

  lockBtn.disabled = true;
  lockBtn.textContent = "SCANNING";
  exportMdBtn.disabled = true;
  exportJsonBtn.disabled = true;
  topStatus.textContent = "DEEP SCANNING...";
  feedMessage.textContent = `RUNNING PASSIVE OSINT, SUBFINDER, EMAIL & TLS AUDIT ON ${target}...`;

  try {
    const res = await fetch(`/api/domain?target=${encodeURIComponent(target)}`, {
      method: "GET",
      headers: { "X-Sift-Authorized": "true" },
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

    lastScanData = data;
    renderScanResults(data);

    exportMdBtn.disabled = false;
    exportJsonBtn.disabled = false;
    topStatus.textContent = `LOCKED // ${(data.domain || target).toUpperCase()}`;
    feedMessage.textContent = `RECON COMPLETE — ${data.total_subdomains || 0} SUBDOMAINS, GRADE ${data.web_security?.grade || "N/A"}, SPOOF RISK ${data.email_posture?.spoofing_risk || "N/A"}`;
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

authCheckbox.addEventListener("change", () => {
  if (authCheckbox.checked) {
    authGate.classList.remove("needs-auth");
  }
});

graphFilterBtns.forEach((btn) => {
  btn.addEventListener("click", () => {
    graphFilter = btn.dataset.graphFilter;
    graphFilterBtns.forEach((b) => b.classList.toggle("active", b === btn));
    renderRadarGraph(lastScanData);
  });
});

subFilterBtns.forEach((btn) => {
  btn.addEventListener("click", () => {
    subFilter = btn.dataset.subFilter;
    subFilterBtns.forEach((b) => b.classList.toggle("active", b === btn));
    if (lastScanData) {
      renderSubdomains();
    }
  });
});

exportMdBtn.addEventListener("click", () => {
  if (!lastScanData) return;
  const safeName = (lastScanData.domain || "target").replace(/[^a-z0-9.-]/gi, "_");
  downloadFile(`sift-report-${safeName}.md`, buildMarkdownReport(lastScanData), "text/markdown;charset=utf-8");
});

exportJsonBtn.addEventListener("click", () => {
  if (!lastScanData) return;
  const safeName = (lastScanData.domain || "target").replace(/[^a-z0-9.-]/gi, "_");
  downloadFile(`sift-report-${safeName}.json`, JSON.stringify(lastScanData, null, 2), "application/json;charset=utf-8");
});

lockBtn.addEventListener("click", lockTarget);
targetInput.addEventListener("keydown", (event) => {
  if (event.key === "Enter") {
    lockTarget();
  }
});

drawStaticRadarGrid();
