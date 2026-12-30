import init, {
  box_to_tiles_json,
  jpeg_tile_grid_json,
  redact_jpeg_tiles_wasm,
  verify_media_json,
} from "./pkg/esper_wasm.js";

const MAX_UPLOAD_BYTES = 50 * 1024 * 1024;
const CLICK_DRAG_THRESHOLD_PX = 6;
const LAPTOP_SCREEN_BOX = { x0: 0.10, y0: 0.085, x1: 0.79, y1: 0.42 };

// Reveal timing for verifier results. The WASM run itself finishes before the
// first frame; this stagger only paces how the real result is shown.
const REVEAL_LEAD_MS = 140;
const REVEAL_STEP_MS = 90;
const REVEAL_EASE = "cubic-bezier(0.2, 0.7, 0.2, 1)";
const reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)");
const revealTimers = new WeakMap();

const state = {
  wasmReady: false,
  config: null,
  buffers: {
    original: null,
    altered: null,
    screen_spoof: null,
  },
  redactCurrentBytes: null,
  redactOriginalGrid: null,
  selectedTiles: [],
  hoveredTile: null,
  hasRedacted: false,
  redactedBlobUrl: null,
  pointerDown: null,
  isDragging: false,
  customFileName: null,
  customFileSize: 0,
  customBytes: null,
  verifiedCards: new Set(),
};

const el = {
  wasmPill: document.getElementById("wasm-status-pill"),
  wasmStatusText: document.getElementById("wasm-status-text"),

  // Exhibit 02 Interactive Redaction Elements
  redactStage: document.getElementById("redact-stage"),
  redactImg: document.getElementById("redact-img"),
  tileOverlay: document.getElementById("tile-grid-overlay"),
  dragSelection: document.getElementById("drag-selection"),
  onphotoTarget: document.getElementById("onphoto-redact-target"),
  btnPresetRedact: document.getElementById("btn-preset-redact"),
  btnPresetScreen: document.getElementById("btn-preset-screen"),
  btnApplyRedact: document.getElementById("btn-apply-redact"),
  btnClearSelection: document.getElementById("btn-clear-selection"),
  btnResetRedact: document.getElementById("btn-reset-redact"),
  btnDownloadRedacted: document.getElementById("btn-download-redacted"),
  redactSelectionInfo: document.getElementById("redact-selection-info"),
  gridToggleWrap: document.getElementById("grid-toggle-wrap"),
  chkShowGrid: document.getElementById("chk-show-grid"),
  redactReportCard: document.getElementById("redact-report-card"),
  redactReportNote: document.getElementById("redact-report-note"),

  // Exhibit 03 Comparison Slider
  compareBox: document.getElementById("compare-stage"),
  compareBeforeWrap: document.getElementById("compare-before-wrap"),
  compareDivider: document.getElementById("compare-divider"),
  compareSlider: document.getElementById("compare-slider"),

  // Round-Trip Tamper & Verification Lab
  btnGrabRedacted: document.getElementById("btn-grab-redacted"),
  dropzone: document.getElementById("dropzone"),
  fileInput: document.getElementById("file-input"),
  chkAllowTestRoots: document.getElementById("chk-allow-test-roots"),
  customPanel: document.getElementById("custom-result-panel"),
  customFileName: document.getElementById("custom-file-name"),
  customFileMeta: document.getElementById("custom-file-meta"),
  customTiming: document.getElementById("custom-verify-timing"),
  btnClearCustom: document.getElementById("btn-clear-custom"),
  customPreviewImg: document.getElementById("custom-preview-img"),
  customPreviewPlaceholder: document.getElementById("custom-preview-placeholder"),
  customVerdictBanner: document.getElementById("custom-verdict-banner"),
  customVerdictCode: document.getElementById("custom-verdict-code"),
  customVerdictBadge: document.getElementById("custom-verdict-badge"),
  customVerdictHeadline: document.getElementById("custom-verdict-headline"),
  customItemIntegrity: document.getElementById("custom-item-integrity"),
  customItemPhysical: document.getElementById("custom-item-physical"),
  customItemTimestamp: document.getElementById("custom-item-timestamp"),
  customItemCrypto: document.getElementById("custom-item-crypto"),
  customRawJson: document.getElementById("custom-raw-json"),
};

async function fetchBytes(url) {
  const res = await fetch(url);
  if (!res.ok) {
    throw new Error(`Failed to fetch ${url} (HTTP ${res.status})`);
  }
  return new Uint8Array(await res.arrayBuffer());
}

function formatUtcShort(iso) {
  if (!iso) {
    return null;
  }
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) {
    return iso;
  }
  const months = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
  const day = String(d.getUTCDate()).padStart(2, "0");
  const mon = months[d.getUTCMonth()];
  const yr = d.getUTCFullYear();
  const hh = String(d.getUTCHours()).padStart(2, "0");
  const mm = String(d.getUTCMinutes()).padStart(2, "0");
  return `${day} ${mon} ${yr} · ${hh}:${mm} UTC`;
}

function setCheckRow(rowEl, stateName, text) {
  if (!rowEl) {
    return;
  }
  rowEl.className = `check-row ${stateName}`;
  const val = rowEl.querySelector(".check-val");
  if (val) {
    val.textContent = text;
  }
}

function evaluateReportData(report, options = {}) {
  const auth = report.authenticity_status;
  const tel = report.telemetry_evaluation ? report.telemetry_evaluation.overall_verdict : null;
  const failure = report.failure_reason || "";
  const isStrictDevKeyRejection =
    !options.allowTestRoots &&
    auth === "TAMPERED_INVALID" &&
    failure.includes("--allow-test-roots");
  const isSpoofFlagged = auth === "VERIFIED_EXACT" && tel === "PLANAR_CONSISTENT";

  let verdictClass = "neutral";
  let code = "UNSIGNED";
  let badge = "No EsperCam Seal Found";
  let headline = "Not shot in EsperCam, or an editor stripped the seal.";

  if (isStrictDevKeyRejection) {
    verdictClass = "warning";
    code = "DEV KEY";
    badge = "Dev / Test Signing Key Rejected";
    headline = "Signed with a dev or test key. Tick “Accept dev / sandbox signing keys” to inspect it.";
  } else if (isSpoofFlagged) {
    verdictClass = "warning";
    code = "2D PLANE";
    badge = "Screen Spoof Flagged";
    headline = "Valid signature, but the depth reading shows a flat screen, not a room.";
  } else if (auth === "VERIFIED_EXACT") {
    verdictClass = "verified";
    code = "VERIFIED";
    badge = "Authentic EsperCam Capture";
    headline = "Every pixel matches the seal from capture.";
  } else if (auth === "VERIFIED_REDACTED_EXACT") {
    verdictClass = "verified";
    code = "REDACTED";
    badge = "Authentic · Selectively Redacted";
    headline = "Wiped blocks are gone for good. Every other block still matches the seal.";
  } else if (auth === "VERIFIED_INCOMPLETE") {
    verdictClass = "warning";
    code = "PARTIAL";
    badge = "Authentic · Incomplete Session";
    headline = "The segments present verify. The recording never closed.";
  } else if (auth === "TAMPERED_INVALID") {
    verdictClass = "tampered";
    code = "INVALID";
    badge = "Seal Broken · Digest Mismatch";
    headline = "Pixels changed after capture.";
  }

  let integrity = ["muted", "Unverified file"];
  if (auth === "VERIFIED_EXACT") {
    integrity = ["ok", "All 64 blocks intact"];
  } else if (auth === "VERIFIED_REDACTED_EXACT") {
    const count =
      report.redaction_map && report.redaction_map.length > 0
        ? report.redaction_map[0].redacted_tiles.length
        : 0;
    const kept = Math.max(0, 64 - count);
    integrity = ["ok", `${count} wiped · ${kept} of 64 proven`];
  } else if (isStrictDevKeyRejection) {
    integrity = ["warn", "Blocked in strict mode"];
  } else if (auth === "TAMPERED_INVALID") {
    integrity = ["fail", "Modified after capture"];
  } else if (auth === "VERIFIED_INCOMPLETE") {
    integrity = ["warn", "Truncated stream"];
  }

  let physical = ["muted", "Untrusted / absent"];
  if (tel === "3D_VERIFIED") {
    physical = ["ok", "Real 3D room depth"];
  } else if (tel === "PLANAR_CONSISTENT") {
    physical = ["warn", "Flat 2D surface (screen)"];
  } else if (tel === "INCONCLUSIVE") {
    physical = ["muted", "Inconclusive signal"];
  } else if (tel === "TELEMETRY_ABSENT") {
    physical = ["muted", "No depth recorded"];
  }

  const tb = report.time_bounds || {};
  const prettyMax = formatUtcShort(tb.t_max_iso);
  const prettyMin = formatUtcShort(tb.t_min_iso);
  let timestamp = ["muted", "Absent or untrusted"];
  if (tb.verified_offline && prettyMax) {
    timestamp = ["ok", prettyMax];
  } else if (prettyMax) {
    timestamp = ["ok", `${prettyMax} (test TSA)`];
  } else if (prettyMin) {
    timestamp = ["muted", prettyMin];
  }

  let crypto = ["muted", "No EsperCam seal"];
  if (auth === "VERIFIED_EXACT" || auth === "VERIFIED_REDACTED_EXACT" || auth === "VERIFIED_INCOMPLETE") {
    const isPq = report.pq_protection && report.pq_protection !== "NONE";
    const algLabel = isPq ? "P-256 + ML-DSA-65" : "Classical signature";
    const root = report.hardware_trust_root;
    if (root === "APPLE_SEP_ATTESTED") {
      crypto = ["ok", `Apple SEP (App Attest) · ${algLabel}`];
    } else if (root === "APPLE_SEP_DEV_ATTESTED") {
      crypto = ["warn", `Apple Sandbox Dev · ${algLabel}`];
    } else if (root === "SOFTWARE_MOCK_ROOT" || root === "UNKNOWN_UNTRUSTED") {
      crypto = ["ok", `${algLabel} (dev\u00A0key)`];
    } else {
      crypto = ["ok", `Valid · ${algLabel}`];
    }
  } else if (isStrictDevKeyRejection) {
    crypto = ["warn", "Dev key rejected"];
  } else if (auth === "TAMPERED_INVALID") {
    crypto = ["fail", "Digest mismatch vs. seal"];
  }

  return {
    verdictClass,
    code,
    badge,
    headline,
    integrity,
    physical,
    timestamp,
    crypto,
  };
}

function fadeUp(node) {
  if (!node || reducedMotion.matches || typeof node.animate !== "function") {
    return;
  }
  node.animate(
    [
      { opacity: 0, transform: "translateY(4px)" },
      { opacity: 1, transform: "none" },
    ],
    { duration: 180, easing: REVEAL_EASE }
  );
}

/**
 * Paints a verifier result into a report card.
 * `t` = { root, timing, banner, code, badge, headline, rows: [rowEl x4] }.
 * With motion: a short "Checking" state, then the four rows, then the verdict.
 */
function paintReport(t, d, elapsedMs, onDone) {
  const pending = revealTimers.get(t.root) || [];
  pending.forEach(clearTimeout);
  revealTimers.set(t.root, []);

  const tuples = [d.integrity, d.physical, d.timestamp, d.crypto];

  const showVerdict = () => {
    t.banner.className = `verdict-bar ${d.verdictClass}`;
    t.code.textContent = d.code;
    t.badge.textContent = d.badge;
    t.headline.textContent = d.headline;
    if (t.timing) {
      t.timing.textContent = `${elapsedMs} ms · WASM`;
    }
    fadeUp(t.banner.querySelector(".verdict-heading-row"));
    fadeUp(t.headline);
    if (onDone) {
      onDone(d);
    }
  };

  if (reducedMotion.matches) {
    t.rows.forEach((row, i) => setCheckRow(row, ...tuples[i]));
    showVerdict();
    return;
  }

  t.banner.className = "verdict-bar neutral";
  t.badge.textContent = "Checking…";
  t.code.textContent = "";
  t.headline.textContent = "Running in WebAssembly on this device.";
  if (t.timing) {
    t.timing.textContent = "— ms";
  }
  t.rows.forEach((row) => setCheckRow(row, "muted", "—"));

  const timers = [];
  t.rows.forEach((row, i) => {
    timers.push(
      setTimeout(() => {
        setCheckRow(row, ...tuples[i]);
        fadeUp(row && row.querySelector(".check-val"));
      }, REVEAL_LEAD_MS + i * REVEAL_STEP_MS)
    );
  });
  timers.push(setTimeout(showVerdict, REVEAL_LEAD_MS + t.rows.length * REVEAL_STEP_MS + 60));
  revealTimers.set(t.root, timers);
}

function cardTargets(card) {
  const q = (f) => card.querySelector(`[data-field="${f}"]`);
  return {
    root: card,
    timing: q("timing"),
    banner: q("banner"),
    code: q("code"),
    badge: q("badge"),
    headline: q("headline"),
    rows: [q("integrity"), q("physical"), q("timestamp"), q("crypto")],
  };
}

function setEditMark(visible) {
  if (el.compareBox) {
    el.compareBox.classList.toggle("is-marked", visible);
  }
}

function verifyIntoCard(reportKey, bytes, allowTestRoots = false, options = {}) {
  const card = document.querySelector(`[data-report="${reportKey}"]`);
  if (!card || !state.wasmReady || !bytes) {
    return;
  }
  state.verifiedCards.add(reportKey);

  const t0 = performance.now();
  const reportJson = verify_media_json(bytes, allowTestRoots);
  const elapsedMs = Math.max(1, Math.round(performance.now() - t0));
  const report = JSON.parse(reportJson);
  const d = evaluateReportData(report, options);

  const jsonEl = card.querySelector('[data-field="json"]');
  if (jsonEl) {
    jsonEl.textContent = JSON.stringify(report, null, 2);
  }

  if (reportKey === "altered") {
    setEditMark(false);
  }
  paintReport(cardTargets(card), d, elapsedMs, (res) => {
    if (reportKey === "altered") {
      setEditMark(res.verdictClass === "tampered");
    }
  });
}

function bytesForCard(reportKey) {
  switch (reportKey) {
    case "original":
      return state.buffers.original;
    case "redact":
      return state.redactCurrentBytes;
    case "altered":
      return state.buffers.altered;
    case "spoof":
      return state.buffers.screen_spoof;
    default:
      return null;
  }
}

function observeReportCards() {
  const cards = document.querySelectorAll("[data-report]");
  if (!("IntersectionObserver" in window)) {
    cards.forEach((card) => verifyIntoCard(card.dataset.report, bytesForCard(card.dataset.report), false));
    return;
  }
  const io = new IntersectionObserver(
    (entries) => {
      for (const entry of entries) {
        if (!entry.isIntersecting) {
          continue;
        }
        const key = entry.target.dataset.report;
        io.unobserve(entry.target);
        if (!state.verifiedCards.has(key)) {
          verifyIntoCard(key, bytesForCard(key), false);
        }
      }
    },
    { threshold: 0.4 }
  );
  cards.forEach((card) => io.observe(card));
}

function setRedactImageBytes(bytes) {
  const blob = new Blob([bytes], { type: "image/jpeg" });
  const nextUrl = URL.createObjectURL(blob);
  const prevUrl = el.redactImg.dataset.objectUrl;
  el.redactImg.src = nextUrl;
  el.redactImg.dataset.objectUrl = nextUrl;
  if (prevUrl) {
    URL.revokeObjectURL(prevUrl);
  }
}

function computeRedactionRegions(tileNums, grid) {
  if (!grid || !grid.tiles || !tileNums || tileNums.length === 0) {
    return [];
  }
  const byRowCol = new Map();
  const remaining = new Set();
  for (const t of grid.tiles) {
    const r = Number.isInteger(t.row) ? t.row : Math.floor((t.tile - 1) / 8);
    const c = Number.isInteger(t.col) ? t.col : (t.tile - 1) % 8;
    byRowCol.set(`${r},${c}`, { ...t, row: r, col: c });
  }
  const selectedSet = new Set(tileNums);
  for (const t of grid.tiles) {
    if (selectedSet.has(t.tile)) {
      const r = Number.isInteger(t.row) ? t.row : Math.floor((t.tile - 1) / 8);
      const c = Number.isInteger(t.col) ? t.col : (t.tile - 1) % 8;
      remaining.add(`${r},${c}`);
    }
  }

  const components = [];
  while (remaining.size > 0) {
    const seed = Array.from(remaining).sort((a, b) => {
      const [ra, ca] = a.split(",").map(Number);
      const [rb, cb] = b.split(",").map(Number);
      return ra - rb || ca - cb;
    })[0];
    remaining.delete(seed);
    const queue = [seed];
    const compKeys = new Set([seed]);
    while (queue.length > 0) {
      const cur = queue.pop();
      const [r, c] = cur.split(",").map(Number);
      const neighbors = [
        [r - 1, c],
        [r + 1, c],
        [r, c - 1],
        [r, c + 1],
      ];
      for (const [nr, nc] of neighbors) {
        const nk = `${nr},${nc}`;
        if (remaining.has(nk)) {
          remaining.delete(nk);
          compKeys.add(nk);
          queue.push(nk);
        }
      }
    }
    components.push(compKeys);
  }

  return components.map((compKeys) => {
    const tiles = Array.from(compKeys)
      .map((k) => byRowCol.get(k))
      .filter(Boolean)
      .sort((a, b) => a.row - b.row || a.col - b.col);

    const outerEdges = [];
    const rowsMap = new Map();
    let minRow = 7;
    let maxRow = 0;
    let minCol = 7;
    let maxCol = 0;
    let minNormX = 1;
    let maxNormX = 0;
    let minNormY = 1;
    let maxNormY = 0;

    for (const t of tiles) {
      const { row: r, col: c } = t;
      minRow = Math.min(minRow, r);
      maxRow = Math.max(maxRow, r);
      minCol = Math.min(minCol, c);
      maxCol = Math.max(maxCol, c);
      minNormX = Math.min(minNormX, t.norm_x0);
      maxNormX = Math.max(maxNormX, t.norm_x1);
      minNormY = Math.min(minNormY, t.norm_y0);
      maxNormY = Math.max(maxNormY, t.norm_y1);

      if (!rowsMap.has(r)) {
        rowsMap.set(r, []);
      }
      rowsMap.get(r).push(t);

      if (!compKeys.has(`${r - 1},${c}`)) {
        outerEdges.push({ x1: t.norm_x0, y1: t.norm_y0, x2: t.norm_x1, y2: t.norm_y0 });
      }
      if (!compKeys.has(`${r + 1},${c}`)) {
        outerEdges.push({ x1: t.norm_x0, y1: t.norm_y1, x2: t.norm_x1, y2: t.norm_y1 });
      }
      if (!compKeys.has(`${r},${c - 1}`)) {
        outerEdges.push({ x1: t.norm_x0, y1: t.norm_y0, x2: t.norm_x0, y2: t.norm_y1 });
      }
      if (!compKeys.has(`${r},${c + 1}`)) {
        outerEdges.push({ x1: t.norm_x1, y1: t.norm_y0, x2: t.norm_x1, y2: t.norm_y1 });
      }
    }

    const isRectangle = tiles.length === (maxRow - minRow + 1) * (maxCol - minCol + 1);
    let badgeCenterNorm;
    let badgeSpanCols;
    let badgeRunNormWidth;

    if (isRectangle) {
      badgeCenterNorm = {
        x: (minNormX + maxNormX) / 2,
        y: (minNormY + maxNormY) / 2,
      };
      badgeSpanCols = maxCol - minCol + 1;
      badgeRunNormWidth = maxNormX - minNormX;
    } else {
      let bestRun = [];
      const sortedRows = Array.from(rowsMap.keys()).sort((a, b) => a - b);
      for (const r of sortedRows) {
        const rowTiles = rowsMap.get(r).sort((a, b) => a.col - b.col);
        let run = [];
        for (const t of rowTiles) {
          if (run.length === 0 || t.col === run[run.length - 1].col + 1) {
            run.push(t);
          } else {
            if (run.length > bestRun.length) {
              bestRun = run;
            }
            run = [t];
          }
        }
        if (run.length > bestRun.length) {
          bestRun = run;
        }
      }
      const rx0 = bestRun[0].norm_x0;
      const rx1 = bestRun[bestRun.length - 1].norm_x1;
      const ry0 = bestRun[0].norm_y0;
      const ry1 = bestRun[0].norm_y1;
      badgeCenterNorm = {
        x: (rx0 + rx1) / 2,
        y: (ry0 + ry1) / 2,
      };
      badgeSpanCols = bestRun.length;
      badgeRunNormWidth = rx1 - rx0;
    }

    return {
      compKeys,
      tiles,
      outerEdges,
      boundsNorm: { x0: minNormX, y0: minNormY, x1: maxNormX, y1: maxNormY },
      badgeCenterNorm,
      badgeSpanCols,
      badgeRunNormWidth,
    };
  });
}

function createEyeSlashSvg(sizePx) {
  const ns = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(ns, "svg");
  svg.setAttribute("width", String(sizePx));
  svg.setAttribute("height", String(sizePx));
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("fill", "none");
  svg.setAttribute("stroke", "currentColor");
  svg.setAttribute("stroke-width", "2");
  svg.setAttribute("stroke-linecap", "round");
  svg.setAttribute("stroke-linejoin", "round");
  svg.setAttribute("aria-hidden", "true");

  const paths = [
    "M9.88 9.88a3 3 0 1 0 4.24 4.24",
    "M10.73 5.08A10.43 10.43 0 0 1 12 5c7 0 10 7 10 7a13.16 13.16 0 0 1-1.67 2.68",
    "M6.61 6.61A13.526 13.526 0 0 0 2 12s3 7 10 7a9.74 9.74 0 0 0 5.39-1.61",
    "M2 2l20 20",
  ];
  for (const d of paths) {
    const p = document.createElementNS(ns, "path");
    p.setAttribute("d", d);
    svg.appendChild(p);
  }
  return svg;
}

function renderTileOverlay() {
  const grid = state.redactOriginalGrid;
  if (!grid || !grid.tiles) {
    el.tileOverlay.innerHTML = "";
    return;
  }
  const selectedSet = new Set(state.selectedTiles);
  el.tileOverlay.innerHTML = "";

  if (!state.hasRedacted) {
    for (const t of grid.tiles) {
      if (selectedSet.has(t.tile)) {
        continue;
      }
      const cell = document.createElement("div");
      cell.className = "tile-cell";
      if (state.hoveredTile === t.tile) {
        cell.classList.add("hovered");
      }
      cell.style.left = `${(t.norm_x0 * 100).toFixed(4)}%`;
      cell.style.top = `${(t.norm_y0 * 100).toFixed(4)}%`;
      cell.style.width = `${((t.norm_x1 - t.norm_x0) * 100).toFixed(4)}%`;
      cell.style.height = `${((t.norm_y1 - t.norm_y0) * 100).toFixed(4)}%`;
      el.tileOverlay.appendChild(cell);
    }
  }

  if (selectedSet.size === 0) {
    return;
  }

  const regions = computeRedactionRegions(state.selectedTiles, grid);
  const svgNS = "http://www.w3.org/2000/svg";
  const svgW = 460;
  const svgH = Number((svgW * (grid.height / Math.max(1, grid.width))).toFixed(2));
  const lineInset = 0.75;
  const clamp = (val, minV, maxV) => Math.min(Math.max(val, minV), maxV);

  const svg = document.createElementNS(svgNS, "svg");
  svg.setAttribute("class", "redact-regions-svg");
  svg.setAttribute("viewBox", `0 0 ${svgW} ${svgH}`);
  svg.setAttribute("preserveAspectRatio", "none");
  svg.setAttribute("aria-hidden", "true");

  const defs = document.createElementNS(svgNS, "defs");
  const pattern = document.createElementNS(svgNS, "pattern");
  pattern.setAttribute("id", "esper-redact-hatch");
  pattern.setAttribute("patternUnits", "userSpaceOnUse");
  pattern.setAttribute("width", "12");
  pattern.setAttribute("height", "12");
  pattern.setAttribute("patternTransform", "rotate(45)");
  const hatchLine = document.createElementNS(svgNS, "line");
  hatchLine.setAttribute("x1", "0");
  hatchLine.setAttribute("y1", "0");
  hatchLine.setAttribute("x2", "0");
  hatchLine.setAttribute("y2", "12");
  hatchLine.setAttribute("stroke", "rgba(255,255,255,0.11)");
  hatchLine.setAttribute("stroke-width", "1");
  pattern.appendChild(hatchLine);
  defs.appendChild(pattern);

  const fillOpacity = state.hasRedacted ? "0.72" : "0.90";
  const perimeterStroke = state.hasRedacted ? "rgba(255,255,255,0.55)" : "rgba(255,255,255,0.62)";

  regions.forEach((region, idx) => {
    const clipId = `esper-redact-clip-${idx}`;
    const clipPath = document.createElementNS(svgNS, "clipPath");
    clipPath.setAttribute("id", clipId);

    const fillGroup = document.createElementNS(svgNS, "g");
    fillGroup.setAttribute("opacity", fillOpacity);

    for (const t of region.tiles) {
      const bleedL = region.compKeys.has(`${t.row},${t.col - 1}`) ? 0.5 : 0;
      const bleedR = region.compKeys.has(`${t.row},${t.col + 1}`) ? 0.5 : 0;
      const bleedT = region.compKeys.has(`${t.row - 1},${t.col}`) ? 0.5 : 0;
      const bleedB = region.compKeys.has(`${t.row + 1},${t.col}`) ? 0.5 : 0;

      const x = t.norm_x0 * svgW - bleedL;
      const y = t.norm_y0 * svgH - bleedT;
      const w = (t.norm_x1 - t.norm_x0) * svgW + bleedL + bleedR;
      const h = (t.norm_y1 - t.norm_y0) * svgH + bleedT + bleedB;

      const fillRect = document.createElementNS(svgNS, "rect");
      fillRect.setAttribute("x", x.toFixed(2));
      fillRect.setAttribute("y", y.toFixed(2));
      fillRect.setAttribute("width", w.toFixed(2));
      fillRect.setAttribute("height", h.toFixed(2));
      fillRect.setAttribute("fill", "#000000");
      fillGroup.appendChild(fillRect);

      const clipRect = document.createElementNS(svgNS, "rect");
      clipRect.setAttribute("x", x.toFixed(2));
      clipRect.setAttribute("y", y.toFixed(2));
      clipRect.setAttribute("width", w.toFixed(2));
      clipRect.setAttribute("height", h.toFixed(2));
      clipPath.appendChild(clipRect);
    }

    defs.appendChild(clipPath);
    svg.appendChild(fillGroup);

    const hatchRect = document.createElementNS(svgNS, "rect");
    hatchRect.setAttribute("x", (region.boundsNorm.x0 * svgW).toFixed(2));
    hatchRect.setAttribute("y", (region.boundsNorm.y0 * svgH).toFixed(2));
    hatchRect.setAttribute("width", ((region.boundsNorm.x1 - region.boundsNorm.x0) * svgW).toFixed(2));
    hatchRect.setAttribute("height", ((region.boundsNorm.y1 - region.boundsNorm.y0) * svgH).toFixed(2));
    hatchRect.setAttribute("fill", "url(#esper-redact-hatch)");
    hatchRect.setAttribute("clip-path", `url(#${clipId})`);
    svg.appendChild(hatchRect);

    const d = region.outerEdges
      .map((e) => {
        const x1 = clamp(e.x1 * svgW, lineInset, svgW - lineInset).toFixed(2);
        const y1 = clamp(e.y1 * svgH, lineInset, svgH - lineInset).toFixed(2);
        const x2 = clamp(e.x2 * svgW, lineInset, svgW - lineInset).toFixed(2);
        const y2 = clamp(e.y2 * svgH, lineInset, svgH - lineInset).toFixed(2);
        return `M${x1},${y1}L${x2},${y2}`;
      })
      .join("");
    const perimeter = document.createElementNS(svgNS, "path");
    perimeter.setAttribute("d", d);
    perimeter.setAttribute("fill", "none");
    perimeter.setAttribute("stroke", perimeterStroke);
    perimeter.setAttribute("stroke-width", "1.5");
    perimeter.setAttribute("stroke-linecap", "round");
    perimeter.setAttribute("stroke-linejoin", "round");
    svg.appendChild(perimeter);
  });

  svg.insertBefore(defs, svg.firstChild);
  el.tileOverlay.appendChild(svg);

  if (state.hasRedacted) {
    const stageW = el.tileOverlay.clientWidth || svgW;
    for (const region of regions) {
      const badge = document.createElement("div");
      const showPill = region.badgeSpanCols >= 2 && region.badgeRunNormWidth * stageW >= 96;
      badge.className = showPill ? "redact-badge" : "redact-badge icon-only";
      badge.style.left = `${(region.badgeCenterNorm.x * 100).toFixed(3)}%`;
      badge.style.top = `${(region.badgeCenterNorm.y * 100).toFixed(3)}%`;
      badge.appendChild(createEyeSlashSvg(showPill ? 12 : 14));
      if (showPill) {
        const label = document.createElement("span");
        label.textContent = "Redacted";
        badge.appendChild(label);
      }
      el.tileOverlay.appendChild(badge);
    }
  }
}

function syncRedactStudio() {
  const count = state.selectedTiles.length;

  if (state.hasRedacted) {
    el.onphotoTarget.classList.add("hidden");
    el.btnPresetRedact.classList.add("hidden");
    el.btnPresetScreen.classList.add("hidden");
    el.btnApplyRedact.classList.add("hidden");
    el.btnClearSelection.classList.add("hidden");
    el.btnResetRedact.classList.remove("hidden");
    el.btnDownloadRedacted.classList.remove("hidden");
    el.gridToggleWrap.classList.remove("hidden");
    el.tileOverlay.classList.toggle("hidden", !el.chkShowGrid.checked);
    el.redactStage.classList.remove("redact-interactive");
    el.redactSelectionInfo.innerHTML = `<strong>${count} of 64 blocks wiped.</strong> Download it to test below, or reset.`;
    el.redactReportNote.innerHTML =
      "Redacted in your browser. Download it and try it below.";
  } else {
    el.btnPresetRedact.classList.remove("hidden");
    el.btnPresetScreen.classList.remove("hidden");
    el.btnResetRedact.classList.add("hidden");
    el.btnDownloadRedacted.classList.add("hidden");
    el.gridToggleWrap.classList.add("hidden");
    el.tileOverlay.classList.remove("hidden");
    el.redactStage.classList.add("redact-interactive");

    if (count > 0) {
      el.onphotoTarget.classList.add("hidden");
      el.btnApplyRedact.textContent = `Wipe ${count} Selected Block${count === 1 ? "" : "s"}`;
      el.btnApplyRedact.classList.remove("hidden");
      el.btnClearSelection.classList.remove("hidden");
      el.redactSelectionInfo.innerHTML = `<strong>${count} block${count === 1 ? "" : "s"} selected.</strong>`;
    } else {
      el.onphotoTarget.classList.remove("hidden");
      el.btnApplyRedact.classList.add("hidden");
      el.btnClearSelection.classList.add("hidden");
      el.redactSelectionInfo.textContent =
        "Click the target, or drag across the photo.";
    }
    el.redactReportNote.textContent =
      "Unredacted · 64/64 blocks intact.";
  }
  renderTileOverlay();
}

function executeRedaction(tiles) {
  if (!state.wasmReady || !tiles || tiles.length === 0) {
    return;
  }
  try {
    const sorted = Array.from(new Set(tiles)).sort((a, b) => a - b);
    const redactedBytes = redact_jpeg_tiles_wasm(state.buffers.original, new Uint8Array(sorted));
    state.redactCurrentBytes = redactedBytes;
    state.selectedTiles = sorted;
    state.hasRedacted = true;
    state.hoveredTile = null;
    el.chkShowGrid.checked = true;
    el.dragSelection.classList.add("hidden");

    if (state.redactedBlobUrl) {
      URL.revokeObjectURL(state.redactedBlobUrl);
    }
    const blob = new Blob([redactedBytes], { type: "image/jpeg" });
    state.redactedBlobUrl = URL.createObjectURL(blob);
    el.btnDownloadRedacted.href = state.redactedBlobUrl;

    setRedactImageBytes(redactedBytes);
    syncRedactStudio();
    verifyIntoCard("redact", redactedBytes, false);
  } catch (err) {
    el.redactSelectionInfo.textContent = `Redaction error: ${err}`;
  }
}

function getNormalizedPoint(clientX, clientY) {
  const rect = el.redactStage.getBoundingClientRect();
  if (rect.width <= 0 || rect.height <= 0) {
    return { x: 0, y: 0 };
  }
  const x = (clientX - rect.left) / rect.width;
  const y = (clientY - rect.top) / rect.height;
  return {
    x: Math.min(1, Math.max(0, x)),
    y: Math.min(1, Math.max(0, y)),
  };
}

function findTileAtPoint(nx, ny) {
  const grid = state.redactOriginalGrid;
  if (!grid || !grid.tiles) {
    return null;
  }
  for (const t of grid.tiles) {
    if (nx >= t.norm_x0 && nx <= t.norm_x1 && ny >= t.norm_y0 && ny <= t.norm_y1) {
      return t.tile;
    }
  }
  return null;
}

function isZipBytes(bytes) {
  return (
    bytes.length >= 4 &&
    bytes[0] === 0x50 &&
    bytes[1] === 0x4b &&
    (bytes[2] === 0x03 || bytes[2] === 0x05)
  );
}

async function decompressDeflateRawBounded(compressed, maxBytes) {
  if (typeof DecompressionStream !== "function") {
    throw new Error("This browser cannot decompress DEFLATE ZIPs. Unzip the file first and drop the .jpg or .mp4.");
  }
  const stream = new Blob([compressed]).stream().pipeThrough(new DecompressionStream("deflate-raw"));
  const reader = stream.getReader();
  const chunks = [];
  let total = 0;

  while (true) {
    const { done, value } = await reader.read();
    if (done) {
      break;
    }
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel();
      throw new Error("Uncompressed ZIP media exceeds the 50 MB limit.");
    }
    chunks.push(value);
  }

  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

async function extractMediaFromZip(bytes) {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const minEocdOffset = Math.max(0, bytes.length - 65557);
  let eocdOffset = -1;

  for (let i = bytes.length - 22; i >= minEocdOffset; i--) {
    if (view.getUint32(i, true) === 0x06054b50) {
      eocdOffset = i;
      break;
    }
  }
  if (eocdOffset < 0) {
    throw new Error("This ZIP file is damaged or not a standard archive.");
  }

  const entryCount = view.getUint16(eocdOffset + 10, true);
  const cdSize = view.getUint32(eocdOffset + 12, true);
  const cdOffset = view.getUint32(eocdOffset + 16, true);
  if (entryCount > 256 || cdOffset + cdSize > eocdOffset) {
    throw new Error("This ZIP directory is invalid or too large.");
  }

  const decoder = new TextDecoder("utf-8");
  const mediaEntries = [];
  let pos = cdOffset;

  for (let i = 0; i < entryCount; i++) {
    if (pos + 46 > eocdOffset || view.getUint32(pos, true) !== 0x02014b50) {
      throw new Error("This ZIP directory is malformed.");
    }
    const flags = view.getUint16(pos + 8, true);
    const method = view.getUint16(pos + 10, true);
    const compSize = view.getUint32(pos + 20, true);
    const uncompSize = view.getUint32(pos + 24, true);
    const nameLen = view.getUint16(pos + 28, true);
    const extraLen = view.getUint16(pos + 30, true);
    const commentLen = view.getUint16(pos + 32, true);
    const localOffset = view.getUint32(pos + 42, true);

    const nameStart = pos + 46;
    const nameEnd = nameStart + nameLen;
    if (nameEnd > eocdOffset) {
      throw new Error("This ZIP entry name is truncated.");
    }
    const rawName = decoder.decode(bytes.subarray(nameStart, nameEnd));
    pos = nameEnd + extraLen + commentLen;

    if (rawName.endsWith("/") || rawName.startsWith("__MACOSX/") || rawName.includes("/__MACOSX/")) {
      continue;
    }
    const basename = rawName.split(/[\\/]/).pop() || "";
    if (!basename || basename.startsWith("._")) {
      continue;
    }
    const lower = basename.toLowerCase();
    if (lower.endsWith(".jpg") || lower.endsWith(".jpeg") || lower.endsWith(".mp4")) {
      mediaEntries.push({ basename, flags, method, compSize, uncompSize, localOffset });
    }
  }

  if (mediaEntries.length === 0) {
    throw new Error("No .jpg or .mp4 found inside this ZIP.");
  }
  if (mediaEntries.length > 1) {
    throw new Error("ZIP contains multiple media files. Drop one Esper photo or video per ZIP.");
  }

  const entry = mediaEntries[0];
  if ((entry.flags & 0x0001) !== 0) {
    throw new Error("Encrypted ZIP files are not supported.");
  }
  if (entry.uncompSize > MAX_UPLOAD_BYTES || entry.compSize > MAX_UPLOAD_BYTES) {
    throw new Error("Uncompressed ZIP media exceeds the 50 MB limit.");
  }
  if (entry.localOffset + 30 > bytes.length || view.getUint32(entry.localOffset, true) !== 0x04034b50) {
    throw new Error("This ZIP file header is damaged.");
  }

  const lfhNameLen = view.getUint16(entry.localOffset + 26, true);
  const lfhExtraLen = view.getUint16(entry.localOffset + 28, true);
  const dataStart = entry.localOffset + 30 + lfhNameLen + lfhExtraLen;
  const dataEnd = dataStart + entry.compSize;
  if (dataEnd > bytes.length) {
    throw new Error("This ZIP payload is truncated.");
  }

  let mediaBytes;
  if (entry.method === 0) {
    mediaBytes = bytes.slice(dataStart, dataEnd);
  } else if (entry.method === 8) {
    mediaBytes = await decompressDeflateRawBounded(bytes.subarray(dataStart, dataEnd), MAX_UPLOAD_BYTES);
  } else {
    throw new Error("Unsupported ZIP compression method. Unzip the file first and drop the .jpg or .mp4.");
  }

  return { name: entry.basename, bytes: mediaBytes };
}

function renderCustomFileReport() {
  if (!state.wasmReady || !state.customBytes) {
    return;
  }
  const allowTestRoots = el.chkAllowTestRoots.checked;
  const t0 = performance.now();
  const reportJson = verify_media_json(state.customBytes, allowTestRoots);
  const elapsedMs = Math.max(1, Math.round(performance.now() - t0));
  const report = JSON.parse(reportJson);

  el.customFileName.textContent = state.customFileName;
  el.customFileMeta.textContent = `${(state.customFileSize / 1024).toFixed(1)} KB`;
  el.customRawJson.textContent = JSON.stringify(report, null, 2);

  const d = evaluateReportData(report, {
    isCustomFile: true,
    allowTestRoots,
  });

  const wasHidden = el.customPanel.classList.contains("hidden");
  el.customPanel.classList.remove("hidden");
  if (wasHidden) {
    fadeUp(el.customPanel);
  }

  paintReport(
    {
      root: el.customPanel,
      timing: el.customTiming,
      banner: el.customVerdictBanner,
      code: el.customVerdictCode,
      badge: el.customVerdictBadge,
      headline: el.customVerdictHeadline,
      rows: [el.customItemIntegrity, el.customItemPhysical, el.customItemTimestamp, el.customItemCrypto],
    },
    d,
    elapsedMs
  );
}

function triggerPresetCodeRedaction() {
  if (!state.wasmReady) {
    return;
  }
  const box = state.config.samples.original.preset_redact_box;
  const tiles = JSON.parse(
    box_to_tiles_json(state.buffers.original, box.x0, box.y0, box.x1, box.y1)
  );
  executeRedaction(tiles);
}

function bindEvents() {
  for (const btn of document.querySelectorAll("[data-toggle-json]")) {
    btn.addEventListener("click", () => {
      const key = btn.dataset.toggleJson;
      const panel = document.querySelector(`[data-json-panel="${key}"]`);
      if (panel) {
        const isHidden = panel.classList.toggle("hidden");
        btn.setAttribute("aria-expanded", isHidden ? "false" : "true");
      }
    });
  }

  for (const btn of document.querySelectorAll("[data-rerun]")) {
    btn.addEventListener("click", () => {
      const key = btn.dataset.rerun;
      verifyIntoCard(key, bytesForCard(key), false);
    });
  }

  el.compareSlider.addEventListener("input", () => {
    const pct = Number(el.compareSlider.value);
    el.compareBeforeWrap.style.clipPath = `inset(0 ${100 - pct}% 0 0)`;
    el.compareDivider.style.left = `${pct}%`;
  });

  el.chkShowGrid.addEventListener("change", () => {
    if (state.hasRedacted) {
      el.tileOverlay.classList.toggle("hidden", !el.chkShowGrid.checked);
    }
  });

  el.onphotoTarget.addEventListener("click", (ev) => {
    ev.stopPropagation();
    triggerPresetCodeRedaction();
  });

  el.btnPresetRedact.addEventListener("click", () => {
    if (!state.hasRedacted) {
      triggerPresetCodeRedaction();
    }
  });

  el.btnPresetScreen.addEventListener("click", () => {
    if (!state.wasmReady || state.hasRedacted) {
      return;
    }
    const tiles = JSON.parse(
      box_to_tiles_json(
        state.buffers.original,
        LAPTOP_SCREEN_BOX.x0,
        LAPTOP_SCREEN_BOX.y0,
        LAPTOP_SCREEN_BOX.x1,
        LAPTOP_SCREEN_BOX.y1
      )
    );
    executeRedaction(tiles);
  });

  el.btnApplyRedact.addEventListener("click", () => {
    if (!state.wasmReady || state.selectedTiles.length === 0 || state.hasRedacted) {
      return;
    }
    executeRedaction(state.selectedTiles);
  });

  el.btnClearSelection.addEventListener("click", () => {
    state.selectedTiles = [];
    syncRedactStudio();
  });

  el.btnResetRedact.addEventListener("click", () => {
    state.redactCurrentBytes = new Uint8Array(state.buffers.original);
    state.hasRedacted = false;
    state.selectedTiles = [];
    el.chkShowGrid.checked = false;
    setRedactImageBytes(state.redactCurrentBytes);
    syncRedactStudio();
    verifyIntoCard("redact", state.redactCurrentBytes, false);
  });

  el.redactStage.addEventListener("pointermove", (ev) => {
    if (state.hasRedacted || !state.wasmReady) {
      return;
    }
    if (ev.target.closest("#onphoto-redact-target") && !state.pointerDown) {
      if (state.hoveredTile !== null) {
        state.hoveredTile = null;
        renderTileOverlay();
      }
      return;
    }
    const pt = getNormalizedPoint(ev.clientX, ev.clientY);

    if (state.pointerDown) {
      const dx = ev.clientX - state.pointerDown.clientX;
      const dy = ev.clientY - state.pointerDown.clientY;
      if (!state.isDragging && Math.hypot(dx, dy) >= CLICK_DRAG_THRESHOLD_PX) {
        state.isDragging = true;
        el.onphotoTarget.classList.add("hidden");
        el.dragSelection.classList.remove("hidden");
      }
      if (state.isDragging) {
        updateDragRect(state.pointerDown.norm, pt);
        const boxTiles = JSON.parse(
          box_to_tiles_json(
            state.buffers.original,
            state.pointerDown.norm.x,
            state.pointerDown.norm.y,
            pt.x,
            pt.y
          )
        );
        const merged = Array.from(new Set([...state.pointerDown.baseTiles, ...boxTiles])).sort(
          (a, b) => a - b
        );
        state.selectedTiles = merged;
        syncRedactStudio();
      }
      return;
    }

    const hovered = findTileAtPoint(pt.x, pt.y);
    if (hovered !== state.hoveredTile) {
      state.hoveredTile = hovered;
      renderTileOverlay();
    }
  });

  el.redactStage.addEventListener("pointerleave", () => {
    if (!state.pointerDown && state.hoveredTile !== null) {
      state.hoveredTile = null;
      renderTileOverlay();
    }
  });

  el.redactStage.addEventListener("pointerdown", (ev) => {
    if (state.hasRedacted || !state.wasmReady || ev.target.closest("#onphoto-redact-target")) {
      return;
    }
    el.redactStage.setPointerCapture(ev.pointerId);
    const norm = getNormalizedPoint(ev.clientX, ev.clientY);
    state.pointerDown = {
      clientX: ev.clientX,
      clientY: ev.clientY,
      norm,
      baseTiles: [...state.selectedTiles],
    };
    state.isDragging = false;
  });

  const endPointer = (ev) => {
    if (!state.pointerDown) {
      return;
    }
    if (!state.isDragging) {
      const pt = getNormalizedPoint(ev.clientX, ev.clientY);
      const tile = findTileAtPoint(pt.x, pt.y);
      if (tile !== null) {
        const set = new Set(state.selectedTiles);
        if (set.has(tile)) {
          set.delete(tile);
        } else {
          set.add(tile);
        }
        state.selectedTiles = Array.from(set).sort((a, b) => a - b);
        syncRedactStudio();
      }
    }
    el.dragSelection.classList.add("hidden");
    state.pointerDown = null;
    state.isDragging = false;
  };

  el.redactStage.addEventListener("pointerup", endPointer);
  el.redactStage.addEventListener("pointercancel", () => {
    el.dragSelection.classList.add("hidden");
    state.pointerDown = null;
    state.isDragging = false;
  });

  function updateDragRect(a, b) {
    const x0 = Math.min(a.x, b.x);
    const x1 = Math.max(a.x, b.x);
    const y0 = Math.min(a.y, b.y);
    const y1 = Math.max(a.y, b.y);
    el.dragSelection.style.left = `${(x0 * 100).toFixed(3)}%`;
    el.dragSelection.style.top = `${(y0 * 100).toFixed(3)}%`;
    el.dragSelection.style.width = `${((x1 - x0) * 100).toFixed(3)}%`;
    el.dragSelection.style.height = `${((y1 - y0) * 100).toFixed(3)}%`;
  }

  el.btnGrabRedacted.addEventListener("click", () => {
    if (!state.wasmReady) {
      return;
    }
    if (!state.hasRedacted) {
      triggerPresetCodeRedaction();
    }
    if (state.redactedBlobUrl) {
      const a = document.createElement("a");
      a.href = state.redactedBlobUrl;
      a.download = "espercam-redacted.jpg";
      document.body.appendChild(a);
      a.click();
      a.remove();
    }
  });

  const handleCustomFile = async (file) => {
    if (!file || !state.wasmReady) {
      return;
    }
    if (file.size > MAX_UPLOAD_BYTES) {
      (revealTimers.get(el.customPanel) || []).forEach(clearTimeout);
      el.customPanel.classList.remove("hidden");
      el.customFileName.textContent = file.name;
      el.customFileMeta.textContent = `${(file.size / (1024 * 1024)).toFixed(1)} MB`;
      el.customVerdictBanner.className = "verdict-bar warning";
      el.customVerdictCode.textContent = "SIZE LIMIT";
      el.customVerdictBadge.textContent = "File Too Large";
      el.customVerdictHeadline.textContent = "Select a JPEG, MP4, or ZIP file under 50 MB.";
      return;
    }

    const rawBytes = new Uint8Array(await file.arrayBuffer());
    let bytes = rawBytes;
    let displayName = file.name;
    let displaySize = file.size;

    if (isZipBytes(rawBytes) || file.name.toLowerCase().endsWith(".zip")) {
      try {
        const extracted = await extractMediaFromZip(rawBytes);
        bytes = extracted.bytes;
        displayName = extracted.name;
        displaySize = extracted.bytes.length;
      } catch (err) {
        (revealTimers.get(el.customPanel) || []).forEach(clearTimeout);
        el.customPanel.classList.remove("hidden");
        el.customFileName.textContent = file.name;
        el.customFileMeta.textContent =
          file.size >= 1024 * 1024
            ? `${(file.size / (1024 * 1024)).toFixed(1)} MB`
            : `${(file.size / 1024).toFixed(1)} KB`;
        el.customTiming.textContent = "—";
        el.customPreviewImg.classList.add("hidden");
        el.customPreviewPlaceholder.classList.add("hidden");
        el.customVerdictBanner.className = "verdict-bar warning";
        el.customVerdictCode.textContent = "ZIP ERROR";
        el.customVerdictBadge.textContent = "Could Not Open ZIP";
        el.customVerdictHeadline.textContent =
          err instanceof Error ? err.message : "Could not extract media from this ZIP file.";
        for (const row of [el.customItemIntegrity, el.customItemPhysical, el.customItemTimestamp, el.customItemCrypto]) {
          row.className = "check-row muted";
          const val = row.querySelector(".check-val");
          if (val) {
            val.textContent = "—";
          }
        }
        el.customRawJson.textContent = "{}";
        state.customBytes = null;
        state.customFileName = null;
        state.customFileSize = 0;
        return;
      }
    }

    state.customFileName = displayName;
    state.customFileSize = displaySize;
    state.customBytes = bytes;

    const prevPreviewUrl = el.customPreviewImg.dataset.objectUrl;
    if (prevPreviewUrl) {
      URL.revokeObjectURL(prevPreviewUrl);
      delete el.customPreviewImg.dataset.objectUrl;
    }

    if (bytes.length >= 2 && bytes[0] === 0xff && bytes[1] === 0xd8) {
      const blob = new Blob([bytes], { type: "image/jpeg" });
      const url = URL.createObjectURL(blob);
      el.customPreviewImg.src = url;
      el.customPreviewImg.dataset.objectUrl = url;
      el.customPreviewImg.classList.remove("hidden");
      el.customPreviewPlaceholder.classList.add("hidden");
    } else {
      el.customPreviewImg.classList.add("hidden");
      el.customPreviewPlaceholder.classList.remove("hidden");
    }

    renderCustomFileReport();
  };

  el.dropzone.addEventListener("click", () => el.fileInput.click());
  el.dropzone.addEventListener("keydown", (ev) => {
    if (ev.key === "Enter" || ev.key === " ") {
      ev.preventDefault();
      el.fileInput.click();
    }
  });
  el.fileInput.addEventListener("change", () => {
    if (el.fileInput.files && el.fileInput.files[0]) {
      handleCustomFile(el.fileInput.files[0]);
      el.fileInput.value = "";
    }
  });
  el.dropzone.addEventListener("dragover", (ev) => {
    ev.preventDefault();
    el.dropzone.classList.add("drag-over");
  });
  el.dropzone.addEventListener("dragleave", () => {
    el.dropzone.classList.remove("drag-over");
  });
  el.dropzone.addEventListener("drop", (ev) => {
    ev.preventDefault();
    el.dropzone.classList.remove("drag-over");
    if (ev.dataTransfer && ev.dataTransfer.files && ev.dataTransfer.files[0]) {
      handleCustomFile(ev.dataTransfer.files[0]);
    }
  });
  el.chkAllowTestRoots.addEventListener("change", () => {
    if (state.customBytes) {
      renderCustomFileReport();
    }
  });
  el.btnClearCustom.addEventListener("click", () => {
    state.customBytes = null;
    state.customFileName = null;
    el.customPanel.classList.add("hidden");
  });
}

function bindHeroPhone() {
  const scenePill = document.getElementById("phone-scene-pill");
  const sceneDetail = document.getElementById("phone-scene-detail");
  const shutterBtn = document.getElementById("phone-shutter-btn");
  const flashEl = document.getElementById("phone-flash");
  const sealedToast = document.getElementById("phone-sealed-toast");
  const viewfinder = document.getElementById("phone-viewfinder");
  const reticle = document.getElementById("phone-reticle");

  if (!shutterBtn || !viewfinder) {
    return;
  }

  let toastTimer = null;

  if (scenePill && sceneDetail) {
    scenePill.addEventListener("click", (ev) => {
      ev.stopPropagation();
      sceneDetail.classList.toggle("hidden");
    });
  }

  viewfinder.addEventListener("click", (ev) => {
    if (ev.target.closest("button") || ev.target.closest("a")) {
      return;
    }
    const rect = viewfinder.getBoundingClientRect();
    if (rect.width <= 0 || rect.height <= 0 || !reticle) {
      return;
    }
    const xPct = Math.min(86, Math.max(14, ((ev.clientX - rect.left) / rect.width) * 100));
    const yPct = Math.min(82, Math.max(18, ((ev.clientY - rect.top) / rect.height) * 100));
    reticle.style.left = `${xPct.toFixed(1)}%`;
    reticle.style.top = `${yPct.toFixed(1)}%`;
    reticle.classList.add("pulse");
    setTimeout(() => reticle.classList.remove("pulse"), 180);
    if (sceneDetail) {
      sceneDetail.classList.add("hidden");
    }
  });

  shutterBtn.addEventListener("click", () => {
    shutterBtn.classList.add("pressing");
    setTimeout(() => shutterBtn.classList.remove("pressing"), 110);

    if (flashEl) {
      flashEl.classList.add("active");
      requestAnimationFrame(() => {
        setTimeout(() => flashEl.classList.remove("active"), 45);
      });
    }

    if (sealedToast) {
      sealedToast.classList.remove("hidden");
      if (toastTimer) {
        clearTimeout(toastTimer);
      }
      toastTimer = setTimeout(() => {
        sealedToast.classList.add("hidden");
      }, 5500);
    }
  });
}

async function bootstrap() {
  bindHeroPhone();
  bindEvents();
  try {
    await init();
    state.wasmReady = true;
    el.wasmStatusText.textContent = "Rust WASM · Offline Ready";
    el.wasmPill.className = "engine-readout ready";

    const [cfgRes, origBytes, altBytes, spoofBytes] = await Promise.all([
      fetch("./samples/samples.json").then((r) => r.json()),
      fetchBytes("./samples/original.jpg"),
      fetchBytes("./samples/altered.jpg"),
      fetchBytes("./samples/screen_spoof.jpg"),
    ]);

    state.config = cfgRes;
    state.buffers.original = origBytes;
    state.buffers.altered = altBytes;
    state.buffers.screen_spoof = spoofBytes;
    state.redactCurrentBytes = new Uint8Array(origBytes);
    state.redactOriginalGrid = JSON.parse(jpeg_tile_grid_json(origBytes));

    syncRedactStudio();
    observeReportCards();
  } catch (err) {
    el.wasmStatusText.textContent = "WASM Load Error";
    el.wasmPill.className = "engine-readout error";
    for (const card of document.querySelectorAll("[data-report]")) {
      const banner = card.querySelector('[data-field="banner"]');
      const badge = card.querySelector('[data-field="badge"]');
      const headline = card.querySelector('[data-field="headline"]');
      if (banner) {
        banner.className = "verdict-bar tampered";
      }
      if (badge) {
        badge.textContent = "WebAssembly Unavailable";
      }
      if (headline) {
        headline.textContent = `Serve web/ over HTTP(S), e.g. python3 -m http.server 8080 --directory web (${err})`;
      }
    }
  }
}

bootstrap();
