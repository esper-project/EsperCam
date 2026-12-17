import init, {
  box_to_tiles_json,
  jpeg_tile_grid_json,
  redact_jpeg_tiles_wasm,
  verify_media_json,
} from "./pkg/esper_wasm.js";

const MAX_UPLOAD_BYTES = 50 * 1024 * 1024;
const CLICK_DRAG_THRESHOLD_PX = 6;

const state = {
  wasmReady: false,
  config: null,
  activeTab: "original",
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
  customBytes: null,
};

const el = {
  wasmPill: document.getElementById("wasm-status-pill"),
  wasmStatusText: document.getElementById("wasm-status-text"),
  tabButtons: Array.from(document.querySelectorAll(".scenario-tab")),
  viewerTitle: document.getElementById("viewer-title"),
  viewerCaption: document.getElementById("viewer-caption"),
  spoofFlowPill: document.getElementById("spoof-flow-pill"),
  canvasStage: document.getElementById("canvas-stage"),
  stageImg: document.getElementById("stage-img"),
  tileOverlay: document.getElementById("tile-grid-overlay"),
  dragSelection: document.getElementById("drag-selection"),
  compareStage: document.getElementById("compare-stage"),
  compareBeforeWrap: document.getElementById("compare-before-wrap"),
  compareDivider: document.getElementById("compare-divider"),
  compareSlider: document.getElementById("compare-slider"),
  redactControls: document.getElementById("redact-controls"),
  btnPresetRedact: document.getElementById("btn-preset-redact"),
  btnApplyRedact: document.getElementById("btn-apply-redact"),
  btnClearSelection: document.getElementById("btn-clear-selection"),
  btnResetRedact: document.getElementById("btn-reset-redact"),
  btnDownloadRedacted: document.getElementById("btn-download-redacted"),
  redactSelectionInfo: document.getElementById("redact-selection-info"),
  gridToggleWrap: document.getElementById("grid-toggle-wrap"),
  chkShowGrid: document.getElementById("chk-show-grid"),
  verifyTiming: document.getElementById("verify-timing"),
  verdictBanner: document.getElementById("verdict-banner"),
  verdictIcon: document.getElementById("verdict-icon"),
  verdictBadge: document.getElementById("verdict-badge"),
  verdictHeadline: document.getElementById("verdict-headline"),
  itemIntegrity: document.getElementById("item-integrity"),
  itemPhysical: document.getElementById("item-physical"),
  itemTimestamp: document.getElementById("item-timestamp"),
  itemCrypto: document.getElementById("item-crypto"),
  rowIntegrity: document.getElementById("row-integrity"),
  rowPhysical: document.getElementById("row-physical"),
  rowTimestamp: document.getElementById("row-timestamp"),
  rowCrypto: document.getElementById("row-crypto"),
  betaRootNote: document.getElementById("beta-root-note"),
  rawJsonOutput: document.getElementById("raw-json-output"),
  dropzone: document.getElementById("dropzone"),
  fileInput: document.getElementById("file-input"),
  chkAllowTestRoots: document.getElementById("chk-allow-test-roots"),
};

async function fetchBytes(url) {
  const res = await fetch(url);
  if (!res.ok) {
    throw new Error(`Failed to fetch ${url} (HTTP ${res.status})`);
  }
  return new Uint8Array(await res.arrayBuffer());
}

function formatUtcTimestamp(iso) {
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
  const ss = String(d.getUTCSeconds()).padStart(2, "0");
  return `${day} ${mon} ${yr}, ${hh}:${mm}:${ss} UTC`;
}

function setCheckStatus(itemEl, stateName, symbol, text) {
  itemEl.className = `check-item ${stateName}`;
  const dot = itemEl.querySelector(".check-dot");
  const val = itemEl.querySelector(".check-val");
  if (dot) {
    dot.textContent = symbol;
  }
  if (val) {
    val.textContent = text;
  }
}

function setStageImageBytes(bytes, mode = "auto") {
  const blob = new Blob([bytes], { type: "image/jpeg" });
  const nextUrl = URL.createObjectURL(blob);
  const prevUrl = el.stageImg.dataset.objectUrl;

  el.stageImg.onload = () => {
    if (mode === "spoof-landscape") {
      el.canvasStage.style.aspectRatio = "";
      el.canvasStage.classList.remove("portrait");
      el.canvasStage.classList.add("spoof-landscape");
      return;
    }
    el.canvasStage.classList.remove("spoof-landscape");
    if (el.stageImg.naturalWidth > 0 && el.stageImg.naturalHeight > 0) {
      const isPortrait = el.stageImg.naturalHeight > el.stageImg.naturalWidth;
      el.canvasStage.style.aspectRatio = `${el.stageImg.naturalWidth} / ${el.stageImg.naturalHeight}`;
      el.canvasStage.classList.toggle("portrait", isPortrait);
    }
  };

  if (mode === "spoof-landscape") {
    el.canvasStage.style.aspectRatio = "";
    el.canvasStage.classList.remove("portrait");
    el.canvasStage.classList.add("spoof-landscape");
  } else {
    el.canvasStage.classList.remove("spoof-landscape");
  }

  el.stageImg.classList.remove("hidden");
  el.stageImg.src = nextUrl;
  el.stageImg.dataset.objectUrl = nextUrl;
  if (prevUrl) {
    URL.revokeObjectURL(prevUrl);
  }
}

function runVerifyAndRender(bytes, allowTestRoots, options = {}) {
  if (!state.wasmReady || !bytes) {
    return;
  }
  const t0 = performance.now();
  const reportJson = verify_media_json(bytes, allowTestRoots);
  const elapsedMs = Math.max(1, Math.round(performance.now() - t0));
  const report = JSON.parse(reportJson);
  renderReport(report, elapsedMs, options);
}

function renderReport(report, elapsedMs, options = {}) {
  el.verifyTiming.textContent = `Verified locally in ${elapsedMs} ms`;
  el.rawJsonOutput.textContent = JSON.stringify(report, null, 2);

  const auth = report.authenticity_status;
  const tel = report.telemetry_evaluation ? report.telemetry_evaluation.overall_verdict : null;
  const failure = report.failure_reason || "";
  const isStrictDevKeyRejection =
    options.isCustomFile &&
    !options.allowTestRoots &&
    auth === "TAMPERED_INVALID" &&
    failure.includes("--allow-test-roots");
  const isSpoofFlagged = auth === "VERIFIED_EXACT" && tel === "PLANAR_CONSISTENT";

  el.verdictBanner.className = "verdict-card";

  if (isStrictDevKeyRejection) {
    el.verdictBanner.classList.add("warning");
    el.verdictIcon.textContent = "!";
    el.verdictBadge.textContent = "Beta Signing Key (Strict Mode)";
    el.verdictHeadline.textContent =
      "This file was captured with an EsperCam beta/development device key, which strict production mode rejects by default. Tick “Accept beta/dev signing keys” below to inspect it.";
  } else if (isSpoofFlagged) {
    el.verdictBanner.classList.add("warning");
    el.verdictIcon.textContent = "!";
    el.verdictBadge.textContent = "Screen Spoof Flagged";
    el.verdictHeadline.textContent =
      "Taken inside the EsperCam app (so the shutter signature passed)—but 3D depth sensors saw a flat 2D surface instead of a real room.";
  } else if (auth === "VERIFIED_EXACT") {
    el.verdictBanner.classList.add("verified");
    el.verdictIcon.textContent = "\u2713";
    el.verdictBadge.textContent = "Authentic EsperCam Capture";
    el.verdictHeadline.textContent =
      "Captured in the EsperCam app. Every pixel matches the cryptographic seal created at the moment the shutter was pressed.";
  } else if (auth === "VERIFIED_REDACTED_EXACT") {
    el.verdictBanner.classList.add("verified");
    el.verdictIcon.textContent = "\u2713";
    el.verdictBadge.textContent = "Authentic — Selectively Redacted";
    el.verdictHeadline.textContent =
      "Captured in EsperCam and selectively redacted. Wiped blocks are permanently gone while the original shutter seal still proves every untouched block.";
  } else if (auth === "VERIFIED_INCOMPLETE") {
    el.verdictBanner.classList.add("warning");
    el.verdictIcon.textContent = "!";
    el.verdictBadge.textContent = "Authentic (Incomplete Recording)";
    el.verdictHeadline.textContent =
      "Present segments verify cleanly against the EsperCam session seal, though recording ended before final closure.";
  } else if (auth === "TAMPERED_INVALID") {
    el.verdictBanner.classList.add("tampered");
    el.verdictIcon.textContent = "\u2715";
    el.verdictBadge.textContent = "Edited Outside EsperCam — Seal Broken";
    el.verdictHeadline.textContent =
      "The image pixels no longer match the shutter seal created in EsperCam. Even with the original proof reattached, verification fails.";
  } else {
    el.verdictBanner.classList.add("neutral");
    el.verdictIcon.textContent = "\u2014";
    el.verdictBadge.textContent = "Not Captured in EsperCam (No Seal Found)";
    el.verdictHeadline.textContent =
      "This is an ordinary unsigned photo (or an editor stripped its metadata). EsperCam does not guess with AI—proof only exists when shot inside the EsperCam app.";
  }

  // Row 1: Pixel Integrity
  if (auth === "VERIFIED_EXACT") {
    setCheckStatus(el.itemIntegrity, "ok", "\u2713", "Original pixels 100% intact");
  } else if (auth === "VERIFIED_REDACTED_EXACT") {
    const count =
      report.redaction_map && report.redaction_map.length > 0
        ? report.redaction_map[0].redacted_tiles.length
        : 0;
    const kept = Math.max(0, 64 - count);
    setCheckStatus(
      el.itemIntegrity,
      "ok",
      "\u2713",
      `${count} blocks wiped · ${kept} of 64 proven untouched`
    );
  } else if (isStrictDevKeyRejection) {
    setCheckStatus(el.itemIntegrity, "warn", "!", "Not evaluated until beta key is permitted");
  } else if (auth === "TAMPERED_INVALID") {
    setCheckStatus(el.itemIntegrity, "fail", "\u2715", "Image modified after capture");
  } else if (auth === "VERIFIED_INCOMPLETE") {
    setCheckStatus(el.itemIntegrity, "warn", "!", "Truncated session");
  } else {
    setCheckStatus(el.itemIntegrity, "muted", "\u2014", "Unverified file");
  }

  // Row 2: 3D Scene Depth
  if (tel === "3D_VERIFIED") {
    setCheckStatus(el.itemPhysical, "ok", "\u2713", "Real 3D room depth confirmed");
  } else if (tel === "PLANAR_CONSISTENT") {
    setCheckStatus(el.itemPhysical, "warn", "!", "Flat 2D surface detected (screen or print)");
  } else if (tel === "INCONCLUSIVE") {
    setCheckStatus(el.itemPhysical, "muted", "\u2014", "Inconclusive depth signal");
  } else if (tel === "TELEMETRY_ABSENT") {
    setCheckStatus(el.itemPhysical, "muted", "\u2014", "No depth telemetry recorded");
  } else {
    setCheckStatus(el.itemPhysical, "muted", "\u2014", "Untrusted (seal failed)");
  }

  // Row 3: Capture Time
  const tb = report.time_bounds || {};
  const prettyMax = formatUtcTimestamp(tb.t_max_iso);
  const prettyMin = formatUtcTimestamp(tb.t_min_iso);
  if (tb.verified_offline && prettyMax) {
    setCheckStatus(el.itemTimestamp, "ok", "\u2713", `${prettyMax} (verified offline)`);
  } else if (prettyMax) {
    setCheckStatus(el.itemTimestamp, "ok", "\u2713", `${prettyMax} (test TSA)`);
  } else if (prettyMin) {
    setCheckStatus(el.itemTimestamp, "muted", "\u2014", `${prettyMin}`);
  } else {
    setCheckStatus(el.itemTimestamp, "muted", "\u2014", "Untrusted or absent");
  }

  // Row 4: Camera Signature
  if (auth === "VERIFIED_EXACT" || auth === "VERIFIED_REDACTED_EXACT" || auth === "VERIFIED_INCOMPLETE") {
    const isPq = report.pq_protection && report.pq_protection !== "NONE";
    const algLabel = isPq ? "Hybrid P-256 + ML-DSA-65" : "Classical signature";
    const root = report.hardware_trust_root;
    if (root === "APPLE_SEP_ATTESTED") {
      setCheckStatus(el.itemCrypto, "ok", "\u2713", `Valid · Apple Secure Enclave · ${algLabel}`);
    } else if (root === "SOFTWARE_MOCK_ROOT" || root === "UNKNOWN_UNTRUSTED") {
      const rootLabel = root === "SOFTWARE_MOCK_ROOT" ? "Dev test root" : "Unverified dev root";
      setCheckStatus(el.itemCrypto, "ok", "\u2713", `Valid (${rootLabel}) · ${algLabel}`);
    } else {
      setCheckStatus(el.itemCrypto, "ok", "\u2713", `Valid · ${algLabel}`);
    }
  } else if (isStrictDevKeyRejection) {
    setCheckStatus(el.itemCrypto, "warn", "!", "Development signing key blocked in strict mode");
  } else if (auth === "TAMPERED_INVALID") {
    setCheckStatus(el.itemCrypto, "fail", "\u2715", "Digest mismatch against camera seal");
  } else {
    setCheckStatus(el.itemCrypto, "muted", "\u2014", "No EsperCam shutter seal");
  }

  if (options.contextNote) {
    el.betaRootNote.innerHTML = options.contextNote;
  }
}

function renderTileOverlay() {
  const grid = state.redactOriginalGrid;
  if (!grid || !grid.tiles) {
    el.tileOverlay.innerHTML = "";
    return;
  }
  const selectedSet = new Set(state.selectedTiles);
  el.tileOverlay.innerHTML = "";
  for (const t of grid.tiles) {
    const cell = document.createElement("div");
    cell.className = "tile-cell";
    if (selectedSet.has(t.tile)) {
      cell.classList.add(state.hasRedacted ? "redacted" : "selected");
    } else if (!state.hasRedacted && state.hoveredTile === t.tile) {
      cell.classList.add("hovered");
    }
    cell.style.left = `${(t.norm_x0 * 100).toFixed(4)}%`;
    cell.style.top = `${(t.norm_y0 * 100).toFixed(4)}%`;
    cell.style.width = `${((t.norm_x1 - t.norm_x0) * 100).toFixed(4)}%`;
    cell.style.height = `${((t.norm_y1 - t.norm_y0) * 100).toFixed(4)}%`;
    el.tileOverlay.appendChild(cell);
  }
}

function syncRedactToolbar() {
  const count = state.selectedTiles.length;
  if (state.hasRedacted) {
    el.btnPresetRedact.classList.add("hidden");
    el.btnApplyRedact.classList.add("hidden");
    el.btnClearSelection.classList.add("hidden");
    el.btnResetRedact.classList.remove("hidden");
    el.btnDownloadRedacted.classList.remove("hidden");
    el.gridToggleWrap.classList.remove("hidden");
    el.tileOverlay.classList.toggle("hidden", !el.chkShowGrid.checked);
    el.canvasStage.classList.remove("redact-interactive");
    el.redactSelectionInfo.innerHTML = `<strong>${count} of 64 blocks wiped.</strong> Click <em>Reset to Original</em> to try redacting another spot (like the mug or laptop).`;
  } else {
    el.btnPresetRedact.classList.remove("hidden");
    el.btnResetRedact.classList.add("hidden");
    el.btnDownloadRedacted.classList.add("hidden");
    el.gridToggleWrap.classList.add("hidden");
    el.tileOverlay.classList.remove("hidden");
    el.canvasStage.classList.add("redact-interactive");

    if (count > 0) {
      el.btnApplyRedact.textContent = `Wipe ${count} Selected Block${count === 1 ? "" : "s"}`;
      el.btnApplyRedact.classList.remove("hidden");
      el.btnClearSelection.classList.remove("hidden");
      el.redactSelectionInfo.innerHTML = `<strong>${count} block${count === 1 ? "" : "s"} selected</strong> — click blocks to toggle, or press <em>Wipe ${count} Selected Block${count === 1 ? "" : "s"}</em>.`;
    } else {
      el.btnApplyRedact.classList.add("hidden");
      el.btnClearSelection.classList.add("hidden");
      el.redactSelectionInfo.innerHTML =
        "Click <strong>Auto-Redact Secret Code</strong> for a 1-click demo, or click/drag across any part of the photo.";
    }
  }
  renderTileOverlay();
}

function executeRedaction(tiles) {
  if (!state.wasmReady || !tiles || tiles.length === 0) {
    return;
  }
  try {
    const sorted = Array.from(new Set(tiles)).sort((a, b) => a - b);
    const redactedBytes = redact_jpeg_tiles_wasm(
      state.buffers.original,
      new Uint8Array(sorted)
    );
    state.redactCurrentBytes = redactedBytes;
    state.selectedTiles = sorted;
    state.hasRedacted = true;
    state.hoveredTile = null;
    el.chkShowGrid.checked = false;
    el.dragSelection.classList.add("hidden");

    if (state.redactedBlobUrl) {
      URL.revokeObjectURL(state.redactedBlobUrl);
    }
    const blob = new Blob([redactedBytes], { type: "image/jpeg" });
    state.redactedBlobUrl = URL.createObjectURL(blob);
    el.btnDownloadRedacted.href = state.redactedBlobUrl;

    setStageImageBytes(redactedBytes, "auto");
    syncRedactToolbar();
    runVerifyAndRender(redactedBytes, true, {
      contextNote:
        "Redacted directly inside your browser via Rust WebAssembly. Download the new <code>.jpg</code> and drop it below to confirm it verifies independently.",
    });
  } catch (err) {
    el.redactSelectionInfo.textContent = `Redaction error: ${err}`;
  }
}

function switchTab(tabId) {
  state.activeTab = tabId;
  for (const btn of el.tabButtons) {
    const active = btn.dataset.tab === tabId;
    btn.classList.toggle("active", active);
    btn.setAttribute("aria-selected", active ? "true" : "false");
  }

  const samples = state.config ? state.config.samples : null;

  el.canvasStage.classList.remove("hidden", "redact-interactive", "spoof-landscape");
  el.compareStage.classList.add("hidden");
  el.redactControls.classList.add("hidden");
  el.tileOverlay.classList.add("hidden");
  el.dragSelection.classList.add("hidden");
  el.spoofFlowPill.classList.add("hidden");

  if (tabId === "original") {
    el.viewerTitle.textContent = samples ? samples.original.title : "Authentic iPhone Capture";
    el.viewerCaption.textContent = samples ? samples.original.caption : "";
    setStageImageBytes(state.buffers.original, "auto");
    runVerifyAndRender(state.buffers.original, true, {
      contextNote:
        "Real iPhone beta capture with a production offline RFC 3161 timestamp. Uses a development device key while Apple App Attest X.509 validation is finalized.",
    });
  } else if (tabId === "redact") {
    el.viewerTitle.textContent = "Selective In-Browser Redaction";
    el.viewerCaption.textContent =
      "Hide the handwritten secret code without invalidating the rest of the scene. The wiped JPEG coefficients and Merkle salts are removed permanently.";
    el.redactControls.classList.remove("hidden");
    setStageImageBytes(state.redactCurrentBytes, "auto");
    syncRedactToolbar();
    runVerifyAndRender(state.redactCurrentBytes, true, {
      contextNote: state.hasRedacted
        ? "Redacted directly inside your browser via Rust WebAssembly. The original camera signature still proves the laptop, desk, and mug are genuine."
        : "Pick an area to wipe—either use the 1-click preset or click/drag any blocks on the photo.",
    });
  } else if (tabId === "altered") {
    el.viewerTitle.textContent = samples ? samples.altered.title : "Post-Capture Forgery";
    el.viewerCaption.textContent = samples ? samples.altered.caption : "";
    el.canvasStage.classList.add("hidden");
    el.compareStage.classList.remove("hidden");
    runVerifyAndRender(state.buffers.altered, true, {
      contextNote:
        "Diagnostic: <code>Leaf 1 &amp; tile digest mismatch</code>. Most editors strip the proof outright; even copying the original proof back onto the altered image fails closed.",
    });
  } else if (tabId === "spoof") {
    el.viewerTitle.textContent = samples ? samples.screen_spoof.title : "The Screen-Spoof Attack";
    el.viewerCaption.textContent = samples ? samples.screen_spoof.caption : "";
    el.spoofFlowPill.classList.remove("hidden");
    setStageImageBytes(state.buffers.screen_spoof, "spoof-landscape");
    runVerifyAndRender(state.buffers.screen_spoof, true, {
      contextNote:
        "EsperCam separates camera authentication from physical 3D scene geometry—catching analog-hole photos of screens or printouts that pure digital signatures miss.",
    });
  }
}

function getNormalizedPoint(clientX, clientY) {
  const rect = el.canvasStage.getBoundingClientRect();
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

function bindEvents() {
  for (const btn of el.tabButtons) {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab));
  }

  el.compareSlider.addEventListener("input", () => {
    const pct = Number(el.compareSlider.value);
    el.compareBeforeWrap.style.clipPath = `inset(0 ${100 - pct}% 0 0)`;
    el.compareDivider.style.left = `${pct}%`;
  });

  el.chkShowGrid.addEventListener("change", () => {
    if (state.activeTab === "redact" && state.hasRedacted) {
      el.tileOverlay.classList.toggle("hidden", !el.chkShowGrid.checked);
    }
  });

  // Hover highlight + click-to-toggle + drag-rectangle selection on Tab 2
  el.canvasStage.addEventListener("pointermove", (ev) => {
    if (state.activeTab !== "redact" || state.hasRedacted || !state.wasmReady) {
      return;
    }
    const pt = getNormalizedPoint(ev.clientX, ev.clientY);

    if (state.pointerDown) {
      const dx = ev.clientX - state.pointerDown.clientX;
      const dy = ev.clientY - state.pointerDown.clientY;
      if (!state.isDragging && Math.hypot(dx, dy) >= CLICK_DRAG_THRESHOLD_PX) {
        state.isDragging = true;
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
        syncRedactToolbar();
      }
      return;
    }

    const hovered = findTileAtPoint(pt.x, pt.y);
    if (hovered !== state.hoveredTile) {
      state.hoveredTile = hovered;
      renderTileOverlay();
    }
  });

  el.canvasStage.addEventListener("pointerleave", () => {
    if (!state.pointerDown && state.hoveredTile !== null) {
      state.hoveredTile = null;
      renderTileOverlay();
    }
  });

  el.canvasStage.addEventListener("pointerdown", (ev) => {
    if (state.activeTab !== "redact" || state.hasRedacted || !state.wasmReady) {
      return;
    }
    el.canvasStage.setPointerCapture(ev.pointerId);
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
      // Short click: toggle individual block on/off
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
        syncRedactToolbar();
      }
    }
    el.dragSelection.classList.add("hidden");
    state.pointerDown = null;
    state.isDragging = false;
  };

  el.canvasStage.addEventListener("pointerup", endPointer);
  el.canvasStage.addEventListener("pointercancel", () => {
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

  // 1-Click Instant Preset Redaction
  el.btnPresetRedact.addEventListener("click", () => {
    if (!state.wasmReady || state.hasRedacted) {
      return;
    }
    const box = state.config.samples.original.preset_redact_box;
    const tiles = JSON.parse(
      box_to_tiles_json(state.buffers.original, box.x0, box.y0, box.x1, box.y1)
    );
    executeRedaction(tiles);
  });

  // Wipe Custom Selection
  el.btnApplyRedact.addEventListener("click", () => {
    if (!state.wasmReady || state.selectedTiles.length === 0 || state.hasRedacted) {
      return;
    }
    executeRedaction(state.selectedTiles);
  });

  // Clear Unapplied Selection
  el.btnClearSelection.addEventListener("click", () => {
    state.selectedTiles = [];
    syncRedactToolbar();
  });

  // Reset Redacted Photo Back to Original
  el.btnResetRedact.addEventListener("click", () => {
    state.redactCurrentBytes = new Uint8Array(state.buffers.original);
    state.hasRedacted = false;
    state.selectedTiles = [];
    el.chkShowGrid.checked = false;
    setStageImageBytes(state.redactCurrentBytes, "auto");
    syncRedactToolbar();
    runVerifyAndRender(state.redactCurrentBytes, true, {
      contextNote:
        "Reset to the original signed photo. Click or drag across any area—like the BBC News screen or the mug—and press <em>Wipe Selected Blocks</em>.",
    });
  });

  // Custom File Verification
  const handleCustomFile = async (file) => {
    if (!file || !state.wasmReady) {
      return;
    }
    if (file.size > MAX_UPLOAD_BYTES) {
      el.verdictBanner.className = "verdict-card warning";
      el.verdictIcon.textContent = "!";
      el.verdictBadge.textContent = "File Too Large";
      el.verdictHeadline.textContent = "Choose a JPEG or MP4 file under 50 MB.";
      return;
    }
    const bytes = new Uint8Array(await file.arrayBuffer());
    state.customFileName = file.name;
    state.customBytes = bytes;

    for (const btn of el.tabButtons) {
      btn.classList.remove("active");
      btn.setAttribute("aria-selected", "false");
    }

    el.viewerTitle.textContent = `Local File · ${file.name}`;
    el.viewerCaption.textContent = `Inspected offline in your browser (${(file.size / 1024).toFixed(1)} KB). Zero bytes were transmitted over the network.`;
    el.compareStage.classList.add("hidden");
    el.redactControls.classList.add("hidden");
    el.tileOverlay.classList.add("hidden");
    el.spoofFlowPill.classList.add("hidden");
    el.canvasStage.classList.remove("hidden", "redact-interactive", "spoof-landscape");

    if (bytes.length >= 2 && bytes[0] === 0xff && bytes[1] === 0xd8) {
      setStageImageBytes(bytes, "auto");
    } else {
      el.stageImg.classList.add("hidden");
      el.canvasStage.classList.remove("portrait");
      el.canvasStage.style.aspectRatio = "16 / 9";
    }

    const allowTestRoots = el.chkAllowTestRoots.checked;
    runVerifyAndRender(bytes, allowTestRoots, {
      isCustomFile: true,
      allowTestRoots,
      contextNote: allowTestRoots
        ? `Inspected <code>${file.name}</code> locally with beta/dev signing keys permitted.`
        : `Inspected <code>${file.name}</code> in strict production mode (dev/test roots disabled).`,
    });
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
      const allowTestRoots = el.chkAllowTestRoots.checked;
      runVerifyAndRender(state.customBytes, allowTestRoots, {
        isCustomFile: true,
        allowTestRoots,
        contextNote: allowTestRoots
          ? `Inspected <code>${state.customFileName}</code> locally with beta/dev signing keys permitted.`
          : `Inspected <code>${state.customFileName}</code> in strict production mode (dev/test roots disabled).`,
      });
    }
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
    el.wasmStatusText.textContent = "Rust WASM Verifier Ready";
    el.wasmPill.className = "engine-badge ready";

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

    switchTab("original");
  } catch (err) {
    el.wasmStatusText.textContent = "WASM Load Error";
    el.wasmPill.className = "engine-badge error";
    el.verdictBanner.className = "verdict-card tampered";
    el.verdictIcon.textContent = "\u2715";
    el.verdictBadge.textContent = "WebAssembly Unavailable";
    el.verdictHeadline.textContent = `Serve web/ over HTTP(S), e.g. python3 -m http.server 8080 --directory web (${err})`;
  }
}

bootstrap();
