import init, {
  box_to_tiles_json,
  jpeg_tile_grid_json,
  redact_jpeg_tiles_wasm,
  verify_media_json,
} from "./pkg/esper_wasm.js";

const MAX_UPLOAD_BYTES = 50 * 1024 * 1024;
const CLICK_DRAG_THRESHOLD_PX = 6;
const LAPTOP_SCREEN_BOX = { x0: 0.12, y0: 0.05, x1: 0.70, y1: 0.35 };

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
    options.isCustomFile &&
    !options.allowTestRoots &&
    auth === "TAMPERED_INVALID" &&
    failure.includes("--allow-test-roots");
  const isSpoofFlagged = auth === "VERIFIED_EXACT" && tel === "PLANAR_CONSISTENT";

  let verdictClass = "neutral";
  let code = "UNSIGNED";
  let badge = "No EsperCam Seal Found";
  let headline = "Unsigned file (or metadata stripped by an editor). Proof only exists when shot inside EsperCam.";

  if (isStrictDevKeyRejection) {
    verdictClass = "warning";
    code = "DEV KEY";
    badge = "Beta Signing Key (Strict Mode)";
    headline = "Signed with a beta device key. Enable “Accept pre-release beta signing keys” to inspect.";
  } else if (isSpoofFlagged) {
    verdictClass = "warning";
    code = "2D PLANE";
    badge = "Screen Spoof Flagged";
    headline = "Valid EsperCam signature, but 3D depth telemetry detected a flat 2D screen instead of a real room.";
  } else if (auth === "VERIFIED_EXACT") {
    verdictClass = "verified";
    code = "VERIFIED";
    badge = "Authentic EsperCam Capture";
    headline = "Every pixel matches the cryptographic shutter seal created at capture.";
  } else if (auth === "VERIFIED_REDACTED_EXACT") {
    verdictClass = "verified";
    code = "REDACTED";
    badge = "Authentic · Selectively Redacted";
    headline = "Wiped blocks are zeroed permanently; the original shutter seal still proves every remaining block.";
  } else if (auth === "VERIFIED_INCOMPLETE") {
    verdictClass = "warning";
    code = "PARTIAL";
    badge = "Authentic · Incomplete Session";
    headline = "Present segments verify against the session seal before final stream closure.";
  } else if (auth === "TAMPERED_INVALID") {
    verdictClass = "tampered";
    code = "INVALID";
    badge = "Seal Broken · Digest Mismatch";
    headline = "Image pixels were modified after capture. Verification fails closed.";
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
      crypto = ["ok", `Apple SEP · ${algLabel}`];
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

function verifyIntoCard(reportKey, bytes, allowTestRoots = true, options = {}) {
  const card = document.querySelector(`[data-report="${reportKey}"]`);
  if (!card || !state.wasmReady || !bytes) {
    return;
  }

  const t0 = performance.now();
  const reportJson = verify_media_json(bytes, allowTestRoots);
  const elapsedMs = Math.max(1, Math.round(performance.now() - t0));
  const report = JSON.parse(reportJson);
  const d = evaluateReportData(report, options);

  const timingEl = card.querySelector('[data-field="timing"]');
  const jsonEl = card.querySelector('[data-field="json"]');
  const bannerEl = card.querySelector('[data-field="banner"]');
  const codeEl = card.querySelector('[data-field="code"]');
  const badgeEl = card.querySelector('[data-field="badge"]');
  const headlineEl = card.querySelector('[data-field="headline"]');

  if (timingEl) {
    timingEl.textContent = `${elapsedMs} ms · WASM`;
  }
  if (jsonEl) {
    jsonEl.textContent = JSON.stringify(report, null, 2);
  }
  if (bannerEl) {
    bannerEl.className = `verdict-bar ${d.verdictClass}`;
  }
  if (codeEl) {
    codeEl.textContent = d.code;
  }
  if (badgeEl) {
    badgeEl.textContent = d.badge;
  }
  if (headlineEl) {
    headlineEl.textContent = d.headline;
  }

  setCheckRow(card.querySelector('[data-field="integrity"]'), ...d.integrity);
  setCheckRow(card.querySelector('[data-field="physical"]'), ...d.physical);
  setCheckRow(card.querySelector('[data-field="timestamp"]'), ...d.timestamp);
  setCheckRow(card.querySelector('[data-field="crypto"]'), ...d.crypto);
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
    el.redactSelectionInfo.innerHTML = `<strong>${count} of 64 blocks wiped permanently.</strong> Download this <code>.jpg</code> to test below, or press <em>Reset Photo</em>.`;
    el.redactReportNote.innerHTML =
      "Redacted live in your browser via Rust WebAssembly. Download the new <code>.jpg</code> and test it in the challenge section below.";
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
      el.redactSelectionInfo.innerHTML = `<strong>${count} block${count === 1 ? "" : "s"} selected</strong> — press <em>Wipe ${count} Selected Block${count === 1 ? "" : "s"}</em> above.`;
    } else {
      el.onphotoTarget.classList.remove("hidden");
      el.btnApplyRedact.classList.add("hidden");
      el.btnClearSelection.classList.add("hidden");
      el.redactSelectionInfo.textContent =
        "Click the target on the notebook, or drag across any blocks on the photo.";
    }
    el.redactReportNote.textContent =
      "Currently unredacted (64/64 blocks intact). Wipe an area to puncture the seed tree in WebAssembly.";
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
    el.chkShowGrid.checked = false;
    el.dragSelection.classList.add("hidden");

    if (state.redactedBlobUrl) {
      URL.revokeObjectURL(state.redactedBlobUrl);
    }
    const blob = new Blob([redactedBytes], { type: "image/jpeg" });
    state.redactedBlobUrl = URL.createObjectURL(blob);
    el.btnDownloadRedacted.href = state.redactedBlobUrl;

    setRedactImageBytes(redactedBytes);
    syncRedactStudio();
    verifyIntoCard("redact", redactedBytes, true);

    el.redactReportCard.classList.remove("flash-update");
    void el.redactReportCard.offsetWidth;
    el.redactReportCard.classList.add("flash-update");
    setTimeout(() => el.redactReportCard.classList.remove("flash-update"), 700);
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
  el.customTiming.textContent = `${elapsedMs} ms · WASM`;
  el.customRawJson.textContent = JSON.stringify(report, null, 2);

  const d = evaluateReportData(report, {
    isCustomFile: true,
    allowTestRoots,
  });

  el.customVerdictBanner.className = `verdict-bar ${d.verdictClass}`;
  el.customVerdictCode.textContent = d.code;
  el.customVerdictBadge.textContent = d.badge;
  el.customVerdictHeadline.textContent = d.headline;

  setCheckRow(el.customItemIntegrity, ...d.integrity);
  setCheckRow(el.customItemPhysical, ...d.physical);
  setCheckRow(el.customItemTimestamp, ...d.timestamp);
  setCheckRow(el.customItemCrypto, ...d.crypto);

  el.customPanel.classList.remove("hidden");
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
    verifyIntoCard("redact", state.redactCurrentBytes, true);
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
      el.customPanel.classList.remove("hidden");
      el.customFileName.textContent = file.name;
      el.customFileMeta.textContent = `${(file.size / (1024 * 1024)).toFixed(1)} MB`;
      el.customVerdictBanner.className = "verdict-bar warning";
      el.customVerdictCode.textContent = "SIZE LIMIT";
      el.customVerdictBadge.textContent = "File Too Large";
      el.customVerdictHeadline.textContent = "Select a JPEG or MP4 file under 50 MB.";
      return;
    }

    const bytes = new Uint8Array(await file.arrayBuffer());
    state.customFileName = file.name;
    state.customFileSize = file.size;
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

    verifyIntoCard("original", origBytes, true);
    verifyIntoCard("redact", state.redactCurrentBytes, true);
    verifyIntoCard("altered", altBytes, true);
    verifyIntoCard("spoof", spoofBytes, true);
    syncRedactStudio();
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
