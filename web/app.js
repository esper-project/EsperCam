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
  customRedactTiles: [],
  customRedactGrid: null,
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

  // Exhibit 03 Comparison Slider
  compareBox: document.getElementById("compare-stage"),
  compareBeforeWrap: document.getElementById("compare-before-wrap"),
  compareDivider: document.getElementById("compare-divider"),
  compareSlider: document.getElementById("compare-slider"),

  // Offline File Verifier
  btnGrabRedacted: document.getElementById("btn-grab-redacted"),
  dropzone: document.getElementById("dropzone"),
  fileInput: document.getElementById("file-input"),
  chkAllowTestRoots: document.getElementById("chk-allow-test-roots"),
  customPanel: document.getElementById("custom-result-panel"),
  customResultGrid: document.getElementById("custom-result-grid"),
  customMediaStage: document.getElementById("custom-media-stage"),
  customMediaBox: document.getElementById("custom-media-box"),
  customRedactOverlay: document.getElementById("custom-redact-overlay"),
  customFileName: document.getElementById("custom-file-name"),
  customFileMeta: document.getElementById("custom-file-meta"),
  customTiming: document.getElementById("custom-verify-timing"),
  btnClearCustom: document.getElementById("btn-clear-custom"),
  customPreviewImg: document.getElementById("custom-preview-img"),
  customPreviewVideo: document.getElementById("custom-preview-video"),
  customSealMount: document.getElementById("custom-seal-mount"),
};

async function fetchBytes(url) {
  const res = await fetch(url);
  if (!res.ok) {
    throw new Error(`Failed to fetch ${url} (HTTP ${res.status})`);
  }
  return new Uint8Array(await res.arrayBuffer());
}

// Matches EsperDeviceModel.marketingName in ios/EsperKit/Sources/EsperCore/EsperL1Bridge.swift
const DEVICE_MARKETING_NAMES = {
  "iPhone11,2": "iPhone XS",
  "iPhone11,4": "iPhone XS Max",
  "iPhone11,6": "iPhone XS Max",
  "iPhone11,8": "iPhone XR",
  "iPhone12,1": "iPhone 11",
  "iPhone12,3": "iPhone 11 Pro",
  "iPhone12,5": "iPhone 11 Pro Max",
  "iPhone12,8": "iPhone SE (2nd gen)",
  "iPhone13,1": "iPhone 12 mini",
  "iPhone13,2": "iPhone 12",
  "iPhone13,3": "iPhone 12 Pro",
  "iPhone13,4": "iPhone 12 Pro Max",
  "iPhone14,2": "iPhone 13 Pro",
  "iPhone14,3": "iPhone 13 Pro Max",
  "iPhone14,4": "iPhone 13 mini",
  "iPhone14,5": "iPhone 13",
  "iPhone14,6": "iPhone SE (3rd gen)",
  "iPhone14,7": "iPhone 14",
  "iPhone14,8": "iPhone 14 Plus",
  "iPhone15,2": "iPhone 14 Pro",
  "iPhone15,3": "iPhone 14 Pro Max",
  "iPhone15,4": "iPhone 15",
  "iPhone15,5": "iPhone 15 Plus",
  "iPhone16,1": "iPhone 15 Pro",
  "iPhone16,2": "iPhone 15 Pro Max",
  "iPhone17,1": "iPhone 16 Pro",
  "iPhone17,2": "iPhone 16 Pro Max",
  "iPhone17,3": "iPhone 16",
  "iPhone17,4": "iPhone 16 Plus",
  "iPhone17,5": "iPhone 16e",
  "iPhone18,1": "iPhone 17 Pro",
  "iPhone18,2": "iPhone 17 Pro Max",
  "iPhone18,3": "iPhone 17",
  "iPhone18,4": "iPhone Air",
  x86_64: "iOS Simulator",
  arm64: "iOS Simulator",
};

function deviceMarketingName(identifier) {
  const trimmed = (identifier || "").trim();
  if (!trimmed || trimmed === "UnknownDevice") {
    return "Unknown Device";
  }
  return DEVICE_MARKETING_NAMES[trimmed] || trimmed;
}

// Matches EsperTimeWindowFormatter.formatCapturedWindow in EsperL1Bridge.swift
function formatCapturedWindow(tMinMs, tMaxMs) {
  const fullFmt = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" });
  const timeFmt = new Intl.DateTimeFormat(undefined, { timeStyle: "short" });
  const dayTimeFmt = new Intl.DateTimeFormat(undefined, { month: "short", day: "numeric", hour: "numeric", minute: "2-digit" });

  const minOk = typeof tMinMs === "number" && tMinMs > 0;
  const maxOk = typeof tMaxMs === "number" && tMaxMs > 0;
  if (!minOk) {
    return maxOk ? fullFmt.format(new Date(tMaxMs)) : "Time unavailable";
  }
  const start = new Date(tMinMs);
  if (!maxOk || tMaxMs <= tMinMs || tMaxMs - tMinMs <= 60000) {
    return fullFmt.format(start);
  }
  const end = new Date(tMaxMs);
  const sameDay =
    start.getFullYear() === end.getFullYear() &&
    start.getMonth() === end.getMonth() &&
    start.getDate() === end.getDate();
  if (sameDay) {
    return `${fullFmt.format(start)} – ${timeFmt.format(end)}`;
  }
  if (start.getFullYear() === end.getFullYear()) {
    return `${dayTimeFmt.format(start)} – ${fullFmt.format(end)}`;
  }
  return `${fullFmt.format(start)} – ${fullFmt.format(end)}`;
}

function formatIsoUtc(millis) {
  if (typeof millis !== "number" || millis <= 0) {
    return "Not attached";
  }
  return new Date(millis).toISOString();
}

function formatBasisPoints(bp) {
  const v = typeof bp === "number" ? bp : 0;
  return (v / 10000).toFixed(3);
}

function formatZoomD10(zoomD10) {
  if (typeof zoomD10 !== "number") {
    return "—";
  }
  return `${Math.floor(zoomD10 / 10)}.${zoomD10 % 10}×`;
}

function formatFileSize(bytes) {
  if (bytes >= 1024 * 1024) {
    return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  }
  return `${(bytes / 1024).toFixed(1)} KB`;
}

function createSealIcon(name, sizePx) {
  const ns = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(ns, "svg");
  svg.setAttribute("width", String(sizePx));
  svg.setAttribute("height", String(sizePx));
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("fill", "none");
  svg.setAttribute("stroke", "currentColor");
  svg.setAttribute("stroke-width", "1.95");
  svg.setAttribute("stroke-linecap", "round");
  svg.setAttribute("stroke-linejoin", "round");
  svg.setAttribute("aria-hidden", "true");

  const shapes = {
    "seal-check": [
      ["path", { d: "M12 2.5l2.4 1.6 2.9-.1 1.2 2.6 2.6 1.2-.1 2.9L22.5 13l-1.5 2.4.1 2.9-2.6 1.2-1.2 2.6-2.9-.1L12 23.5l-2.4-1.5-2.9.1-1.2-2.6-2.6-1.2.1-2.9L1.5 13l1.5-2.3-.1-2.9 2.6-1.2 1.2-2.6 2.9.1z", fill: "currentColor", "fill-opacity": "0.18" }],
      ["path", { d: "M8.8 12.6l2.1 2.1 4.4-4.5" }],
    ],
    "shield-check": [
      ["path", { d: "M12 2.5l7.5 3.1v6.2c0 4.6-3.1 8.4-7.5 9.7-4.4-1.3-7.5-5.1-7.5-9.7V5.6L12 2.5z", fill: "currentColor", "fill-opacity": "0.18" }],
      ["path", { d: "M8.8 12.3l2.1 2.1 4.4-4.5" }],
    ],
    "seal-x": [
      ["path", { d: "M12 2.5l2.4 1.6 2.9-.1 1.2 2.6 2.6 1.2-.1 2.9L22.5 13l-1.5 2.4.1 2.9-2.6 1.2-1.2 2.6-2.9-.1L12 23.5l-2.4-1.5-2.9.1-1.2-2.6-2.6-1.2.1-2.9L1.5 13l1.5-2.3-.1-2.9 2.6-1.2 1.2-2.6 2.9.1z", fill: "currentColor", "fill-opacity": "0.18" }],
      ["path", { d: "M9.3 9.8l5.4 5.4M14.7 9.8l-5.4 5.4" }],
    ],
    seal: [
      ["path", { d: "M12 2.5l2.4 1.6 2.9-.1 1.2 2.6 2.6 1.2-.1 2.9L22.5 13l-1.5 2.4.1 2.9-2.6 1.2-1.2 2.6-2.9-.1L12 23.5l-2.4-1.5-2.9.1-1.2-2.6-2.6-1.2.1-2.9L1.5 13l1.5-2.3-.1-2.9 2.6-1.2 1.2-2.6 2.9.1z" }],
    ],
    warning: [
      ["path", { d: "M10.3 4.2L2.7 17.5a1.9 1.9 0 0 0 1.65 2.85h15.3a1.9 1.9 0 0 0 1.65-2.85L13.7 4.2a1.95 1.95 0 0 0-3.4 0z", fill: "currentColor", "fill-opacity": "0.18" }],
      ["path", { d: "M12 9.2v4.3M12 16.9h.01" }],
    ],
    "check-circle": [
      ["circle", { cx: "12", cy: "12", r: "9" }],
      ["path", { d: "M8.8 12.2l2.1 2.1 4.4-4.4" }],
    ],
    "alert-circle": [
      ["circle", { cx: "12", cy: "12", r: "9" }],
      ["path", { d: "M12 8.2v4.4M12 16h.01" }],
    ],
    "eye-slash": [
      ["path", { d: "M9.88 9.88a3 3 0 1 0 4.24 4.24" }],
      ["path", { d: "M10.73 5.08A10.43 10.43 0 0 1 12 5c7 0 10 7 10 7a13.16 13.16 0 0 1-1.67 2.68" }],
      ["path", { d: "M6.61 6.61A13.526 13.526 0 0 0 2 12s3 7 10 7a9.74 9.74 0 0 0 5.39-1.61" }],
      ["path", { d: "M2 2l20 20" }],
    ],
    iphone: [
      ["rect", { x: "6.5", y: "2.5", width: "11", height: "19", rx: "2.6" }],
      ["path", { d: "M10.5 5.2h3" }],
    ],
    clock: [
      ["circle", { cx: "12", cy: "12", r: "9" }],
      ["path", { d: "M12 7.2V12l3.2 2" }],
    ],
    cube: [
      ["path", { d: "M12 2.5L20 7v10l-8 4.5L4 17V7l8-4.5z" }],
      ["path", { d: "M12 11.5L20 7M12 11.5L4 7M12 11.5v10" }],
    ],
    layers: [
      ["rect", { x: "4", y: "7", width: "12", height: "12", rx: "2" }],
      ["path", { d: "M8 7V5a2 2 0 0 1 2-2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2h-2" }],
    ],
    video: [
      ["rect", { x: "3", y: "6", width: "13", height: "12", rx: "2.2" }],
      ["path", { d: "M16 10l5-3v10l-5-3z" }],
    ],
    question: [
      ["circle", { cx: "12", cy: "12", r: "9" }],
      ["path", { d: "M9.5 9.2a2.5 2.5 0 0 1 4.9.8c0 1.6-2.4 2.1-2.4 3.4M12 16.8h.01" }],
    ],
    zip: [
      ["path", { d: "M14 2.5H7a2 2 0 0 0-2 2v15a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V7.5L14 2.5z" }],
      ["path", { d: "M14 2.5V8h5M10 6h1.5M10 9h1.5M10 12h1.5M9.5 15h2.5v2.5H9.5z" }],
    ],
    refresh: [
      ["path", { d: "M20 12a8 8 0 1 1-2.34-5.66L20 8.5" }],
      ["path", { d: "M20 3.5v5h-5" }],
    ],
    chevron: [["path", { d: "M9 6l6 6-6 6" }]],
    copy: [
      ["rect", { x: "9", y: "9", width: "11", height: "11", rx: "2" }],
      ["path", { d: "M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1" }],
    ],
    check: [["path", { d: "M5 12.5l4.2 4.2L19 7" }]],
  };

  for (const [tag, attrs] of shapes[name] || shapes.seal) {
    const elNode = document.createElementNS(ns, tag);
    for (const [k, v] of Object.entries(attrs)) {
      elNode.setAttribute(k, v);
    }
    svg.appendChild(elNode);
  }
  return svg;
}

function verdictTone(verdict) {
  switch (verdict) {
    case "3D_VERIFIED":
      return "green";
    case "PLANAR_CONSISTENT":
      return "orange";
    case "TELEMETRY_ABSENT":
      return "blue";
    default:
      return "yellow";
  }
}

function verdictBadgeTitle(verdict) {
  switch (verdict) {
    case "3D_VERIFIED":
      return "3D VERIFIED";
    case "PLANAR_CONSISTENT":
      return "PLANAR CONSISTENT";
    case "TELEMETRY_ABSENT":
      return "TELEMETRY ABSENT";
    default:
      return verdict || "INCONCLUSIVE";
  }
}

function captureStatusTone(status) {
  const key = (status || "").replaceAll("_", "").toUpperCase();
  if (key === "VALID") {
    return "green";
  }
  if (key === "CALIBRATIONVIOLATION" || key === "CLOCKSKEWEXCEEDED") {
    return "red";
  }
  if (key === "SENSORBLOCKEDORDROPPED" || key === "UNSUPPORTEDCAPTUREMODE") {
    return "orange";
  }
  if (key === "UNOBSERVABLELOWSIGNAL") {
    return "yellow";
  }
  return "neutral";
}

function buildEsperSealModel(report, options = {}) {
  const auth = report.authenticity_status || "UNVERIFIABLE_NO_MANIFEST";
  const failure = (report.failure_reason || "").trim();
  const isStrictDevKeyRejection =
    !options.allowTestRoots &&
    auth === "TAMPERED_INVALID" &&
    failure.includes("--allow-test-roots");

  const isAuthentic =
    auth === "VERIFIED_EXACT" ||
    auth === "VERIFIED_REDACTED_EXACT" ||
    auth === "VERIFIED_INCOMPLETE";
  const classification = isAuthentic
    ? "authentic"
    : auth === "UNVERIFIABLE_NO_MANIFEST"
      ? "incompatible"
      : "altered";

  const root = report.hardware_trust_root || "UNKNOWN";
  const isTestRoot =
    root.includes("MOCK") ||
    root.includes("DEV") ||
    root.includes("SOFTWARE") ||
    root.includes("UNTRUSTED") ||
    root.includes("UNKNOWN");
  const isRedacted = auth === "VERIFIED_REDACTED_EXACT";
  const isIncomplete = auth === "VERIFIED_INCOMPLETE";

  const evalObj = report.telemetry_evaluation || null;
  const segments = Array.isArray(report.segment_scorecards) ? report.segment_scorecards : [];
  const latestLeaf0 = segments.length > 0 ? segments[segments.length - 1] : null;
  const overallVerdict =
    (evalObj && evalObj.overall_verdict) ||
    (latestLeaf0 && latestLeaf0.evaluation && latestLeaf0.evaluation.verdict) ||
    "INCONCLUSIVE";
  const ruleSetId = (evalObj && evalObj.rule_set_id) || "esper-l1-v1";
  const deviceModel =
    (report.scorecard_summary && report.scorecard_summary.device_model) || "UnknownDevice";
  const deviceName = deviceMarketingName(deviceModel);
  const tb = report.time_bounds || {};
  const tMinMs = typeof tb.t_min === "number" ? tb.t_min : null;
  const tMaxMs = typeof tb.t_max === "number" ? tb.t_max : null;
  const tMinVerified = Boolean(tb.verified_offline);
  const tsaPq = Boolean(tb.tsa_pq_protected);
  const tMinSourceLabel = tMinVerified
    ? tb.t_min_source === "RFC3161_TSA"
      ? "RFC 3161 Start"
      : tb.t_min_source || "Verified Start"
    : tb.t_min_source === "RFC3161_TSA"
      ? "RFC 3161 Start (Test / Unverified)"
      : tb.t_min_source === "TEST_OFFLINE"
        ? "Anchor Clock (Test / Unverified)"
        : "Anchor Clock (Unverified)";
  const tMaxTechnical =
    tMaxMs !== null
      ? `${formatIsoUtc(tMaxMs)}${tMinVerified ? "" : " (Test / Unverified)"}`
      : tb.t_max_source
        ? `Attached (${tb.t_max_source}, Offline Verification Pending)`
        : "Pending (Offline Queue)";
  const tsaCryptoLabel = tsaPq
    ? tMinVerified
      ? "Post-Quantum (ML-DSA)"
      : "Post-Quantum (ML-DSA, Test Root)"
    : tMinVerified
      ? "Classical (RSA / ECDSA)"
      : tMaxMs !== null || tMinSourceLabel.includes("RFC 3161")
        ? "Classical (RSA / ECDSA, Test Root)"
        : "Unverified";

  const redactionMap = Array.isArray(report.redaction_map) ? report.redaction_map : [];
  const totalRedactedTiles = redactionMap.reduce(
    (acc, seg) => acc + (Array.isArray(seg.redacted_tiles) ? seg.redacted_tiles.length : 0),
    0
  );

  // Tier 1: Hero Verdict Card (mirrors VerificationDetailsSheet.heroCopy)
  let hero;
  if (isStrictDevKeyRejection) {
    hero = {
      icon: "warning",
      tone: "orange",
      title: "Test Build Seal Rejected",
      subtitle: "Signed with a dev or test key. Enable “Accept dev / sandbox signing keys” to inspect it.",
    };
  } else if (classification === "incompatible") {
    hero = {
      icon: "seal",
      tone: "neutral",
      title: "No Esper Seal",
      subtitle: "Regular photo or video, or a messaging app stripped the seal. Share Esper files as a ZIP to keep proof.",
    };
  } else if (classification === "altered") {
    hero = {
      icon: "seal-x",
      tone: "red",
      title: "Altered or Invalid",
      subtitle: "This file was modified after capture or its digital seal is invalid.",
    };
  } else if (isTestRoot) {
    hero = {
      icon: "warning",
      tone: "orange",
      title: "Test Build Seal",
      subtitle: "Signed with a development or test key. Release builds are required for final proof.",
    };
  } else if (isIncomplete) {
    hero = {
      icon: "warning",
      tone: "orange",
      title: "Verified · Incomplete Recording",
      subtitle: "Recording stopped early, but the saved portion is intact.",
    };
  } else if (isRedacted) {
    hero = {
      icon: "shield-check",
      tone: "green",
      title: "Verified with Privacy Edits",
      subtitle: "Selected areas were hidden after capture. Everything else is untouched.",
    };
  } else if (overallVerdict === "3D_VERIFIED") {
    hero = {
      icon: "seal-check",
      tone: "green",
      title: "Verified Capture",
      subtitle: "Taken on a real iPhone and untouched since capture.",
    };
  } else if (overallVerdict === "TELEMETRY_ABSENT") {
    hero = {
      icon: "seal-check",
      tone: "green",
      title: "Verified Video",
      subtitle: "Recorded on a real iPhone and untouched since capture.",
    };
  } else if (overallVerdict === "PLANAR_CONSISTENT") {
    hero = {
      icon: "warning",
      tone: "orange",
      title: "Verified Device · Flat or Distant",
      subtitle: "Taken on a real iPhone, but sensors did not detect 3D depth. Could be a screen or a distant scene.",
    };
  } else {
    hero = {
      icon: "warning",
      tone: "yellow",
      title: "Verified Device · 3D Inconclusive",
      subtitle: "Taken on a real iPhone, but the scene had too little light or detail to confirm 3D depth.",
    };
  }

  // Tier 2: Plain-English Proof Summary Card (mirrors VerificationDetailsSheet.summaryCard)
  let rows;
  if (classification === "authentic") {
    const integrityRow = isIncomplete
      ? {
          icon: "alert-circle",
          tone: "orange",
          label: "Integrity",
          title: "Incomplete recording",
          subtitle: "Recording stopped early; saved segments remain signed and intact.",
        }
      : isRedacted
        ? {
            icon: "eye-slash",
            tone: "green",
            label: "Integrity",
            title: "Verified with privacy edits",
            subtitle:
              totalRedactedTiles > 0
                ? `${totalRedactedTiles} ${totalRedactedTiles === 1 ? "area" : "areas"} hidden after capture; everything else is untouched.`
                : "Selected regions were hidden after capture; everything else is untouched.",
          }
        : {
            icon: "check-circle",
            tone: "green",
            label: "Integrity",
            title: "Untouched since capture",
            subtitle: "Original media and digital signature match exactly.",
          };

    const idMode = (report.identity_mode || "").toUpperCase();
    const isAnon = idMode.includes("PROFILE_2") || idMode.includes("ANONYMOUS");
    const devBase =
      root === "APPLE_SEP_DEV_ATTESTED"
        ? "Apple Sandbox Dev build (not for final proof)"
        : isTestRoot
          ? "Unverified / test key"
          : "Verified Apple hardware";

    const windowTitle = formatCapturedWindow(tMinMs, tMaxMs);
    const capturedRow = !tMinVerified
      ? {
          icon: "clock",
          tone: "orange",
          label: "Captured",
          title: windowTitle,
          subtitle: "Test time anchor (not independently verified)",
        }
      : tMaxMs !== null || Boolean(tb.t_max_source)
        ? {
            icon: "clock",
            tone: "green",
            label: "Captured",
            title: windowTitle,
            subtitle: "Confirmed by independent time server",
          }
        : {
            icon: "clock",
            tone: "blue",
            label: "Captured",
            title: windowTitle,
            subtitle: "Start time verified · final receipt pending",
          };

    const sceneRow =
      overallVerdict === "3D_VERIFIED"
        ? {
            icon: "cube",
            tone: "green",
            label: "3D Scene",
            title: "Real 3D scene",
            subtitle: "Depth sensors confirmed physical depth in this capture.",
          }
        : overallVerdict === "PLANAR_CONSISTENT"
          ? {
              icon: "layers",
              tone: "orange",
              label: "3D Scene",
              title: "Flat or distant scene",
              subtitle: "No 3D depth step detected. Consistent with a screen, printout, or distant view.",
            }
          : overallVerdict === "TELEMETRY_ABSENT"
            ? {
                icon: "video",
                tone: "blue",
                label: "3D Scene",
                title: "Not measured",
                subtitle: "3D depth telemetry is not recorded for this capture mode.",
              }
            : {
                icon: "question",
                tone: "yellow",
                label: "3D Scene",
                title: "Inconclusive",
                subtitle: "Too little light or detail for sensors to confirm 3D depth.",
              };

    rows = [
      integrityRow,
      {
        icon: "iphone",
        tone: isTestRoot ? "orange" : "green",
        label: "Device",
        title: deviceName,
        subtitle: isAnon ? `${devBase} · Anonymous mode` : devBase,
      },
      capturedRow,
      sceneRow,
    ];
  } else if (isStrictDevKeyRejection) {
    rows = [
      {
        icon: "alert-circle",
        tone: "orange",
        label: "What happened",
        title: "Signed with a test key",
        subtitle: "Strict mode rejects development and simulator keys by default.",
      },
      {
        icon: "refresh",
        tone: "blue",
        label: "How to inspect",
        title: "Enable test keys above",
        subtitle: "Tick “Accept dev / sandbox signing keys” to view this capture.",
      },
    ];
  } else if (classification === "incompatible") {
    rows = [
      {
        icon: "question",
        tone: "neutral",
        label: "What happened",
        title: "No Esper proof attached",
        subtitle: "This is a regular photo or video, or an app stripped the seal while saving or sending it.",
      },
      {
        icon: "zip",
        tone: "blue",
        label: "How to keep proof",
        title: "Share as a ZIP or AirDrop",
        subtitle: "Messaging apps re-encode raw photos and remove the seal. Send Esper files as a ZIP to keep proof intact.",
      },
    ];
  } else {
    rows = [
      {
        icon: "alert-circle",
        tone: "red",
        label: "What happened",
        title: "Seal check failed",
        subtitle: "This file contains an Esper seal, but the image, video, or signature no longer matches.",
      },
      {
        icon: "refresh",
        tone: "orange",
        label: "How to check",
        title: "Verify the original file",
        subtitle: "Re-verify the original unmodified capture or ask the sender for the original ZIP file.",
      },
    ];
  }

  // Tier 3: Technical Details (mirrors VerificationDetailsSheet.technicalDetailsCard)
  const fileName = options.fileName || "media";
  const layer2Rows = [
    ["Authenticity Status", auth],
    ["Session Completeness", report.completeness || "—"],
    ["Crypto Suite", report.crypto_suite || "—"],
    ["PQ Protection", report.pq_protection || "—"],
    ["Hardware Trust Root", root],
    ["Identity Mode", report.identity_mode || "—"],
    ["Device Identifier", deviceModel],
    ["Container File", fileName],
    [`T_min (${tMinSourceLabel})`, formatIsoUtc(tMinMs)],
    ["T_max (RFC 3161 Seal)", tMaxTechnical],
    ["TSA Crypto", tsaCryptoLabel],
  ];

  const tileMap6x4 =
    (latestLeaf0 && latestLeaf0.evaluation && latestLeaf0.evaluation.tile_map_6x4) ||
    (latestLeaf0 && latestLeaf0.rear && latestLeaf0.rear.tile_map_6x4) ||
    (latestLeaf0 && latestLeaf0.front && latestLeaf0.front.tile_map_6x4) ||
    null;

  const summaryLines = [
    "Esper Verification Summary",
    "--------------------------",
    `Verdict: ${hero.title}`,
    `Summary: ${hero.subtitle}`,
    `File: ${fileName}`,
    `Authenticity Status: ${auth}`,
    `Completeness: ${report.completeness || "—"}`,
    `Device: ${deviceName} (${deviceModel})`,
    `Hardware Trust Root: ${root}`,
    `Identity Mode: ${report.identity_mode || "—"}`,
    `Crypto Suite: ${report.crypto_suite || "—"} | PQ: ${report.pq_protection || "—"}`,
    `T_min: ${formatIsoUtc(tMinMs)} (${tMinSourceLabel})`,
    `T_max: ${tMaxTechnical}`,
    `TSA Crypto: ${tsaCryptoLabel}`,
    `Layer 1 Verdict (${ruleSetId}): ${overallVerdict}`,
  ];
  if (latestLeaf0) {
    summaryLines.push(
      `Layer 1 Leaf 0: ${latestLeaf0.cbor_len}/128 B, schema v${latestLeaf0.schema_ver}, ext ${latestLeaf0.ext_id}, status ${latestLeaf0.capture_status}`
    );
  }
  if (failure) {
    summaryLines.push(`Failure Reason: ${failure}`);
  }

  const trustNote =
    (evalObj && evalObj.trust_note) ||
    "Layer 1 physical telemetry evaluates single-shot Rear dual-camera epipolar planarity (0.2-3 m effective range) or Front unfiltered TrueDepth 3D geometry and outputs a signed 6x4 spatial tile map. PLANAR_CONSISTENT means no 3D depth step exceeded noise bounds (consistent with a flat surface, curved monitor ambiguity, or >4 m distant scene); it is physical scene context separate from Layer 2 hardware signing.";

  return {
    classification,
    hero,
    rows,
    tech: {
      ruleSetId,
      overallVerdict,
      sessionEval: evalObj,
      latestLeaf0,
      layer2Rows,
      tileMap6x4: Array.isArray(tileMap6x4) && tileMap6x4.length === 24 ? tileMap6x4 : null,
      redactionMap,
      trustNote,
      physicalContextSummary: report.physical_context_summary || "",
      failureReason: failure,
      plainTextSummary: summaryLines.join("\n"),
      rawJson: JSON.stringify(report, null, 2),
    },
  };
}

function makeEl(tag, className, text) {
  const node = document.createElement(tag);
  if (className) {
    node.className = className;
  }
  if (text !== undefined) {
    node.textContent = text;
  }
  return node;
}

function makeKvRow(label, value) {
  const row = makeEl("div", "seal-kv");
  row.appendChild(makeEl("span", "seal-kv-label", label));
  row.appendChild(makeEl("span", "seal-kv-val", value));
  return row;
}

async function copyToClipboard(text, onSuccess) {
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(text);
    } else {
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      ta.remove();
    }
    onSuccess();
  } catch {
    // Ignore clipboard denials silently
  }
}

function buildTechDetailsCard(tech) {
  const details = makeEl("details", "seal-tech-card");
  const summary = makeEl("summary", "seal-tech-summary");

  const chevron = makeEl("span", "seal-tech-chevron");
  chevron.appendChild(createSealIcon("chevron", 14));
  summary.appendChild(chevron);

  const sumCopy = makeEl("div", "seal-tech-summary-copy");
  sumCopy.appendChild(makeEl("strong", "", "Technical Details"));
  sumCopy.appendChild(makeEl("span", "", "Cryptography, 3D map & raw JSON"));
  summary.appendChild(sumCopy);

  const quickCopyBtn = makeEl("button", "seal-summary-copy-pill");
  quickCopyBtn.type = "button";
  const setPillCopied = (btn, label, iconName, isCopied) => {
    btn.replaceChildren(createSealIcon(iconName, 12), document.createTextNode(label));
    btn.classList.toggle("copied", isCopied);
  };
  setPillCopied(quickCopyBtn, "Copy", "copy", false);
  quickCopyBtn.addEventListener("click", (ev) => {
    ev.preventDefault();
    ev.stopPropagation();
    copyToClipboard(tech.plainTextSummary, () => {
      setPillCopied(quickCopyBtn, "Copied", "check", true);
      setTimeout(() => setPillCopied(quickCopyBtn, "Copy", "copy", false), 1800);
    });
  });
  summary.appendChild(quickCopyBtn);
  details.appendChild(summary);

  const body = makeEl("div", "seal-tech-body");

  // Quick Copy Bar
  const copyBar = makeEl("div", "seal-copy-bar");
  const btnCopySummary = makeEl("button", "seal-copy-btn");
  btnCopySummary.type = "button";
  const btnCopyJson = makeEl("button", "seal-copy-btn");
  btnCopyJson.type = "button";
  setPillCopied(btnCopySummary, "Copy Summary", "copy", false);
  setPillCopied(btnCopyJson, "Copy JSON", "copy", false);
  btnCopySummary.addEventListener("click", () => {
    copyToClipboard(tech.plainTextSummary, () => {
      setPillCopied(btnCopySummary, "Copied Summary", "check", true);
      setTimeout(() => setPillCopied(btnCopySummary, "Copy Summary", "copy", false), 1800);
    });
  });
  btnCopyJson.addEventListener("click", () => {
    copyToClipboard(tech.rawJson, () => {
      setPillCopied(btnCopyJson, "Copied JSON", "check", true);
      setTimeout(() => setPillCopied(btnCopyJson, "Copy JSON", "copy", false), 1800);
    });
  });
  copyBar.append(btnCopySummary, btnCopyJson);
  body.appendChild(copyBar);

  // Layer 2 — Cryptographic Proof
  const l2 = makeEl("div", "seal-tech-section");
  l2.appendChild(makeEl("p", "seal-tech-heading", "Layer 2 — Cryptographic Proof"));
  for (const [k, v] of tech.layer2Rows) {
    l2.appendChild(makeKvRow(k, v));
  }
  if (tech.failureReason) {
    const failBlock = makeEl("div", "seal-note-block");
    const failTitle = makeEl("strong", "", "Failure Reason");
    failTitle.style.color = "var(--fail-text)";
    failBlock.appendChild(failTitle);
    failBlock.appendChild(makeEl("pre", "", tech.failureReason));
    l2.appendChild(failBlock);
  }
  body.appendChild(l2);

  // Layer 1 — Physical Telemetry
  const l1 = makeEl("div", "seal-tech-section");
  l1.appendChild(makeEl("p", "seal-tech-heading", `Layer 1 — Physical Telemetry (${tech.ruleSetId})`));

  const verdictRow = makeEl("div", "seal-kv");
  verdictRow.appendChild(makeEl("span", "seal-kv-label", "Layer 1 Verdict"));
  const verdictPill = makeEl(
    "span",
    `seal-pill tone-${verdictTone(tech.overallVerdict)}`,
    verdictBadgeTitle(tech.overallVerdict)
  );
  verdictRow.appendChild(verdictPill);
  l1.appendChild(verdictRow);

  if (tech.sessionEval) {
    const s = tech.sessionEval;
    l1.appendChild(
      makeKvRow(
        "Segments",
        `${s.total_segments} total • ${s.verified_3d_segments} 3D • ${s.planar_consistent_segments} planar • ${s.inconclusive_segments} incl • ${s.telemetry_absent_segments} blind`
      )
    );
  }

  const l0 = tech.latestLeaf0;
  if (l0) {
    l1.appendChild(
      makeKvRow("Leaf 0 Wire Size", `${l0.cbor_len} / 128 B (v${l0.schema_ver}, ext ${l0.ext_id})`)
    );
    if (l0.ext_id === 0) {
      l1.appendChild(makeKvRow("Telemetry Mode", "Telemetry-Blind (Video / Absent)"));
    } else {
      const rear = l0.rear || {};
      const front = l0.front || {};
      const ev = l0.evaluation || {};
      l1.appendChild(
        makeKvRow(
          "Camera Pipeline",
          String(l0.facing || "").toUpperCase() === "FRONT"
            ? "FRONT (TrueDepth)"
            : `REAR (${rear.lens_pair || "NONE"})`
        )
      );
      const statusRow = makeEl("div", "seal-kv");
      statusRow.appendChild(makeEl("span", "seal-kv-label", "Capture Status"));
      statusRow.appendChild(
        makeEl("span", `seal-pill tone-${captureStatusTone(l0.capture_status)}`, l0.capture_status || "UNKNOWN")
      );
      l1.appendChild(statusRow);
      l1.appendChild(makeKvRow("Sync Skew", `${l0.max_skew_us} µs`));
      l1.appendChild(
        makeKvRow(
          "Non-Planar (p_3D)",
          `glb=${formatBasisPoints(ev.p_nonplanar_bp)} • ctr=${formatBasisPoints(ev.center_p_nonplanar_bp)}`
        )
      );
      l1.appendChild(
        makeKvRow(
          "Signed 6×4 Tiles",
          `3D=${ev.tiles_depth_step ?? 0} • Planar=${ev.tiles_planar ?? 0} • ?=${ev.tiles_unobservable ?? 0}`
        )
      );

      if (tech.tileMap6x4) {
        const mapBlock = makeEl("div", "tile-map-block");
        mapBlock.appendChild(makeEl("span", "tile-map-caption", "Signed Spatial Tile Map (6×4)"));
        const grid = makeEl("div", "tile-map-6x4");
        for (const code of tech.tileMap6x4) {
          const cls = code === 2 ? "depth" : code === 1 ? "planar" : "unknown";
          grid.appendChild(makeEl("span", `tile-map-cell ${cls}`));
        }
        mapBlock.appendChild(grid);

        const legend = makeEl("div", "tile-map-legend");
        for (const [cls, lbl] of [
          ["depth", "3D Depth Step"],
          ["planar", "Planar"],
          ["unknown", "Unobservable"],
        ]) {
          const item = document.createElement("span");
          item.append(makeEl("i", cls), document.createTextNode(lbl));
          legend.appendChild(item);
        }
        mapBlock.appendChild(legend);
        l1.appendChild(mapBlock);
      }

      if (l0.ext_id === 1) {
        l1.appendChild(
          makeKvRow(
            "Optical Calibration",
            `zoom=${formatZoomD10(rear.zoom_d10)} • LUT=${rear.wide_lut_applied ? "ON" : "OFF"} • UWGDC=${rear.ultrawide_gdc_on ? "ON" : "OFF"}`
          )
        );
        l1.appendChild(makeKvRow("ZNCC & Inliers", `${rear.n_matches ?? 0} matches • ${rear.epi_ok_pct ?? 0}% epi_ok`));
        l1.appendChild(
          makeKvRow("Noise & Threshold", `σ_⊥=${rear.sigma_perp_urad ?? 0} µrad • τ_epi=${rear.tau_epi_urad ?? 0} µrad`)
        );
      } else if (l0.ext_id === 2) {
        l1.appendChild(
          makeKvRow(
            "Depth Calibration",
            `acc=${front.td_accuracy_abs ? "ABSOLUTE" : "RELATIVE"} • qual=${front.td_quality_high ? "HIGH" : "LOW"}`
          )
        );
        const tauMm = typeof front.tau_mm_x10 === "number" ? (front.tau_mm_x10 * 0.1).toFixed(1) : "0.0";
        l1.appendChild(
          makeKvRow("Coverage & Median", `${front.td_valid_pct ?? 0}% valid • ${front.td_median_mm ?? 0} mm • τ=${tauMm} mm`)
        );
      }

      if (ev.reason) {
        l1.appendChild(makeKvRow("Evaluator Reason", ev.reason));
      }
    }
  }

  if (tech.redactionMap && tech.redactionMap.length > 0) {
    const redBlock = makeEl("div", "seal-note-block");
    redBlock.appendChild(makeEl("strong", "", "Redactions (Seal Retained)"));
    for (const seg of tech.redactionMap) {
      const tilesCount = Array.isArray(seg.redacted_tiles) ? seg.redacted_tiles.length : 0;
      const audioCount = Array.isArray(seg.redacted_audio_slices) ? seg.redacted_audio_slices.length : 0;
      redBlock.appendChild(
        makeKvRow(`Segment ${seg.segment_index}`, `${tilesCount} tiles • ${audioCount} audio slices`)
      );
    }
    l1.appendChild(redBlock);
  }

  const noteBlock = makeEl("div", "seal-note-block");
  noteBlock.appendChild(makeEl("strong", "", "Layer 1 Evidentiary Trust Boundary"));
  noteBlock.appendChild(makeEl("p", "", tech.trustNote));
  l1.appendChild(noteBlock);

  if (tech.physicalContextSummary) {
    const pcsBlock = makeEl("div", "seal-note-block");
    pcsBlock.appendChild(makeEl("strong", "", "Verifier Physical Context Summary"));
    pcsBlock.appendChild(makeEl("pre", "", tech.physicalContextSummary));
    l1.appendChild(pcsBlock);
  }
  body.appendChild(l1);

  // Raw JSON disclosure
  const rawDetails = makeEl("details", "seal-raw-json");
  const rawSummary = document.createElement("summary");
  const rawChevron = makeEl("span", "seal-tech-chevron");
  rawChevron.appendChild(createSealIcon("chevron", 12));
  rawSummary.append(rawChevron, document.createTextNode("Raw Verifier JSON"));
  rawDetails.append(rawSummary, makeEl("pre", "", tech.rawJson));
  body.appendChild(rawDetails);

  details.appendChild(body);
  return details;
}

function renderEsperSealCard(container, model, { elapsedMs = null, showMetaStrip = false } = {}) {
  if (!container) {
    return;
  }
  const pending = revealTimers.get(container) || [];
  pending.forEach(clearTimeout);
  revealTimers.set(container, []);

  const nodes = [];

  if (showMetaStrip) {
    const strip = makeEl("div", "seal-meta-strip");
    strip.appendChild(makeEl("span", "seal-meta-label", "Esper Seal"));
    strip.appendChild(makeEl("span", "timing-readout", elapsedMs !== null ? `${elapsedMs} ms · WASM` : "—"));
    nodes.push(strip);
  }

  // Tier 1: Hero Verdict Card
  const heroCard = makeEl("div", `seal-hero-card tone-${model.hero.tone}`);
  const heroIcon = makeEl("div", `seal-hero-icon tone-${model.hero.tone}`);
  heroIcon.appendChild(createSealIcon(model.hero.icon, 26));
  heroCard.appendChild(heroIcon);
  heroCard.appendChild(makeEl("strong", "seal-hero-title", model.hero.title));
  heroCard.appendChild(makeEl("p", "seal-hero-sub", model.hero.subtitle));
  nodes.push(heroCard);

  // Tier 2: Summary Card
  if (model.rows && model.rows.length > 0) {
    const summaryCard = makeEl("div", "seal-summary-card");
    for (const r of model.rows) {
      const row = makeEl("div", "seal-row");
      const iconWrap = makeEl("div", `seal-row-icon tone-${r.tone}`);
      iconWrap.appendChild(createSealIcon(r.icon, 14));
      const copy = makeEl("div", "seal-row-copy");
      copy.appendChild(makeEl("span", "seal-row-label", r.label));
      copy.appendChild(makeEl("strong", "seal-row-title", r.title));
      copy.appendChild(makeEl("span", "seal-row-sub", r.subtitle));
      row.append(iconWrap, copy);
      summaryCard.appendChild(row);
    }
    nodes.push(summaryCard);
  }

  // Tier 3: Technical Details Drawer
  if (model.tech) {
    nodes.push(buildTechDetailsCard(model.tech));
  }

  container.replaceChildren(...nodes);

  if (!reducedMotion.matches) {
    nodes.forEach((n, idx) => {
      if (idx === 0 && showMetaStrip) {
        return;
      }
      n.style.opacity = "0";
      const t = setTimeout(() => {
        n.style.opacity = "";
        fadeUp(n);
      }, idx * 55);
      revealTimers.get(container).push(t);
    });
  }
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

function setEditMark(visible) {
  if (el.compareBox) {
    el.compareBox.classList.toggle("is-marked", visible);
  }
}

function sampleFileNameForKey(reportKey) {
  switch (reportKey) {
    case "original":
      return "original.jpg";
    case "redact":
      return state.hasRedacted ? "espercam-redacted.jpg" : "original.jpg";
    case "altered":
      return "altered.jpg";
    case "spoof":
      return "screen_spoof.jpg";
    default:
      return "sample.jpg";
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
  const model = buildEsperSealModel(report, {
    ...options,
    allowTestRoots,
    fileName: sampleFileNameForKey(reportKey),
  });

  renderEsperSealCard(card, model, { elapsedMs, showMetaStrip: true });
  if (reportKey === "altered") {
    setEditMark(model.classification === "altered");
  }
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

// Reads TIFF Orientation tag (0x0112, 1..8) from JPEG APP1 EXIF segment without mutating pixels.
function parseJpegExifOrientation(bytes) {
  if (!bytes || bytes.length < 4 || bytes[0] !== 0xff || bytes[1] !== 0xd8) {
    return 1;
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let pos = 2;
  while (pos + 4 <= bytes.length) {
    while (pos < bytes.length && bytes[pos] === 0xff) {
      pos += 1;
    }
    if (pos >= bytes.length) {
      break;
    }
    const marker = bytes[pos++];
    if (marker === 0xda || marker === 0xd9) {
      break;
    }
    if (marker === 0x01 || (marker >= 0xd0 && marker <= 0xd7)) {
      continue;
    }
    if (pos + 2 > bytes.length) {
      break;
    }
    const segLen = view.getUint16(pos, false);
    if (segLen < 2 || pos + segLen > bytes.length) {
      break;
    }
    if (marker === 0xe1 && segLen >= 16) {
      const exifStart = pos + 2;
      if (
        bytes[exifStart] === 0x45 &&
        bytes[exifStart + 1] === 0x78 &&
        bytes[exifStart + 2] === 0x69 &&
        bytes[exifStart + 3] === 0x66 &&
        bytes[exifStart + 4] === 0x00 &&
        bytes[exifStart + 5] === 0x00
      ) {
        const tiffStart = exifStart + 6;
        const segEnd = pos + segLen;
        if (tiffStart + 8 <= segEnd) {
          const b0 = bytes[tiffStart];
          const b1 = bytes[tiffStart + 1];
          const littleEndian = b0 === 0x49 && b1 === 0x49;
          const bigEndian = b0 === 0x4d && b1 === 0x4d;
          if (littleEndian || bigEndian) {
            const magic = view.getUint16(tiffStart + 2, littleEndian);
            if (magic === 42) {
              const ifdOffset = view.getUint32(tiffStart + 4, littleEndian);
              const ifdPos = tiffStart + ifdOffset;
              if (ifdPos + 2 <= segEnd) {
                const entryCount = view.getUint16(ifdPos, littleEndian);
                for (let i = 0; i < entryCount; i++) {
                  const ePos = ifdPos + 2 + i * 12;
                  if (ePos + 12 > segEnd) {
                    break;
                  }
                  const tag = view.getUint16(ePos, littleEndian);
                  if (tag === 0x0112) {
                    const type = view.getUint16(ePos + 2, littleEndian);
                    const count = view.getUint32(ePos + 4, littleEndian);
                    if (type === 3 && count >= 1) {
                      const val = view.getUint16(ePos + 8, littleEndian);
                      return val >= 1 && val <= 8 ? val : 1;
                    }
                    break;
                  }
                }
              }
            }
          }
        }
      }
    }
    pos += segLen;
  }
  return 1;
}

// Mirrors EsperTileOrientationMapper.bufferToUiIndex + EsperRedactionTileGrid.fromRawJpegHeader.
function orientTileGrid(grid, orientation) {
  if (!grid || !Array.isArray(grid.tiles) || !orientation || orientation === 1) {
    return grid;
  }
  const transformTile = (t) => {
    const br = Number.isInteger(t.row) ? t.row : Math.floor((t.tile - 1) / 8);
    const bc = Number.isInteger(t.col) ? t.col : (t.tile - 1) % 8;
    const x0 = t.norm_x0;
    const y0 = t.norm_y0;
    const x1 = t.norm_x1;
    const y1 = t.norm_y1;
    let r = br;
    let c = bc;
    let nx0 = x0;
    let ny0 = y0;
    let nx1 = x1;
    let ny1 = y1;
    switch (orientation) {
      case 2:
        r = br; c = 7 - bc;
        nx0 = 1 - x1; ny0 = y0; nx1 = 1 - x0; ny1 = y1;
        break;
      case 3:
        r = 7 - br; c = 7 - bc;
        nx0 = 1 - x1; ny0 = 1 - y1; nx1 = 1 - x0; ny1 = 1 - y0;
        break;
      case 4:
        r = 7 - br; c = bc;
        nx0 = x0; ny0 = 1 - y1; nx1 = x1; ny1 = 1 - y0;
        break;
      case 5:
        r = bc; c = br;
        nx0 = y0; ny0 = x0; nx1 = y1; ny1 = x1;
        break;
      case 6:
        r = bc; c = 7 - br;
        nx0 = 1 - y1; ny0 = x0; nx1 = 1 - y0; ny1 = x1;
        break;
      case 7:
        r = 7 - bc; c = 7 - br;
        nx0 = 1 - y1; ny0 = 1 - x1; nx1 = 1 - y0; ny1 = 1 - x0;
        break;
      case 8:
        r = 7 - bc; c = br;
        nx0 = y0; ny0 = 1 - x1; nx1 = y1; ny1 = 1 - x0;
        break;
      default:
        return t;
    }
    return { ...t, row: r, col: c, norm_x0: nx0, norm_y0: ny0, norm_x1: nx1, norm_y1: ny1 };
  };
  const swapDims = orientation >= 5 && orientation <= 8;
  return {
    width: swapDims ? grid.height : grid.width,
    height: swapDims ? grid.width : grid.height,
    tiles: grid.tiles.map(transformTile),
  };
}

function renderRedactionOverlay(
  overlayEl,
  tileNums,
  grid,
  { idPrefix = "exhibit02", isFinalized = true, showUnselectedGrid = false, hoveredTile = null } = {}
) {
  if (!overlayEl) {
    return;
  }
  if (!grid || !grid.tiles) {
    overlayEl.innerHTML = "";
    return;
  }
  const selectedList = Array.isArray(tileNums) ? tileNums : [];
  const selectedSet = new Set(selectedList);
  overlayEl.innerHTML = "";

  if (showUnselectedGrid) {
    for (const t of grid.tiles) {
      if (selectedSet.has(t.tile)) {
        continue;
      }
      const cell = document.createElement("div");
      cell.className = "tile-cell";
      if (hoveredTile === t.tile) {
        cell.classList.add("hovered");
      }
      cell.style.left = `${(t.norm_x0 * 100).toFixed(4)}%`;
      cell.style.top = `${(t.norm_y0 * 100).toFixed(4)}%`;
      cell.style.width = `${((t.norm_x1 - t.norm_x0) * 100).toFixed(4)}%`;
      cell.style.height = `${((t.norm_y1 - t.norm_y0) * 100).toFixed(4)}%`;
      overlayEl.appendChild(cell);
    }
  }

  if (selectedSet.size === 0) {
    return;
  }

  const regions = computeRedactionRegions(selectedList, grid);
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

  const hatchId = `${idPrefix}-redact-hatch`;
  const defs = document.createElementNS(svgNS, "defs");
  const pattern = document.createElementNS(svgNS, "pattern");
  pattern.setAttribute("id", hatchId);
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

  const fillOpacity = isFinalized ? "0.72" : "0.90";
  const perimeterStroke = isFinalized ? "rgba(255,255,255,0.55)" : "rgba(255,255,255,0.62)";

  regions.forEach((region, idx) => {
    const clipId = `${idPrefix}-redact-clip-${idx}`;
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
    hatchRect.setAttribute("fill", `url(#${hatchId})`);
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
  overlayEl.appendChild(svg);

  if (isFinalized) {
    const stageW = overlayEl.clientWidth || svgW;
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
      overlayEl.appendChild(badge);
    }
  }
}

function renderTileOverlay() {
  renderRedactionOverlay(el.tileOverlay, state.selectedTiles, state.redactOriginalGrid, {
    idPrefix: "exhibit02",
    isFinalized: state.hasRedacted,
    showUnselectedGrid: !state.hasRedacted,
    hoveredTile: state.hoveredTile,
  });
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
    el.redactSelectionInfo.innerHTML = `<strong>${count} of 64 blocks wiped.</strong> Download it to test above, or reset.`;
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

function revokeCustomMediaUrls() {
  const prevImgUrl = el.customPreviewImg && el.customPreviewImg.dataset.objectUrl;
  if (prevImgUrl) {
    URL.revokeObjectURL(prevImgUrl);
    delete el.customPreviewImg.dataset.objectUrl;
    el.customPreviewImg.removeAttribute("src");
  }
  const prevVidUrl = el.customPreviewVideo && el.customPreviewVideo.dataset.objectUrl;
  if (prevVidUrl) {
    URL.revokeObjectURL(prevVidUrl);
    delete el.customPreviewVideo.dataset.objectUrl;
    el.customPreviewVideo.pause();
    el.customPreviewVideo.removeAttribute("src");
  }
}

function clearCustomRedactOverlay() {
  state.customRedactTiles = [];
  state.customRedactGrid = null;
  if (el.customRedactOverlay) {
    el.customRedactOverlay.innerHTML = "";
    el.customRedactOverlay.classList.add("hidden");
  }
}

function renderCustomRedactOverlay(report) {
  const bytes = state.customBytes;
  const isJpeg = bytes && bytes.length >= 2 && bytes[0] === 0xff && bytes[1] === 0xd8;
  if (!isJpeg || !report || report.authenticity_status !== "VERIFIED_REDACTED_EXACT") {
    clearCustomRedactOverlay();
    return;
  }
  const tileSet = new Set();
  if (Array.isArray(report.redaction_map)) {
    for (const seg of report.redaction_map) {
      if (Array.isArray(seg.redacted_tiles)) {
        for (const t of seg.redacted_tiles) {
          if (Number.isInteger(t) && t >= 1 && t <= 64) {
            tileSet.add(t);
          }
        }
      }
    }
  }
  if (tileSet.size === 0) {
    clearCustomRedactOverlay();
    return;
  }
  const tiles = Array.from(tileSet).sort((a, b) => a - b);
  let orientedGrid = null;
  try {
    const rawGrid = JSON.parse(jpeg_tile_grid_json(bytes));
    const orientation = parseJpegExifOrientation(bytes);
    orientedGrid = orientTileGrid(rawGrid, orientation);
  } catch {
    clearCustomRedactOverlay();
    return;
  }
  state.customRedactTiles = tiles;
  state.customRedactGrid = orientedGrid;
  el.customRedactOverlay.classList.remove("hidden");
  renderRedactionOverlay(el.customRedactOverlay, tiles, orientedGrid, {
    idPrefix: "custom",
    isFinalized: true,
    showUnselectedGrid: false,
  });
}

function renderCustomErrorCard(file, title, subtitle, rowLabel, rowTitle, rowSub) {
  revokeCustomMediaUrls();
  clearCustomRedactOverlay();
  el.customMediaBox.classList.remove("is-video");
  el.customPanel.classList.remove("hidden");
  el.customResultGrid.classList.add("no-media");
  el.customMediaStage.classList.add("hidden");
  el.customFileName.textContent = file.name;
  el.customFileMeta.textContent = formatFileSize(file.size);
  el.customTiming.textContent = "—";
  renderEsperSealCard(
    el.customSealMount,
    {
      classification: "altered",
      hero: { icon: "warning", tone: "orange", title, subtitle },
      rows: [{ icon: "alert-circle", tone: "orange", label: rowLabel, title: rowTitle, subtitle: rowSub }],
      tech: null,
    },
    { showMetaStrip: false }
  );
  state.customBytes = null;
  state.customFileName = null;
  state.customFileSize = 0;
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
  el.customFileMeta.textContent = formatFileSize(state.customFileSize);
  el.customTiming.textContent = `${elapsedMs} ms · WASM`;

  const model = buildEsperSealModel(report, {
    isCustomFile: true,
    allowTestRoots,
    fileName: state.customFileName,
  });

  const wasHidden = el.customPanel.classList.contains("hidden");
  el.customPanel.classList.remove("hidden");
  el.customResultGrid.classList.remove("no-media");
  el.customMediaStage.classList.remove("hidden");
  if (wasHidden) {
    fadeUp(el.customPanel);
  }
  renderCustomRedactOverlay(report);
  renderEsperSealCard(el.customSealMount, model, { elapsedMs, showMetaStrip: false });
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
      renderCustomErrorCard(
        file,
        "File Too Large",
        "Select a JPEG, MP4, or ZIP file under 50 MB.",
        "Size limit",
        `${formatFileSize(file.size)} selected`,
        "Browser verification caps uploads at 50 MB."
      );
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
        renderCustomErrorCard(
          file,
          "Could Not Open ZIP",
          err instanceof Error ? err.message : "Could not extract media from this ZIP file.",
          "What happened",
          "Archive extraction failed",
          "Unzip the file on your device and drop the single .jpg or .mp4 file."
        );
        return;
      }
    }

    state.customFileName = displayName;
    state.customFileSize = displaySize;
    state.customBytes = bytes;

    revokeCustomMediaUrls();
    clearCustomRedactOverlay();

    const isJpeg = bytes.length >= 2 && bytes[0] === 0xff && bytes[1] === 0xd8;
    el.customMediaBox.classList.toggle("is-video", !isJpeg);

    if (isJpeg) {
      const url = URL.createObjectURL(new Blob([bytes], { type: "image/jpeg" }));
      el.customPreviewImg.src = url;
      el.customPreviewImg.dataset.objectUrl = url;
      el.customPreviewImg.classList.remove("hidden");
      el.customPreviewVideo.classList.add("hidden");
    } else {
      const url = URL.createObjectURL(new Blob([bytes], { type: "video/mp4" }));
      el.customPreviewVideo.src = url;
      el.customPreviewVideo.dataset.objectUrl = url;
      el.customPreviewVideo.classList.remove("hidden");
      el.customPreviewImg.classList.add("hidden");
    }

    renderCustomFileReport();
  };

  el.customPreviewImg.addEventListener("load", () => {
    if (state.customRedactTiles.length > 0 && state.customRedactGrid) {
      renderRedactionOverlay(
        el.customRedactOverlay,
        state.customRedactTiles,
        state.customRedactGrid,
        { idPrefix: "custom", isFinalized: true, showUnselectedGrid: false }
      );
    }
  });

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
    revokeCustomMediaUrls();
    clearCustomRedactOverlay();
    el.customMediaBox.classList.remove("is-video");
    state.customBytes = null;
    state.customFileName = null;
    state.customFileSize = 0;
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
    state.redactOriginalGrid = orientTileGrid(
      JSON.parse(jpeg_tile_grid_json(origBytes)),
      parseJpegExifOrientation(origBytes)
    );

    syncRedactStudio();
    observeReportCards();
  } catch (err) {
    el.wasmStatusText.textContent = "WASM Load Error";
    el.wasmPill.className = "engine-readout error";
    for (const card of document.querySelectorAll("[data-report]")) {
      renderEsperSealCard(
        card,
        {
          classification: "altered",
          hero: {
            icon: "seal-x",
            tone: "red",
            title: "WebAssembly Unavailable",
            subtitle: `Serve web/ over HTTP(S), e.g. python3 -m http.server 8000 --directory web (${err})`,
          },
          rows: [],
          tech: null,
        },
        { showMetaStrip: false }
      );
    }
  }
}

bootstrap();
