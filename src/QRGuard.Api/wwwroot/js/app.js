import { analyzePayload, fetchHealth, logExperimentDecision } from "./api-client.js";
import { CameraQrScanner, decodeImageFile } from "./qr-scanner.js";
import {
  renderComparisonOrSingleView,
  renderEvidenceAndUnverified,
  renderPayloadSummary,
  renderRedirectTrace,
  renderSafeActionGate
} from "./renderers.js";

const state = {
  mode: "Compare",
  sessionId: crypto.randomUUID ? crypto.randomUUID() : `sess-${Date.now()}`,
  decisionStartMs: 0,
  lastResponse: null
};

const cameraScanner = new CameraQrScanner();

const healthStatusEl = document.getElementById("health-status");
const manualInput = document.getElementById("manual-payload-input");
const traceCheckbox = document.getElementById("trace-redirects-checkbox");
const analyzeBtn = document.getElementById("analyze-btn");
const errorBanner = document.getElementById("error-banner");
const resultsSection = document.getElementById("results-section");

const payloadSummaryContainer = document.getElementById("payload-summary-container");
const comparisonContainer = document.getElementById("comparison-container");
const redirectTraceContainer = document.getElementById("redirect-trace-container");
const evidenceContainer = document.getElementById("evidence-container");
const safeActionGateContainer = document.getElementById("safe-action-gate");

const dropZone = document.getElementById("drop-zone");
const imageInput = document.getElementById("qr-image-input");
const imageStatus = document.getElementById("image-decode-status");

const cameraVideo = document.getElementById("camera-video");
const cameraStartBtn = document.getElementById("camera-start-btn");
const cameraStopBtn = document.getElementById("camera-stop-btn");
const cameraStatus = document.getElementById("camera-status");

function showError(message) {
  errorBanner.textContent = message;
  errorBanner.hidden = false;
}

function clearError() {
  errorBanner.textContent = "";
  errorBanner.hidden = true;
}

function setActiveTab(tabName) {
  document.querySelectorAll(".tab-btn").forEach((btn) => {
    const active = btn.dataset.tab === tabName;
    btn.classList.toggle("active", active);
    btn.setAttribute("aria-selected", active ? "true" : "false");
  });

  document.querySelectorAll(".tab-panel").forEach((panel) => {
    const active = panel.id === `tab-${tabName}`;
    panel.hidden = !active;
    panel.classList.toggle("active", active);
  });

  if (tabName !== "camera") {
    stopCamera();
  }
}

async function runAnalysis() {
  clearError();
  const rawPayload = manualInput.value;
  if (!rawPayload || !rawPayload.trim()) {
    showError("Lütfen analiz edilecek bir QR içeriği girin veya görsel/kamera ile okutun.");
    return;
  }

  analyzeBtn.disabled = true;
  analyzeBtn.textContent = "Analiz Ediliyor...";

  try {
    const response = await analyzePayload({
      rawPayload,
      mode: state.mode,
      traceRedirects: traceCheckbox.checked
    });

    state.lastResponse = response;
    state.decisionStartMs = performance.now();

    renderPayloadSummary(payloadSummaryContainer, response);
    renderComparisonOrSingleView(comparisonContainer, response);
    renderRedirectTrace(redirectTraceContainer, response.redirectTrace);
    renderEvidenceAndUnverified(evidenceContainer, response);
    renderSafeActionGate(safeActionGateContainer, response, (action) => {
      const elapsedMs = Math.round(performance.now() - state.decisionStartMs);
      logExperimentDecision({
        sessionId: state.sessionId,
        mode: response.requestedMode,
        payloadType: response.payload.payloadType,
        riskLevel: response.methodC?.riskLevel || response.methodA?.riskLevel || response.methodB?.riskLevel || null,
        hybridScore: response.methodC?.score ?? null,
        userAction: action,
        decisionTimeMs: elapsedMs
      });

      if (action === "cancelled") {
        resultsSection.hidden = true;
      }
    });

    resultsSection.hidden = false;
  } catch (err) {
    showError(err.message || "Analiz sırasında beklenmeyen bir hata oluştu.");
  } finally {
    analyzeBtn.disabled = false;
    analyzeBtn.textContent = "Analiz Et (Bağlantıyı Açmadan)";
  }
}

async function handleImageFile(file) {
  if (!file) {
    return;
  }

  clearError();
  imageStatus.textContent = "Görseldeki QR kod yerelde çözülüyor...";

  try {
    const decoded = await decodeImageFile(file);
    manualInput.value = decoded;
    imageStatus.textContent = `QR çözüldü (${decoded.length} karakter). Bağlantı açılmadan analiz ediliyor...`;
    setActiveTab("manual");
    await runAnalysis();
  } catch (err) {
    imageStatus.textContent = err.message;
    showError(err.message);
  }
}

function stopCamera() {
  cameraScanner.stop(cameraVideo);
  cameraStartBtn.hidden = false;
  cameraStopBtn.hidden = true;
}

async function loadHealth() {
  try {
    const health = await fetchHealth();
    if (health.mlModelAvailable) {
      healthStatusEl.textContent = `API Hazır · ML.NET Modeli Aktif (Max ${health.maxRedirectHops} Hop)`;
      healthStatusEl.className = "health-pill health-ok";
    } else {
      healthStatusEl.textContent = "API Hazır · ML Modeli Devre Dışı (Yalnızca Kural Modu)";
      healthStatusEl.className = "health-pill health-warn";
    }
  } catch {
    healthStatusEl.textContent = "API bağlantısı kurulamadı";
    healthStatusEl.className = "health-pill health-err";
  }
}

document.querySelectorAll(".tab-btn").forEach((btn) => {
  btn.addEventListener("click", () => setActiveTab(btn.dataset.tab));
});

document.querySelectorAll(".mode-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    state.mode = btn.dataset.mode;
    document.querySelectorAll(".mode-btn").forEach((other) => {
      other.classList.toggle("active", other === btn);
    });
    if (manualInput.value.trim() && !resultsSection.hidden) {
      runAnalysis();
    }
  });
});

document.querySelectorAll(".sample-chip").forEach((chip) => {
  chip.addEventListener("click", () => {
    manualInput.value = chip.dataset.sample || "";
    runAnalysis();
  });
});

analyzeBtn.addEventListener("click", runAnalysis);

imageInput.addEventListener("change", (e) => {
  const file = e.target.files?.[0];
  handleImageFile(file);
  imageInput.value = "";
});

dropZone.addEventListener("dragover", (e) => {
  e.preventDefault();
  dropZone.classList.add("drag-over");
});

dropZone.addEventListener("dragleave", () => {
  dropZone.classList.remove("drag-over");
});

dropZone.addEventListener("drop", (e) => {
  e.preventDefault();
  dropZone.classList.remove("drag-over");
  const file = e.dataTransfer?.files?.[0];
  handleImageFile(file);
});

cameraStartBtn.addEventListener("click", async () => {
  clearError();
  cameraStatus.textContent = "Kamera başlatılıyor...";
  cameraStartBtn.hidden = true;
  cameraStopBtn.hidden = false;

  try {
    await cameraScanner.start(
      cameraVideo,
      async (decoded) => {
        stopCamera();
        manualInput.value = decoded;
        cameraStatus.textContent = "QR okundu; bağlantı açılmadan analiz ediliyor.";
        setActiveTab("manual");
        await runAnalysis();
      },
      (err) => {
        stopCamera();
        cameraStatus.textContent = err.message || "Kamera taraması sırasında hata oluştu.";
        showError(cameraStatus.textContent);
      }
    );
    cameraStatus.textContent = "QR kodu kameraya gösterin (otomatik yakalanır, bağlantı açılmaz).";
  } catch (err) {
    stopCamera();
    cameraStatus.textContent = err.message || "Kamera izni alınamadı.";
    showError(cameraStatus.textContent);
  }
});

cameraStopBtn.addEventListener("click", () => {
  stopCamera();
  cameraStatus.textContent = "Kamera durduruldu.";
});

loadHealth();
