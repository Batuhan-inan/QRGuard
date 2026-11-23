export function escapeHtml(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function riskBadgeHtml(riskLevel) {
  const level = riskLevel || "Low";
  const css =
    level === "High" ? "risk-high" :
    level === "Medium" ? "risk-medium" :
    "risk-low";
  const label =
    level === "High" ? "Yüksek Risk" :
    level === "Medium" ? "Orta Risk" :
    "Düşük Risk";

  return `<span class="risk-badge ${css}">${escapeHtml(label)}</span>`;
}

function formatScore(score) {
  if (typeof score !== "number" || Number.isNaN(score)) {
    return "—";
  }
  return Number.isInteger(score) ? `${score}` : score.toFixed(1);
}

export function renderPayloadSummary(container, response) {
  const p = response.payload;
  const metadataEntries = Object.entries(p.metadata || {});

  container.innerHTML = `
    <section class="card">
      <div class="section-head">
        <h2>2. Ayrıştırılmış QR İçeriği</h2>
        <span class="risk-badge status-unverified">Tür: ${escapeHtml(p.payloadType)} · Toplam Süre: ${escapeHtml(response.totalElapsedMs)} ms</span>
      </div>
      <div class="mini-list">
        <div class="mini-item">
          <strong>Ham İçerik:</strong> <span class="mono">${escapeHtml(p.rawText)}</span>
        </div>
        ${p.normalizedUrl ? `<div class="mini-item"><strong>Normalize URL:</strong> <span class="mono">${escapeHtml(p.normalizedUrl)}</span></div>` : ""}
        ${p.host ? `<div class="mini-item"><strong>Alan Adı / Host:</strong> <span class="mono">${escapeHtml(p.host)}</span>${p.port ? ` · Port: ${escapeHtml(p.port)}` : ""}</div>` : ""}
        ${metadataEntries.length > 0 ? `<div class="mini-item"><strong>Ek Bileşenler:</strong> ${metadataEntries.map(([k, v]) => `${escapeHtml(k)}=<span class="mono">${escapeHtml(v)}</span>`).join(" · ")}</div>` : ""}
      </div>
    </section>
  `;
}

function renderMethodACard(methodA) {
  if (!methodA) {
    return "";
  }

  const rulesHtml = methodA.appliedRules.length > 0
    ? `<ul class="mini-list">${methodA.appliedRules.map((r) => `
        <li class="mini-item">
          <strong>+${escapeHtml(r.weight)}</strong> · <span class="mono">${escapeHtml(r.findingCode)}</span>
          <div class="muted-note mono">${escapeHtml(r.observedValue)}</div>
        </li>`).join("")}</ul>`
    : `<p class="muted-note">Tetiklenen doğrulanmış risk kuralı yok.</p>`;

  return `
    <article class="card method-card">
      <div class="section-head">
        <h3>Yöntem A — Kural Tabanlı</h3>
        ${riskBadgeHtml(methodA.riskLevel)}
      </div>
      <div class="score-row">
        <span class="score-value">${formatScore(methodA.score)}<small>/100</small></span>
        <span class="muted-note">${escapeHtml(methodA.elapsedMs)} ms</span>
      </div>
      <div>
        <strong class="field-label">Tetiklenen Kural Ağırlıkları</strong>
        ${rulesHtml}
      </div>
    </article>
  `;
}

function renderMethodBCard(methodB) {
  if (!methodB) {
    return "";
  }

  if (!methodB.modelAvailable) {
    return `
      <article class="card method-card">
        <div class="section-head">
          <h3>Yöntem B — ML.NET Puanlama</h3>
          <span class="risk-badge status-unverified">Model Devre Dışı</span>
        </div>
        <p class="muted-note">${escapeHtml(methodB.unavailableReason || "Eğitilmiş ML modeli yüklenemedi.")}</p>
      </article>
    `;
  }

  const maxAbs = Math.max(
    0.001,
    ...(methodB.topFeatureContributions || []).map((c) => Math.abs(c.contribution))
  );

  const contribHtml = (methodB.topFeatureContributions || []).length > 0
    ? `<ul class="mini-list">${methodB.topFeatureContributions.map((c) => {
        const width = Math.min(100, Math.round((Math.abs(c.contribution) / maxAbs) * 100));
        const signClass = c.contribution >= 0 ? "pos" : "neg";
        const sign = c.contribution >= 0 ? "+" : "";
        return `
          <li class="mini-item">
            <div class="score-row">
              <span class="mono">${escapeHtml(c.featureName)} = ${escapeHtml(Number(c.featureValue).toFixed(2))}</span>
              <strong>${sign}${escapeHtml(Number(c.contribution).toFixed(3))}</strong>
            </div>
            <div class="contrib-bar-wrap">
              <div class="contrib-bar ${signClass}" style="width: ${width}%"></div>
            </div>
          </li>`;
      }).join("")}</ul>`
    : `<p class="muted-note">Öne çıkan özellik katkısı bulunmuyor.</p>`;

  const probPct = typeof methodB.maliciousProbability === "number"
    ? `%${(methodB.maliciousProbability * 100).toFixed(1)}`
    : "—";

  return `
    <article class="card method-card">
      <div class="section-head">
        <h3>Yöntem B — ML.NET Olasılık</h3>
        ${riskBadgeHtml(methodB.riskLevel)}
      </div>
      <div class="score-row">
        <span class="score-value">${formatScore(methodB.score)}<small>/100</small></span>
        <span class="muted-note">Olasılık: ${escapeHtml(probPct)} · ${escapeHtml(methodB.elapsedMs)} ms</span>
      </div>
      <div>
        <strong class="field-label">En Etkili Yerel Özellik Katkıları</strong>
        ${contribHtml}
      </div>
    </article>
  `;
}

function renderMethodCCard(methodC) {
  if (!methodC) {
    return "";
  }

  const weightText = methodC.usedMlComponent
    ? `Hibrit Ağırlık: %${Math.round(methodC.ruleWeight * 100)} Kural + %${Math.round(methodC.mlWeight * 100)} ML`
    : "Güvenli Degrade: %100 Kural (ML Devre Dışı)";

  return `
    <article class="card method-card">
      <div class="section-head">
        <h3>Yöntem C — Hibrit + Kanıt</h3>
        ${riskBadgeHtml(methodC.riskLevel)}
      </div>
      <div class="score-row">
        <span class="score-value">${formatScore(methodC.score)}<small>/100</small></span>
        <span class="muted-note">${escapeHtml(methodC.elapsedMs)} ms</span>
      </div>
      <div class="mini-list">
        <div class="mini-item">${escapeHtml(weightText)}</div>
        <div class="mini-item">
          Doğrulanmış Kanıt: <strong>${escapeHtml(methodC.verifiedExplanations.length)}</strong> ·
          Doğrulanamayan Kontrol: <strong>${escapeHtml(methodC.unverifiedChecks.length)}</strong>
        </div>
        <div class="mini-item">
          Açık Onay Kapısı: <strong>${methodC.requiresExplicitConfirmation ? "Zorunlu" : "Opsiyonel"}</strong>
        </div>
      </div>
    </article>
  `;
}

export function renderComparisonOrSingleView(container, response) {
  const mode = response.requestedMode;
  if (mode === "Compare") {
    container.innerHTML = `
      <div class="compare-grid">
        ${renderMethodACard(response.methodA)}
        ${renderMethodBCard(response.methodB)}
        ${renderMethodCCard(response.methodC)}
      </div>
    `;
    return;
  }

  if (mode === "MethodA") {
    container.innerHTML = renderMethodACard(response.methodA);
  } else if (mode === "MethodB") {
    container.innerHTML = renderMethodBCard(response.methodB);
  } else {
    container.innerHTML = renderMethodCCard(response.methodC);
  }
}

export function renderRedirectTrace(container, redirectTrace) {
  if (!redirectTrace) {
    container.innerHTML = "";
    return;
  }

  const hopsHtml = redirectTrace.hops.map((hop) => {
    const isUnverified = hop.status === "Unverified";
    return `
      <div class="hop-item ${isUnverified ? "hop-unverified" : ""}">
        <div>
          <strong>Adım ${escapeHtml(hop.stepIndex)}</strong> ·
          <span class="mono">${escapeHtml(hop.url)}</span>
          ${hop.locationHeader ? `<div class="muted-note">Location → <span class="mono">${escapeHtml(hop.locationHeader)}</span></div>` : ""}
          ${hop.note ? `<div class="muted-note">${escapeHtml(hop.note)}</div>` : ""}
        </div>
        <div>
          <span class="risk-badge ${isUnverified ? "status-unverified" : "risk-low"}">
            ${hop.statusCode ? `HTTP ${escapeHtml(hop.statusCode)}` : escapeHtml(hop.status)}
          </span>
          <span class="muted-note">${escapeHtml(hop.elapsedMs)} ms</span>
        </div>
      </div>
    `;
  }).join("");

  const badges = [];
  if (redirectTrace.crossedDomain) {
    badges.push(`<span class="risk-badge risk-medium">Alan Adı Değişimi</span>`);
  }
  if (redirectTrace.blockedBySsrfGuard) {
    badges.push(`<span class="risk-badge status-unverified">SSRF Koruması Durdurdu</span>`);
  }
  if (redirectTrace.timedOut) {
    badges.push(`<span class="risk-badge status-unverified">Zaman Aşımı</span>`);
  }

  container.innerHTML = `
    <section class="card">
      <div class="section-head">
        <h2>3. Yönlendirme Zinciri (${escapeHtml(redirectTrace.hopCount)} Adım)</h2>
        <div>${badges.join(" ")}</div>
      </div>
      <div class="hop-list">${hopsHtml}</div>
      ${redirectTrace.terminationReason ? `<p class="muted-note">Sonlanma Nedeni: ${escapeHtml(redirectTrace.terminationReason)}</p>` : ""}
    </section>
  `;
}

export function renderEvidenceAndUnverified(container, response) {
  const methodC = response.methodC;
  const verifiedFindings = (response.findings || []).filter((f) => f.status === "Verified");
  const unverifiedFindings = (response.findings || []).filter((f) => f.status === "Unverified");

  let verifiedHtml = "";
  if (methodC) {
    verifiedHtml = methodC.verifiedExplanations.length > 0
      ? `<div class="evidence-grid">${methodC.verifiedExplanations.map((item) => `
          <div class="evidence-item">
            <div class="section-head">
              <strong>${escapeHtml(item.title)}</strong>
              <span class="risk-badge risk-medium">${escapeHtml(item.category)}</span>
            </div>
            <p>${escapeHtml(item.summary)}</p>
            <div class="muted-note"><strong>Gözlenen Değer:</strong> <span class="mono">${escapeHtml(item.observedValue)}</span></div>
            <div class="muted-note"><strong>Farkındalık İpucu:</strong> ${escapeHtml(item.awarenessTip)}</div>
          </div>`).join("")}</div>`
      : `<p class="muted-note">Doğrulanmış herhangi bir risk bulgusu gözlemlenmedi.</p>`;
  } else {
    verifiedHtml = verifiedFindings.length > 0
      ? `<div class="evidence-grid">${verifiedFindings.map((f) => `
          <div class="evidence-item">
            <strong class="mono">${escapeHtml(f.code)}</strong> (${escapeHtml(f.category)})
            <div class="muted-note"><strong>Gözlenen Değer:</strong> <span class="mono">${escapeHtml(f.observedValue)}</span></div>
            <div class="muted-note">Kaynak: ${escapeHtml(f.sourceAnalyzer)}</div>
          </div>`).join("")}</div>`
      : `<p class="muted-note">Doğrulanmış risk bulgusu gözlemlenmedi.</p>`;
  }

  const unverifiedItems = methodC
    ? methodC.unverifiedChecks.map((u) => ({
        code: u.findingCode,
        observedValue: u.observedValue,
        reason: u.reason,
        source: u.sourceAnalyzer
      }))
    : unverifiedFindings.map((u) => ({
        code: u.code,
        observedValue: u.observedValue,
        reason: u.failureReason,
        source: u.sourceAnalyzer
      }));

  const unverifiedHtml = unverifiedItems.length > 0
    ? `<div class="mini-list">${unverifiedItems.map((u) => `
        <div class="unverified-item">
          <div class="section-head">
            <strong class="mono">${escapeHtml(u.code)}</strong>
            <span class="risk-badge status-unverified">Unverified · Skorlanmadı</span>
          </div>
          <div>${escapeHtml(u.reason)}</div>
          <div class="muted-note">Hedef: <span class="mono">${escapeHtml(u.observedValue)}</span> · Kaynak: ${escapeHtml(u.source)}</div>
        </div>`).join("")}</div>`
    : `<p class="muted-note">Tamamlanamayan kontrol bulunmuyor.</p>`;

  container.innerHTML = `
    <section class="card">
      <div class="section-head">
        <h2>4. Doğrulanmış Kanıtlar ve Doğrulanamayan Kontroller</h2>
        <span class="zero-click-pill">Yalnızca Doğrulanmış Kanıtlar</span>
      </div>
      <div class="main-stack" style="margin:0;">
        <div>
          <strong class="field-label">Doğrulanmış Teknik Bulgular</strong>
          ${verifiedHtml}
        </div>
        <div>
          <strong class="field-label">Doğrulanamayan Kontroller (Risk Gerekçesi Olarak Tahmin Edilmez)</strong>
          ${unverifiedHtml}
        </div>
      </div>
    </section>
  `;
}

export function renderSafeActionGate(container, response, onAction) {
  const payload = response.payload;
  const methodC = response.methodC;
  const methodA = response.methodA;
  const methodB = response.methodB;

  const effectiveRisk = methodC?.riskLevel || methodA?.riskLevel || methodB?.riskLevel || "Low";
  const hasUnverified = (response.findings || []).some((f) => f.status === "Unverified");
  const requiresConfirmation = Boolean(methodC?.requiresExplicitConfirmation) || effectiveRisk !== "Low" || hasUnverified;

  if (payload.payloadType !== "Url" || !payload.normalizedUrl) {
    container.innerHTML = `
      <section class="card gate-card">
        <div class="section-head">
          <h2>5. Bilinçli Onay Kapısı (SafeActionGate)</h2>
          <span class="risk-badge status-unverified">URL Dışı İçerik</span>
        </div>
        <p>Bu QR kodu bir web bağlantısı değil (<strong>${escapeHtml(payload.payloadType)}</strong>). Otomatik işlem başlatılmadı.</p>
        <div class="gate-actions">
          <button type="button" id="gate-cancel-btn" class="secondary-btn">Güvende Kal / Temizle</button>
        </div>
      </section>
    `;

    container.querySelector("#gate-cancel-btn")?.addEventListener("click", () => onAction("cancelled", null));
    return;
  }

  let parsedTargetUrl = null;
  const candidateUrl = response.redirectTrace?.finalUrl || payload.normalizedUrl;
  try {
    const u = new URL(candidateUrl);
    if (u.protocol === "http:" || u.protocol === "https:") {
      parsedTargetUrl = u.href;
    }
  } catch {
    parsedTargetUrl = null;
  }

  if (!parsedTargetUrl) {
    container.innerHTML = `
      <section class="card gate-card gate-high">
        <div class="section-head">
          <h2>5. Bilinçli Onay Kapısı (SafeActionGate)</h2>
          <span class="risk-badge risk-high">Açma Engellendi</span>
        </div>
        <p>Güvensiz şema veya geçersiz URL biçimi nedeniyle bu içeriğin tarayıcıda açılması engellendi.</p>
        <div class="gate-actions">
          <button type="button" id="gate-cancel-btn" class="secondary-btn">Güvende Kal / Temizle</button>
        </div>
      </section>
    `;

    container.querySelector("#gate-cancel-btn")?.addEventListener("click", () => onAction("blocked_unsafe_scheme", null));
    return;
  }

  const gateClass = effectiveRisk === "High" ? "gate-high" : requiresConfirmation ? "gate-warn" : "";

  container.innerHTML = `
    <section class="card gate-card ${gateClass}">
      <div class="section-head">
        <h2>5. Bilinçli Onay Kapısı (SafeActionGate)</h2>
        ${riskBadgeHtml(effectiveRisk)}
      </div>
      <p>Hedef Adres: <span class="mono"><strong>${escapeHtml(parsedTargetUrl)}</strong></span></p>
      ${requiresConfirmation ? `
        <label class="checkbox-label">
          <input type="checkbox" id="gate-confirm-checkbox" />
          <span>Yukarıdaki teknik bulguları ve doğrulanamayan kontrolleri okudum; riski bilerek bu adresi açmak istiyorum.</span>
        </label>
      ` : `<p class="muted-note">Düşük riskli görünüyor; yine de bağlantıyı yalnızca siz tıklarsanız açılır.</p>`}
      <div class="gate-actions">
        <button type="button" id="gate-cancel-btn" class="secondary-btn">Vazgeç / Güvende Kal</button>
        <button type="button" id="gate-copy-btn" class="secondary-btn">Adresi Kopyala</button>
        <button type="button" id="gate-open-btn" class="${requiresConfirmation ? "danger-btn" : "primary-btn"}" ${requiresConfirmation ? "disabled" : ""}>
          Riski Bilerek Aç
        </button>
      </div>
      <p id="gate-feedback" class="muted-note"></p>
    </section>
  `;

  const openBtn = container.querySelector("#gate-open-btn");
  const confirmCheckbox = container.querySelector("#gate-confirm-checkbox");
  const feedback = container.querySelector("#gate-feedback");

  if (confirmCheckbox && openBtn) {
    confirmCheckbox.addEventListener("change", () => {
      openBtn.disabled = !confirmCheckbox.checked;
    });
  }

  container.querySelector("#gate-cancel-btn")?.addEventListener("click", () => {
    onAction("cancelled", parsedTargetUrl);
  });

  container.querySelector("#gate-copy-btn")?.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(parsedTargetUrl);
      if (feedback) {
        feedback.textContent = "Adres panoya kopyalandı (bağlantı açılmadı).";
      }
    } catch {
      if (feedback) {
        feedback.textContent = "Panoya kopyalama tarayıcı izni nedeniyle başarısız oldu.";
      }
    }
    onAction("copied_url", parsedTargetUrl);
  });

  openBtn?.addEventListener("click", () => {
    if (requiresConfirmation && (!confirmCheckbox || !confirmCheckbox.checked)) {
      return;
    }

    window.open(parsedTargetUrl, "_blank", "noopener,noreferrer");
    onAction(requiresConfirmation ? "opened_after_confirmation" : "opened_low_risk", parsedTargetUrl);
  });
}
