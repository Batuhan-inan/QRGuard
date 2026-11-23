export async function fetchHealth() {
  const response = await fetch("/api/health", {
    method: "GET",
    headers: { Accept: "application/json" }
  });

  if (!response.ok) {
    throw new Error(`API sağlık kontrolü başarısız (${response.status})`);
  }

  return response.json();
}

export async function analyzePayload({ rawPayload, mode, traceRedirects }) {
  const response = await fetch("/api/analyze", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Accept: "application/json"
    },
    body: JSON.stringify({
      rawPayload,
      mode,
      traceRedirects
    })
  });

  const data = await response.json().catch(() => null);
  if (!response.ok) {
    const message = data?.error || `Analiz isteği başarısız (${response.status})`;
    throw new Error(message);
  }

  return data;
}

export async function logExperimentDecision(entry) {
  try {
    await fetch("/api/experiment/log", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(entry)
    });
  } catch {
    // Etkileşim günlüğü opsiyoneldir; kullanıcı akışını kesmez.
  }
}
