# QRGuard — Karşılaştırmalı Ölçüm (A / B / C) Protokolü

## 1. Deney Tasarımı

QRGuard aynı teknik gözlem katmanı üzerinden üç yaklaşımı yan yana karşılaştırır:

1. **Yöntem A (Kural Tabanlı Baz Çizgisi):** `MethodARuleEngine`
2. **Yöntem B (ML.NET Olasılık Puanlaması):** `MethodBMlEngine` (`SdcaLogisticRegression`)
3. **Yöntem C (Hibrit + Kanıt-Temelli Açıklama):** `MethodCHybridEngine` (`0.60 * A + 0.40 * B` + `EvidenceExplanationBuilder`)

Varsayılan sınıflandırma karar eşiği `30.0 / 100` (`Medium` risk başlangıcı) olarak belirlenmiştir; `--threshold` parametresiyle değiştirilebilir.

## 2. Ölçülen Metrikler

`BenchmarkRunner` her yöntem için aşağıdaki metrikleri üretir:

* **Sınıflandırma Doğruluğu:** `Accuracy`, `Precision`, `Recall`, `F1Score`, `FalsePositiveRate (FPR)` ve karışıklık matrisi (`TP`, `TN`, `FP`, `FN`).
* **Çalışma Süresi (Latency):** JIT ısınma turu sonrası `Stopwatch.GetTimestamp()` ile örnek başına ortalama (`AverageLatencyMs`) ve 95. yüzdelik (`P95LatencyMs`) değerlendirme süresi.
* **Kanıt Kapsamı (`EvidenceCoverageRate`):** Riskli tahmin edilen (`score >= threshold`) örneklerin yüzde kaçında en az bir somut kural, ML özellik katkısı veya doğrulanmış açıklama sunulduğu.
* **Doğrulanmış Açıklama Oranı (`GroundedExplanationRate`):** Üretilen açıklama/katkı öğelerinin yüzde kaçının gerçek bir `Verified` bulguya veya tanımlı `UrlFeatureRow` özelliğine dayandığı (Yöntem C için beklenen garanti: `%100`).

## 3. Tek Komutla Tekrarlanabilir Çalıştırma

### Model Eğitimi
```bash
dotnet run --project src/QRGuard.Evaluation/QRGuard.Evaluation.csproj -- train --data data/starter_dataset.csv --out data/models/qrguard-url-model.zip
```
`MlModelTrainer`, `seed = 42` ve `testFraction = 0.2` ile veri setini ayırır; yalnızca eğitim bölümü üzerinde modeli eğitip hold-out test bölümünde değerlendirir.

### Benchmark Raporu Üretimi
```bash
dotnet run --project src/QRGuard.Evaluation/QRGuard.Evaluation.csproj -- benchmark --data data/starter_dataset.csv --model data/models/qrguard-url-model.zip --out-dir data/reports --threshold 30
```
Üretilen dosyalar:
* `data/reports/benchmark-report.md`: Yöntem karşılaştırma tablosu, karışıklık matrisi ve hatalı sınıflandırılan örnekler.
* `data/reports/benchmark-summary.csv`: Yöntem bazlı özet metrikler (`InvariantCulture`).
* `data/reports/benchmark-samples.csv`: Örnek bazlı skor, risk seviyesi, bulgu ve açıklama sayıları.

## 4. Kullanıcı Etkileşimi Günlüğü (Opsiyonel A/B/C Deneyleri)

Web arayüzünde kullanıcı `SafeActionGate` üzerinde bir karar verdiğinde (`cancelled`, `copied_url`, `opened_after_confirmation`, `opened_low_risk`, `blocked_unsafe_scheme`), `POST /api/experiment/log` uç noktası karar süresini (`decisionTimeMs`), seçili modu ve risk seviyesini `data/experiment_logs.jsonl` dosyasına kaydeder.

## 5. Harici Gerçek Veri Setleriyle Genişletme

`data/starter_dataset.csv` prototip geliştirme ve regresyon doğrulaması için 120 dengeli (60 zararsız, 60 zararlı) sentetik/kontrollü örnek içerir. Akademik deneylerde gerçek dünya performansı için:
1. Açık kaynaklı URL kaynaklarını (OpenPhish, URLhaus, PhishTank, Tranco) `url,label` formatında birleştirin.
2. Eğitim ve test CSV'lerini alan adı (domain) sızıntısı olmayacak biçimde ayırın.
3. Yeni veri seti üzerinde `train` ile modeli yeniden eğitip `benchmark` ile hold-out test seti üzerinde A/B/C metriklerini raporlayın.
