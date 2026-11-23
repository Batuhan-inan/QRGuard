# QRGuard

**QRGuard**, QR kodları hedef bağlantıyı otomatik açmadan (**Zero-Click**) çözen, URL / alan adı / yönlendirme / kısaltma göstergelerini analiz eden, kural tabanlı yaklaşımı **ML.NET** olasılık puanlamasıyla birleştiren ve **uydurma gerekçe üretmeden yalnızca doğrulanmış teknik bulgularla açıklanabilir uyarı** sunan güvenlik ve farkındalık prototipidir.

---

## Temel Garantiler

1. **Zero-Click Güvenlik:** Görsel yükleme veya kamera taraması tarayıcıda lokal çalışır (`BarcodeDetector` + `jsQR` yedeği). Çözülen bağlantı otomatik açılmaz; yalnızca kullanıcının `SafeActionGate` üzerinde açık tıklaması ve yüksek/orta risk veya doğrulanamayan kontrol varsa onay kutusunu işaretlemesiyle açılabilir.
2. **Sıfır Uydurma Gerekçe (Evidence-Grounded Explainability):** Serbest metin üreten LLM kullanılmaz. Kullanıcıya gösterilen her uyarı cümlesi, gerçekte gözlemlenmiş ve `Verified` olarak işaretlenmiş bir `TechnicalFinding` kaydına bağlı deterministik Türkçe şablon kataloğundan (`EvidenceExplanationBuilder`) üretilir.
3. **Doğrulanamayan Kontrollerde Şeffaflık:** Zaman aşımı, DNS hatası, ağ hatası veya SSRF engeli nedeniyle tamamlanamayan kontroller risk gerekçesi gibi sunulmaz ve Yöntem A / Yöntem B risk skorlarına eklenmez; `Unverified` durumuyla **"Doğrulanamayan Kontroller"** bölümünde ayrı raporlanır.
4. **Karşılaştırmalı Ölçüm (Yöntem A / B / C):**
   * **Yöntem A (`MethodARuleEngine`):** Doğrulanmış teknik bulguların deterministik ağırlıklarıyla risk puanı (`0–100`).
   * **Yöntem B (`MethodBMlEngine`):** Aynı doğrulanmış gözlemlerden çıkarılan 22 boyutlu `UrlFeatureRow` vektörüyle ML.NET (`SdcaLogisticRegression`) olasılık tahmini (`0–100`) ve yerel özellik katkıları.
   * **Yöntem C (`MethodCHybridEngine`):** Kural (`0.60`) + ML (`0.40`) puanlarını şeffaf ağırlıklarla birleştirir (ML modeli yoksa `%100` kural puanına güvenli degrade olur), kanıt kartlarını ve onay kapısını sunar.

---

## Proje Yapısı

```text
QRGuard/
├── QRGuard.sln
├── data/
│   ├── starter_dataset.csv             # Başlangıç eğitim/test veri seti (url,label)
│   ├── models/                         # ML.NET eğitilmiş .zip model artefaktları
│   └── reports/                        # Benchmark Markdown ve CSV çıktıları
├── docs/
│   ├── architecture.md                 # Mimari veri akışı, Zero-Click ve SSRF tehdit modeli
│   ├── rules-and-evidence.md           # Kural ağırlıkları, ML özellikleri ve 27 bulgu kodu kataloğu
│   └── evaluation-protocol.md          # Yöntem A/B/C karşılaştırmalı ölçüm protokolü
├── src/
│   ├── QRGuard.Core/                   # Modeller, ayrıştırıcı, SSRF guard, analizörler, motorlar ve ML
│   ├── QRGuard.Api/                    # ASP.NET Core Web API + wwwroot/ statik HTML/CSS/JS arayüzü
│   └── QRGuard.Evaluation/             # CLI model eğitim (train) ve benchmark (benchmark) aracı
└── tests/
    └── QRGuard.Tests/                  # xUnit birim, güvenlik ve uçtan uca doğrulama testleri
```

---

## Hızlı Başlangıç

### Gereksinimler
* .NET 8 SDK (veya `net8.0` hedefleme paketi yüklü daha güncel .NET SDK, ör. .NET 10 SDK)

### 1. Paketleri Geri Yükle, Derle ve Test Et
```bash
dotnet restore QRGuard.sln
dotnet build QRGuard.sln --no-restore
dotnet test QRGuard.sln --no-build
```

### 2. ML.NET Modelini Eğit (`train`)
```bash
dotnet run --project src/QRGuard.Evaluation/QRGuard.Evaluation.csproj -- train --data data/starter_dataset.csv --out data/models/qrguard-url-model.zip
```

### 3. Web API ve Arayüzü Çalıştır
```bash
dotnet run --project src/QRGuard.Api/QRGuard.Api.csproj
```
Ardından tarayıcıda açılan yerel adrese giderek manuel giriş, görsel yükleme, kamera taraması ve **Mod A / Mod B / Mod C / Karşılaştır** görünümlerini kullanabilirsiniz.

### 4. Karşılaştırmalı Ölçüm Raporu Üret (`benchmark`)
```bash
dotnet run --project src/QRGuard.Evaluation/QRGuard.Evaluation.csproj -- benchmark --data data/starter_dataset.csv --model data/models/qrguard-url-model.zip --out-dir data/reports
```
Çıktılar `data/reports/` altında `benchmark-report.md`, `benchmark-summary.csv` ve `benchmark-samples.csv` olarak üretilir.

---

## Veri Setini Değiştirme (Tak-Çıkar)

`MlModelTrainer` ve `BenchmarkRunner` standart iki sütunlu CSV biçimini (`url,label`) kullanır:
* `url`: Ham URL metni (gerekirse çift tırnak içinde)
* `label`: `0` / `false` / `benign` (zararsız) veya `1` / `true` / `malicious` / `phishing` (zararlı)

Açık kaynaklı gerçek phishing/benign veri setlerini (OpenPhish, URLhaus, PhishTank, Tranco vb.) `url,label` şemasına dönüştürüp `--data <yeni-csv>` parametresiyle doğrudan yeni model eğitebilir ve benchmark çalıştırabilirsiniz.

---

## Ayrıntılı Dokümantasyon
* [Mimari ve SSRF Tehdit Modeli](docs/architecture.md)
* [Kural Ağırlıkları, ML Özellikleri ve Kanıt Kataloğu](docs/rules-and-evidence.md)
* [Karşılaştırmalı Ölçüm (A / B / C) Protokolü](docs/evaluation-protocol.md)
