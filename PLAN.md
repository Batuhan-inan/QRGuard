# QRGuard — Mimari ve Çekirdek Prototip Planı

> Bu belge, **Batuhan-inan/QRGuard** reposunda geliştirilecek **QRGuard** güvenlik ve farkındalık prototipinin kesinleşen mimarisini, klasör yapısını, modül sözleşmelerini ve 6 adımlık uygulama yol haritasını içerir. Antigravity IDE üzerinde doğrudan adım adım geliştirme için referans plan olarak kullanılabilir.

---

## 1. Proje Kapsamı ve Temel Tasarım İlkeleri

**Amaç:** QR kodları bağlantıyı otomatik açmadan çözen, URL / alan adı / yönlendirme / kısaltma göstergelerini analiz eden, kural tabanlı yaklaşımı makine öğrenmesi (ML) risk puanlamasıyla birleştiren ve **uydurma gerekçe üretmeden yalnızca doğrulanmış teknik bulgularla açıklanabilir uyarı** sunan bir güvenlik ve farkındalık prototipi geliştirmek.

### Temel Garantiler
1. **Zero-Click Güvenlik:** QR kod görüntüsü istemci tarafında lokal çözülür; hedef bağlantı hiçbir koşulda otomatik açılmaz.
2. **Sıfır Uydurma Gerekçe (Evidence-Grounded Explainability):** Serbest metin üreten bir LLM kullanılmaz. Kullanıcıya gösterilen her uyarı cümlesi yalnızca gerçekte gözlemlenmiş ve `Verified` olarak işaretlenmiş bir `TechnicalFinding` kaydına bağlı **deterministik şablon kataloğundan** üretilir.
3. **Doğrulanamayan Kontrollerde Şeffaflık:** Zaman aşımı, DNS hatası veya SSRF engeli nedeniyle tamamlanamayan kontroller risk gerekçesi olarak tahmin edilmez; `Unverified` durumuyla ayrı bir bölümde ("Doğrulanamayan Kontroller") raporlanır.
4. **Karşılaştırmalı Ölçüm (Seçenek 1 — A / B / C):**
   * **Yöntem A (Kural Tabanlı):** Yalnızca doğrulanmış teknik bulguların deterministik kural ağırlıklarıyla risk skoru (`0–100`) ve seviyesi (`Low / Medium / High`).
   * **Yöntem B (ML Puanlama):** Aynı doğrulanmış teknik gözlemlerden çıkarılan sabit özellik vektörüyle ML.NET olasılık tahmini (`0–100`) ve yerel özellik katkıları.
   * **Yöntem C (Hibrit Skor + Açıklanabilir Arayüz):** Kural + ML puanlarını şeffaf ağırlıklarla birleştirir ve kullanıcıya yönlendirme zinciri, doğrulanmış kanıt kartları, doğrulanamayan kontroller ve açık onay kapısı sunar.

---

## 2. Kesinleşen Teknoloji Yığını

* **Backend & Çekirdek:** C# (.NET 8), ASP.NET Core Web API
* **Makine Öğrenmesi:** ML.NET (`SdcaLogisticRegression` / `FastTree` + yerel özellik katkısı)
* **Arayüz:** Sade HTML + CSS + JavaScript (`QRGuard.Api/wwwroot/` üzerinden doğrudan sunulur; tek `dotnet run` ile hem API hem arayüz çalışır)
* **İstemci QR Çözücü:** Tarayıcı içinde çalışan hafif JS kütüphanesi (`html5-qrcode` veya `jsQR`)
* **Test:** xUnit (`QRGuard.Tests`)
* **Veri Seti Stratejisi:** Prototip başlangıcında kontrollü `data/starter_dataset.csv` (`url,label`); ileride açık kaynaklı gerçek phishing/benign CSV veri setlerinin (OpenPhish, URLhaus, PhishTank, Tranco vb.) tak-çıkar biçimde bağlanabileceği standart eğitim hattı.

---

## 3. Mimari Veri Akışı

```mermaid
flowchart TD
    QR["QR Kod (Kamera / Görsel / Ham Metin)"] -->|"İstemci tarafında lokal çözümleme (link açılmaz)"| PARSER["QrPayloadParser"]
    PARSER --> ANALYZERS["Teknik Analizörler\n(UrlLexical, Domain, Shortener, RedirectTrace + SsrfGuard)"]
    ANALYZERS -->|"Verified / Unverified"| FINDINGS["TechnicalFinding[] + RedirectTrace"]
    FINDINGS --> FEATURES["FeatureExtractor -> UrlFeatureRow"]
    FINDINGS --> MA["Yöntem A\nMethodARuleEngine"]
    FEATURES --> MB["Yöntem B\nMethodBMlEngine (ML.NET)"]
    MA --> MC["Yöntem C\nMethodCHybridEngine + EvidenceExplanationBuilder"]
    MB --> MC
    FINDINGS --> MC
    MC --> UI["Sade HTML/CSS/JS Arayüzü\n(Mod A / Mod B / Mod C / Yan Yana Karşılaştırma)"]
```

---

## 4. Klasör ve `.NET Solution` Yapısı

```text
QRGuard/
├── QRGuard.sln
├── README.md
├── .gitignore
├── docs/
│   ├── architecture.md                 # Mimari kararlar, veri akışı, SSRF tehdit modeli
│   ├── rules-and-evidence.md           # Kural ağırlıkları ve kanıt-şablon kataloğu
│   └── evaluation-protocol.md          # Yöntem A / B / C karşılaştırmalı ölçüm protokolü
│
├── data/
│   ├── starter_dataset.csv             # Başlangıç eğitim/test veri seti (url,label)
│   └── models/                         # ML.NET eğitilmiş .zip model artefaktları
│
├── src/
│   ├── QRGuard.Core/                   # API'den bağımsız çekirdek kütüphane
│   │   ├── Models/
│   │   │   ├── Enums.cs                # PayloadType, RiskLevel, FindingCategory, VerificationStatus, AnalysisMode
│   │   │   ├── FindingCodes.cs         # Analizör/Kural/Açıklama ortak bulgu kodları
│   │   │   ├── ParsedPayload.cs        # Ayrıştırılmış QR içeriği
│   │   │   ├── TechnicalFinding.cs     # Doğrulanmış/doğrulanamayan teknik bulgu sözleşmesi
│   │   │   ├── RedirectTrace.cs        # Hop-by-hop yönlendirme zinciri
│   │   │   ├── UrlFeatureRow.cs        # ML.NET sabit sayısal özellik vektörü
│   │   │   └── AnalysisContracts.cs    # Request, Response, MethodA/B/C sonuç modelleri
│   │   ├── Parsing/
│   │   │   └── QrPayloadParser.cs
│   │   ├── Security/
│   │   │   └── SsrfGuard.cs
│   │   ├── Analyzers/
│   │   │   ├── UrlLexicalAnalyzer.cs
│   │   │   ├── DomainAnalyzer.cs
│   │   │   ├── ShortenerAnalyzer.cs
│   │   │   └── RedirectTraceAnalyzer.cs
│   │   ├── Engines/
│   │   │   ├── MethodARuleEngine.cs
│   │   │   ├── MethodBMlEngine.cs
│   │   │   ├── MethodCHybridEngine.cs
│   │   │   └── EvidenceExplanationBuilder.cs
│   │   └── ML/
│   │       ├── FeatureExtractor.cs
│   │       └── MlModelTrainer.cs
│   │
│   ├── QRGuard.Api/                    # ASP.NET Core Web API + Statik Web Arayüzü
│   │   ├── Program.cs
│   │   ├── appsettings.json
│   │   ├── Endpoints/
│   │   │   ├── AnalyzeEndpoints.cs     # POST /api/analyze
│   │   │   └── ExperimentEndpoints.cs  # Opsiyonel: kullanıcı deneyi etkileşim/karar logu
│   │   └── wwwroot/
│   │       ├── index.html
│   │       ├── css/styles.css
│   │       └── js/
│   │           ├── app.js
│   │           ├── qr-scanner.js
│   │           ├── api-client.js
│   │           └── renderers.js
│   │
│   └── QRGuard.Evaluation/             # CLI eğitim ve A/B/C benchmark aracı
│       ├── Program.cs
│       ├── BenchmarkRunner.cs
│       └── ReportWriter.cs
│
└── tests/
    └── QRGuard.Tests/                  # xUnit birim ve entegrasyon testleri
        ├── ContractModelTests.cs
        ├── QrPayloadParserTests.cs
        ├── SsrfGuardTests.cs
        ├── AnalyzersTests.cs
        ├── MethodARuleEngineTests.cs
        ├── EvidenceNoHallucinationTests.cs
        └── EndToEndPipelineTests.cs
```

---

## 5. Modül Sorumlulukları Özeti

| Modül | Görevi | Çıkış / Kısıt |
|---|---|---|
| `QrPayloadParser` | QR metnini sınıflandırır (`Url`, `Wifi`, `Sms`, `Tel`, `Mailto`, `VCard`, `PlainText`) ve URL bileşenlerini ayrıştırır. | Ham metni bozmadan `ParsedPayload` üretir. |
| `SsrfGuard` | Yönlendirme izleme sırasında `localhost`, `127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.169.254` ve yerel IPv6 aralıklarını engeller; hop limiti ve zaman aşımı uygular. | Dahili ağlara erişim kesinlikle engellenir. |
| `Analyzers/*` | Yalnızca gözlem toplar; skor kararı vermez. IP host, `@` kullanımı, uzunluk, entropi, punycode/IDN, şüpheli TLD, marka benzerliği, kısaltıcı eşleşmesi ve yönlendirme zincirini tespit eder. | Her bulgu boş olmayan `ObservedValue` ve `VerificationStatus` taşır. |
| `MethodARuleEngine` | Yalnızca `Verified` bulguların ağırlıklarını toplayıp `0–100` skor ve risk seviyesi üretir. | Deterministik, açıklanabilir kural baz çizgisi. |
| `FeatureExtractor` & `MethodBMlEngine` | Doğrulanmış gözlemlerden `UrlFeatureRow` çıkarır; ML.NET modeliyle zararlı olasılığı (`0–100`) ve en etkili özellik katkılarını döndürür. | Model yoksa güvenli degrade (`ModelAvailable = false`). |
| `MethodCHybridEngine` & `EvidenceExplanationBuilder` | Kural + ML skorunu birleştirir; her açıklama öğesini birebir bir `Verified` bulguya bağlar, `Unverified` kontrolleri ayrı listeler. | Kanıtsız / uydurma gerekçe üretilmesi mimari olarak engellenir. |
| `QRGuard.Api` + `wwwroot/` | `/api/analyze` ucunu sunar; kameradan/görselden/metinden QR okuyup `Mod A`, `Mod B`, `Mod C` ve `Yan Yana Karşılaştır` görünümlerini çizer. | Bağlantı yalnızca kullanıcının açık onayıyla ("Riski Bilerek Aç") açılabilir. |
| `QRGuard.Evaluation` | `train` komutuyla CSV'den ML.NET modeli eğitir; `benchmark` komutuyla A, B ve C için Accuracy, Precision, Recall, F1, FPR, latency ve kanıt kapsama raporu üretir. | Tek komutla tekrarlanabilir deney çıktısı (Markdown/CSV). |

---

## 6. Çekirdek Prototip — 6 Adımlık Geliştirme Planı

### Adım 1 — Solution ve Veri Sözleşmeleri
* `QRGuard.sln` altında `QRGuard.Core`, `QRGuard.Api`, `QRGuard.Evaluation` ve `QRGuard.Tests` projelerini kur.
* `Enums`, `FindingCodes`, `ParsedPayload`, `TechnicalFinding` (`CreateVerified` / `CreateUnverified` doğrulamalarıyla), `RedirectTrace`, `UrlFeatureRow` ve `AnalysisContracts` modellerini tanımla.
* **Doğrulama:** `dotnet test` ile sözleşme doğrulama ve JSON round-trip testleri geçer.

### Adım 2 — Ayrıştırıcı, SSRF Koruması ve Teknik Analizörler
* `QrPayloadParser`, `SsrfGuard` ve 4 teknik analizörü (`UrlLexicalAnalyzer`, `DomainAnalyzer`, `ShortenerAnalyzer`, `RedirectTraceAnalyzer`) uygula.
* Yönlendirme zaman aşımı ve SSRF engellerinde `Unverified` bulgu üretimini ekle.
* **Doğrulama:** Birim testlerinde benign, kısaltılmış, redirect zincirli, punycode, IP-host, Wi-Fi/SMS payload ve SSRF girişimli örnekler beklenen `TechnicalFinding` çıktılarını üretir.

### Adım 3 — Yöntem A (Kural Motoru) ve Kanıt-Temelli Açıklama Kataloğu
* `MethodARuleEngine` ağırlık tablosunu ve risk eşiklerini (`Low / Medium / High`) uygula.
* `EvidenceExplanationBuilder` içinde tüm `FindingCodes` değerleri için deterministik Türkçe açıklama + farkındalık ipucu şablonlarını yaz.
* **Doğrulama:** `EvidenceNoHallucinationTests` — her açıklama öğesinin yalnızca `Verified` bir `TechnicalFinding` kaydından türediğini, `Unverified` kayıtların asla risk gerekçesi gibi gösterilmediğini testle garanti altına al.

### Adım 4 — Başlangıç Veri Seti, Yöntem B (ML.NET) ve Yöntem C (Hibrit)
* `data/starter_dataset.csv` (`url,label`) oluştur.
* `FeatureExtractor`, `MlModelTrainer` (ML.NET), `MethodBMlEngine` ve `MethodCHybridEngine` modüllerini uygula.
* **Doğrulama:** `train` ile model artefaktı üretilir; örnek URL'lerde A, B ve C skorları uçtan uca hesaplanır.

### Adım 5 — Web API ve Sade HTML/CSS/JS Arayüzü
* `POST /api/analyze` ucunu tüm analiz hattına bağla.
* `wwwroot/` içinde kamera + görsel yükleme + manuel QR girişini, `Mod A` / `Mod B` / `Mod C` / `Karşılaştır` görünümlerini, yönlendirme zinciri akışını ve bilinçli onay kapısını (`SafeActionGate`) oluştur.
* **Doğrulama:** `dotnet run --project src/QRGuard.Api` ile tarayıcıda QR taranıp bağlantı açılmadan A/B/C çıktıları incelenebilir.

### Adım 6 — Karşılaştırmalı Ölçüm (Benchmark) ve Dokümantasyon
* `QRGuard.Evaluation` içinde `benchmark` komutunu ve `ReportWriter` (Markdown + CSV) modülünü tamamla.
* `README.md` ve `docs/` altında kurulum, çalıştırma, veri seti değiştirme ve A/B/C deney protokolünü belgele.
* **Doğrulama:** Tek komutla Yöntem A vs B vs C karşılaştırma raporu üretilir ve tüm `dotnet test` testleri yeşil geçer.
