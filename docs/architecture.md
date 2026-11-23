# QRGuard — Mimari ve SSRF Tehdit Modeli

## 1. Veri Akışı

```mermaid
flowchart TD
    QR["QR Kod (Kamera / Görsel / Manuel Metin)"] -->|"İstemci tarafında lokal çözümleme (link açılmaz)"| PARSER["QrPayloadParser"]
    PARSER --> ANALYZERS["Teknik Analizörler\n(UrlLexical, Domain, Shortener, RedirectTrace + SsrfGuard)"]
    ANALYZERS -->|"Verified / Unverified"| FINDINGS["TechnicalFinding[] + RedirectTrace"]
    FINDINGS --> FEATURES["FeatureExtractor -> UrlFeatureRow (22 özellik)"]
    FINDINGS --> MA["Yöntem A\nMethodARuleEngine"]
    FEATURES --> MB["Yöntem B\nMethodBMlEngine (ML.NET)"]
    MA --> MC["Yöntem C\nMethodCHybridEngine + EvidenceExplanationBuilder"]
    MB --> MC
    FINDINGS --> MC
    MC --> UI["Statik Web Arayüzü\n(Karşılaştır / Mod A / B / C + SafeActionGate)"]
```

## 2. Katman ve Modül Sorumlulukları

| Katman / Modül | Sorumluluğu | Mimari Kısıt |
|---|---|---|
| `QrPayloadParser` | Ham metni `Url`, `Wifi`, `Sms`, `Tel`, `Mailto`, `VCard`, `PlainText` veya `Unknown` olarak sınıflandırır. | Ham metni (`RawText`) bozmaz; Wi-Fi parolasını metadata'ya yazmaz (`passwordPresent` bayrağı tutar). |
| `UrlLexicalAnalyzer`, `DomainAnalyzer`, `ShortenerAnalyzer` | URL yapısı, alan adı homograf/TLD/marka taklidi ve kısaltıcı servislerini gözlemler. | Puanlama yapmaz; yalnızca boş olmayan `ObservedValue` ile `Verified` bulgu üretir. |
| `SsrfGuard` & `RedirectTraceAnalyzer` | Yönlendirme zincirini `AllowAutoRedirect = false` ile adım adım izler; her adımda önce şema, host ve çözümlenen tüm IP'leri kontrol eder. | Dahili/özel ağlara hiçbir HTTP isteği gönderilmez; engel veya hata durumunda `Unverified` bulgu üretilir. |
| `MethodARuleEngine` | Doğrulanmış bulguların ağırlıklarını toplar (`0–100`) ve `Low / Medium / High` üretir. | `Unverified` bulgular asla puanlanmaz; aynı kod iki kez sayılmaz. |
| `FeatureExtractor` & `MethodBMlEngine` | `Verified` gözlemlerden 22 sayısal özellik çıkarır ve ML.NET olasılık + yerel özellik katkısı döndürür. | Model yoksa veya bozuksa `ModelAvailable = false` ile güvenli degrade döner. |
| `MethodCHybridEngine` & `EvidenceExplanationBuilder` | Kural + ML skorunu birleştirir; her açıklamayı birebir bir `Verified` bulguya bağlar. | Kataloğa kayıtlı olmayan veya `Unverified` kayıt için açıklama üretilmez. |
| `QRGuard.Api` + `wwwroot/` | `/api/analyze`, `/api/health`, `/api/experiment/log` uçlarını ve tek `dotnet run` ile arayüzü sunar. | Bağlantı otomatik açılmaz; `SafeActionGate` yalnızca `http:`/`https:` şemalarına açık onayla izin verir. |

## 3. Zero-Click Güvenlik ve `SafeActionGate`

1. Tarayıcıda yüklenen QR görseli veya kamera karesi `BarcodeDetector` / `jsQR` ile bellek içinde çözülür ve doğrudan metin alanına aktarılıp `POST /api/analyze` ile backend'e gönderilir.
2. Sonuç kartlarında hedef URL'ye doğrudan tıklanabilir `<a href>` bağlantısı oluşturulmaz; tüm kullanıcı metinleri `escapeHtml` ile kaçışlanır.
3. `SafeActionGate` bileşeni:
   * `javascript:`, `data:`, `file:` gibi tehlikeli şemalar ile URL dışı payload'larda (`Wifi`, `Sms`, `Tel`, `Mailto`) tarayıcıda açma düğmesini tamamen devre dışı bırakır.
   * `MethodC.RequiresExplicitConfirmation == true` olduğunda (veya risk `Medium`/`High` ise ya da `Unverified` kontrol varsa) **"Riski Bilerek Aç"** düğmesi onay kutusu işaretlenmeden aktif olmaz.
   * Kullanıcı onaylayıp tıkladığında bağlantı `noopener,noreferrer` bayraklarıyla yeni sekmede açılır.

## 4. SSRF Tehdit Modeli (`SsrfGuard`)

Yönlendirme zinciri izleme özelliği saldırganın QR içine dahili bir ağ adresi (`http://127.0.0.1/...`, bulut metadata adresi `http://169.254.169.254/...`) veya dahili ağa `302` yönlendiren bir dış URL koyması riskine karşı tasarlanmıştır:

* **İzin Verilen Şemalar:** Yalnızca `http` ve `https`.
* **Engellenen Alan Adları:** `localhost`, `*.localhost`, `*.local`, `*.internal`, `*.home.arpa`, `ip6-localhost`, `ip6-loopback`, `metadata.google.internal`.
* **Engellenen IPv4 Aralıkları:** `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10` (CGNAT), `127.0.0.0/8` (loopback), `169.254.0.0/16` (link-local ve cloud metadata), `172.16.0.0/12`, `192.168.0.0/16`, `224.0.0.0/4` ve `240.0.0.0/4`.
* **Engellenen IPv6 Aralıkları:** `::1`, `::`, `fe80::/10` (link-local), `fec0::/10` (site-local), `ff00::/8` (multicast), `fc00::/7` (ULA) ve `::ffff:0:0/96` IPv4-eşlenmiş IPv6 adreslerinin karşılık gelen engelli IPv4'leri.
* **DNS Çözümleme Doğrulaması:** Bir alan adının döndürdüğü **tüm** IP adresleri kontrol edilir; tek bir dahili IP bile varsa istek gönderilmeden `Blocked` döndürülür.
* **Hop & Zaman Aşımı Sınırları:** `AllowAutoRedirect = false` zorunludur; varsayılan `MaxRedirectHops = 5` ve `RequestTimeout = 5000 ms` (`appsettings.json` üzerinden yapılandırılabilir).
