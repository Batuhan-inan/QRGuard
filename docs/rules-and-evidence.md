# QRGuard — Kural Ağırlıkları, ML Özellikleri ve Kanıt Kataloğu

## 1. Yöntem A — Deterministik Kural Ağırlıkları (`MethodARuleEngine`)

Yalnızca `VerificationStatus.Verified` bulgular puanlanır. Her bulgu kodu en fazla bir kez sayılır ve toplam skor `100` ile sınırlandırılır.

* **Risk Eşikleri:**
  * `Low`: `0 – 29.9`
  * `Medium`: `30 – 59.9`
  * `High`: `60 – 100`

| Bulgu Kodu (`FindingCodes`) | Kategori | Ağırlık | Açıklama |
|---|---|---:|---|
| `DOMAIN_BRAND_IMPERSONATION` | `Domain` | 35 | Bilinen marka/kurum adıyla benzerlik (resmi domain hariç) |
| `URL_USES_IP_HOST` | `Lexical` | 30 | Alan adı yerine ham IPv4/IPv6 adresi kullanımı |
| `URL_HAS_AT_SYMBOL` | `Lexical` | 30 | Yetki alanında `@` kullanıcı bilgisi yanıltması |
| `DOMAIN_PUNYCODE_IDN` | `Domain` | 25 | `xn--` Punycode veya ASCII dışı IDN homograf karakteri |
| `REDIRECT_DOWNGRADE_TO_HTTP` | `Redirect` | 25 | HTTPS'ten şifresiz HTTP'ye yönlendirme düşürmesi |
| `PAYLOAD_MALFORMED_URL` | `Payload` | 25 | Standart URI olarak ayrıştırılamayan bozuk URL |
| `URL_SHORTENER_DETECTED` | `Shortener` | 20 | Bilinen URL kısaltma servisi (`bit.ly`, `tinyurl.com`, vb.) |
| `REDIRECT_CROSS_DOMAIN` | `Redirect` | 20 | Farklı bir alan adına çapraz yönlendirme |
| `DOMAIN_SUSPICIOUS_TLD` | `Domain` | 20 | Kötüye kullanım oranı yüksek üst düzey alan adı |
| `URL_SUSPICIOUS_PORT` | `Lexical` | 20 | 80/443 dışındaki standart dışı ağ portu |
| `REDIRECT_MAX_HOPS_EXCEEDED` | `Redirect` | 20 | Maksimum yönlendirme adımı sınırının aşılması |
| `URL_ENCODED_OBFUSCATION` | `Lexical` | 15 | Yoğun `%XX` yüzde kodlama ile gizleme |
| `URL_NON_HTTPS_SCHEME` | `Lexical` | 15 | HTTPS dışı şema kullanımı (`http://` vb.) |
| `URL_HIGH_ENTROPY` | `Lexical` | 15 | Yüksek Shannon entropisi (`>= 4.3` bit/karakter, `>= 30` karakter) |
| `URL_EXCESSIVE_SUBDOMAINS` | `Lexical` | 15 | 3 veya daha fazla alt alan adı katmanı |
| `PAYLOAD_NON_URL_ACTION` | `Payload` | 15 | Doğrudan cihaz eylemi (`WIFI`, `SMS`, `TEL`, `MAILTO`) |
| `URL_SUSPICIOUS_KEYWORD` | `Lexical` | 10 | Kimlik avı/ödeme anahtar kelimeleri (`login`, `verify`, `odeme`, vb.) |
| `URL_EXCESSIVE_LENGTH` | `Lexical` | 10 | 100 karakterden uzun URL |
| `URL_EXCESSIVE_QUERY_PARAMS` | `Lexical` | 10 | 5 veya daha fazla sorgu parametresi |
| `DOMAIN_EXCESSIVE_HYPHENS` | `Domain` | 10 | Alan adında 3 veya daha fazla `-` karakteri |
| `DOMAIN_NUMERIC_HEAVY` | `Domain` | 10 | Alan adında yoğun rakam oranı (`>= 4` rakam ve `>= %40`) |
| `REDIRECT_CHAIN_DETECTED` | `Redirect` | 10 | En az 1 HTTP yönlendirmesi içeren zincir |

---

## 2. Doğrulanamayan Kontroller (`Unverified` — Puanlanmaz)

Aşağıdaki 5 kod yalnızca tamamlanamayan kontrolleri kullanıcıya şeffaf biçimde bildirmek için üretilir; **Yöntem A skoruna eklenmez, ML risk bayraklarını tetiklemez ve `VerifiedExplanations` listesine girmez**:

* `REDIRECT_CHECK_SSRF_BLOCKED` (`Security`)
* `REDIRECT_CHECK_TIMEOUT` (`Redirect`)
* `REDIRECT_CHECK_DNS_FAILED` (`Redirect`)
* `REDIRECT_CHECK_NETWORK_ERROR` (`Redirect`)
* `REDIRECT_CHECK_SKIPPED` (`Redirect`)

---

## 3. Yöntem B — 22 Sayısal ML Özelliği (`UrlFeatureRow`)

`FeatureExtractor`, `SdcaLogisticRegression` hattına giren sabit 22 `float` özelliği çıkarır:

1. Sürekli / Sayım Özellikleri (11): `UrlLength`, `HostLength`, `PathLength`, `QueryLength`, `SubdomainCount`, `DotCount`, `HyphenCount`, `DigitRatio`, `SpecialCharCount`, `QueryParamCount`, `ShannonEntropy`
2. İkili / Yönlendirme Özellikleri (11): `UsesHttps`, `UsesIpHost`, `HasAtSymbol`, `HasPunycode`, `HasSuspiciousTld`, `HasSuspiciousKeyword`, `HasBrandImpersonation`, `IsShortener`, `HasSuspiciousPort`, `RedirectHopCount`, `CrossDomainRedirect`

`MethodBMlEngine`, eğitim sırasında `Concatenate("Features", ...)` + `NormalizeMinMax("Features")` + `SdcaLogisticRegression` ile öğrenilen lineer ağırlıkları dönüştürülmüş özelliklerle çarparak yerel özellik katkılarını (`TopFeatureContributions`) hesaplar.

---

## 4. Yöntem C — Hibrit Puanlama ve Sıfır Uydurma Gerekçe

* **Varsayılan Birleştirme (`MethodCHybridEngine`):**
  * ML modeli aktifse: `Score = 0.60 * MethodA.Score + 0.40 * MethodB.Score`
  * ML modeli devre dışıysa: `Score = MethodA.Score` (`RuleWeight = 1.0`, `MlWeight = 0.0`)
* **Kanıt-Temelli Açıklama (`EvidenceExplanationBuilder`):**
  * `FindingCodes.All` içindeki **27 kodun tamamı** için sabit Türkçe başlık, `{observed}` yer tutuculu özet şablonu ve farkındalık ipucu tanımlıdır.
  * Şablon dışı bir kod gelirse `InvalidOperationException` fırlatılır; böylece uydurma gerekçe üretilmesi mimari olarak engellenir ve `EvidenceNoHallucinationTests` ile doğrulanır.
