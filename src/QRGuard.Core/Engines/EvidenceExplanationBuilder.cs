using System.Collections.ObjectModel;
using QRGuard.Core.Models;

namespace QRGuard.Core.Engines;

/// <summary>
/// Tekil bir bulgu kodu için deterministik Türkçe açıklama ve farkındalık ipucu şablonu.
/// </summary>
public sealed record FindingExplanationTemplate(
    string Code,
    string Title,
    string SummaryTemplate,
    string AwarenessTip);

/// <summary>
/// Kanıt-temelli açıklama üretimi sonucunda ayrıştırılan doğrulanmış açıklamalar ve doğrulanamayan kontroller.
/// </summary>
public sealed record EvidenceExplanationResult(
    IReadOnlyList<EvidenceExplanationItem> VerifiedExplanations,
    IReadOnlyList<UnverifiedCheckItem> UnverifiedChecks);

/// <summary>
/// Uydurma gerekçe üretmeden yalnızca doğrulanmış teknik bulgulardan deterministik şablonlarla kullanıcı açıklaması üretir.
/// </summary>
public sealed class EvidenceExplanationBuilder
{
    private static readonly FindingExplanationTemplate[] TemplateDefinitions =
    [
        // Lexical
        new(
            FindingCodes.UrlUsesIpHost,
            "Alan Adı Yerine Doğrudan IP Adresi Kullanılıyor",
            "Bağlantı, bilinen bir alan adı yerine doğrudan '{observed}' IP adresine yönleniyor.",
            "Kurumsal servisler genellikle alan adı kullanır; ham IP adresine giden QR bağlantılarında kimlik doğrulaması yapmayın."),
        new(
            FindingCodes.UrlHasAtSymbol,
            "URL Yetki Alanında '@' Karakteri Tespit Edildi",
            "Bağlantı '{observed}' yapısında '@' içeriyor; tarayıcılar '@' öncesini kullanıcı bilgisi sayıp asıl hedefi gizleyebilir.",
            "URL'de '@' işaretinin sağında kalan alan adının gerçekten gitmek istediğiniz kurum olup olmadığını kontrol edin."),
        new(
            FindingCodes.UrlExcessiveLength,
            "Olağandışı Uzunlukta URL Yapısı",
            "Çözülen bağlantı {observed} uzunluğunda; aşırı uzun URL'ler asıl hedefi gizlemek veya izleme/kimlik avı parametreleri taşımak için kullanılabilir.",
            "Uzun ve karmaşık bağlantılarda alan adını tek tek okuyup doğruluğundan emin olmadan işlem yapmayın."),
        new(
            FindingCodes.UrlHighEntropy,
            "Yüksek Entropili / Rastgele Görünümlü URL Bölümü",
            "Bağlantının yol veya sorgu kısmında yüksek rastgelelik ({observed}) ölçüldü.",
            "Okunamayan, rastgele karakter dizileri içeren QR bağlantıları tek kullanımlık oltalama veya zararlı dağıtım uç noktalarına işaret edebilir."),
        new(
            FindingCodes.UrlNonHttpsScheme,
            "Şifrelenmemiş (HTTPS Dışı) Bağlantı Şeması",
            "Bağlantı güvenli HTTPS yerine '{observed}' protokolünü kullanıyor.",
            "HTTPS kullanmayan sayfalarda girilen parolalar ve kişisel veriler ağ üzerinde üçüncü kişilerce okunabilir veya değiştirilebilir."),
        new(
            FindingCodes.UrlSuspiciousPort,
            "Standart Dışı Ağ Portu Kullanımı",
            "Bağlantı standart web portları (80/443) yerine '{observed}' portuna istek yapıyor.",
            "Resmi web siteleri neredeyse her zaman standart portları kullanır; alışılmadık port numaralarına karşı temkinli olun."),
        new(
            FindingCodes.UrlSuspiciousKeyword,
            "Hassas İşlem Çağrıştıran Anahtar Kelimeler",
            "URL yapısında kimlik veya ödeme işlemi çağrıştıran şu kelimeler gözlendi: {observed}.",
            "Özellikle QR kodla açılan 'giriş', 'doğrulama', 'ödeme' veya 'kargo' sayfalarında alan adını resmi adresle karşılaştırın."),
        new(
            FindingCodes.UrlExcessiveSubdomains,
            "Çok Katmanlı Alt Alan Adı Zinciri",
            "Bağlantıda '{observed}' şeklinde çok sayıda alt alan adı katmanı bulundu.",
            "Saldırganlar güvenilir marka adını alt alan adı gibi gösterip asıl alan adını sona gizleyebilir; sağdan ikinci/üçüncü bölüme odaklanın."),
        new(
            FindingCodes.UrlExcessiveQueryParams,
            "Yoğun Sorgu Parametresi Kullanımı",
            "Bağlantı üzerinde {observed} tespit edildi.",
            "Çok sayıda yönlendirme veya takip parametresi içeren bağlantılarda hedef adresin değiştirilmediğinden emin olun."),
        new(
            FindingCodes.UrlEncodedObfuscation,
            "Yüzde Kodlama (%XX) ile Karakter Gizleme",
            "URL içinde okunabilirliği azaltan {observed} bulundu.",
            "Kodlanmış karakterler gerçek yolu veya yönlendirme hedefini gizlemek için kullanılabilir; kodu çözülmemiş bağlantılara güvenmeyin."),

        // Domain
        new(
            FindingCodes.DomainPunycodeIdn,
            "Punycode / Görsel Benzerlikli (IDN Homograf) Alan Adı",
            "Alan adında farklı alfabe karakterleri veya Punycode kodlaması ({observed}) tespit edildi.",
            "Bazı harfler Latin harflerle birebir aynı görünebilir (ör. Kiril 'а'); tarayıcı adres çubuğundaki gerçek alan adını kontrol edin."),
        new(
            FindingCodes.DomainSuspiciousTld,
            "Kötüye Kullanım Oranı Yüksek Üst Düzey Alan Adı (TLD)",
            "Alan adı, geçici veya sahte kampanyalarda sık rastlanan '{observed}' uzantısını kullanıyor.",
            "Bilinen kurum veya bankaların resmi uzantıları yerine alışılmadık uzantılarla karşılaşırsanız sayfayı kapatın."),
        new(
            FindingCodes.DomainBrandImpersonation,
            "Bilinen Marka / Kurum Adıyla Benzerlik",
            "Alan adı bilinen bir marka veya kurum adıyla ({observed}) benzerlik taşıyor ancak resmi alan adıyla eşleşmiyor.",
            "Marka adında küçük harf/rakam değişiklikleri (ör. 1/l, 0/o) klasik oltalama işaretidir; resmi uygulamadan veya yer iminden giriş yapın."),
        new(
            FindingCodes.DomainExcessiveHyphens,
            "Alan Adında Çok Sayıda Tire (-) Kullanımı",
            "Alan adında '{observed}' tespit edildi; meşru alan adları genellikle bu kadar fazla tire içermez.",
            "Birden fazla tireyle birleştirilmiş güven verici kelimeler (ör. guvenli-giris-onay) sıklıkla sahte sayfalarda görülür."),
        new(
            FindingCodes.DomainNumericHeavy,
            "Alan Adında Yoğun Rakam Kullanımı",
            "Alan adının karakter dağılımında '{observed}' oranında yoğun rakam bulundu.",
            "Otomatik üretilmiş ve bol rakam içeren alan adları geçici zararlı altyapılara ait olabilir."),

        // Shortener
        new(
            FindingCodes.UrlShortenerDetected,
            "URL Kısaltma Servisi Kullanımı",
            "Bağlantı, asıl hedefi maskeleyen '{observed}' kısaltma servisini kullanıyor.",
            "Kısaltılmış bağlantılar nihai hedefi gizler; yönlendirme zinciri çözülemediyse bağlantıyı açmadan önce kaynağını doğrulayın."),

        // Redirect
        new(
            FindingCodes.RedirectChainDetected,
            "Yönlendirme Zinciri Tespit Edildi",
            "Bağlantı açılmadan önce birden fazla adımda ({observed}) başka adreslere yönlendiriliyor.",
            "Her yönlendirme adımı kullanıcının gördüğü ilk adresten farklı bir sunucuya çıkabilir; nihai hedef alan adını kontrol edin."),
        new(
            FindingCodes.RedirectCrossDomain,
            "Farklı Alan Adına Çapraz Yönlendirme",
            "İlk adres ile sonraki hedef arasında alan adı değişimi ({observed}) gözlemlendi.",
            "QR kodda gördüğünüz alan adı ile nihai açılacak alan adı farklıysa beklenmedik bir üçüncü taraf sitesine yönlendiriliyor olabilirsiniz."),
        new(
            FindingCodes.RedirectDowngradeToHttp,
            "HTTPS'ten Şifresiz HTTP'ye Güvenlik Düşürmesi",
            "Güvenli HTTPS olarak başlayan bağlantı yönlendirme sırasında şifresiz '{observed}' adresine düşürüldü.",
            "Şifreli başlayıp şifresiz devam eden bağlantılarda araya girme (MITM) riski doğar; bu adreste hassas veri paylaşmayın."),
        new(
            FindingCodes.RedirectMaxHopsExceeded,
            "Maksimum Yönlendirme Adımı Sınırı Aşıldı",
            "Yönlendirme zinciri izin verilen üst sınırı ({observed}) aştığı için izleme sonlandırıldı.",
            "Aşırı uzun yönlendirme zincirleri analiz araçlarını atlatmak veya takip ağlarından geçirmek için kullanılabilir."),

        // Payload
        new(
            FindingCodes.PayloadNonUrlAction,
            "Web Bağlantısı Dışında Doğrudan Eylem İçeren QR Kod",
            "QR kod web adresi yerine doğrudan cihaz eylemi tetikleyen '{observed}' içeriği barındırıyor.",
            "Wi-Fi bağlantısı, SMS veya arama başlatan QR kodlar onayınız olmadan maliyetli veya güvensiz işlemlere yol açabilir."),
        new(
            FindingCodes.PayloadMalformedUrl,
            "Bozuk veya Geçersiz Biçimli URL İçeriği",
            "QR kod URL biçiminde başlıyor ancak '{observed}' içeriği standart URI olarak ayrıştırılamadı.",
            "Standart dışı veya bozuk bağlantılar tarayıcı ayrıştırma farklarını istismar etmeye çalışıyor olabilir; açmayın."),

        // Unverified / Security
        new(
            FindingCodes.RedirectCheckSsrfBlocked,
            "Yönlendirme İzleme SSRF Koruması Tarafından Durduruldu",
            "'{observed}' hedefi dahili/özel ağ kuralına takıldığı için ağ isteği engellendi.",
            "Bu kontrol güvenlik nedeniyle tamamlanamadı; hedef adres yerel ağ kaynaklarına erişmeye çalışıyor olabilir."),
        new(
            FindingCodes.RedirectCheckTimeout,
            "Yönlendirme Kontrolü Zaman Aşımına Uğradı",
            "'{observed}' hedefi belirlenen sürede yanıt vermediği için yönlendirme doğrulanamadı.",
            "Sunucu yanıt vermediğinden nihai hedef kesinleştirilemedi; kaynağı tanımıyorsanız bağlantıyı açmayın."),
        new(
            FindingCodes.RedirectCheckDnsFailed,
            "Alan Adı (DNS) Çözümlenemedi",
            "'{observed}' adresi için DNS kaydı çözümlenemediğinden yönlendirme kontrolü tamamlanamadı.",
            "Alan adı henüz aktif olmayabilir veya kaldırılmış olabilir; doğrulanamayan hedeflere karşı dikkatli olun."),
        new(
            FindingCodes.RedirectCheckNetworkError,
            "Ağ Bağlantı Hatası Nedeniyle Kontrol Tamamlanamadı",
            "'{observed}' hedefi sorgulanırken ağ hatası oluştu.",
            "Uzak sunucuya ulaşılamadığı için sonraki yönlendirme adımları doğrulanamadı."),
        new(
            FindingCodes.RedirectCheckSkipped,
            "Yönlendirme Zinciri İzleme Devre Dışı Bırakıldı",
            "'{observed}' için canlı yönlendirme kontrolü istek ayarı gereği çalıştırılmadı.",
            "Nihai hedef kontrol edilmediği için özellikle kısaltılmış bağlantılarda ek dikkat gösterin.")
    ];

    /// <summary>
    /// Tüm <see cref="FindingCodes"/> değerleri için tanımlı deterministik açıklama şablonu kataloğu.
    /// </summary>
    public static IReadOnlyDictionary<string, FindingExplanationTemplate> Templates { get; } =
        new ReadOnlyDictionary<string, FindingExplanationTemplate>(
            TemplateDefinitions.ToDictionary(t => t.Code, StringComparer.Ordinal));

    /// <summary>
    /// Yalnızca <see cref="VerificationStatus.Verified"/> bulgulardan kanıt açıklaması üretir;
    /// <see cref="VerificationStatus.Unverified"/> kontrolleri ayrı listeye ayırır.
    /// </summary>
    public EvidenceExplanationResult Build(IEnumerable<TechnicalFinding> findings)
    {
        ArgumentNullException.ThrowIfNull(findings);

        var verifiedExplanations = new List<EvidenceExplanationItem>();
        var unverifiedChecks = new List<UnverifiedCheckItem>();

        foreach (var finding in findings)
        {
            if (finding is null)
            {
                continue;
            }

            if (!Templates.TryGetValue(finding.Code, out var template))
            {
                throw new InvalidOperationException(
                    $"No deterministic explanation template is registered for finding code '{finding.Code}'.");
            }

            if (finding.IsVerified)
            {
                var summary = template.SummaryTemplate.Replace(
                    "{observed}",
                    finding.ObservedValue,
                    StringComparison.Ordinal);

                verifiedExplanations.Add(new EvidenceExplanationItem(
                    finding.Code,
                    finding.Category,
                    finding.ObservedValue,
                    template.Title,
                    summary,
                    template.AwarenessTip));
            }
            else
            {
                unverifiedChecks.Add(new UnverifiedCheckItem(
                    finding.Code,
                    finding.Category,
                    finding.ObservedValue,
                    $"{template.Title}: {finding.FailureReason}",
                    finding.SourceAnalyzer));
            }
        }

        return new EvidenceExplanationResult(verifiedExplanations, unverifiedChecks);
    }
}
