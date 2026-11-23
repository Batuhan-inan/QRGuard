namespace QRGuard.Core.Models;

/// <summary>
/// ML.NET eğitim ve tahmin hattı için sabit sayısal özellik vektörü.
/// </summary>
public sealed class UrlFeatureRow
{
    public bool Label { get; set; }

    public float UrlLength { get; set; }
    public float HostLength { get; set; }
    public float PathLength { get; set; }
    public float QueryLength { get; set; }
    public float SubdomainCount { get; set; }
    public float DotCount { get; set; }
    public float HyphenCount { get; set; }
    public float DigitRatio { get; set; }
    public float SpecialCharCount { get; set; }
    public float QueryParamCount { get; set; }
    public float ShannonEntropy { get; set; }
    public float UsesHttps { get; set; }
    public float UsesIpHost { get; set; }
    public float HasAtSymbol { get; set; }
    public float HasPunycode { get; set; }
    public float HasSuspiciousTld { get; set; }
    public float HasSuspiciousKeyword { get; set; }
    public float HasBrandImpersonation { get; set; }
    public float IsShortener { get; set; }
    public float HasSuspiciousPort { get; set; }
    public float RedirectHopCount { get; set; }
    public float CrossDomainRedirect { get; set; }

    /// <summary>
    /// ML.NET özellik birleştirme (Concatenate) adımında kullanılan sabit sütun adları listesi.
    /// </summary>
    public static readonly string[] FeatureColumnNames =
    [
        nameof(UrlLength),
        nameof(HostLength),
        nameof(PathLength),
        nameof(QueryLength),
        nameof(SubdomainCount),
        nameof(DotCount),
        nameof(HyphenCount),
        nameof(DigitRatio),
        nameof(SpecialCharCount),
        nameof(QueryParamCount),
        nameof(ShannonEntropy),
        nameof(UsesHttps),
        nameof(UsesIpHost),
        nameof(HasAtSymbol),
        nameof(HasPunycode),
        nameof(HasSuspiciousTld),
        nameof(HasSuspiciousKeyword),
        nameof(HasBrandImpersonation),
        nameof(IsShortener),
        nameof(HasSuspiciousPort),
        nameof(RedirectHopCount),
        nameof(CrossDomainRedirect)
    ];
}
