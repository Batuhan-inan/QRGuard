using QRGuard.Core.Analyzers;
using QRGuard.Core.Models;

namespace QRGuard.Core.ML;

/// <summary>
/// Ayrıştırılmış payload ve yalnızca doğrulanmış (<see cref="VerificationStatus.Verified"/>) teknik gözlemlerden
/// ML.NET için sabit 22 boyutlu sayısal özellik vektörü (<see cref="UrlFeatureRow"/>) çıkarır.
/// </summary>
public sealed class FeatureExtractor
{
    /// <summary>
    /// Verilen payload, bulgular ve opsiyonel yönlendirme izinden <see cref="UrlFeatureRow"/> oluşturur.
    /// Doğrulanamamış (<see cref="VerificationStatus.Unverified"/>) bulgular hiçbir risk özelliğini tetiklemez.
    /// </summary>
    public UrlFeatureRow Extract(
        ParsedPayload payload,
        IEnumerable<TechnicalFinding> findings,
        RedirectTrace? redirectTrace = null,
        bool label = false)
    {
        ArgumentNullException.ThrowIfNull(payload);
        ArgumentNullException.ThrowIfNull(findings);

        var verifiedCodes = findings
            .Where(f => f is not null && f.IsVerified)
            .Select(f => f.Code)
            .ToHashSet(StringComparer.Ordinal);

        var targetUrl = !string.IsNullOrWhiteSpace(payload.NormalizedUrl)
            ? payload.NormalizedUrl
            : payload.RawText.Trim();

        var host = payload.Host ?? string.Empty;
        var path = payload.Path ?? string.Empty;
        var query = payload.Query ?? string.Empty;

        var urlWithoutScheme = StripScheme(targetUrl);
        var digitCount = targetUrl.Count(char.IsDigit);
        var specialCharCount = targetUrl.Count(c => !char.IsLetterOrDigit(c));
        var isIpHost = verifiedCodes.Contains(FindingCodes.UrlUsesIpHost);

        var subdomainCount = (!isIpHost && !string.IsNullOrWhiteSpace(host))
            ? (float)DomainAnalyzer.CountSubdomains(host)
            : 0f;

        var verifiedHopCount = redirectTrace is null
            ? 0f
            : (float)redirectTrace.Hops.Count(h => h.Status == VerificationStatus.Verified);

        var crossDomainRedirect =
            verifiedCodes.Contains(FindingCodes.RedirectCrossDomain) ||
            (redirectTrace?.CrossedDomain == true && verifiedHopCount > 0)
                ? 1f
                : 0f;

        return new UrlFeatureRow
        {
            Label = label,
            UrlLength = targetUrl.Length,
            HostLength = host.Length,
            PathLength = path.Length,
            QueryLength = query.Length,
            SubdomainCount = subdomainCount,
            DotCount = targetUrl.Count(c => c == '.'),
            HyphenCount = targetUrl.Count(c => c == '-'),
            DigitRatio = targetUrl.Length > 0 ? (float)digitCount / targetUrl.Length : 0f,
            SpecialCharCount = specialCharCount,
            QueryParamCount = CountQueryParams(query),
            ShannonEntropy = (float)UrlLexicalAnalyzer.ComputeShannonEntropy(urlWithoutScheme),
            UsesHttps = string.Equals(payload.Scheme, "https", StringComparison.OrdinalIgnoreCase) ? 1f : 0f,
            UsesIpHost = isIpHost ? 1f : 0f,
            HasAtSymbol = verifiedCodes.Contains(FindingCodes.UrlHasAtSymbol) ? 1f : 0f,
            HasPunycode = verifiedCodes.Contains(FindingCodes.DomainPunycodeIdn) ? 1f : 0f,
            HasSuspiciousTld = verifiedCodes.Contains(FindingCodes.DomainSuspiciousTld) ? 1f : 0f,
            HasSuspiciousKeyword = verifiedCodes.Contains(FindingCodes.UrlSuspiciousKeyword) ? 1f : 0f,
            HasBrandImpersonation = verifiedCodes.Contains(FindingCodes.DomainBrandImpersonation) ? 1f : 0f,
            IsShortener = verifiedCodes.Contains(FindingCodes.UrlShortenerDetected) ? 1f : 0f,
            HasSuspiciousPort = verifiedCodes.Contains(FindingCodes.UrlSuspiciousPort) ? 1f : 0f,
            RedirectHopCount = verifiedHopCount,
            CrossDomainRedirect = crossDomainRedirect
        };
    }

    /// <summary>
    /// Özellik vektöründeki 22 sayısal değeri <see cref="UrlFeatureRow.FeatureColumnNames"/> sırasıyla döndürür.
    /// </summary>
    public static float[] GetFeatureValues(UrlFeatureRow row)
    {
        ArgumentNullException.ThrowIfNull(row);

        return
        [
            row.UrlLength,
            row.HostLength,
            row.PathLength,
            row.QueryLength,
            row.SubdomainCount,
            row.DotCount,
            row.HyphenCount,
            row.DigitRatio,
            row.SpecialCharCount,
            row.QueryParamCount,
            row.ShannonEntropy,
            row.UsesHttps,
            row.UsesIpHost,
            row.HasAtSymbol,
            row.HasPunycode,
            row.HasSuspiciousTld,
            row.HasSuspiciousKeyword,
            row.HasBrandImpersonation,
            row.IsShortener,
            row.HasSuspiciousPort,
            row.RedirectHopCount,
            row.CrossDomainRedirect
        ];
    }

    private static string StripScheme(string url)
    {
        var idx = url.IndexOf("://", StringComparison.Ordinal);
        return idx >= 0 ? url[(idx + 3)..] : url;
    }

    private static float CountQueryParams(string query)
    {
        if (string.IsNullOrWhiteSpace(query))
        {
            return 0f;
        }

        var trimmed = query.TrimStart('?');
        return string.IsNullOrEmpty(trimmed)
            ? 0f
            : trimmed.Split('&', StringSplitOptions.RemoveEmptyEntries).Length;
    }
}
