using QRGuard.Core.Models;

namespace QRGuard.Core.Analyzers;

/// <summary>
/// URL kısaltma servisi alan adlarını tespit eder.
/// </summary>
public sealed class ShortenerAnalyzer
{
    private static readonly HashSet<string> KnownShorteners = new(StringComparer.OrdinalIgnoreCase)
    {
        "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
        "adf.ly", "tiny.cc", "rb.gy", "cutt.ly", "rebrand.ly", "shorturl.at",
        "short.io", "bl.ink", "lnkd.in", "s.id", "v.gd", "qr.ae", "bitly.com",
        "kisa.link", "l24.im", "t.ly", "clck.ru", "x.co"
    };

    /// <summary>
    /// Verilen host'un bilinen bir URL kısaltma servisine ait olup olmadığını kontrol eder.
    /// </summary>
    public bool IsKnownShortener(string? host)
    {
        if (string.IsNullOrWhiteSpace(host))
        {
            return false;
        }

        var normalized = host.Trim().TrimEnd('.').ToLowerInvariant();
        return KnownShorteners.Contains(normalized) ||
               KnownShorteners.Any(shortener => normalized.EndsWith($".{shortener}", StringComparison.Ordinal));
    }

    /// <summary>
    /// Ayrıştırılmış payload'da URL kısaltıcı kullanımı varsa doğrulanmış bulgu üretir.
    /// </summary>
    public IReadOnlyList<TechnicalFinding> Analyze(ParsedPayload payload)
    {
        ArgumentNullException.ThrowIfNull(payload);

        if (payload.PayloadType != PayloadType.Url || string.IsNullOrWhiteSpace(payload.Host))
        {
            return [];
        }

        var host = payload.Host.Trim().TrimEnd('.').ToLowerInvariant();
        if (!IsKnownShortener(host))
        {
            return [];
        }

        return
        [
            TechnicalFinding.CreateVerified(
                FindingCodes.UrlShortenerDetected,
                FindingCategory.Shortener,
                host,
                nameof(ShortenerAnalyzer),
                new Dictionary<string, string> { ["provider"] = host })
        ];
    }
}
