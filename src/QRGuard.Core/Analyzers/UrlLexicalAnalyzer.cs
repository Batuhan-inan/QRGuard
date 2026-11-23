using System.Net;
using System.Text.RegularExpressions;
using QRGuard.Core.Models;

namespace QRGuard.Core.Analyzers;

/// <summary>
/// URL'nin sözdizimsel ve sözcüksel (lexical) göstergelerini inceleyerek doğrulanmış teknik gözlemler üretir.
/// </summary>
public sealed partial class UrlLexicalAnalyzer
{
    private const int ExcessiveUrlLengthThreshold = 100;
    private const int HighEntropyMinLength = 30;
    private const double HighEntropyThreshold = 4.3;
    private const int ExcessiveSubdomainThreshold = 3;
    private const int ExcessiveQueryParamThreshold = 5;

    private static readonly HashSet<string> SuspiciousKeywords = new(StringComparer.OrdinalIgnoreCase)
    {
        "login", "signin", "verify", "verification", "secure", "account", "update",
        "confirm", "banking", "wallet", "password", "credential", "suspend",
        "unlock", "auth", "reset", "kargo", "odeme", "dogrula", "hesap",
        "giris", "fatura", "edevlet"
    };

    private static readonly HashSet<string> SensitivePercentEncodings = new(StringComparer.OrdinalIgnoreCase)
    {
        "%2e", "%2f", "%40", "%5c"
    };

    [GeneratedRegex("%[0-9A-Fa-f]{2}", RegexOptions.CultureInvariant)]
    private static partial Regex PercentEncodedRegex();

    /// <summary>
    /// Verilen metin için Shannon entropisini (bit/karakter) hesaplar.
    /// </summary>
    public static double ComputeShannonEntropy(string? input)
    {
        if (string.IsNullOrEmpty(input))
        {
            return 0d;
        }

        var counts = new Dictionary<char, int>();
        foreach (var ch in input)
        {
            counts[ch] = counts.GetValueOrDefault(ch) + 1;
        }

        double entropy = 0d;
        double len = input.Length;
        foreach (var count in counts.Values)
        {
            var p = count / len;
            entropy -= p * Math.Log2(p);
        }

        return entropy;
    }

    /// <summary>
    /// URL payload'ı üzerindeki sözcüksel bulguları toplar; skor kararı vermez.
    /// </summary>
    public IReadOnlyList<TechnicalFinding> Analyze(ParsedPayload payload)
    {
        ArgumentNullException.ThrowIfNull(payload);

        if (payload.PayloadType != PayloadType.Url || string.IsNullOrWhiteSpace(payload.NormalizedUrl))
        {
            return [];
        }

        var findings = new List<TechnicalFinding>();
        var normalizedUrl = payload.NormalizedUrl;
        var host = payload.Host;
        var isIpHost = IsIpHost(host);

        if (!string.Equals(payload.Scheme, "https", StringComparison.OrdinalIgnoreCase))
        {
            findings.Add(TechnicalFinding.CreateVerified(
                FindingCodes.UrlNonHttpsScheme,
                FindingCategory.Lexical,
                payload.Scheme ?? normalizedUrl,
                nameof(UrlLexicalAnalyzer)));
        }

        if (isIpHost && !string.IsNullOrWhiteSpace(host))
        {
            findings.Add(TechnicalFinding.CreateVerified(
                FindingCodes.UrlUsesIpHost,
                FindingCategory.Lexical,
                host.Trim('[', ']'),
                nameof(UrlLexicalAnalyzer)));
        }

        if (payload.HasUserInfo)
        {
            findings.Add(TechnicalFinding.CreateVerified(
                FindingCodes.UrlHasAtSymbol,
                FindingCategory.Lexical,
                payload.RawText.Trim(),
                nameof(UrlLexicalAnalyzer)));
        }

        if (payload.Port is int port && port is not (80 or 443))
        {
            findings.Add(TechnicalFinding.CreateVerified(
                FindingCodes.UrlSuspiciousPort,
                FindingCategory.Lexical,
                port.ToString(),
                nameof(UrlLexicalAnalyzer)));
        }

        var maxLen = Math.Max(payload.RawText.Trim().Length, normalizedUrl.Length);
        if (maxLen > ExcessiveUrlLengthThreshold)
        {
            findings.Add(TechnicalFinding.CreateVerified(
                FindingCodes.UrlExcessiveLength,
                FindingCategory.Lexical,
                $"{maxLen} karakter",
                nameof(UrlLexicalAnalyzer)));
        }

        var entropyTarget = BuildEntropyTarget(payload);
        if (entropyTarget.Length >= HighEntropyMinLength)
        {
            var entropy = ComputeShannonEntropy(entropyTarget);
            if (entropy >= HighEntropyThreshold)
            {
                findings.Add(TechnicalFinding.CreateVerified(
                    FindingCodes.UrlHighEntropy,
                    FindingCategory.Lexical,
                    $"{entropy:F2} bit/karakter",
                    nameof(UrlLexicalAnalyzer),
                    new Dictionary<string, string> { ["entropy"] = entropy.ToString("F2") }));
            }
        }

        if (!isIpHost && !string.IsNullOrWhiteSpace(host))
        {
            var subdomainCount = DomainAnalyzer.CountSubdomains(host);
            if (subdomainCount >= ExcessiveSubdomainThreshold)
            {
                findings.Add(TechnicalFinding.CreateVerified(
                    FindingCodes.UrlExcessiveSubdomains,
                    FindingCategory.Lexical,
                    $"{subdomainCount} alt alan adı ({host})",
                    nameof(UrlLexicalAnalyzer)));
            }
        }

        var queryParamCount = CountQueryParams(payload.Query);
        if (queryParamCount >= ExcessiveQueryParamThreshold)
        {
            findings.Add(TechnicalFinding.CreateVerified(
                FindingCodes.UrlExcessiveQueryParams,
                FindingCategory.Lexical,
                $"{queryParamCount} parametre",
                nameof(UrlLexicalAnalyzer)));
        }

        var percentMatches = PercentEncodedRegex().Matches(payload.RawText);
        if (percentMatches.Count > 0)
        {
            var sensitiveCount = percentMatches.Count(m => SensitivePercentEncodings.Contains(m.Value));
            if (percentMatches.Count >= 4 || sensitiveCount >= 3)
            {
                findings.Add(TechnicalFinding.CreateVerified(
                    FindingCodes.UrlEncodedObfuscation,
                    FindingCategory.Lexical,
                    $"{percentMatches.Count} percent-encoded sekans",
                    nameof(UrlLexicalAnalyzer)));
            }
        }

        var matchedKeywords = FindSuspiciousKeywords(payload, isIpHost);
        if (matchedKeywords.Count > 0)
        {
            findings.Add(TechnicalFinding.CreateVerified(
                FindingCodes.UrlSuspiciousKeyword,
                FindingCategory.Lexical,
                string.Join(", ", matchedKeywords),
                nameof(UrlLexicalAnalyzer)));
        }

        return findings;
    }

    private static bool IsIpHost(string? host)
    {
        if (string.IsNullOrWhiteSpace(host))
        {
            return false;
        }

        var cleaned = host.Trim().Trim('[', ']');
        return IPAddress.TryParse(cleaned, out _);
    }

    private static string BuildEntropyTarget(ParsedPayload payload)
    {
        var pathAndQuery = string.Concat(payload.Path ?? string.Empty, payload.Query ?? string.Empty).TrimStart('/');
        if (pathAndQuery.Length >= HighEntropyMinLength)
        {
            return pathAndQuery;
        }

        var url = payload.NormalizedUrl ?? string.Empty;
        var schemeIdx = url.IndexOf("://", StringComparison.Ordinal);
        return schemeIdx >= 0 ? url[(schemeIdx + 3)..] : url;
    }

    private static int CountQueryParams(string? query)
    {
        if (string.IsNullOrWhiteSpace(query))
        {
            return 0;
        }

        var trimmed = query.TrimStart('?');
        if (string.IsNullOrEmpty(trimmed))
        {
            return 0;
        }

        return trimmed.Split('&', StringSplitOptions.RemoveEmptyEntries).Length;
    }

    private static List<string> FindSuspiciousKeywords(ParsedPayload payload, bool isIpHost)
    {
        var tokens = new List<string>();
        var segments = new List<string?> { payload.Path, payload.Query };

        if (!isIpHost && !string.IsNullOrWhiteSpace(payload.Host))
        {
            var registrable = DomainAnalyzer.GetRegistrableDomain(payload.Host);
            if (!string.Equals(payload.Host, registrable, StringComparison.OrdinalIgnoreCase))
            {
                var subdomainPart = payload.Host[..^registrable.Length].TrimEnd('.');
                segments.Add(subdomainPart);
            }
        }

        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var segment in segments)
        {
            if (string.IsNullOrWhiteSpace(segment))
            {
                continue;
            }

            var split = segment.Split(['/', '?', '&', '=', '-', '_', '.', '+', '%', '#'], StringSplitOptions.RemoveEmptyEntries);
            foreach (var rawToken in split)
            {
                var lower = rawToken.ToLowerInvariant();
                if (SuspiciousKeywords.Contains(lower) && seen.Add(lower))
                {
                    tokens.Add(lower);
                }
            }
        }

        return tokens;
    }
}
