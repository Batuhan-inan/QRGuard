using System.Net;
using QRGuard.Core.Models;

namespace QRGuard.Core.Analyzers;

/// <summary>
/// Alan adı (domain) düzeyindeki Punycode/IDN, TLD, marka taklidi ve yapısal anomalileri inceler.
/// </summary>
public sealed class DomainAnalyzer
{
    private static readonly HashSet<string> TwoLevelCcTldSuffixes = new(StringComparer.OrdinalIgnoreCase)
    {
        "com.tr", "gov.tr", "org.tr", "edu.tr", "net.tr", "bel.tr", "k12.tr",
        "co.uk", "org.uk", "gov.uk", "ac.uk",
        "com.au", "com.br", "co.jp", "co.in"
    };

    private static readonly HashSet<string> SuspiciousTlds = new(StringComparer.OrdinalIgnoreCase)
    {
        "tk", "ml", "ga", "cf", "gq", "xyz", "top", "click", "work", "zip",
        "mov", "loan", "buzz", "rest", "icu", "cam", "cfd", "sbs", "shop",
        "online", "site", "vip", "club"
    };

    private static readonly Dictionary<string, string[]> BrandOfficialDomains = new(StringComparer.OrdinalIgnoreCase)
    {
        ["google"] = ["google.com", "google.com.tr", "googleapis.com", "gstatic.com", "accounts.google.com"],
        ["apple"] = ["apple.com", "icloud.com"],
        ["microsoft"] = ["microsoft.com", "live.com", "office.com", "outlook.com"],
        ["paypal"] = ["paypal.com"],
        ["amazon"] = ["amazon.com", "amazon.com.tr", "aws.amazon.com"],
        ["netflix"] = ["netflix.com"],
        ["instagram"] = ["instagram.com"],
        ["whatsapp"] = ["whatsapp.com"],
        ["facebook"] = ["facebook.com", "fb.com"],
        ["github"] = ["github.com"],
        ["edevlet"] = ["turkiye.gov.tr"],
        ["turkiye"] = ["turkiye.gov.tr"],
        ["garanti"] = ["garantibbva.com.tr", "garanti.com.tr"],
        ["garantibbva"] = ["garantibbva.com.tr"],
        ["ziraat"] = ["ziraatbank.com.tr", "ziraat.com.tr"],
        ["isbank"] = ["isbank.com.tr"],
        ["akbank"] = ["akbank.com", "akbank.com.tr"],
        ["yapikredi"] = ["yapikredi.com.tr"],
        ["ptt"] = ["ptt.gov.tr", "pttem.com"],
        ["turkcell"] = ["turkcell.com.tr"]
    };

    /// <summary>
    /// Alan adı düzeyindeki doğrulanmış bulguları toplar; skor kararı vermez.
    /// </summary>
    public IReadOnlyList<TechnicalFinding> Analyze(ParsedPayload payload)
    {
        ArgumentNullException.ThrowIfNull(payload);

        if (payload.PayloadType != PayloadType.Url || string.IsNullOrWhiteSpace(payload.Host))
        {
            return [];
        }

        var host = payload.Host.Trim().TrimEnd('.').ToLowerInvariant();
        if (IPAddress.TryParse(host.Trim('[', ']'), out _))
        {
            return [];
        }

        var idnHost = payload.Metadata.TryGetValue("idnHost", out var rawIdn) && !string.IsNullOrWhiteSpace(rawIdn)
            ? rawIdn.Trim().TrimEnd('.').ToLowerInvariant()
            : host;

        var findings = new List<TechnicalFinding>();

        if (HasPunycodeOrNonAscii(host, idnHost))
        {
            var observed = string.Equals(host, idnHost, StringComparison.OrdinalIgnoreCase)
                ? host
                : $"{host} ({idnHost})";

            findings.Add(TechnicalFinding.CreateVerified(
                FindingCodes.DomainPunycodeIdn,
                FindingCategory.Domain,
                observed,
                nameof(DomainAnalyzer)));
        }

        var tld = GetTopLevelDomain(idnHost);
        if (!string.IsNullOrEmpty(tld) && SuspiciousTlds.Contains(tld))
        {
            findings.Add(TechnicalFinding.CreateVerified(
                FindingCodes.DomainSuspiciousTld,
                FindingCategory.Domain,
                $".{tld}",
                nameof(DomainAnalyzer)));
        }

        if (TryDetectBrandImpersonation(idnHost, out var matchedBrand))
        {
            findings.Add(TechnicalFinding.CreateVerified(
                FindingCodes.DomainBrandImpersonation,
                FindingCategory.Domain,
                $"{matchedBrand} -> {idnHost}",
                nameof(DomainAnalyzer),
                new Dictionary<string, string> { ["brand"] = matchedBrand }));
        }

        var hyphenCount = host.Count(c => c == '-');
        if (hyphenCount >= 3)
        {
            findings.Add(TechnicalFinding.CreateVerified(
                FindingCodes.DomainExcessiveHyphens,
                FindingCategory.Domain,
                $"{hyphenCount} tire ({host})",
                nameof(DomainAnalyzer)));
        }

        var nonDotChars = host.Count(c => c != '.');
        var digitCount = host.Count(char.IsDigit);
        if (nonDotChars > 0 && digitCount >= 4 && (double)digitCount / nonDotChars >= 0.40)
        {
            findings.Add(TechnicalFinding.CreateVerified(
                FindingCodes.DomainNumericHeavy,
                FindingCategory.Domain,
                $"{digitCount}/{nonDotChars} rakam ({host})",
                nameof(DomainAnalyzer)));
        }

        return findings;
    }

    internal static string GetRegistrableDomain(string host)
    {
        var normalized = host.Trim().TrimEnd('.').ToLowerInvariant();
        var labels = normalized.Split('.', StringSplitOptions.RemoveEmptyEntries);
        if (labels.Length <= 2)
        {
            return normalized;
        }

        var lastTwo = $"{labels[^2]}.{labels[^1]}";
        if (TwoLevelCcTldSuffixes.Contains(lastTwo) && labels.Length >= 3)
        {
            return $"{labels[^3]}.{lastTwo}";
        }

        return lastTwo;
    }

    internal static int CountSubdomains(string host)
    {
        var normalized = host.Trim().TrimEnd('.').ToLowerInvariant();
        if (normalized.StartsWith("www.", StringComparison.Ordinal))
        {
            normalized = normalized[4..];
        }

        var registrable = GetRegistrableDomain(normalized);
        if (normalized.Length <= registrable.Length)
        {
            return 0;
        }

        var prefix = normalized[..^registrable.Length].TrimEnd('.');
        if (string.IsNullOrEmpty(prefix))
        {
            return 0;
        }

        return prefix.Split('.', StringSplitOptions.RemoveEmptyEntries).Length;
    }

    private static bool HasPunycodeOrNonAscii(string host, string idnHost)
    {
        if (host.Any(c => c > 127))
        {
            return true;
        }

        var labels = idnHost.Split('.', StringSplitOptions.RemoveEmptyEntries);
        return labels.Any(label => label.StartsWith("xn--", StringComparison.OrdinalIgnoreCase));
    }

    private static string? GetTopLevelDomain(string host)
    {
        var labels = host.Split('.', StringSplitOptions.RemoveEmptyEntries);
        return labels.Length >= 2 ? labels[^1] : null;
    }

    private static bool TryDetectBrandImpersonation(string host, out string matchedBrand)
    {
        var registrable = GetRegistrableDomain(host);
        var hostLabels = host.Split('.', StringSplitOptions.RemoveEmptyEntries);

        foreach (var (brand, officialDomains) in BrandOfficialDomains)
        {
            if (officialDomains.Any(official =>
                    string.Equals(registrable, official, StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(host, official, StringComparison.OrdinalIgnoreCase)))
            {
                continue;
            }

            if (brand.Length >= 5 && host.Contains(brand, StringComparison.OrdinalIgnoreCase))
            {
                matchedBrand = brand;
                return true;
            }

            foreach (var label in hostLabels)
            {
                var normalizedLabel = NormalizeLeetSpeak(label);
                if (normalizedLabel.Length >= 5 &&
                    ((brand.Length >= 5 && normalizedLabel.Contains(brand, StringComparison.OrdinalIgnoreCase)) ||
                     (Math.Abs(normalizedLabel.Length - brand.Length) <= 1 &&
                      ComputeLevenshteinDistance(normalizedLabel, brand) <= 1)))
                {
                    matchedBrand = brand;
                    return true;
                }

                var subTokens = label.Split('-', StringSplitOptions.RemoveEmptyEntries);
                foreach (var subToken in subTokens)
                {
                    var normalizedToken = NormalizeLeetSpeak(subToken);
                    if (string.Equals(normalizedToken, brand, StringComparison.OrdinalIgnoreCase))
                    {
                        matchedBrand = brand;
                        return true;
                    }

                    if (normalizedToken.Length >= 5 &&
                        Math.Abs(normalizedToken.Length - brand.Length) <= 1 &&
                        ComputeLevenshteinDistance(normalizedToken, brand) <= 1)
                    {
                        matchedBrand = brand;
                        return true;
                    }
                }
            }
        }

        matchedBrand = string.Empty;
        return false;
    }

    private static string NormalizeLeetSpeak(string label)
    {
        Span<char> buffer = stackalloc char[label.Length];
        var idx = 0;

        foreach (var ch in label.ToLowerInvariant())
        {
            if (ch == '-')
            {
                continue;
            }

            buffer[idx++] = ch switch
            {
                '0' => 'o',
                '1' => 'l',
                '3' => 'e',
                '4' => 'a',
                '5' => 's',
                '7' => 't',
                _ => ch
            };
        }

        return new string(buffer[..idx]);
    }

    private static int ComputeLevenshteinDistance(string source, string target)
    {
        if (source.Length == 0)
        {
            return target.Length;
        }

        if (target.Length == 0)
        {
            return source.Length;
        }

        var prev = new int[target.Length + 1];
        var curr = new int[target.Length + 1];

        for (var j = 0; j <= target.Length; j++)
        {
            prev[j] = j;
        }

        for (var i = 1; i <= source.Length; i++)
        {
            curr[0] = i;
            for (var j = 1; j <= target.Length; j++)
            {
                var cost = source[i - 1] == target[j - 1] ? 0 : 1;
                curr[j] = Math.Min(
                    Math.Min(curr[j - 1] + 1, prev[j] + 1),
                    prev[j - 1] + cost);
            }

            (prev, curr) = (curr, prev);
        }

        return prev[target.Length];
    }
}
