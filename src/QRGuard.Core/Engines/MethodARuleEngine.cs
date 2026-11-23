using System.Collections.ObjectModel;
using System.Diagnostics;
using QRGuard.Core.Models;

namespace QRGuard.Core.Engines;

/// <summary>
/// Yöntem A: Yalnızca doğrulanmış teknik bulguların deterministik kural ağırlıklarıyla risk puanı (0–100) hesaplar.
/// </summary>
public sealed class MethodARuleEngine
{
    public const double MediumRiskThreshold = 30.0;
    public const double HighRiskThreshold = 60.0;

    /// <summary>
    /// Doğrulanmış teknik bulgu kodları için varsayılan kural ağırlık tablosu.
    /// </summary>
    public static IReadOnlyDictionary<string, int> DefaultRuleWeights { get; } =
        new ReadOnlyDictionary<string, int>(new Dictionary<string, int>(StringComparer.Ordinal)
        {
            [FindingCodes.DomainBrandImpersonation] = 35,
            [FindingCodes.UrlUsesIpHost] = 30,
            [FindingCodes.UrlHasAtSymbol] = 30,
            [FindingCodes.DomainPunycodeIdn] = 25,
            [FindingCodes.RedirectDowngradeToHttp] = 25,
            [FindingCodes.PayloadMalformedUrl] = 25,
            [FindingCodes.UrlShortenerDetected] = 20,
            [FindingCodes.RedirectCrossDomain] = 20,
            [FindingCodes.DomainSuspiciousTld] = 20,
            [FindingCodes.UrlSuspiciousPort] = 20,
            [FindingCodes.RedirectMaxHopsExceeded] = 20,
            [FindingCodes.UrlEncodedObfuscation] = 15,
            [FindingCodes.UrlNonHttpsScheme] = 15,
            [FindingCodes.UrlHighEntropy] = 15,
            [FindingCodes.UrlExcessiveSubdomains] = 15,
            [FindingCodes.PayloadNonUrlAction] = 15,
            [FindingCodes.UrlSuspiciousKeyword] = 10,
            [FindingCodes.UrlExcessiveLength] = 10,
            [FindingCodes.UrlExcessiveQueryParams] = 10,
            [FindingCodes.DomainExcessiveHyphens] = 10,
            [FindingCodes.DomainNumericHeavy] = 10,
            [FindingCodes.RedirectChainDetected] = 10
        });

    public IReadOnlyDictionary<string, int> RuleWeights { get; }

    public MethodARuleEngine(IReadOnlyDictionary<string, int>? customWeights = null)
    {
        var source = customWeights ?? DefaultRuleWeights;
        var validated = new Dictionary<string, int>(StringComparer.Ordinal);

        foreach (var (code, weight) in source)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(code);
            if (weight < 0)
            {
                throw new ArgumentOutOfRangeException(nameof(customWeights), weight, $"Rule weight for '{code}' cannot be negative.");
            }

            validated[code.Trim()] = weight;
        }

        RuleWeights = new ReadOnlyDictionary<string, int>(validated);
    }

    /// <summary>
    /// Sayısal risk puanını (0–100) standart eşiklere göre risk seviyesine dönüştürür.
    /// </summary>
    public static RiskLevel ClassifyRiskLevel(double score)
    {
        if (score >= HighRiskThreshold)
        {
            return RiskLevel.High;
        }

        if (score >= MediumRiskThreshold)
        {
            return RiskLevel.Medium;
        }

        return RiskLevel.Low;
    }

    /// <summary>
    /// Yalnızca <see cref="VerificationStatus.Verified"/> durumundaki bulguları puanlar; doğrulanamamış bulguları yoksayar.
    /// </summary>
    public MethodAResult Evaluate(IEnumerable<TechnicalFinding> findings)
    {
        ArgumentNullException.ThrowIfNull(findings);

        var sw = Stopwatch.StartNew();
        var appliedRules = new List<RuleContribution>();
        var seenCodes = new HashSet<string>(StringComparer.Ordinal);
        double totalScore = 0;

        foreach (var finding in findings)
        {
            if (finding is null || !finding.IsVerified)
            {
                continue;
            }

            if (!seenCodes.Add(finding.Code))
            {
                continue;
            }

            if (RuleWeights.TryGetValue(finding.Code, out var weight) && weight > 0)
            {
                totalScore += weight;
                appliedRules.Add(new RuleContribution(finding.Code, weight, finding.ObservedValue));
            }
        }

        var clampedScore = Math.Min(100.0, totalScore);
        sw.Stop();

        return new MethodAResult(
            score: clampedScore,
            riskLevel: ClassifyRiskLevel(clampedScore),
            appliedRules: appliedRules,
            elapsedMs: sw.ElapsedMilliseconds);
    }
}
