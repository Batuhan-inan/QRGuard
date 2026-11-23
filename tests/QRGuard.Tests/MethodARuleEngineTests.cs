using QRGuard.Core.Analyzers;
using QRGuard.Core.Engines;
using QRGuard.Core.Models;
using QRGuard.Core.Parsing;

namespace QRGuard.Tests;

public class MethodARuleEngineTests
{
    private readonly MethodARuleEngine _engine = new();

    [Fact]
    public void Evaluate_EmptyFindings_ReturnsZeroLowRisk()
    {
        var result = _engine.Evaluate([]);

        Assert.Equal(0, result.Score);
        Assert.Equal(RiskLevel.Low, result.RiskLevel);
        Assert.Empty(result.AppliedRules);
        Assert.True(result.ElapsedMs >= 0);
    }

    [Fact]
    public void Evaluate_UnverifiedOnlyFindings_AreNeverScored()
    {
        var findings = new[]
        {
            TechnicalFinding.CreateUnverified(
                FindingCodes.RedirectCheckSsrfBlocked,
                FindingCategory.Security,
                "http://127.0.0.1/admin",
                "RedirectTraceAnalyzer",
                "Blocked by SSRF guard"),
            TechnicalFinding.CreateUnverified(
                FindingCodes.RedirectCheckTimeout,
                FindingCategory.Redirect,
                "https://slow.example/",
                "RedirectTraceAnalyzer",
                "Timed out"),
            TechnicalFinding.CreateUnverified(
                FindingCodes.RedirectCheckDnsFailed,
                FindingCategory.Redirect,
                "https://missing.invalid/",
                "RedirectTraceAnalyzer",
                "DNS failed")
        };

        var result = _engine.Evaluate(findings);

        Assert.Equal(0, result.Score);
        Assert.Equal(RiskLevel.Low, result.RiskLevel);
        Assert.Empty(result.AppliedRules);
    }

    [Fact]
    public void Evaluate_MixedVerifiedAndUnverified_OnlyScoresVerified()
    {
        var findings = new[]
        {
            TechnicalFinding.CreateVerified(
                FindingCodes.UrlShortenerDetected,
                FindingCategory.Shortener,
                "bit.ly",
                "ShortenerAnalyzer"),
            TechnicalFinding.CreateUnverified(
                FindingCodes.RedirectCheckTimeout,
                FindingCategory.Redirect,
                "https://bit.ly/abc",
                "RedirectTraceAnalyzer",
                "Timed out after 5000 ms")
        };

        var result = _engine.Evaluate(findings);

        Assert.Equal(20, result.Score);
        Assert.Equal(RiskLevel.Low, result.RiskLevel);
        var rule = Assert.Single(result.AppliedRules);
        Assert.Equal(FindingCodes.UrlShortenerDetected, rule.FindingCode);
        Assert.Equal("bit.ly", rule.ObservedValue);
    }

    [Theory]
    [InlineData(0, RiskLevel.Low)]
    [InlineData(29.9, RiskLevel.Low)]
    [InlineData(30, RiskLevel.Medium)]
    [InlineData(59.9, RiskLevel.Medium)]
    [InlineData(60, RiskLevel.High)]
    [InlineData(100, RiskLevel.High)]
    public void ClassifyRiskLevel_MatchesDefinedThresholds(double score, RiskLevel expected)
    {
        Assert.Equal(expected, MethodARuleEngine.ClassifyRiskLevel(score));
    }

    [Fact]
    public void Evaluate_ClampsScoreAt100_AndDeduplicatesSameFindingCode()
    {
        var findings = new[]
        {
            TechnicalFinding.CreateVerified(FindingCodes.DomainBrandImpersonation, FindingCategory.Domain, "paypal -> paypa1.xyz", "DomainAnalyzer"),
            TechnicalFinding.CreateVerified(FindingCodes.DomainBrandImpersonation, FindingCategory.Domain, "duplicate", "DomainAnalyzer"),
            TechnicalFinding.CreateVerified(FindingCodes.UrlUsesIpHost, FindingCategory.Lexical, "192.168.1.5", "UrlLexicalAnalyzer"),
            TechnicalFinding.CreateVerified(FindingCodes.UrlHasAtSymbol, FindingCategory.Lexical, "https://a@192.168.1.5", "UrlLexicalAnalyzer"),
            TechnicalFinding.CreateVerified(FindingCodes.DomainPunycodeIdn, FindingCategory.Domain, "xn--80ak6aa92e.com", "DomainAnalyzer")
        };

        var result = _engine.Evaluate(findings);

        Assert.Equal(100, result.Score);
        Assert.Equal(RiskLevel.High, result.RiskLevel);
        Assert.Equal(4, result.AppliedRules.Count);
        Assert.Equal(1, result.AppliedRules.Count(r => r.FindingCode == FindingCodes.DomainBrandImpersonation));
    }

    [Fact]
    public void Constructor_RejectsNegativeWeights()
    {
        var weights = new Dictionary<string, int>
        {
            [FindingCodes.UrlNonHttpsScheme] = -5
        };

        Assert.Throws<ArgumentOutOfRangeException>(() => new MethodARuleEngine(weights));
    }

    [Fact]
    public void Evaluate_WithAnalyzers_ProducesExpectedRiskLevelsForBenignAndPhishingUrls()
    {
        var parser = new QrPayloadParser();
        var lexical = new UrlLexicalAnalyzer();
        var domain = new DomainAnalyzer();
        var shortener = new ShortenerAnalyzer();

        MethodAResult RunStatic(string url)
        {
            var payload = parser.Parse(url);
            var findings = new List<TechnicalFinding>();
            findings.AddRange(parser.ExtractPayloadFindings(payload));
            findings.AddRange(lexical.Analyze(payload));
            findings.AddRange(domain.Analyze(payload));
            findings.AddRange(shortener.Analyze(payload));
            return _engine.Evaluate(findings);
        }

        var benign = RunStatic("https://www.google.com/search?q=qr+security");
        Assert.Equal(0, benign.Score);
        Assert.Equal(RiskLevel.Low, benign.RiskLevel);

        var officialLogin = RunStatic("https://www.paypal.com/signin");
        Assert.Equal(10, officialLogin.Score);
        Assert.Equal(RiskLevel.Low, officialLogin.RiskLevel);

        var phishing = RunStatic("https://paypa1-secure-check-now.xyz/login");
        Assert.Equal(RiskLevel.High, phishing.RiskLevel);
        Assert.True(phishing.Score >= 60);

        var ipLogin = RunStatic("http://192.168.1.50:8080/login/verify");
        Assert.Equal(RiskLevel.High, ipLogin.RiskLevel);
        Assert.Equal(75, ipLogin.Score);
    }
}
