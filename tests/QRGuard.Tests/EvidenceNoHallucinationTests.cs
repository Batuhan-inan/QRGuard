using System.Net;
using QRGuard.Core.Analyzers;
using QRGuard.Core.Engines;
using QRGuard.Core.Models;
using QRGuard.Core.Parsing;
using QRGuard.Core.Security;

namespace QRGuard.Tests;

public class EvidenceNoHallucinationTests
{
    private readonly EvidenceExplanationBuilder _builder = new();

    [Fact]
    public void Templates_CoverEveryFindingCodeInCatalog_WithValidTurkishTemplates()
    {
        Assert.Equal(FindingCodes.All.Count, EvidenceExplanationBuilder.Templates.Count);

        foreach (var code in FindingCodes.All)
        {
            Assert.True(EvidenceExplanationBuilder.Templates.TryGetValue(code, out var template), $"Missing template for {code}");
            Assert.Equal(code, template.Code);
            Assert.False(string.IsNullOrWhiteSpace(template.Title));
            Assert.False(string.IsNullOrWhiteSpace(template.SummaryTemplate));
            Assert.Contains("{observed}", template.SummaryTemplate, StringComparison.Ordinal);
            Assert.False(string.IsNullOrWhiteSpace(template.AwarenessTip));
        }

        Assert.All(EvidenceExplanationBuilder.Templates.Keys, key => Assert.True(FindingCodes.IsKnown(key)));
    }

    [Fact]
    public void Build_EmptyFindings_ReturnsZeroExplanationsAndZeroUnverifiedChecks()
    {
        var result = _builder.Build([]);

        Assert.Empty(result.VerifiedExplanations);
        Assert.Empty(result.UnverifiedChecks);
    }

    [Fact]
    public void Build_MixedFindings_MapsVerifiedOneToOne_AndIsolatesUnverifiedChecks()
    {
        var verified = new[]
        {
            TechnicalFinding.CreateVerified(
                FindingCodes.DomainBrandImpersonation,
                FindingCategory.Domain,
                "paypal -> paypa1.xyz",
                "DomainAnalyzer"),
            TechnicalFinding.CreateVerified(
                FindingCodes.UrlShortenerDetected,
                FindingCategory.Shortener,
                "bit.ly",
                "ShortenerAnalyzer")
        };

        var unverified = new[]
        {
            TechnicalFinding.CreateUnverified(
                FindingCodes.RedirectCheckSsrfBlocked,
                FindingCategory.Security,
                "http://127.0.0.1/admin",
                "RedirectTraceAnalyzer",
                "Loopback adresi engellendi."),
            TechnicalFinding.CreateUnverified(
                FindingCodes.RedirectCheckTimeout,
                FindingCategory.Redirect,
                "https://bit.ly/slow",
                "RedirectTraceAnalyzer",
                "5000 ms zaman aşımı.")
        };

        var result = _builder.Build(verified.Concat(unverified));

        Assert.Equal(verified.Length, result.VerifiedExplanations.Count);
        for (var i = 0; i < verified.Length; i++)
        {
            var explanation = result.VerifiedExplanations[i];
            Assert.Equal(verified[i].Code, explanation.FindingCode);
            Assert.Equal(verified[i].Category, explanation.Category);
            Assert.Equal(verified[i].ObservedValue, explanation.ObservedValue);
            Assert.Contains(verified[i].ObservedValue, explanation.Summary, StringComparison.Ordinal);
        }

        Assert.DoesNotContain(
            result.VerifiedExplanations,
            e => unverified.Any(u => u.Code == e.FindingCode));

        Assert.Equal(unverified.Length, result.UnverifiedChecks.Count);
        for (var i = 0; i < unverified.Length; i++)
        {
            var check = result.UnverifiedChecks[i];
            Assert.Equal(unverified[i].Code, check.FindingCode);
            Assert.Equal(unverified[i].ObservedValue, check.ObservedValue);
            Assert.Equal(unverified[i].SourceAnalyzer, check.SourceAnalyzer);
            Assert.Contains(unverified[i].FailureReason!, check.Reason, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void Build_UnverifiedOnlyFindings_ProduceZeroVerifiedExplanations()
    {
        var unverifiedOnly = new[]
        {
            TechnicalFinding.CreateUnverified(FindingCodes.RedirectCheckSsrfBlocked, FindingCategory.Security, "http://169.254.169.254/", "RedirectTraceAnalyzer", "SSRF blocked"),
            TechnicalFinding.CreateUnverified(FindingCodes.RedirectCheckTimeout, FindingCategory.Redirect, "https://timeout.example/", "RedirectTraceAnalyzer", "Timeout"),
            TechnicalFinding.CreateUnverified(FindingCodes.RedirectCheckDnsFailed, FindingCategory.Redirect, "https://missing.invalid/", "RedirectTraceAnalyzer", "DNS failed")
        };

        var result = _builder.Build(unverifiedOnly);

        Assert.Empty(result.VerifiedExplanations);
        Assert.Equal(3, result.UnverifiedChecks.Count);
    }

    [Fact]
    public void Build_UnknownFindingCode_ThrowsInsteadOfFabricatingExplanation()
    {
        var fabricated = TechnicalFinding.CreateVerified(
            "FABRICATED_HALLUCINATED_CODE",
            FindingCategory.Domain,
            "something",
            "FakeAnalyzer");

        Assert.Throws<InvalidOperationException>(() => _builder.Build([fabricated]));
    }

    [Fact]
    public void Build_ObservedValueWithBraces_RendersSafelyWithoutFormatException()
    {
        const string observedWithBraces = "https://example.com/path?x={0}&y={payload}";
        var finding = TechnicalFinding.CreateVerified(
            FindingCodes.UrlExcessiveLength,
            FindingCategory.Lexical,
            observedWithBraces,
            "UrlLexicalAnalyzer");

        var result = _builder.Build([finding]);
        var explanation = Assert.Single(result.VerifiedExplanations);

        Assert.Contains(observedWithBraces, explanation.Summary, StringComparison.Ordinal);
    }

    [Fact]
    public void Build_IsDeterministicAcrossRepeatedInvocations()
    {
        var findings = new[]
        {
            TechnicalFinding.CreateVerified(FindingCodes.UrlUsesIpHost, FindingCategory.Lexical, "192.168.1.50", "UrlLexicalAnalyzer"),
            TechnicalFinding.CreateUnverified(FindingCodes.RedirectCheckSkipped, FindingCategory.Redirect, "http://192.168.1.50/", "RedirectTraceAnalyzer", "Skipped")
        };

        var first = _builder.Build(findings);
        var second = _builder.Build(findings);

        Assert.Equal(first.VerifiedExplanations.Count, second.VerifiedExplanations.Count);
        Assert.Equal(first.VerifiedExplanations[0].Summary, second.VerifiedExplanations[0].Summary);
        Assert.Equal(first.VerifiedExplanations[0].Title, second.VerifiedExplanations[0].Title);
        Assert.Equal(first.UnverifiedChecks[0].Reason, second.UnverifiedChecks[0].Reason);
    }

    [Fact]
    public async Task PipelineIntegration_SsrfBlockedTarget_NeverAppearsInRulesOrVerifiedExplanations()
    {
        var parser = new QrPayloadParser();
        var lexical = new UrlLexicalAnalyzer();
        var domain = new DomainAnalyzer();
        var shortener = new ShortenerAnalyzer();
        var guard = new SsrfGuard(dnsResolver: (_, _) => Task.FromResult(Array.Empty<IPAddress>()));
        using var redirectAnalyzer = new RedirectTraceAnalyzer(guard);

        var payload = parser.Parse("http://127.0.0.1/admin");
        var findings = new List<TechnicalFinding>();
        findings.AddRange(parser.ExtractPayloadFindings(payload));
        findings.AddRange(lexical.Analyze(payload));
        findings.AddRange(domain.Analyze(payload));
        findings.AddRange(shortener.Analyze(payload));
        findings.AddRange((await redirectAnalyzer.AnalyzeAsync(payload)).Findings);

        var ruleResult = new MethodARuleEngine().Evaluate(findings);
        var explanationResult = _builder.Build(findings);

        Assert.Contains(ruleResult.AppliedRules, r => r.FindingCode == FindingCodes.UrlUsesIpHost);
        Assert.Contains(ruleResult.AppliedRules, r => r.FindingCode == FindingCodes.UrlNonHttpsScheme);
        Assert.DoesNotContain(ruleResult.AppliedRules, r => r.FindingCode == FindingCodes.RedirectCheckSsrfBlocked);

        Assert.Contains(explanationResult.VerifiedExplanations, e => e.FindingCode == FindingCodes.UrlUsesIpHost);
        Assert.DoesNotContain(explanationResult.VerifiedExplanations, e => e.FindingCode == FindingCodes.RedirectCheckSsrfBlocked);

        var unverified = Assert.Single(explanationResult.UnverifiedChecks);
        Assert.Equal(FindingCodes.RedirectCheckSsrfBlocked, unverified.FindingCode);
    }
}
