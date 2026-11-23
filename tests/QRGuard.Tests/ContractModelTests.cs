using System.Reflection;
using System.Text.Json;
using System.Text.RegularExpressions;
using QRGuard.Core.Models;

namespace QRGuard.Tests;

public class ContractModelTests
{
    public static IEnumerable<object[]> JsonSerializerOptionCases()
    {
        yield return [QrGuardJsonOptions.CreateDefault()];
        yield return [JsonSerializerOptions.Default];
    }

    [Fact]
    public void TechnicalFinding_CreateVerified_SetsExpectedProperties_AndCopiesMetadataDefensively()
    {
        var metadata = new Dictionary<string, string>
        {
            ["host"] = "192.168.1.50"
        };

        var finding = TechnicalFinding.CreateVerified(
            FindingCodes.UrlUsesIpHost,
            FindingCategory.Lexical,
            "192.168.1.50",
            "UrlLexicalAnalyzer",
            metadata);

        metadata["host"] = "mutated";

        Assert.Equal(FindingCodes.UrlUsesIpHost, finding.Code);
        Assert.Equal(FindingCategory.Lexical, finding.Category);
        Assert.Equal(VerificationStatus.Verified, finding.Status);
        Assert.True(finding.IsVerified);
        Assert.False(finding.IsUnverified);
        Assert.Equal("192.168.1.50", finding.ObservedValue);
        Assert.Equal("UrlLexicalAnalyzer", finding.SourceAnalyzer);
        Assert.Null(finding.FailureReason);
        Assert.Equal("192.168.1.50", finding.EvidenceMetadata["host"]);
    }

    [Fact]
    public void TechnicalFinding_CreateUnverified_SetsExpectedProperties()
    {
        var finding = TechnicalFinding.CreateUnverified(
            FindingCodes.RedirectCheckSsrfBlocked,
            FindingCategory.Security,
            "http://127.0.0.1/admin",
            "RedirectTraceAnalyzer",
            "SSRF guard blocked loopback address.");

        Assert.Equal(FindingCodes.RedirectCheckSsrfBlocked, finding.Code);
        Assert.Equal(FindingCategory.Security, finding.Category);
        Assert.Equal(VerificationStatus.Unverified, finding.Status);
        Assert.False(finding.IsVerified);
        Assert.True(finding.IsUnverified);
        Assert.Equal("http://127.0.0.1/admin", finding.ObservedValue);
        Assert.Equal("RedirectTraceAnalyzer", finding.SourceAnalyzer);
        Assert.Equal("SSRF guard blocked loopback address.", finding.FailureReason);
        Assert.Empty(finding.EvidenceMetadata);
    }

    [Theory]
    [InlineData("", "obs", "analyzer")]
    [InlineData("   ", "obs", "analyzer")]
    [InlineData("CODE", "", "analyzer")]
    [InlineData("CODE", "   ", "analyzer")]
    [InlineData("CODE", "obs", "")]
    [InlineData("CODE", "obs", "   ")]
    public void TechnicalFinding_CreateVerified_ThrowsOnEmptyRequiredStrings(
        string code,
        string observedValue,
        string sourceAnalyzer)
    {
        Assert.ThrowsAny<ArgumentException>(() =>
            TechnicalFinding.CreateVerified(code, FindingCategory.Lexical, observedValue, sourceAnalyzer));
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    public void TechnicalFinding_CreateUnverified_ThrowsOnEmptyFailureReason(string failureReason)
    {
        Assert.ThrowsAny<ArgumentException>(() =>
            TechnicalFinding.CreateUnverified(
                FindingCodes.RedirectCheckTimeout,
                FindingCategory.Redirect,
                "https://example.com",
                "RedirectTraceAnalyzer",
                failureReason));
    }

    [Fact]
    public void TechnicalFinding_Constructor_RejectsInconsistentStatusAndFailureReason()
    {
        Assert.Throws<ArgumentException>(() =>
            new TechnicalFinding(
                FindingCodes.UrlHasAtSymbol,
                FindingCategory.Lexical,
                VerificationStatus.Verified,
                "https://user@example.com",
                "UrlLexicalAnalyzer",
                failureReason: "Should not be present"));

        Assert.Throws<ArgumentException>(() =>
            new TechnicalFinding(
                FindingCodes.RedirectCheckDnsFailed,
                FindingCategory.Redirect,
                VerificationStatus.Unverified,
                "https://nonexistent.invalid",
                "RedirectTraceAnalyzer",
                failureReason: null));
    }

    [Fact]
    public void TechnicalFinding_Constructor_RejectsUndefinedEnums()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            new TechnicalFinding(
                FindingCodes.UrlHasAtSymbol,
                (FindingCategory)999,
                VerificationStatus.Verified,
                "obs",
                "analyzer"));

        Assert.Throws<ArgumentOutOfRangeException>(() =>
            new TechnicalFinding(
                FindingCodes.UrlHasAtSymbol,
                FindingCategory.Lexical,
                (VerificationStatus)999,
                "obs",
                "analyzer"));
    }

    [Fact]
    public void FindingCodes_AllCodesAreNonEmptyUniqueUppercaseSnakeCase_AndIsKnownWorks()
    {
        Assert.NotEmpty(FindingCodes.All);

        var constantValues = typeof(FindingCodes)
            .GetFields(BindingFlags.Public | BindingFlags.Static | BindingFlags.FlattenHierarchy)
            .Where(f => f.IsLiteral && !f.IsInitOnly && f.FieldType == typeof(string))
            .Select(f => (string)f.GetRawConstantValue()!)
            .ToList();

        Assert.Equal(constantValues.Count, FindingCodes.All.Count);
        Assert.Equal(constantValues.Count, constantValues.Distinct(StringComparer.Ordinal).Count());

        foreach (var code in constantValues)
        {
            Assert.False(string.IsNullOrWhiteSpace(code));
            Assert.Matches(new Regex("^[A-Z][A-Z0-9_]*$"), code);
            Assert.True(FindingCodes.IsKnown(code));
        }

        Assert.False(FindingCodes.IsKnown(null));
        Assert.False(FindingCodes.IsKnown(string.Empty));
        Assert.False(FindingCodes.IsKnown("   "));
        Assert.False(FindingCodes.IsKnown("UNKNOWN_CODE"));
    }

    [Fact]
    public void UrlFeatureRow_FeatureColumnNames_MatchesAllPublicFloatPropertiesExactly()
    {
        var floatPropertyNames = typeof(UrlFeatureRow)
            .GetProperties(BindingFlags.Public | BindingFlags.Instance)
            .Where(p => p.PropertyType == typeof(float))
            .Select(p => p.Name)
            .ToList();

        Assert.Equal(22, floatPropertyNames.Count);
        Assert.Equal(floatPropertyNames.Count, UrlFeatureRow.FeatureColumnNames.Length);
        Assert.Equal(floatPropertyNames, UrlFeatureRow.FeatureColumnNames);
    }

    [Fact]
    public void RedirectHop_And_RedirectTrace_EnforceInvariants()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            new RedirectHop(0, "https://example.com"));

        Assert.ThrowsAny<ArgumentException>(() =>
            new RedirectHop(1, "   "));

        Assert.Throws<ArgumentOutOfRangeException>(() =>
            new RedirectHop(1, "https://example.com", elapsedMs: -1));

        Assert.ThrowsAny<ArgumentException>(() =>
            new RedirectTrace("   "));

        var hops = new[]
        {
            new RedirectHop(1, "https://bit.ly/abc", "bit.ly", 301, "https://example.com/login", VerificationStatus.Verified, elapsedMs: 42),
            new RedirectHop(2, "https://example.com/login", "example.com", 200, null, VerificationStatus.Verified, elapsedMs: 55)
        };

        var trace = new RedirectTrace(
            initialUrl: "https://bit.ly/abc",
            finalUrl: "https://example.com/login",
            hops: hops,
            completed: true,
            crossedDomain: true);

        Assert.Equal(2, trace.HopCount);
        Assert.Equal("https://bit.ly/abc", trace.InitialUrl);
        Assert.Equal("https://example.com/login", trace.FinalUrl);
        Assert.True(trace.Completed);
        Assert.True(trace.CrossedDomain);
    }

    [Fact]
    public void MethodBResult_EnforcesModelAvailabilityConsistency()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            new MethodBResult(modelAvailable: true, score: null, maliciousProbability: 0.8f, riskLevel: RiskLevel.High));

        Assert.Throws<ArgumentOutOfRangeException>(() =>
            new MethodBResult(modelAvailable: true, score: 80, maliciousProbability: null, riskLevel: RiskLevel.High));

        Assert.Throws<ArgumentOutOfRangeException>(() =>
            new MethodBResult(modelAvailable: true, score: 80, maliciousProbability: 0.8f, riskLevel: null));

        Assert.Throws<ArgumentException>(() =>
            new MethodBResult(modelAvailable: false, unavailableReason: "   "));

        var unavailable = new MethodBResult(
            modelAvailable: false,
            unavailableReason: "Model file not found.");

        Assert.False(unavailable.ModelAvailable);
        Assert.Null(unavailable.Score);
        Assert.Equal("Model file not found.", unavailable.UnavailableReason);
    }

    [Fact]
    public void ExplanationContracts_EnforceRequiredFields()
    {
        Assert.ThrowsAny<ArgumentException>(() =>
            new EvidenceExplanationItem("", FindingCategory.Lexical, "obs", "Title", "Summary", "Tip"));

        Assert.ThrowsAny<ArgumentException>(() =>
            new EvidenceExplanationItem(FindingCodes.UrlHasAtSymbol, FindingCategory.Lexical, "obs", "", "Summary", "Tip"));

        Assert.Throws<ArgumentOutOfRangeException>(() =>
            new EvidenceExplanationItem(FindingCodes.UrlHasAtSymbol, (FindingCategory)999, "obs", "Title", "Summary", "Tip"));

        Assert.ThrowsAny<ArgumentException>(() =>
            new UnverifiedCheckItem(FindingCodes.RedirectCheckTimeout, FindingCategory.Redirect, "obs", "", "RedirectTraceAnalyzer"));

        Assert.Throws<ArgumentOutOfRangeException>(() =>
            new UnverifiedCheckItem(FindingCodes.RedirectCheckTimeout, (FindingCategory)999, "obs", "Timed out", "RedirectTraceAnalyzer"));
    }

    [Theory]
    [MemberData(nameof(JsonSerializerOptionCases))]
    public void Contracts_JsonRoundTrip_PreservesAllFields(JsonSerializerOptions options)
    {
        var payload = new ParsedPayload(
            rawText: "https://bit.ly/test?ref=qr#top",
            payloadType: PayloadType.Url,
            normalizedUrl: "https://bit.ly/test?ref=qr#top",
            scheme: "https",
            host: "bit.ly",
            port: 443,
            path: "/test",
            query: "?ref=qr",
            fragment: "#top",
            hasUserInfo: false,
            metadata: new Dictionary<string, string> { ["source"] = "manual" });

        var verifiedFinding = TechnicalFinding.CreateVerified(
            FindingCodes.UrlShortenerDetected,
            FindingCategory.Shortener,
            "bit.ly",
            "ShortenerAnalyzer",
            new Dictionary<string, string> { ["provider"] = "bit.ly" });

        var unverifiedFinding = TechnicalFinding.CreateUnverified(
            FindingCodes.RedirectCheckTimeout,
            FindingCategory.Redirect,
            "https://bit.ly/test",
            "RedirectTraceAnalyzer",
            "Request timed out after 3000 ms.");

        var trace = new RedirectTrace(
            initialUrl: "https://bit.ly/test?ref=qr#top",
            finalUrl: null,
            hops: [new RedirectHop(1, "https://bit.ly/test?ref=qr#top", "bit.ly", null, null, VerificationStatus.Unverified, "Timeout", 3000)],
            completed: false,
            crossedDomain: false,
            blockedBySsrfGuard: false,
            timedOut: true,
            terminationReason: "Timeout");

        var features = new UrlFeatureRow
        {
            Label = true,
            UrlLength = 29,
            HostLength = 6,
            PathLength = 5,
            QueryLength = 7,
            SubdomainCount = 0,
            DotCount = 1,
            HyphenCount = 0,
            DigitRatio = 0f,
            SpecialCharCount = 5,
            QueryParamCount = 1,
            ShannonEntropy = 3.8f,
            UsesHttps = 1f,
            IsShortener = 1f,
            RedirectHopCount = 1f
        };

        var request = new AnalyzeRequest(payload.RawText, AnalysisMode.Compare, traceRedirects: true);
        var requestRoundTrip = JsonSerializer.Deserialize<AnalyzeRequest>(JsonSerializer.Serialize(request, options), options)!;
        Assert.Equal(request.RawPayload, requestRoundTrip.RawPayload);
        Assert.Equal(request.Mode, requestRoundTrip.Mode);
        Assert.Equal(request.TraceRedirects, requestRoundTrip.TraceRedirects);

        var response = new AnalyzeResponse(
            analyzedAtUtc: new DateTimeOffset(2026, 11, 23, 12, 0, 0, TimeSpan.Zero),
            requestedMode: AnalysisMode.Compare,
            payload: payload,
            redirectTrace: trace,
            findings: [verifiedFinding, unverifiedFinding],
            features: features,
            methodA: new MethodAResult(35, RiskLevel.Medium, [new RuleContribution(FindingCodes.UrlShortenerDetected, 35, "bit.ly")], 2),
            methodB: new MethodBResult(
                modelAvailable: true,
                score: 68.5,
                maliciousProbability: 0.685f,
                riskLevel: RiskLevel.Medium,
                topFeatureContributions: [new FeatureContribution(nameof(UrlFeatureRow.IsShortener), 1f, 0.42f)],
                elapsedMs: 4),
            methodC: new MethodCResult(
                score: 51.75,
                riskLevel: RiskLevel.Medium,
                ruleWeight: 0.5,
                mlWeight: 0.5,
                usedMlComponent: true,
                verifiedExplanations:
                [
                    new EvidenceExplanationItem(
                        FindingCodes.UrlShortenerDetected,
                        FindingCategory.Shortener,
                        "bit.ly",
                        "Kısaltılmış URL tespit edildi",
                        "Bağlantı bir URL kısaltma servisi kullanıyor.",
                        "Hedefi görmeden açmayın.")
                ],
                unverifiedChecks:
                [
                    new UnverifiedCheckItem(
                        FindingCodes.RedirectCheckTimeout,
                        FindingCategory.Redirect,
                        "https://bit.ly/test",
                        "Request timed out after 3000 ms.",
                        "RedirectTraceAnalyzer")
                ],
                requiresExplicitConfirmation: true,
                elapsedMs: 5),
            totalElapsedMs: 3011);

        var json = JsonSerializer.Serialize(response, options);
        var roundTrip = JsonSerializer.Deserialize<AnalyzeResponse>(json, options)!;

        Assert.Equal(response.AnalyzedAtUtc, roundTrip.AnalyzedAtUtc);
        Assert.Equal(response.RequestedMode, roundTrip.RequestedMode);
        Assert.Equal(response.TotalElapsedMs, roundTrip.TotalElapsedMs);

        Assert.Equal(response.Payload.RawText, roundTrip.Payload.RawText);
        Assert.Equal(response.Payload.PayloadType, roundTrip.Payload.PayloadType);
        Assert.Equal(response.Payload.Host, roundTrip.Payload.Host);
        Assert.Equal(response.Payload.Port, roundTrip.Payload.Port);
        Assert.Equal("manual", roundTrip.Payload.Metadata["source"]);

        Assert.NotNull(roundTrip.RedirectTrace);
        Assert.Equal(1, roundTrip.RedirectTrace.HopCount);
        Assert.True(roundTrip.RedirectTrace.TimedOut);

        Assert.Equal(2, roundTrip.Findings.Count);
        Assert.True(roundTrip.Findings[0].IsVerified);
        Assert.Equal("bit.ly", roundTrip.Findings[0].EvidenceMetadata["provider"]);
        Assert.True(roundTrip.Findings[1].IsUnverified);
        Assert.Equal("Request timed out after 3000 ms.", roundTrip.Findings[1].FailureReason);

        Assert.NotNull(roundTrip.Features);
        Assert.Equal(29f, roundTrip.Features.UrlLength);
        Assert.Equal(1f, roundTrip.Features.IsShortener);

        Assert.NotNull(roundTrip.MethodA);
        Assert.Equal(35, roundTrip.MethodA.Score);
        Assert.Single(roundTrip.MethodA.AppliedRules);

        Assert.NotNull(roundTrip.MethodB);
        Assert.True(roundTrip.MethodB.ModelAvailable);
        Assert.Equal(68.5, roundTrip.MethodB.Score);
        Assert.Single(roundTrip.MethodB.TopFeatureContributions);

        Assert.NotNull(roundTrip.MethodC);
        Assert.True(roundTrip.MethodC.UsedMlComponent);
        Assert.True(roundTrip.MethodC.RequiresExplicitConfirmation);
        Assert.Single(roundTrip.MethodC.VerifiedExplanations);
        Assert.Single(roundTrip.MethodC.UnverifiedChecks);
    }

    [Theory]
    [MemberData(nameof(JsonSerializerOptionCases))]
    public void AnalyzeResponse_JsonRoundTrip_DegradedMethodB_PreservesUnavailableState(JsonSerializerOptions options)
    {
        var response = new AnalyzeResponse(
            analyzedAtUtc: DateTimeOffset.UtcNow,
            requestedMode: AnalysisMode.MethodB,
            payload: new ParsedPayload("https://example.com", PayloadType.Url),
            methodB: new MethodBResult(modelAvailable: false, unavailableReason: "Trained model artifact not found."));

        var json = JsonSerializer.Serialize(response, options);
        var roundTrip = JsonSerializer.Deserialize<AnalyzeResponse>(json, options)!;

        Assert.NotNull(roundTrip.MethodB);
        Assert.False(roundTrip.MethodB.ModelAvailable);
        Assert.Null(roundTrip.MethodB.Score);
        Assert.Equal("Trained model artifact not found.", roundTrip.MethodB.UnavailableReason);
    }

    [Fact]
    public void TechnicalFinding_JsonDeserialization_EnforcesConstructorValidation()
    {
        var options = QrGuardJsonOptions.CreateDefault();

        const string emptyObservedJson = """
            {
              "code": "URL_USES_IP_HOST",
              "category": "Lexical",
              "status": "Verified",
              "observedValue": "   ",
              "sourceAnalyzer": "UrlLexicalAnalyzer"
            }
            """;

        const string verifiedWithFailureJson = """
            {
              "code": "URL_USES_IP_HOST",
              "category": "Lexical",
              "status": "Verified",
              "observedValue": "127.0.0.1",
              "sourceAnalyzer": "UrlLexicalAnalyzer",
              "failureReason": "Should fail"
            }
            """;

        Assert.ThrowsAny<ArgumentException>(() =>
            JsonSerializer.Deserialize<TechnicalFinding>(emptyObservedJson, options));

        Assert.Throws<ArgumentException>(() =>
            JsonSerializer.Deserialize<TechnicalFinding>(verifiedWithFailureJson, options));
    }
}
