using System.Net;
using System.Text.Json;
using QRGuard.Api.Services;
using QRGuard.Core.Analyzers;
using QRGuard.Core.Engines;
using QRGuard.Core.ML;
using QRGuard.Core.Models;
using QRGuard.Core.Parsing;
using QRGuard.Core.Security;

namespace QRGuard.Tests;

public class EndToEndPipelineTests
{
    private static string ResolveRepoFile(params string[] relativeParts)
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            if (File.Exists(Path.Combine(dir.FullName, "QRGuard.sln")))
            {
                return Path.Combine([dir.FullName, .. relativeParts]);
            }

            dir = dir.Parent;
        }

        throw new DirectoryNotFoundException("Repository root containing QRGuard.sln could not be located.");
    }

    [Fact]
    public void FeatureExtractor_ExtractsAll22Features_AndIgnoresUnverifiedFindings()
    {
        var parser = new QrPayloadParser();
        var extractor = new FeatureExtractor();

        var payload = parser.Parse("https://example.com/path?a=1");
        var unverifiedFindings = new[]
        {
            TechnicalFinding.CreateUnverified(
                FindingCodes.RedirectCheckSsrfBlocked,
                FindingCategory.Security,
                "http://127.0.0.1/admin",
                "RedirectTraceAnalyzer",
                "SSRF blocked"),
            TechnicalFinding.CreateUnverified(
                FindingCodes.RedirectCheckTimeout,
                FindingCategory.Redirect,
                "https://example.com/path?a=1",
                "RedirectTraceAnalyzer",
                "Timeout")
        };

        var traceWithUnverifiedHop = new RedirectTrace(
            initialUrl: "https://example.com/path?a=1",
            finalUrl: null,
            hops: [new RedirectHop(1, "https://example.com/path?a=1", "example.com", null, null, VerificationStatus.Unverified, "Timeout", 5000)],
            completed: false,
            crossedDomain: true, // Even if flag were set, verified hop count is 0 and no verified RedirectCrossDomain finding exists
            blockedBySsrfGuard: true);

        var row = extractor.Extract(payload, unverifiedFindings, traceWithUnverifiedHop, label: false);

        Assert.Equal(1f, row.UsesHttps);
        Assert.Equal(0f, row.UsesIpHost);
        Assert.Equal(0f, row.HasAtSymbol);
        Assert.Equal(0f, row.HasPunycode);
        Assert.Equal(0f, row.HasSuspiciousTld);
        Assert.Equal(0f, row.HasSuspiciousKeyword);
        Assert.Equal(0f, row.HasBrandImpersonation);
        Assert.Equal(0f, row.IsShortener);
        Assert.Equal(0f, row.HasSuspiciousPort);
        Assert.Equal(0f, row.RedirectHopCount);
        Assert.Equal(0f, row.CrossDomainRedirect);
        Assert.True(row.UrlLength > 0);
        Assert.True(row.ShannonEntropy > 0);
    }

    [Fact]
    public void FeatureExtractor_GetFeatureValues_MatchesColumnCount()
    {
        var row = new UrlFeatureRow { UrlLength = 42f, UsesHttps = 1f, IsShortener = 1f };
        var values = FeatureExtractor.GetFeatureValues(row);

        Assert.Equal(UrlFeatureRow.FeatureColumnNames.Length, values.Length);
        Assert.Equal(42f, values[0]);
    }

    [Fact]
    public void MlModelTrainer_TrainFromStarterDataset_ProducesArtifact_AndMeetsQualityThresholds()
    {
        var csvPath = ResolveRepoFile("data", "starter_dataset.csv");
        var tempModelPath = Path.Combine(Path.GetTempPath(), $"qrguard-test-{Guid.NewGuid():N}.zip");

        try
        {
            var trainer = new MlModelTrainer();
            var metrics = trainer.TrainFromCsv(csvPath, tempModelPath);

            Assert.True(File.Exists(tempModelPath));
            Assert.Equal(120, metrics.TotalRows);
            Assert.True(metrics.TrainRows > 0);
            Assert.True(metrics.TestRows > 0);
            Assert.True(metrics.Accuracy >= 0.80, $"Expected Accuracy >= 0.80, got {metrics.Accuracy:F3}");
            Assert.True(metrics.F1Score >= 0.80, $"Expected F1Score >= 0.80, got {metrics.F1Score:F3}");
            Assert.True(metrics.AreaUnderRocCurve >= 0.85, $"Expected AUC >= 0.85, got {metrics.AreaUnderRocCurve:F3}");
        }
        finally
        {
            if (File.Exists(tempModelPath))
            {
                File.Delete(tempModelPath);
            }
        }
    }

    [Fact]
    public void MethodBMlEngine_MissingOrInvalidModel_DegradesGracefully()
    {
        using var missingEngine = new MethodBMlEngine(Path.Combine(Path.GetTempPath(), $"nonexistent-{Guid.NewGuid():N}.zip"));
        Assert.False(missingEngine.IsModelAvailable);

        var result = missingEngine.Evaluate(new UrlFeatureRow { UrlLength = 25f, UsesHttps = 1f });
        Assert.False(result.ModelAvailable);
        Assert.Null(result.Score);
        Assert.Null(result.MaliciousProbability);
        Assert.Null(result.RiskLevel);
        Assert.False(string.IsNullOrWhiteSpace(result.UnavailableReason));
        Assert.Empty(result.TopFeatureContributions);

        var badModelPath = Path.Combine(Path.GetTempPath(), $"corrupt-{Guid.NewGuid():N}.zip");
        try
        {
            File.WriteAllText(badModelPath, "not a valid mlnet zip");
            using var corruptEngine = new MethodBMlEngine(badModelPath);
            Assert.False(corruptEngine.IsModelAvailable);
            var corruptResult = corruptEngine.Evaluate(new UrlFeatureRow());
            Assert.False(corruptResult.ModelAvailable);
            Assert.False(string.IsNullOrWhiteSpace(corruptResult.UnavailableReason));
        }
        finally
        {
            if (File.Exists(badModelPath))
            {
                File.Delete(badModelPath);
            }
        }
    }

    [Fact]
    public void MethodBMlEngine_TrainedModel_DistinguishesBenignAndPhishing_WithLocalContributions()
    {
        var csvPath = ResolveRepoFile("data", "starter_dataset.csv");
        var tempModelPath = Path.Combine(Path.GetTempPath(), $"qrguard-ml-{Guid.NewGuid():N}.zip");

        try
        {
            var trainer = new MlModelTrainer();
            trainer.TrainFromCsv(csvPath, tempModelPath);

            using var mlEngine = new MethodBMlEngine(tempModelPath);
            Assert.True(mlEngine.IsModelAvailable);

            var benignFeatures = trainer.ExtractFeatureRow("https://www.google.com/search?q=qr+security", label: false);
            var phishingFeatures = trainer.ExtractFeatureRow("http://192.168.1.50:8080/login/verify", label: true);

            var benignResult = mlEngine.Evaluate(benignFeatures);
            var phishingResult = mlEngine.Evaluate(phishingFeatures);

            Assert.True(benignResult.ModelAvailable);
            Assert.True(phishingResult.ModelAvailable);
            Assert.True(phishingResult.Score > benignResult.Score,
                $"Expected phishing ML score ({phishingResult.Score}) > benign ML score ({benignResult.Score}).");

            Assert.NotEmpty(phishingResult.TopFeatureContributions);
            Assert.All(phishingResult.TopFeatureContributions, c =>
                Assert.Contains(c.FeatureName, UrlFeatureRow.FeatureColumnNames));
        }
        finally
        {
            if (File.Exists(tempModelPath))
            {
                File.Delete(tempModelPath);
            }
        }
    }

    [Fact]
    public void MethodCHybridEngine_CombinesScoresWithTransparentWeights_AndDegradesSafely()
    {
        var hybrid = new MethodCHybridEngine();
        var payload = new QrPayloadParser().Parse("https://bit.ly/test");
        var findings = new[]
        {
            TechnicalFinding.CreateVerified(FindingCodes.UrlShortenerDetected, FindingCategory.Shortener, "bit.ly", "ShortenerAnalyzer")
        };

        var methodA = new MethodAResult(20, RiskLevel.Low, [new RuleContribution(FindingCodes.UrlShortenerDetected, 20, "bit.ly")]);
        var methodB = new MethodBResult(modelAvailable: true, score: 80, maliciousProbability: 0.8f, riskLevel: RiskLevel.High);

        var combined = hybrid.Evaluate(payload, findings, methodA, methodB);
        Assert.True(combined.UsedMlComponent);
        Assert.Equal(0.60, combined.RuleWeight);
        Assert.Equal(0.40, combined.MlWeight);
        Assert.Equal(44.0, combined.Score); // 20*0.6 + 80*0.4 = 12 + 32 = 44
        Assert.Equal(RiskLevel.Medium, combined.RiskLevel);
        Assert.True(combined.RequiresExplicitConfirmation);
        Assert.Single(combined.VerifiedExplanations);
        Assert.Empty(combined.UnverifiedChecks);

        var unavailableB = new MethodBResult(modelAvailable: false, unavailableReason: "Model missing");
        var degraded = hybrid.Evaluate(payload, findings, methodA, unavailableB);
        Assert.False(degraded.UsedMlComponent);
        Assert.Equal(1.0, degraded.RuleWeight);
        Assert.Equal(0.0, degraded.MlWeight);
        Assert.Equal(20.0, degraded.Score);
        Assert.Equal(RiskLevel.Low, degraded.RiskLevel);
    }

    [Fact]
    public async Task EndToEndPipeline_ComputesMethodABC_AndRoundTripsAnalyzeResponse()
    {
        var csvPath = ResolveRepoFile("data", "starter_dataset.csv");
        var tempModelPath = Path.Combine(Path.GetTempPath(), $"qrguard-e2e-{Guid.NewGuid():N}.zip");

        try
        {
            new MlModelTrainer().TrainFromCsv(csvPath, tempModelPath);

            var parser = new QrPayloadParser();
            var lexical = new UrlLexicalAnalyzer();
            var domain = new DomainAnalyzer();
            var shortener = new ShortenerAnalyzer();
            var extractor = new FeatureExtractor();
            var methodAEngine = new MethodARuleEngine();
            using var methodBEngine = new MethodBMlEngine(tempModelPath);
            var methodCEngine = new MethodCHybridEngine();

            var dnsGuard = new SsrfGuard(dnsResolver: (_, _) =>
                Task.FromResult(new[] { IPAddress.Parse("93.184.216.34") }));

            using var stubHandler = new StubHttpMessageHandler((req, _) =>
            {
                if (req.RequestUri!.AbsoluteUri == "https://bit.ly/trap")
                {
                    var resp = new HttpResponseMessage(HttpStatusCode.Found);
                    resp.Headers.Location = new Uri("http://127.0.0.1/admin");
                    return Task.FromResult(resp);
                }

                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK));
            });

            using var redirectAnalyzer = new RedirectTraceAnalyzer(dnsGuard, stubHandler);

            async Task<AnalyzeResponse> RunPipelineAsync(string rawQr)
            {
                var payload = parser.Parse(rawQr);
                var findings = new List<TechnicalFinding>();
                findings.AddRange(parser.ExtractPayloadFindings(payload));
                findings.AddRange(lexical.Analyze(payload));
                findings.AddRange(domain.Analyze(payload));
                findings.AddRange(shortener.Analyze(payload));

                var redirectResult = await redirectAnalyzer.AnalyzeAsync(payload);
                findings.AddRange(redirectResult.Findings);

                var features = extractor.Extract(payload, findings, redirectResult.Trace);
                var methodA = methodAEngine.Evaluate(findings);
                var methodB = methodBEngine.Evaluate(features);
                var methodC = methodCEngine.Evaluate(payload, findings, methodA, methodB);

                return new AnalyzeResponse(
                    analyzedAtUtc: DateTimeOffset.UtcNow,
                    requestedMode: AnalysisMode.Compare,
                    payload: payload,
                    redirectTrace: redirectResult.Trace,
                    findings: findings,
                    features: features,
                    methodA: methodA,
                    methodB: methodB,
                    methodC: methodC,
                    totalElapsedMs: methodA.ElapsedMs + methodB.ElapsedMs + methodC.ElapsedMs);
            }

            var benignResponse = await RunPipelineAsync("https://www.google.com/search?q=qr+security");
            Assert.Equal(RiskLevel.Low, benignResponse.MethodA!.RiskLevel);
            Assert.Equal(RiskLevel.Low, benignResponse.MethodC!.RiskLevel);
            Assert.Empty(benignResponse.MethodC.VerifiedExplanations);
            Assert.Empty(benignResponse.MethodC.UnverifiedChecks);

            var phishingResponse = await RunPipelineAsync("https://paypa1-secure-check-now.xyz/login");
            Assert.Equal(RiskLevel.High, phishingResponse.MethodA!.RiskLevel);
            Assert.True(phishingResponse.MethodB!.ModelAvailable);
            Assert.True(phishingResponse.MethodB.Score > benignResponse.MethodB!.Score);
            Assert.True(phishingResponse.MethodC!.Score >= 60);
            Assert.Equal(RiskLevel.High, phishingResponse.MethodC.RiskLevel);
            Assert.True(phishingResponse.MethodC.RequiresExplicitConfirmation);

            var ssrfTrapResponse = await RunPipelineAsync("https://bit.ly/trap");
            Assert.True(ssrfTrapResponse.RedirectTrace!.BlockedBySsrfGuard);
            Assert.Contains(ssrfTrapResponse.MethodC!.VerifiedExplanations, e => e.FindingCode == FindingCodes.UrlShortenerDetected);
            Assert.DoesNotContain(ssrfTrapResponse.MethodC.VerifiedExplanations, e => e.FindingCode == FindingCodes.RedirectCheckSsrfBlocked);
            Assert.Contains(ssrfTrapResponse.MethodC.UnverifiedChecks, u => u.FindingCode == FindingCodes.RedirectCheckSsrfBlocked);
            Assert.True(ssrfTrapResponse.MethodC.RequiresExplicitConfirmation);

            var json = JsonSerializer.Serialize(ssrfTrapResponse, QrGuardJsonOptions.CreateDefault());
            var roundTrip = JsonSerializer.Deserialize<AnalyzeResponse>(json, QrGuardJsonOptions.CreateDefault())!;
            Assert.Equal(ssrfTrapResponse.MethodC.Score, roundTrip.MethodC!.Score);
            Assert.Equal(ssrfTrapResponse.MethodC.UnverifiedChecks.Count, roundTrip.MethodC.UnverifiedChecks.Count);
        }
        finally
        {
            if (File.Exists(tempModelPath))
            {
                File.Delete(tempModelPath);
            }
        }
    }

    [Fact]
    public async Task QrAnalysisService_RespectsRequestedAnalysisMode_AndRejectsEmptyPayload()
    {
        var modelPath = ResolveRepoFile("data", "models", "qrguard-url-model.zip");
        var dnsGuard = new SsrfGuard(dnsResolver: (_, _) =>
            Task.FromResult(new[] { IPAddress.Parse("93.184.216.34") }));
        using var stubHandler = new StubHttpMessageHandler((_, _) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)));
        using var redirectAnalyzer = new RedirectTraceAnalyzer(dnsGuard, stubHandler);
        using var mlEngine = new MethodBMlEngine(modelPath);

        var service = new QrAnalysisService(
            new QrPayloadParser(),
            new UrlLexicalAnalyzer(),
            new DomainAnalyzer(),
            new ShortenerAnalyzer(),
            redirectAnalyzer,
            new FeatureExtractor(),
            new MethodARuleEngine(),
            mlEngine,
            new MethodCHybridEngine());

        await Assert.ThrowsAsync<ArgumentException>(() =>
            service.AnalyzeAsync(new AnalyzeRequest("   ", AnalysisMode.Compare)));

        var onlyA = await service.AnalyzeAsync(new AnalyzeRequest("https://bit.ly/abc", AnalysisMode.MethodA, traceRedirects: false));
        Assert.NotNull(onlyA.MethodA);
        Assert.Null(onlyA.MethodB);
        Assert.Null(onlyA.MethodC);

        var onlyB = await service.AnalyzeAsync(new AnalyzeRequest("https://bit.ly/abc", AnalysisMode.MethodB, traceRedirects: false));
        Assert.Null(onlyB.MethodA);
        Assert.NotNull(onlyB.MethodB);
        Assert.Null(onlyB.MethodC);

        var onlyC = await service.AnalyzeAsync(new AnalyzeRequest("https://bit.ly/abc", AnalysisMode.MethodC, traceRedirects: false));
        Assert.Null(onlyC.MethodA);
        Assert.Null(onlyC.MethodB);
        Assert.NotNull(onlyC.MethodC);

        var compare = await service.AnalyzeAsync(new AnalyzeRequest("https://bit.ly/abc", AnalysisMode.Compare, traceRedirects: false));
        Assert.NotNull(compare.MethodA);
        Assert.NotNull(compare.MethodB);
        Assert.NotNull(compare.MethodC);
    }

    private sealed class StubHttpMessageHandler : HttpMessageHandler
    {
        private readonly Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> _handler;

        public StubHttpMessageHandler(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> handler)
        {
            _handler = handler;
        }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            _handler(request, cancellationToken);
    }
}
