using System.Diagnostics;
using QRGuard.Core.Analyzers;
using QRGuard.Core.Engines;
using QRGuard.Core.ML;
using QRGuard.Core.Models;
using QRGuard.Core.Parsing;

namespace QRGuard.Evaluation;

public sealed record MethodBenchmarkMetrics(
    string MethodName,
    int TotalSamples,
    int TruePositives,
    int TrueNegatives,
    int FalsePositives,
    int FalseNegatives,
    double Accuracy,
    double Precision,
    double Recall,
    double F1Score,
    double FalsePositiveRate,
    double AverageLatencyMs,
    double P95LatencyMs,
    double EvidenceCoverageRate,
    double GroundedExplanationRate,
    bool IsAvailable);

public sealed record BenchmarkSampleRow(
    string Url,
    bool ActualLabel,
    double MethodAScore,
    RiskLevel MethodARisk,
    double? MethodBScore,
    RiskLevel? MethodBRisk,
    double MethodCScore,
    RiskLevel MethodCRisk,
    int VerifiedFindingCount,
    int VerifiedExplanationCount,
    int UnverifiedCheckCount);

public sealed record BenchmarkReport(
    DateTimeOffset GeneratedAtUtc,
    string DatasetPath,
    string ModelPath,
    double DecisionThreshold,
    int TotalSamples,
    int PositiveSamples,
    int NegativeSamples,
    IReadOnlyList<MethodBenchmarkMetrics> Methods,
    IReadOnlyList<BenchmarkSampleRow> SampleRows);

/// <summary>
/// Yöntem A, Yöntem B ve Yöntem C yaklaşımlarını aynı veri seti üzerinde doğruluk,
/// yanlış pozitif oranı, gecikme ve kanıt kapsamı açısından karşılaştırmalı olarak ölçer.
/// </summary>
public sealed class BenchmarkRunner
{
    private static readonly HashSet<string> ValidFeatureNames =
        new(UrlFeatureRow.FeatureColumnNames, StringComparer.Ordinal);

    public BenchmarkReport Run(
        string datasetPath,
        string modelPath,
        double decisionThreshold = MethodARuleEngine.MediumRiskThreshold)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(datasetPath);
        if (double.IsNaN(decisionThreshold) || decisionThreshold < 0 || decisionThreshold > 100)
        {
            throw new ArgumentOutOfRangeException(nameof(decisionThreshold), decisionThreshold, "Decision threshold must be between 0 and 100.");
        }

        var trainer = new MlModelTrainer();
        var dataset = trainer.LoadDatasetCsv(datasetPath);

        var parser = new QrPayloadParser();
        var lexicalAnalyzer = new UrlLexicalAnalyzer();
        var domainAnalyzer = new DomainAnalyzer();
        var shortenerAnalyzer = new ShortenerAnalyzer();
        var featureExtractor = new FeatureExtractor();

        var methodAEngine = new MethodARuleEngine();
        using var methodBEngine = new MethodBMlEngine(modelPath);
        var methodCEngine = new MethodCHybridEngine();

        // Warmup JIT so latency measurements reflect steady-state execution
        var warmupPayload = parser.Parse(dataset[0].Url);
        var warmupFindings = CollectStaticFindings(warmupPayload, parser, lexicalAnalyzer, domainAnalyzer, shortenerAnalyzer);
        var warmupFeatures = featureExtractor.Extract(warmupPayload, warmupFindings);
        var warmupA = methodAEngine.Evaluate(warmupFindings);
        var warmupB = methodBEngine.Evaluate(warmupFeatures);
        _ = methodCEngine.Evaluate(warmupPayload, warmupFindings, warmupA, warmupB);

        var accA = new MethodAccumulator("Method A", isAvailable: true);
        var accB = new MethodAccumulator("Method B", isAvailable: methodBEngine.IsModelAvailable);
        var accC = new MethodAccumulator("Method C", isAvailable: true);
        var sampleRows = new List<BenchmarkSampleRow>(dataset.Count);

        foreach (var (url, actualLabel) in dataset)
        {
            var payload = parser.Parse(url);
            var findings = CollectStaticFindings(payload, parser, lexicalAnalyzer, domainAnalyzer, shortenerAnalyzer);
            var features = featureExtractor.Extract(payload, findings);

            var verifiedPairs = findings
                .Where(f => f.IsVerified)
                .Select(f => (f.Code, f.ObservedValue))
                .ToHashSet();

            var t0 = Stopwatch.GetTimestamp();
            var resultA = methodAEngine.Evaluate(findings);
            var latencyA = ElapsedMs(t0);

            var t1 = Stopwatch.GetTimestamp();
            var resultB = methodBEngine.Evaluate(features);
            var latencyB = ElapsedMs(t1);

            var t2 = Stopwatch.GetTimestamp();
            var resultC = methodCEngine.Evaluate(payload, findings, resultA, resultB);
            var latencyC = ElapsedMs(t2);

            var predictedA = resultA.Score >= decisionThreshold;
            accA.Record(
                actualLabel,
                predictedA,
                latencyA,
                hasEvidence: resultA.AppliedRules.Count > 0,
                groundedCount: resultA.AppliedRules.Count(r => verifiedPairs.Any(p => p.Code == r.FindingCode && p.ObservedValue == r.ObservedValue)),
                totalExplanationItems: resultA.AppliedRules.Count);

            if (resultB.ModelAvailable && resultB.Score.HasValue)
            {
                var predictedB = resultB.Score.Value >= decisionThreshold;
                accB.Record(
                    actualLabel,
                    predictedB,
                    latencyB,
                    hasEvidence: resultB.TopFeatureContributions.Count > 0,
                    groundedCount: resultB.TopFeatureContributions.Count(c => ValidFeatureNames.Contains(c.FeatureName)),
                    totalExplanationItems: resultB.TopFeatureContributions.Count);
            }

            var predictedC = resultC.Score >= decisionThreshold;
            accC.Record(
                actualLabel,
                predictedC,
                latencyC,
                hasEvidence: resultC.VerifiedExplanations.Count > 0,
                groundedCount: resultC.VerifiedExplanations.Count(e => verifiedPairs.Contains((e.FindingCode, e.ObservedValue))),
                totalExplanationItems: resultC.VerifiedExplanations.Count);

            sampleRows.Add(new BenchmarkSampleRow(
                Url: url,
                ActualLabel: actualLabel,
                MethodAScore: resultA.Score,
                MethodARisk: resultA.RiskLevel,
                MethodBScore: resultB.Score,
                MethodBRisk: resultB.RiskLevel,
                MethodCScore: resultC.Score,
                MethodCRisk: resultC.RiskLevel,
                VerifiedFindingCount: findings.Count(f => f.IsVerified),
                VerifiedExplanationCount: resultC.VerifiedExplanations.Count,
                UnverifiedCheckCount: resultC.UnverifiedChecks.Count));
        }

        var totalSamples = dataset.Count;
        var positiveSamples = dataset.Count(r => r.Label);
        var negativeSamples = totalSamples - positiveSamples;

        return new BenchmarkReport(
            GeneratedAtUtc: DateTimeOffset.UtcNow,
            DatasetPath: Path.GetFullPath(datasetPath),
            ModelPath: string.IsNullOrWhiteSpace(modelPath) ? string.Empty : Path.GetFullPath(modelPath),
            DecisionThreshold: decisionThreshold,
            TotalSamples: totalSamples,
            PositiveSamples: positiveSamples,
            NegativeSamples: negativeSamples,
            Methods: [accA.Build(totalSamples), accB.Build(totalSamples), accC.Build(totalSamples)],
            SampleRows: sampleRows);
    }

    private static List<TechnicalFinding> CollectStaticFindings(
        ParsedPayload payload,
        QrPayloadParser parser,
        UrlLexicalAnalyzer lexicalAnalyzer,
        DomainAnalyzer domainAnalyzer,
        ShortenerAnalyzer shortenerAnalyzer)
    {
        var findings = new List<TechnicalFinding>();
        findings.AddRange(parser.ExtractPayloadFindings(payload));
        findings.AddRange(lexicalAnalyzer.Analyze(payload));
        findings.AddRange(domainAnalyzer.Analyze(payload));
        findings.AddRange(shortenerAnalyzer.Analyze(payload));
        return findings;
    }

    private static double ElapsedMs(long startTimestamp) =>
        (Stopwatch.GetTimestamp() - startTimestamp) * 1000.0 / Stopwatch.Frequency;

    private sealed class MethodAccumulator
    {
        private readonly string _name;
        private readonly bool _isAvailable;
        private readonly List<double> _latencies = [];

        private int _tp;
        private int _tn;
        private int _fp;
        private int _fn;
        private int _predictedPositive;
        private int _coveredPositive;
        private int _groundedItems;
        private int _totalItems;

        public MethodAccumulator(string name, bool isAvailable)
        {
            _name = name;
            _isAvailable = isAvailable;
        }

        public void Record(
            bool actual,
            bool predicted,
            double latencyMs,
            bool hasEvidence,
            int groundedCount,
            int totalExplanationItems)
        {
            if (actual && predicted) _tp++;
            else if (!actual && !predicted) _tn++;
            else if (!actual && predicted) _fp++;
            else _fn++;

            if (predicted)
            {
                _predictedPositive++;
                if (hasEvidence)
                {
                    _coveredPositive++;
                }
            }

            _groundedItems += groundedCount;
            _totalItems += totalExplanationItems;
            _latencies.Add(latencyMs);
        }

        public MethodBenchmarkMetrics Build(int totalSamples)
        {
            if (!_isAvailable || _latencies.Count == 0)
            {
                return new MethodBenchmarkMetrics(
                    _name, totalSamples, 0, 0, 0, 0,
                    0, 0, 0, 0, 0, 0, 0, 0, 0,
                    IsAvailable: false);
            }

            var accuracy = SafeDiv(_tp + _tn, totalSamples);
            var precision = SafeDiv(_tp, _tp + _fp);
            var recall = SafeDiv(_tp, _tp + _fn);
            var f1 = (precision + recall) > 0 ? 2.0 * precision * recall / (precision + recall) : 0.0;
            var fpr = SafeDiv(_fp, _fp + _tn);
            var avgLatency = _latencies.Average();

            _latencies.Sort();
            var p95Index = Math.Clamp((int)Math.Ceiling(0.95 * _latencies.Count) - 1, 0, _latencies.Count - 1);
            var p95Latency = _latencies[p95Index];

            var evidenceCoverage = SafeDiv(_coveredPositive, _predictedPositive);
            var groundedRate = _totalItems == 0 ? 1.0 : SafeDiv(_groundedItems, _totalItems);

            return new MethodBenchmarkMetrics(
                MethodName: _name,
                TotalSamples: totalSamples,
                TruePositives: _tp,
                TrueNegatives: _tn,
                FalsePositives: _fp,
                FalseNegatives: _fn,
                Accuracy: accuracy,
                Precision: precision,
                Recall: recall,
                F1Score: f1,
                FalsePositiveRate: fpr,
                AverageLatencyMs: avgLatency,
                P95LatencyMs: p95Latency,
                EvidenceCoverageRate: evidenceCoverage,
                GroundedExplanationRate: groundedRate,
                IsAvailable: true);
        }

        private static double SafeDiv(int num, int den) => den == 0 ? 0.0 : (double)num / den;
    }
}
