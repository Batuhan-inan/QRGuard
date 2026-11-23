using System.Diagnostics;
using QRGuard.Core.Analyzers;
using QRGuard.Core.Engines;
using QRGuard.Core.ML;
using QRGuard.Core.Models;
using QRGuard.Core.Parsing;

namespace QRGuard.Api.Services;

/// <summary>
/// Ham QR içeriğini ayrıştırır, teknik analizörleri çalıştırır ve istenen değerlendirme moduna göre
/// (Yöntem A / Yöntem B / Yöntem C / Karşılaştır) <see cref="AnalyzeResponse"/> üretir.
/// </summary>
public sealed class QrAnalysisService
{
    private readonly QrPayloadParser _parser;
    private readonly UrlLexicalAnalyzer _lexicalAnalyzer;
    private readonly DomainAnalyzer _domainAnalyzer;
    private readonly ShortenerAnalyzer _shortenerAnalyzer;
    private readonly RedirectTraceAnalyzer _redirectTraceAnalyzer;
    private readonly FeatureExtractor _featureExtractor;
    private readonly MethodARuleEngine _methodAEngine;
    private readonly MethodBMlEngine _methodBEngine;
    private readonly MethodCHybridEngine _methodCEngine;

    public QrAnalysisService(
        QrPayloadParser parser,
        UrlLexicalAnalyzer lexicalAnalyzer,
        DomainAnalyzer domainAnalyzer,
        ShortenerAnalyzer shortenerAnalyzer,
        RedirectTraceAnalyzer redirectTraceAnalyzer,
        FeatureExtractor featureExtractor,
        MethodARuleEngine methodAEngine,
        MethodBMlEngine methodBEngine,
        MethodCHybridEngine methodCEngine)
    {
        _parser = parser ?? throw new ArgumentNullException(nameof(parser));
        _lexicalAnalyzer = lexicalAnalyzer ?? throw new ArgumentNullException(nameof(lexicalAnalyzer));
        _domainAnalyzer = domainAnalyzer ?? throw new ArgumentNullException(nameof(domainAnalyzer));
        _shortenerAnalyzer = shortenerAnalyzer ?? throw new ArgumentNullException(nameof(shortenerAnalyzer));
        _redirectTraceAnalyzer = redirectTraceAnalyzer ?? throw new ArgumentNullException(nameof(redirectTraceAnalyzer));
        _featureExtractor = featureExtractor ?? throw new ArgumentNullException(nameof(featureExtractor));
        _methodAEngine = methodAEngine ?? throw new ArgumentNullException(nameof(methodAEngine));
        _methodBEngine = methodBEngine ?? throw new ArgumentNullException(nameof(methodBEngine));
        _methodCEngine = methodCEngine ?? throw new ArgumentNullException(nameof(methodCEngine));
    }

    public async Task<AnalyzeResponse> AnalyzeAsync(
        AnalyzeRequest request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (string.IsNullOrWhiteSpace(request.RawPayload))
        {
            throw new ArgumentException("QR içeriği boş olamaz.", nameof(request));
        }

        var totalStopwatch = Stopwatch.StartNew();

        var payload = _parser.Parse(request.RawPayload);
        var findings = new List<TechnicalFinding>();
        findings.AddRange(_parser.ExtractPayloadFindings(payload));
        findings.AddRange(_lexicalAnalyzer.Analyze(payload));
        findings.AddRange(_domainAnalyzer.Analyze(payload));
        findings.AddRange(_shortenerAnalyzer.Analyze(payload));

        var redirectResult = await _redirectTraceAnalyzer
            .AnalyzeAsync(payload, request.TraceRedirects, cancellationToken)
            .ConfigureAwait(false);
        findings.AddRange(redirectResult.Findings);

        var features = _featureExtractor.Extract(payload, findings, redirectResult.Trace);

        MethodAResult? methodA = null;
        MethodBResult? methodB = null;
        MethodCResult? methodC = null;

        switch (request.Mode)
        {
            case AnalysisMode.MethodA:
                methodA = _methodAEngine.Evaluate(findings);
                break;

            case AnalysisMode.MethodB:
                methodB = _methodBEngine.Evaluate(features);
                break;

            case AnalysisMode.MethodC:
                var internalA = _methodAEngine.Evaluate(findings);
                var internalB = _methodBEngine.Evaluate(features);
                methodC = _methodCEngine.Evaluate(payload, findings, internalA, internalB);
                break;

            case AnalysisMode.Compare:
            default:
                methodA = _methodAEngine.Evaluate(findings);
                methodB = _methodBEngine.Evaluate(features);
                methodC = _methodCEngine.Evaluate(payload, findings, methodA, methodB);
                break;
        }

        totalStopwatch.Stop();

        return new AnalyzeResponse(
            analyzedAtUtc: DateTimeOffset.UtcNow,
            requestedMode: request.Mode,
            payload: payload,
            redirectTrace: redirectResult.Trace,
            findings: findings,
            features: features,
            methodA: methodA,
            methodB: methodB,
            methodC: methodC,
            totalElapsedMs: totalStopwatch.ElapsedMilliseconds);
    }
}
