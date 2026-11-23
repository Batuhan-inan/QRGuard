using System.Text.Json;
using System.Text.Json.Serialization;

namespace QRGuard.Core.Models;

/// <summary>
/// QRGuard sözleşmeleri için ortak JSON serileştirme seçenekleri.
/// </summary>
public static class QrGuardJsonOptions
{
    public static JsonSerializerOptions CreateDefault()
    {
        var options = new JsonSerializerOptions(JsonSerializerDefaults.Web);
        options.Converters.Add(new JsonStringEnumConverter());
        return options;
    }
}

/// <summary>
/// /api/analyze uç noktasına gönderilen analiz isteği.
/// </summary>
public sealed class AnalyzeRequest
{
    public string RawPayload { get; }
    public AnalysisMode Mode { get; }
    public bool TraceRedirects { get; }

    [JsonConstructor]
    public AnalyzeRequest(
        string rawPayload,
        AnalysisMode mode = AnalysisMode.Compare,
        bool traceRedirects = true)
    {
        ArgumentNullException.ThrowIfNull(rawPayload);
        if (!Enum.IsDefined(mode))
        {
            throw new ArgumentOutOfRangeException(nameof(mode), mode, "Invalid analysis mode.");
        }

        RawPayload = rawPayload;
        Mode = mode;
        TraceRedirects = traceRedirects;
    }
}

/// <summary>
/// Yöntem A kural motorunda tetiklenen tekil kural katkısı.
/// </summary>
public sealed class RuleContribution
{
    public string FindingCode { get; }
    public int Weight { get; }
    public string ObservedValue { get; }

    [JsonConstructor]
    public RuleContribution(string findingCode, int weight, string observedValue)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(findingCode);
        ArgumentException.ThrowIfNullOrWhiteSpace(observedValue);

        FindingCode = findingCode.Trim();
        Weight = weight;
        ObservedValue = observedValue.Trim();
    }
}

/// <summary>
/// Yöntem A (kural tabanlı değerlendirme) çıktısı.
/// </summary>
public sealed class MethodAResult
{
    public double Score { get; }
    public RiskLevel RiskLevel { get; }
    public IReadOnlyList<RuleContribution> AppliedRules { get; }
    public long ElapsedMs { get; }

    [JsonConstructor]
    public MethodAResult(
        double score,
        RiskLevel riskLevel,
        IReadOnlyList<RuleContribution>? appliedRules = null,
        long elapsedMs = 0)
    {
        ValidateScore(score, nameof(score));
        if (!Enum.IsDefined(riskLevel))
        {
            throw new ArgumentOutOfRangeException(nameof(riskLevel), riskLevel, "Invalid risk level.");
        }

        if (elapsedMs < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(elapsedMs), elapsedMs, "Elapsed milliseconds cannot be negative.");
        }

        Score = score;
        RiskLevel = riskLevel;
        AppliedRules = appliedRules is null ? Array.Empty<RuleContribution>() : Array.AsReadOnly(appliedRules.ToArray());
        ElapsedMs = elapsedMs;
    }

    private static void ValidateScore(double score, string paramName)
    {
        if (double.IsNaN(score) || double.IsInfinity(score) || score < 0 || score > 100)
        {
            throw new ArgumentOutOfRangeException(paramName, score, "Score must be between 0 and 100.");
        }
    }
}

/// <summary>
/// Yöntem B (ML.NET) modelindeki tekil özellik katkısı.
/// </summary>
public sealed class FeatureContribution
{
    public string FeatureName { get; }
    public float FeatureValue { get; }
    public float Contribution { get; }

    [JsonConstructor]
    public FeatureContribution(string featureName, float featureValue, float contribution)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(featureName);

        FeatureName = featureName.Trim();
        FeatureValue = featureValue;
        Contribution = contribution;
    }
}

/// <summary>
/// Yöntem B (ML.NET olasılık puanlaması) çıktısı. Model bulunamazsa güvenli degrade döner.
/// </summary>
public sealed class MethodBResult
{
    public bool ModelAvailable { get; }
    public double? Score { get; }
    public float? MaliciousProbability { get; }
    public RiskLevel? RiskLevel { get; }
    public IReadOnlyList<FeatureContribution> TopFeatureContributions { get; }
    public string? UnavailableReason { get; }
    public long ElapsedMs { get; }

    [JsonConstructor]
    public MethodBResult(
        bool modelAvailable,
        double? score = null,
        float? maliciousProbability = null,
        RiskLevel? riskLevel = null,
        IReadOnlyList<FeatureContribution>? topFeatureContributions = null,
        string? unavailableReason = null,
        long elapsedMs = 0)
    {
        if (elapsedMs < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(elapsedMs), elapsedMs, "Elapsed milliseconds cannot be negative.");
        }

        if (modelAvailable)
        {
            if (score is null || double.IsNaN(score.Value) || double.IsInfinity(score.Value) || score.Value < 0 || score.Value > 100)
            {
                throw new ArgumentOutOfRangeException(nameof(score), score, "Score must be provided and between 0 and 100 when model is available.");
            }

            if (maliciousProbability is null || float.IsNaN(maliciousProbability.Value) || float.IsInfinity(maliciousProbability.Value) || maliciousProbability.Value < 0f || maliciousProbability.Value > 1f)
            {
                throw new ArgumentOutOfRangeException(nameof(maliciousProbability), maliciousProbability, "Probability must be provided and between 0 and 1 when model is available.");
            }

            if (riskLevel is null || !Enum.IsDefined(riskLevel.Value))
            {
                throw new ArgumentOutOfRangeException(nameof(riskLevel), riskLevel, "Valid RiskLevel must be provided when model is available.");
            }
        }
        else
        {
            if (string.IsNullOrWhiteSpace(unavailableReason))
            {
                throw new ArgumentException("UnavailableReason must be provided when ModelAvailable is false.", nameof(unavailableReason));
            }
        }

        ModelAvailable = modelAvailable;
        Score = score;
        MaliciousProbability = maliciousProbability;
        RiskLevel = riskLevel;
        TopFeatureContributions = topFeatureContributions is null
            ? Array.Empty<FeatureContribution>()
            : Array.AsReadOnly(topFeatureContributions.ToArray());
        UnavailableReason = modelAvailable ? null : unavailableReason?.Trim();
        ElapsedMs = elapsedMs;
    }
}

/// <summary>
/// Yalnızca doğrulanmış (Verified) bir teknik bulgudan türetilen kullanıcı açıklaması.
/// </summary>
public sealed class EvidenceExplanationItem
{
    public string FindingCode { get; }
    public FindingCategory Category { get; }
    public string ObservedValue { get; }
    public string Title { get; }
    public string Summary { get; }
    public string AwarenessTip { get; }

    [JsonConstructor]
    public EvidenceExplanationItem(
        string findingCode,
        FindingCategory category,
        string observedValue,
        string title,
        string summary,
        string awarenessTip)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(findingCode);
        ArgumentException.ThrowIfNullOrWhiteSpace(observedValue);
        ArgumentException.ThrowIfNullOrWhiteSpace(title);
        ArgumentException.ThrowIfNullOrWhiteSpace(summary);
        ArgumentNullException.ThrowIfNull(awarenessTip);

        if (!Enum.IsDefined(category))
        {
            throw new ArgumentOutOfRangeException(nameof(category), category, "Invalid finding category.");
        }

        FindingCode = findingCode.Trim();
        Category = category;
        ObservedValue = observedValue.Trim();
        Title = title.Trim();
        Summary = summary.Trim();
        AwarenessTip = awarenessTip.Trim();
    }
}

/// <summary>
/// Zaman aşımı, DNS veya SSRF nedeniyle doğrulanamayan kontrollerin şeffaf raporu.
/// </summary>
public sealed class UnverifiedCheckItem
{
    public string FindingCode { get; }
    public FindingCategory Category { get; }
    public string ObservedValue { get; }
    public string Reason { get; }
    public string SourceAnalyzer { get; }

    [JsonConstructor]
    public UnverifiedCheckItem(
        string findingCode,
        FindingCategory category,
        string observedValue,
        string reason,
        string sourceAnalyzer)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(findingCode);
        ArgumentException.ThrowIfNullOrWhiteSpace(observedValue);
        ArgumentException.ThrowIfNullOrWhiteSpace(reason);
        ArgumentException.ThrowIfNullOrWhiteSpace(sourceAnalyzer);

        if (!Enum.IsDefined(category))
        {
            throw new ArgumentOutOfRangeException(nameof(category), category, "Invalid finding category.");
        }

        FindingCode = findingCode.Trim();
        Category = category;
        ObservedValue = observedValue.Trim();
        Reason = reason.Trim();
        SourceAnalyzer = sourceAnalyzer.Trim();
    }
}

/// <summary>
/// Yöntem C (Hibrit skor + kanıt temelli açıklanabilir sonuç) çıktısı.
/// </summary>
public sealed class MethodCResult
{
    public double Score { get; }
    public RiskLevel RiskLevel { get; }
    public double RuleWeight { get; }
    public double MlWeight { get; }
    public bool UsedMlComponent { get; }
    public IReadOnlyList<EvidenceExplanationItem> VerifiedExplanations { get; }
    public IReadOnlyList<UnverifiedCheckItem> UnverifiedChecks { get; }
    public bool RequiresExplicitConfirmation { get; }
    public long ElapsedMs { get; }

    [JsonConstructor]
    public MethodCResult(
        double score,
        RiskLevel riskLevel,
        double ruleWeight,
        double mlWeight,
        bool usedMlComponent,
        IReadOnlyList<EvidenceExplanationItem>? verifiedExplanations = null,
        IReadOnlyList<UnverifiedCheckItem>? unverifiedChecks = null,
        bool requiresExplicitConfirmation = false,
        long elapsedMs = 0)
    {
        if (double.IsNaN(score) || double.IsInfinity(score) || score < 0 || score > 100)
        {
            throw new ArgumentOutOfRangeException(nameof(score), score, "Score must be between 0 and 100.");
        }

        if (!Enum.IsDefined(riskLevel))
        {
            throw new ArgumentOutOfRangeException(nameof(riskLevel), riskLevel, "Invalid risk level.");
        }

        if (ruleWeight < 0 || ruleWeight > 1 || double.IsNaN(ruleWeight))
        {
            throw new ArgumentOutOfRangeException(nameof(ruleWeight), ruleWeight, "RuleWeight must be between 0 and 1.");
        }

        if (mlWeight < 0 || mlWeight > 1 || double.IsNaN(mlWeight))
        {
            throw new ArgumentOutOfRangeException(nameof(mlWeight), mlWeight, "MlWeight must be between 0 and 1.");
        }

        if (elapsedMs < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(elapsedMs), elapsedMs, "Elapsed milliseconds cannot be negative.");
        }

        Score = score;
        RiskLevel = riskLevel;
        RuleWeight = ruleWeight;
        MlWeight = mlWeight;
        UsedMlComponent = usedMlComponent;
        VerifiedExplanations = verifiedExplanations is null
            ? Array.Empty<EvidenceExplanationItem>()
            : Array.AsReadOnly(verifiedExplanations.ToArray());
        UnverifiedChecks = unverifiedChecks is null
            ? Array.Empty<UnverifiedCheckItem>()
            : Array.AsReadOnly(unverifiedChecks.ToArray());
        RequiresExplicitConfirmation = requiresExplicitConfirmation;
        ElapsedMs = elapsedMs;
    }
}

/// <summary>
/// /api/analyze uç noktasından dönen tam analiz yanıtı.
/// </summary>
public sealed class AnalyzeResponse
{
    public DateTimeOffset AnalyzedAtUtc { get; }
    public AnalysisMode RequestedMode { get; }
    public ParsedPayload Payload { get; }
    public RedirectTrace? RedirectTrace { get; }
    public IReadOnlyList<TechnicalFinding> Findings { get; }
    public UrlFeatureRow? Features { get; }
    public MethodAResult? MethodA { get; }
    public MethodBResult? MethodB { get; }
    public MethodCResult? MethodC { get; }
    public long TotalElapsedMs { get; }

    [JsonConstructor]
    public AnalyzeResponse(
        DateTimeOffset analyzedAtUtc,
        AnalysisMode requestedMode,
        ParsedPayload payload,
        RedirectTrace? redirectTrace = null,
        IReadOnlyList<TechnicalFinding>? findings = null,
        UrlFeatureRow? features = null,
        MethodAResult? methodA = null,
        MethodBResult? methodB = null,
        MethodCResult? methodC = null,
        long totalElapsedMs = 0)
    {
        ArgumentNullException.ThrowIfNull(payload);
        if (!Enum.IsDefined(requestedMode))
        {
            throw new ArgumentOutOfRangeException(nameof(requestedMode), requestedMode, "Invalid analysis mode.");
        }

        if (totalElapsedMs < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(totalElapsedMs), totalElapsedMs, "TotalElapsedMs cannot be negative.");
        }

        AnalyzedAtUtc = analyzedAtUtc;
        RequestedMode = requestedMode;
        Payload = payload;
        RedirectTrace = redirectTrace;
        Findings = findings is null ? Array.Empty<TechnicalFinding>() : Array.AsReadOnly(findings.ToArray());
        Features = features;
        MethodA = methodA;
        MethodB = methodB;
        MethodC = methodC;
        TotalElapsedMs = totalElapsedMs;
    }
}
