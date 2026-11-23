using System.Diagnostics;
using QRGuard.Core.Models;

namespace QRGuard.Core.Engines;

/// <summary>
/// Yöntem C: Kural (Yöntem A) ve ML (Yöntem B) puanlarını şeffaf ağırlıklarla birleştirir;
/// yalnızca doğrulanmış teknik bulgulardan deterministik açıklamalar üretir ve doğrulanamayan kontrolleri ayrı raporlar.
/// </summary>
public sealed class MethodCHybridEngine
{
    public const double DefaultRuleWeight = 0.60;
    public const double DefaultMlWeight = 0.40;

    private readonly EvidenceExplanationBuilder _explanationBuilder;
    private readonly double _ruleWeight;
    private readonly double _mlWeight;

    public MethodCHybridEngine(
        EvidenceExplanationBuilder? explanationBuilder = null,
        double ruleWeight = DefaultRuleWeight,
        double mlWeight = DefaultMlWeight)
    {
        if (double.IsNaN(ruleWeight) || ruleWeight < 0 || ruleWeight > 1)
        {
            throw new ArgumentOutOfRangeException(nameof(ruleWeight), ruleWeight, "Rule weight must be between 0 and 1.");
        }

        if (double.IsNaN(mlWeight) || mlWeight < 0 || mlWeight > 1)
        {
            throw new ArgumentOutOfRangeException(nameof(mlWeight), mlWeight, "ML weight must be between 0 and 1.");
        }

        if (Math.Abs((ruleWeight + mlWeight) - 1.0) > 1e-6)
        {
            throw new ArgumentException("RuleWeight and MlWeight must sum to 1.0.");
        }

        _explanationBuilder = explanationBuilder ?? new EvidenceExplanationBuilder();
        _ruleWeight = ruleWeight;
        _mlWeight = mlWeight;
    }

    /// <summary>
    /// Yöntem A ve Yöntem B sonuçlarını birleştirip kanıt-temelli açıklamalar ve onay kapısı kararıyla <see cref="MethodCResult"/> üretir.
    /// </summary>
    public MethodCResult Evaluate(
        ParsedPayload payload,
        IEnumerable<TechnicalFinding> findings,
        MethodAResult methodA,
        MethodBResult methodB)
    {
        ArgumentNullException.ThrowIfNull(payload);
        ArgumentNullException.ThrowIfNull(findings);
        ArgumentNullException.ThrowIfNull(methodA);
        ArgumentNullException.ThrowIfNull(methodB);

        var sw = Stopwatch.StartNew();

        var explanationResult = _explanationBuilder.Build(findings);

        double score;
        double effectiveRuleWeight;
        double effectiveMlWeight;
        bool usedMlComponent;

        if (methodB.ModelAvailable && methodB.Score.HasValue)
        {
            score = Math.Clamp(
                Math.Round((methodA.Score * _ruleWeight) + (methodB.Score.Value * _mlWeight), 2),
                0.0,
                100.0);
            effectiveRuleWeight = _ruleWeight;
            effectiveMlWeight = _mlWeight;
            usedMlComponent = true;
        }
        else
        {
            score = methodA.Score;
            effectiveRuleWeight = 1.0;
            effectiveMlWeight = 0.0;
            usedMlComponent = false;
        }

        var riskLevel = MethodARuleEngine.ClassifyRiskLevel(score);
        var requiresExplicitConfirmation =
            riskLevel != RiskLevel.Low ||
            explanationResult.UnverifiedChecks.Count > 0 ||
            (payload.PayloadType == PayloadType.Url && score > 0);

        sw.Stop();

        return new MethodCResult(
            score: score,
            riskLevel: riskLevel,
            ruleWeight: effectiveRuleWeight,
            mlWeight: effectiveMlWeight,
            usedMlComponent: usedMlComponent,
            verifiedExplanations: explanationResult.VerifiedExplanations,
            unverifiedChecks: explanationResult.UnverifiedChecks,
            requiresExplicitConfirmation: requiresExplicitConfirmation,
            elapsedMs: sw.ElapsedMilliseconds);
    }
}
