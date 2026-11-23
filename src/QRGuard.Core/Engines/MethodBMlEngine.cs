using System.Diagnostics;
using Microsoft.ML;
using Microsoft.ML.Calibrators;
using Microsoft.ML.Data;
using Microsoft.ML.Trainers;
using QRGuard.Core.ML;
using QRGuard.Core.Models;

namespace QRGuard.Core.Engines;

/// <summary>
/// Yöntem B: Eğitilmiş ML.NET modeli ile zararlı olasılığı (0–100) ve yerel özellik katkıları üretir.
/// Model bulunamaz veya yüklenemezse güvenli biçimde devre dışı (<c>ModelAvailable = false</c>) döner.
/// </summary>
public sealed class MethodBMlEngine : IDisposable
{
    private readonly object _predictLock = new();
    private readonly PredictionEngine<UrlFeatureRow, UrlPrediction>? _predictionEngine;
    private readonly float[]? _linearWeights;

    public bool IsModelAvailable { get; }
    public string? UnavailableReason { get; }

    public MethodBMlEngine(string? modelPath)
    {
        if (string.IsNullOrWhiteSpace(modelPath))
        {
            IsModelAvailable = false;
            UnavailableReason = "ML model yolu belirtilmedi.";
            return;
        }

        if (!File.Exists(modelPath))
        {
            IsModelAvailable = false;
            UnavailableReason = $"Eğitilmiş ML modeli bulunamadı: {modelPath}";
            return;
        }

        try
        {
            var mlContext = new MLContext(seed: 42);
            var loadedModel = mlContext.Model.Load(modelPath, out _);
            _predictionEngine = mlContext.Model.CreatePredictionEngine<UrlFeatureRow, UrlPrediction>(loadedModel);
            _linearWeights = TryExtractLinearWeights(loadedModel);
            IsModelAvailable = true;
            UnavailableReason = null;
        }
        catch (Exception ex)
        {
            _predictionEngine?.Dispose();
            _predictionEngine = null;
            _linearWeights = null;
            IsModelAvailable = false;
            UnavailableReason = $"ML modeli yüklenemedi: {ex.Message}";
        }
    }

    private MethodBMlEngine(string unavailableReason, bool _)
    {
        IsModelAvailable = false;
        UnavailableReason = unavailableReason;
    }

    public static MethodBMlEngine CreateUnavailable(string reason)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(reason);
        return new MethodBMlEngine(reason.Trim(), false);
    }

    /// <summary>
    /// Verilen sayısal özellik vektörünü ML.NET modeliyle puanlar ve en etkili yerel özellikleri döndürür.
    /// </summary>
    public MethodBResult Evaluate(UrlFeatureRow features, int topContributionCount = 5)
    {
        ArgumentNullException.ThrowIfNull(features);
        if (topContributionCount < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(topContributionCount), topContributionCount, "Count cannot be negative.");
        }

        var sw = Stopwatch.StartNew();

        if (!IsModelAvailable || _predictionEngine is null)
        {
            sw.Stop();
            return new MethodBResult(
                modelAvailable: false,
                unavailableReason: UnavailableReason ?? "ML modeli kullanılamıyor.",
                elapsedMs: sw.ElapsedMilliseconds);
        }

        UrlPrediction prediction;
        lock (_predictLock)
        {
            prediction = _predictionEngine.Predict(features);
        }

        var probability = Math.Clamp(prediction.Probability, 0f, 1f);
        var score = Math.Round(probability * 100.0, 2);
        var riskLevel = MethodARuleEngine.ClassifyRiskLevel(score);
        var contributions = ComputeTopContributions(features, prediction.Features, topContributionCount);

        sw.Stop();

        return new MethodBResult(
            modelAvailable: true,
            score: score,
            maliciousProbability: probability,
            riskLevel: riskLevel,
            topFeatureContributions: contributions,
            elapsedMs: sw.ElapsedMilliseconds);
    }

    public void Dispose()
    {
        lock (_predictLock)
        {
            _predictionEngine?.Dispose();
        }
    }

    private IReadOnlyList<FeatureContribution> ComputeTopContributions(
        UrlFeatureRow rawRow,
        float[]? transformedFeatures,
        int maxCount)
    {
        if (maxCount == 0 ||
            _linearWeights is null ||
            transformedFeatures is null ||
            _linearWeights.Length != UrlFeatureRow.FeatureColumnNames.Length ||
            transformedFeatures.Length != UrlFeatureRow.FeatureColumnNames.Length)
        {
            return [];
        }

        var rawValues = FeatureExtractor.GetFeatureValues(rawRow);
        var list = new List<FeatureContribution>(UrlFeatureRow.FeatureColumnNames.Length);

        for (var i = 0; i < UrlFeatureRow.FeatureColumnNames.Length; i++)
        {
            var contribution = _linearWeights[i] * transformedFeatures[i];
            if (Math.Abs(contribution) <= 1e-5f)
            {
                continue;
            }

            list.Add(new FeatureContribution(
                UrlFeatureRow.FeatureColumnNames[i],
                rawValues[i],
                contribution));
        }

        return list
            .OrderByDescending(c => Math.Abs(c.Contribution))
            .Take(maxCount)
            .ToArray();
    }

    private static float[]? TryExtractLinearWeights(ITransformer model)
    {
        if (model is IEnumerable<ITransformer> chain)
        {
            foreach (var transformer in chain)
            {
                var weights = ExtractFromSingleTransformer(transformer);
                if (weights is not null)
                {
                    return weights;
                }
            }
        }

        return ExtractFromSingleTransformer(model);
    }

    private static float[]? ExtractFromSingleTransformer(ITransformer transformer)
    {
        if (transformer is not ISingleFeaturePredictionTransformer<object> predictionTransformer)
        {
            return null;
        }

        var modelParams = predictionTransformer.Model;
        if (modelParams is CalibratedModelParametersBase<LinearBinaryModelParameters, PlattCalibrator> calibrated)
        {
            return calibrated.SubModel.Weights.ToArray();
        }

        if (modelParams is LinearBinaryModelParameters linear)
        {
            return linear.Weights.ToArray();
        }

        return null;
    }

    private sealed class UrlPrediction
    {
        [ColumnName("PredictedLabel")]
        public bool PredictedLabel { get; set; }

        public float Probability { get; set; }

        public float Score { get; set; }

        public float[]? Features { get; set; }
    }
}
