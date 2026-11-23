using Microsoft.ML;
using QRGuard.Core.Analyzers;
using QRGuard.Core.Models;
using QRGuard.Core.Parsing;

namespace QRGuard.Core.ML;

/// <summary>
/// ML.NET eğitim ve doğrulama metrikleri özeti.
/// </summary>
public sealed record TrainingMetrics(
    int TotalRows,
    int TrainRows,
    int TestRows,
    double Accuracy,
    double Precision,
    double Recall,
    double F1Score,
    double AreaUnderRocCurve,
    string ModelPath);

/// <summary>
/// CSV veri setinden çevrimdışı statik özellik çıkarımı yaparak ML.NET <c>SdcaLogisticRegression</c> modeli eğitir.
/// </summary>
public sealed class MlModelTrainer
{
    private readonly QrPayloadParser _parser = new();
    private readonly UrlLexicalAnalyzer _lexicalAnalyzer = new();
    private readonly DomainAnalyzer _domainAnalyzer = new();
    private readonly ShortenerAnalyzer _shortenerAnalyzer = new();
    private readonly FeatureExtractor _featureExtractor = new();

    /// <summary>
    /// <c>url,label</c> biçimindeki CSV dosyasını okuyup doğrular.
    /// </summary>
    public IReadOnlyList<(string Url, bool Label)> LoadDatasetCsv(string csvPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(csvPath);
        if (!File.Exists(csvPath))
        {
            throw new FileNotFoundException($"Veri seti CSV dosyası bulunamadı: {csvPath}", csvPath);
        }

        var rows = new List<(string Url, bool Label)>();
        var lineNumber = 0;
        var headerValidated = false;

        foreach (var rawLine in File.ReadLines(csvPath))
        {
            lineNumber++;
            if (string.IsNullOrWhiteSpace(rawLine))
            {
                continue;
            }

            var fields = ParseCsvLine(rawLine);
            if (fields.Count < 2)
            {
                throw new FormatException($"CSV satır {lineNumber} geçersiz sütun sayısına sahip (beklenen: url,label).");
            }

            if (!headerValidated)
            {
                if (!fields[0].Trim().Equals("url", StringComparison.OrdinalIgnoreCase) ||
                    !fields[1].Trim().Equals("label", StringComparison.OrdinalIgnoreCase))
                {
                    throw new FormatException($"CSV başlığı 'url,label' olmalıdır (bulunan: {rawLine}).");
                }

                headerValidated = true;
                continue;
            }

            var url = fields[0].Trim();
            if (string.IsNullOrWhiteSpace(url))
            {
                throw new FormatException($"CSV satır {lineNumber} boş URL içeriyor.");
            }

            var label = ParseLabel(fields[1].Trim(), lineNumber);
            rows.Add((url, label));
        }

        if (!headerValidated || rows.Count == 0)
        {
            throw new InvalidOperationException("Veri seti CSV dosyası hiç veri satırı içermiyor.");
        }

        return rows;
    }

    /// <summary>
    /// Tek bir URL'yi ağ isteği yapmadan statik analizörlerden geçirerek <see cref="UrlFeatureRow"/> üretir.
    /// </summary>
    public UrlFeatureRow ExtractFeatureRow(string url, bool label)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(url);

        var payload = _parser.Parse(url);
        var findings = new List<TechnicalFinding>();
        findings.AddRange(_parser.ExtractPayloadFindings(payload));
        findings.AddRange(_lexicalAnalyzer.Analyze(payload));
        findings.AddRange(_domainAnalyzer.Analyze(payload));
        findings.AddRange(_shortenerAnalyzer.Analyze(payload));

        return _featureExtractor.Extract(payload, findings, redirectTrace: null, label: label);
    }

    /// <summary>
    /// CSV veri setini yükler, eğitim/test olarak böler, ML.NET modelini eğitip <c>.zip</c> artefaktı olarak kaydeder.
    /// </summary>
    public TrainingMetrics TrainFromCsv(
        string csvPath,
        string outputModelPath,
        int seed = 42,
        double testFraction = 0.2)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(outputModelPath);
        if (testFraction <= 0 || testFraction >= 1)
        {
            throw new ArgumentOutOfRangeException(nameof(testFraction), testFraction, "TestFraction must be strictly between 0 and 1.");
        }

        var dataset = LoadDatasetCsv(csvPath);
        var hasPositive = dataset.Any(r => r.Label);
        var hasNegative = dataset.Any(r => !r.Label);
        if (!hasPositive || !hasNegative)
        {
            throw new InvalidOperationException("Eğitim veri seti hem zararlı (1) hem zararsız (0) örnekler içermelidir.");
        }

        var featureRows = dataset
            .Select(r => ExtractFeatureRow(r.Url, r.Label))
            .ToList();

        var mlContext = new MLContext(seed: seed);
        var fullData = mlContext.Data.LoadFromEnumerable(featureRows);
        var split = mlContext.Data.TrainTestSplit(fullData, testFraction: testFraction, seed: seed);

        var pipeline = mlContext.Transforms
            .Concatenate("Features", UrlFeatureRow.FeatureColumnNames)
            .Append(mlContext.Transforms.NormalizeMinMax("Features"))
            .Append(mlContext.BinaryClassification.Trainers.SdcaLogisticRegression(
                labelColumnName: nameof(UrlFeatureRow.Label),
                featureColumnName: "Features"));

        var model = pipeline.Fit(split.TrainSet);
        var predictions = model.Transform(split.TestSet);
        var metrics = mlContext.BinaryClassification.Evaluate(
            predictions,
            labelColumnName: nameof(UrlFeatureRow.Label));

        var directory = Path.GetDirectoryName(Path.GetFullPath(outputModelPath));
        if (!string.IsNullOrWhiteSpace(directory))
        {
            Directory.CreateDirectory(directory);
        }

        mlContext.Model.Save(model, split.TrainSet.Schema, outputModelPath);

        var trainRows = mlContext.Data.CreateEnumerable<UrlFeatureRow>(split.TrainSet, reuseRowObject: false).Count();
        var testRows = mlContext.Data.CreateEnumerable<UrlFeatureRow>(split.TestSet, reuseRowObject: false).Count();

        return new TrainingMetrics(
            TotalRows: featureRows.Count,
            TrainRows: trainRows,
            TestRows: testRows,
            Accuracy: SanitizeMetric(metrics.Accuracy),
            Precision: SanitizeMetric(metrics.PositivePrecision),
            Recall: SanitizeMetric(metrics.PositiveRecall),
            F1Score: SanitizeMetric(metrics.F1Score),
            AreaUnderRocCurve: SanitizeMetric(metrics.AreaUnderRocCurve),
            ModelPath: Path.GetFullPath(outputModelPath));
    }

    private static double SanitizeMetric(double value) =>
        double.IsNaN(value) || double.IsInfinity(value) ? 0d : value;

    private static bool ParseLabel(string rawLabel, int lineNumber)
    {
        if (rawLabel is "1" ||
            rawLabel.Equals("true", StringComparison.OrdinalIgnoreCase) ||
            rawLabel.Equals("malicious", StringComparison.OrdinalIgnoreCase) ||
            rawLabel.Equals("phishing", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (rawLabel is "0" ||
            rawLabel.Equals("false", StringComparison.OrdinalIgnoreCase) ||
            rawLabel.Equals("benign", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        throw new FormatException($"CSV satır {lineNumber} geçersiz etiket değeri içeriyor: '{rawLabel}'.");
    }

    private static List<string> ParseCsvLine(string line)
    {
        var fields = new List<string>();
        var current = new System.Text.StringBuilder();
        var inQuotes = false;

        for (var i = 0; i < line.Length; i++)
        {
            var ch = line[i];
            if (ch == '"')
            {
                if (inQuotes && i + 1 < line.Length && line[i + 1] == '"')
                {
                    current.Append('"');
                    i++;
                }
                else
                {
                    inQuotes = !inQuotes;
                }
            }
            else if (ch == ',' && !inQuotes)
            {
                fields.Add(current.ToString());
                current.Clear();
            }
            else
            {
                current.Append(ch);
            }
        }

        fields.Add(current.ToString());
        return fields;
    }
}
