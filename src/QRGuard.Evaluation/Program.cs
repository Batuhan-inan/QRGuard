using System.Globalization;
using QRGuard.Core.Engines;
using QRGuard.Core.ML;
using QRGuard.Evaluation;

const string DefaultDatasetPath = "data/starter_dataset.csv";
const string DefaultModelPath = "data/models/qrguard-url-model.zip";
const string DefaultReportDir = "data/reports";

if (args.Length == 0)
{
    PrintUsage();
    return 0;
}

var command = args[0].Trim().ToLowerInvariant();
switch (command)
{
    case "train":
        return RunTrain(args[1..]);

    case "benchmark":
        return RunBenchmark(args[1..]);

    default:
        Console.Error.WriteLine($"Bilinmeyen komut: {args[0]}");
        PrintUsage();
        return 1;
}

static int RunTrain(string[] commandArgs)
{
    var dataPath = GetOption(commandArgs, "--data") ?? DefaultDatasetPath;
    var outPath = GetOption(commandArgs, "--out") ?? DefaultModelPath;

    try
    {
        var trainer = new MlModelTrainer();
        var metrics = trainer.TrainFromCsv(dataPath, outPath);

        Console.WriteLine("ML.NET Model Eğitimi Tamamlandı");
        Console.WriteLine($"  Toplam Satır : {metrics.TotalRows} (Eğitim: {metrics.TrainRows}, Test: {metrics.TestRows})");
        Console.WriteLine($"  Accuracy     : {metrics.Accuracy:P2}");
        Console.WriteLine($"  Precision    : {metrics.Precision:P2}");
        Console.WriteLine($"  Recall       : {metrics.Recall:P2}");
        Console.WriteLine($"  F1 Score     : {metrics.F1Score:P2}");
        Console.WriteLine($"  AUC          : {metrics.AreaUnderRocCurve:F4}");
        Console.WriteLine($"  Model Yolu   : {metrics.ModelPath}");
        return 0;
    }
    catch (Exception ex)
    {
        Console.Error.WriteLine($"Eğitim hatası: {ex.Message}");
        return 1;
    }
}

static int RunBenchmark(string[] commandArgs)
{
    var dataPath = GetOption(commandArgs, "--data") ?? DefaultDatasetPath;
    var modelPath = GetOption(commandArgs, "--model") ?? DefaultModelPath;
    var outDir = GetOption(commandArgs, "--out-dir") ?? DefaultReportDir;
    var thresholdRaw = GetOption(commandArgs, "--threshold");

    var threshold = MethodARuleEngine.MediumRiskThreshold;
    if (!string.IsNullOrWhiteSpace(thresholdRaw) &&
        !double.TryParse(thresholdRaw, NumberStyles.Float, CultureInfo.InvariantCulture, out threshold))
    {
        Console.Error.WriteLine($"Geçersiz --threshold değeri: '{thresholdRaw}'.");
        return 1;
    }

    try
    {
        var runner = new BenchmarkRunner();
        var report = runner.Run(dataPath, modelPath, threshold);
        var writer = new ReportWriter();
        var paths = writer.WriteReports(report, outDir);

        Console.WriteLine($"QRGuard Karşılaştırmalı Ölçüm Tamamlandı ({report.TotalSamples} örnek, Eşik: {report.DecisionThreshold:0.##})");
        foreach (var m in report.Methods)
        {
            if (!m.IsAvailable)
            {
                Console.WriteLine($"  {m.MethodName}: Devre dışı");
                continue;
            }

            Console.WriteLine(string.Format(
                CultureInfo.InvariantCulture,
                "  {0,-8} | Acc={1:P2} | Prec={2:P2} | Rec={3:P2} | F1={4:P2} | FPR={5:P2} | Avg={6:F3}ms | Grounded={7:P0}",
                m.MethodName, m.Accuracy, m.Precision, m.Recall, m.F1Score, m.FalsePositiveRate, m.AverageLatencyMs, m.GroundedExplanationRate));
        }

        Console.WriteLine($"  Markdown Raporu : {paths.MarkdownPath}");
        Console.WriteLine($"  Özet CSV        : {paths.SummaryCsvPath}");
        Console.WriteLine($"  Örnekler CSV    : {paths.SamplesCsvPath}");
        return 0;
    }
    catch (Exception ex)
    {
        Console.Error.WriteLine($"Benchmark hatası: {ex.Message}");
        return 1;
    }
}

static string? GetOption(string[] commandArgs, string optionName)
{
    for (var i = 0; i < commandArgs.Length - 1; i++)
    {
        if (string.Equals(commandArgs[i], optionName, StringComparison.OrdinalIgnoreCase))
        {
            return commandArgs[i + 1];
        }
    }

    return null;
}

static void PrintUsage()
{
    Console.WriteLine("QRGuard.Evaluation CLI");
    Console.WriteLine("Kullanım:");
    Console.WriteLine("  train     --data <csv-yolu> --out <model-zip-yolu>");
    Console.WriteLine("  benchmark --data <csv-yolu> --model <model-zip-yolu> --out-dir <rapor-klasoru> [--threshold 30]");
}
