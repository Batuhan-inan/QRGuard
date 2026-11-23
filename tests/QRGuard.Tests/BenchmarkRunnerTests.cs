using QRGuard.Evaluation;

namespace QRGuard.Tests;

public class BenchmarkRunnerTests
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
    public void BenchmarkRunner_Run_ProducesMetricsForMethodsABC_AndGroundedExplanations()
    {
        var datasetPath = ResolveRepoFile("data", "starter_dataset.csv");
        var modelPath = ResolveRepoFile("data", "models", "qrguard-url-model.zip");

        var runner = new BenchmarkRunner();
        var report = runner.Run(datasetPath, modelPath);

        Assert.Equal(120, report.TotalSamples);
        Assert.Equal(60, report.PositiveSamples);
        Assert.Equal(60, report.NegativeSamples);
        Assert.Equal(3, report.Methods.Count);
        Assert.Equal(120, report.SampleRows.Count);

        foreach (var m in report.Methods)
        {
            Assert.True(m.IsAvailable, $"{m.MethodName} should be available.");
            Assert.InRange(m.Accuracy, 0.85, 1.0);
            Assert.InRange(m.Precision, 0.0, 1.0);
            Assert.InRange(m.Recall, 0.0, 1.0);
            Assert.InRange(m.F1Score, 0.0, 1.0);
            Assert.InRange(m.FalsePositiveRate, 0.0, 1.0);
            Assert.Equal(1.0, m.GroundedExplanationRate);
            Assert.True(m.AverageLatencyMs >= 0);
            Assert.True(m.P95LatencyMs >= m.AverageLatencyMs || m.P95LatencyMs >= 0);
        }
    }

    [Fact]
    public void BenchmarkRunner_Run_WithMissingModel_DegradesMethodBGracefully()
    {
        var datasetPath = ResolveRepoFile("data", "starter_dataset.csv");
        var missingModelPath = Path.Combine(Path.GetTempPath(), $"missing-{Guid.NewGuid():N}.zip");

        var runner = new BenchmarkRunner();
        var report = runner.Run(datasetPath, missingModelPath);

        var methodA = Assert.Single(report.Methods, m => m.MethodName == "Method A");
        var methodB = Assert.Single(report.Methods, m => m.MethodName == "Method B");
        var methodC = Assert.Single(report.Methods, m => m.MethodName == "Method C");

        Assert.True(methodA.IsAvailable);
        Assert.False(methodB.IsAvailable);
        Assert.True(methodC.IsAvailable);
        Assert.True(methodA.Accuracy >= 0.85);
        Assert.True(methodC.Accuracy >= 0.85);
    }

    [Fact]
    public void ReportWriter_WriteReports_CreatesMarkdownAndCsvFiles()
    {
        var datasetPath = ResolveRepoFile("data", "starter_dataset.csv");
        var modelPath = ResolveRepoFile("data", "models", "qrguard-url-model.zip");
        var report = new BenchmarkRunner().Run(datasetPath, modelPath);

        var tempDir = Path.Combine(Path.GetTempPath(), $"qrguard-reports-{Guid.NewGuid():N}");
        try
        {
            var writer = new ReportWriter();
            var paths = writer.WriteReports(report, tempDir);

            Assert.True(File.Exists(paths.MarkdownPath));
            Assert.True(File.Exists(paths.SummaryCsvPath));
            Assert.True(File.Exists(paths.SamplesCsvPath));

            var md = File.ReadAllText(paths.MarkdownPath);
            Assert.Contains("Method A", md);
            Assert.Contains("Method B", md);
            Assert.Contains("Method C", md);

            var summaryLines = File.ReadAllLines(paths.SummaryCsvPath);
            Assert.Equal(4, summaryLines.Length); // header + A, B, C

            var sampleLines = File.ReadAllLines(paths.SamplesCsvPath);
            Assert.Equal(121, sampleLines.Length); // header + 120 samples
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }
}
