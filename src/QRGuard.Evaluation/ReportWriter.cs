using System.Globalization;
using System.Text;

namespace QRGuard.Evaluation;

/// <summary>
/// <see cref="BenchmarkReport"/> çıktılarını tekrarlanabilir Markdown ve CSV raporlarına dönüştürür.
/// </summary>
public sealed class ReportWriter
{
    public string BuildMarkdown(BenchmarkReport report)
    {
        ArgumentNullException.ThrowIfNull(report);

        var sb = new StringBuilder();
        sb.AppendLine("# QRGuard — Yöntem A / B / C Karşılaştırmalı Ölçüm Raporu");
        sb.AppendLine();
        sb.AppendLine($"* **Üretim Zamanı (UTC):** {report.GeneratedAtUtc:O}");
        sb.AppendLine($"* **Veri Seti:** `{report.DatasetPath}`");
        sb.AppendLine($"* **ML Model Artefaktı:** `{(string.IsNullOrWhiteSpace(report.ModelPath) ? "Yok" : report.ModelPath)}`");
        sb.AppendLine($"* **Karar Eşiği:** `{report.DecisionThreshold.ToString("0.##", CultureInfo.InvariantCulture)}` / 100");
        sb.AppendLine($"* **Örnek Dağılımı:** {report.TotalSamples} toplam ({report.PositiveSamples} zararlı, {report.NegativeSamples} zararsız)");
        sb.AppendLine();
        sb.AppendLine("## 1. Yöntem Karşılaştırma Özeti");
        sb.AppendLine();
        sb.AppendLine("| Yöntem | Durum | Accuracy | Precision | Recall | F1 | FPR | Ort. Süre (ms) | P95 Süre (ms) | Kanıt Kapsamı | Doğrulanmış Açıklama |");
        sb.AppendLine("|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|");

        foreach (var m in report.Methods)
        {
            if (!m.IsAvailable)
            {
                sb.AppendLine($"| {m.MethodName} | Devre Dışı | — | — | — | — | — | — | — | — | — |");
                continue;
            }

            sb.AppendLine(string.Format(
                CultureInfo.InvariantCulture,
                "| {0} | Aktif | {1:P2} | {2:P2} | {3:P2} | {4:P2} | {5:P2} | {6:F3} | {7:F3} | {8:P2} | {9:P2} |",
                m.MethodName,
                m.Accuracy,
                m.Precision,
                m.Recall,
                m.F1Score,
                m.FalsePositiveRate,
                m.AverageLatencyMs,
                m.P95LatencyMs,
                m.EvidenceCoverageRate,
                m.GroundedExplanationRate));
        }

        sb.AppendLine();
        sb.AppendLine("## 2. Karışıklık Matrisi (TP / TN / FP / FN)");
        sb.AppendLine();
        sb.AppendLine("| Yöntem | TP | TN | FP | FN |");
        sb.AppendLine("|---|---:|---:|---:|---:|");

        foreach (var m in report.Methods)
        {
            sb.AppendLine(m.IsAvailable
                ? $"| {m.MethodName} | {m.TruePositives} | {m.TrueNegatives} | {m.FalsePositives} | {m.FalseNegatives} |"
                : $"| {m.MethodName} | — | — | — | — |");
        }

        var misclassified = report.SampleRows
            .Where(r =>
                (r.MethodAScore >= report.DecisionThreshold) != r.ActualLabel ||
                (r.MethodBScore.HasValue && (r.MethodBScore.Value >= report.DecisionThreshold) != r.ActualLabel) ||
                (r.MethodCScore >= report.DecisionThreshold) != r.ActualLabel)
            .ToList();

        sb.AppendLine();
        sb.AppendLine("## 3. Hatalı Sınıflandırılan Örnekler");
        sb.AppendLine();

        if (misclassified.Count == 0)
        {
            sb.AppendLine("Bu veri seti ve karar eşiğinde hiçbir yöntem yanlış sınıflandırma yapmadı.");
        }
        else
        {
            sb.AppendLine("| Gerçek | URL | Yöntem A | Yöntem B | Yöntem C |");
            sb.AppendLine("|---|---|---:|---:|---:|");
            foreach (var row in misclassified.Take(25))
            {
                var labelText = row.ActualLabel ? "Zararlı (1)" : "Zararsız (0)";
                var bText = row.MethodBScore.HasValue
                    ? row.MethodBScore.Value.ToString("0.##", CultureInfo.InvariantCulture)
                    : "—";
                sb.AppendLine(string.Format(
                    CultureInfo.InvariantCulture,
                    "| {0} | `{1}` | {2:0.##} | {3} | {4:0.##} |",
                    labelText,
                    row.Url.Replace("`", "\\`", StringComparison.Ordinal),
                    row.MethodAScore,
                    bText,
                    row.MethodCScore));
            }
        }

        return sb.ToString();
    }

    public string BuildSummaryCsv(BenchmarkReport report)
    {
        ArgumentNullException.ThrowIfNull(report);

        var sb = new StringBuilder();
        sb.AppendLine("method,available,total_samples,tp,tn,fp,fn,accuracy,precision,recall,f1,fpr,avg_latency_ms,p95_latency_ms,evidence_coverage_rate,grounded_explanation_rate");

        foreach (var m in report.Methods)
        {
            sb.AppendLine(string.Format(
                CultureInfo.InvariantCulture,
                "{0},{1},{2},{3},{4},{5},{6},{7:F6},{8:F6},{9:F6},{10:F6},{11:F6},{12:F4},{13:F4},{14:F6},{15:F6}",
                EscapeCsv(m.MethodName),
                m.IsAvailable ? "true" : "false",
                m.TotalSamples,
                m.TruePositives,
                m.TrueNegatives,
                m.FalsePositives,
                m.FalseNegatives,
                m.Accuracy,
                m.Precision,
                m.Recall,
                m.F1Score,
                m.FalsePositiveRate,
                m.AverageLatencyMs,
                m.P95LatencyMs,
                m.EvidenceCoverageRate,
                m.GroundedExplanationRate));
        }

        return sb.ToString();
    }

    public string BuildSamplesCsv(BenchmarkReport report)
    {
        ArgumentNullException.ThrowIfNull(report);

        var sb = new StringBuilder();
        sb.AppendLine("url,actual_label,method_a_score,method_a_risk,method_b_score,method_b_risk,method_c_score,method_c_risk,verified_findings,verified_explanations,unverified_checks");

        foreach (var row in report.SampleRows)
        {
            sb.AppendLine(string.Format(
                CultureInfo.InvariantCulture,
                "{0},{1},{2:0.##},{3},{4},{5},{6:0.##},{7},{8},{9},{10}",
                EscapeCsv(row.Url),
                row.ActualLabel ? 1 : 0,
                row.MethodAScore,
                row.MethodARisk,
                row.MethodBScore.HasValue ? row.MethodBScore.Value.ToString("0.##", CultureInfo.InvariantCulture) : string.Empty,
                row.MethodBRisk?.ToString() ?? string.Empty,
                row.MethodCScore,
                row.MethodCRisk,
                row.VerifiedFindingCount,
                row.VerifiedExplanationCount,
                row.UnverifiedCheckCount));
        }

        return sb.ToString();
    }

    public (string MarkdownPath, string SummaryCsvPath, string SamplesCsvPath) WriteReports(
        BenchmarkReport report,
        string outputDirectory)
    {
        ArgumentNullException.ThrowIfNull(report);
        ArgumentException.ThrowIfNullOrWhiteSpace(outputDirectory);

        var fullDir = Path.GetFullPath(outputDirectory);
        Directory.CreateDirectory(fullDir);

        var mdPath = Path.Combine(fullDir, "benchmark-report.md");
        var summaryCsvPath = Path.Combine(fullDir, "benchmark-summary.csv");
        var samplesCsvPath = Path.Combine(fullDir, "benchmark-samples.csv");

        var utf8NoBom = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);
        File.WriteAllText(mdPath, BuildMarkdown(report), utf8NoBom);
        File.WriteAllText(summaryCsvPath, BuildSummaryCsv(report), utf8NoBom);
        File.WriteAllText(samplesCsvPath, BuildSamplesCsv(report), utf8NoBom);

        return (mdPath, summaryCsvPath, samplesCsvPath);
    }

    private static string EscapeCsv(string value)
    {
        if (value.Contains('"') || value.Contains(',') || value.Contains('\n') || value.Contains('\r'))
        {
            return $"\"{value.Replace("\"", "\"\"", StringComparison.Ordinal)}\"";
        }

        return value;
    }
}
