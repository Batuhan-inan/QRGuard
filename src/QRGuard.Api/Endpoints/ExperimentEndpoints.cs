using System.Text.Json;
using QRGuard.Core.Models;

namespace QRGuard.Api.Endpoints;

public sealed record ExperimentDecisionRequest(
    string? SessionId,
    AnalysisMode Mode,
    PayloadType PayloadType,
    RiskLevel? RiskLevel,
    double? HybridScore,
    string UserAction,
    long DecisionTimeMs);

public static class ExperimentEndpoints
{
    public static WebApplication MapExperimentEndpoints(this WebApplication app, string logFilePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(logFilePath);
        var writeLock = new SemaphoreSlim(1, 1);
        var jsonOptions = QrGuardJsonOptions.CreateDefault();

        app.MapPost("/api/experiment/log", async (
            ExperimentDecisionRequest? request,
            CancellationToken cancellationToken) =>
        {
            if (request is null || string.IsNullOrWhiteSpace(request.UserAction))
            {
                return Results.BadRequest(new { error = "UserAction alanı zorunludur." });
            }

            var record = new
            {
                timestampUtc = DateTimeOffset.UtcNow,
                sessionId = string.IsNullOrWhiteSpace(request.SessionId) ? "anonymous" : request.SessionId.Trim(),
                mode = request.Mode,
                payloadType = request.PayloadType,
                riskLevel = request.RiskLevel,
                hybridScore = request.HybridScore,
                userAction = request.UserAction.Trim(),
                decisionTimeMs = Math.Max(0, request.DecisionTimeMs)
            };

            var line = JsonSerializer.Serialize(record, jsonOptions) + Environment.NewLine;

            await writeLock.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                var directory = Path.GetDirectoryName(Path.GetFullPath(logFilePath));
                if (!string.IsNullOrWhiteSpace(directory))
                {
                    Directory.CreateDirectory(directory);
                }

                await File.AppendAllTextAsync(logFilePath, line, cancellationToken).ConfigureAwait(false);
            }
            finally
            {
                writeLock.Release();
            }

            return Results.Accepted(value: new { recorded = true });
        });

        return app;
    }
}
