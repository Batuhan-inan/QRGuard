using QRGuard.Api.Services;
using QRGuard.Core.Engines;
using QRGuard.Core.Models;
using QRGuard.Core.Security;

namespace QRGuard.Api.Endpoints;

public static class AnalyzeEndpoints
{
    public static WebApplication MapAnalyzeEndpoints(this WebApplication app)
    {
        app.MapGet("/api/health", (MethodBMlEngine mlEngine, SsrfGuard ssrfGuard) =>
        {
            return Results.Ok(new
            {
                status = "ok",
                service = "QRGuard.Api",
                mlModelAvailable = mlEngine.IsModelAvailable,
                mlUnavailableReason = mlEngine.UnavailableReason,
                maxRedirectHops = ssrfGuard.Options.MaxRedirectHops,
                redirectTimeoutMs = (int)ssrfGuard.Options.RequestTimeout.TotalMilliseconds
            });
        });

        app.MapPost("/api/analyze", async (
            AnalyzeRequest? request,
            QrAnalysisService analysisService,
            CancellationToken cancellationToken) =>
        {
            if (request is null || string.IsNullOrWhiteSpace(request.RawPayload))
            {
                return Results.BadRequest(new { error = "QR içeriği boş olamaz." });
            }

            var response = await analysisService
                .AnalyzeAsync(request, cancellationToken)
                .ConfigureAwait(false);

            return Results.Ok(response);
        });

        return app;
    }
}
