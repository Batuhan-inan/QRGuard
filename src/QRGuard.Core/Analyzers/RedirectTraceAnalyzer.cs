using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using QRGuard.Core.Models;
using QRGuard.Core.Security;

namespace QRGuard.Core.Analyzers;

/// <summary>
/// Yönlendirme zinciri izleme sonucunu ve bu adımda üretilen bulguları bir arada taşır.
/// </summary>
public sealed record RedirectAnalysisResult(
    RedirectTrace? Trace,
    IReadOnlyList<TechnicalFinding> Findings);

/// <summary>
/// Her yönlendirme adımını <see cref="SsrfGuard"/> ile doğrulayarak hop-by-hop yönlendirme zincirini izler.
/// </summary>
public sealed class RedirectTraceAnalyzer : IDisposable
{
    private readonly SsrfGuard _ssrfGuard;
    private readonly HttpClient _httpClient;

    public RedirectTraceAnalyzer(SsrfGuard ssrfGuard, HttpMessageHandler? httpMessageHandler = null)
    {
        _ssrfGuard = ssrfGuard ?? throw new ArgumentNullException(nameof(ssrfGuard));

        if (httpMessageHandler is null)
        {
            var handler = new SocketsHttpHandler
            {
                AllowAutoRedirect = false,
                AutomaticDecompression = DecompressionMethods.None
            };
            _httpClient = new HttpClient(handler, disposeHandler: true);
        }
        else
        {
            _httpClient = new HttpClient(httpMessageHandler, disposeHandler: false);
        }
    }

    /// <summary>
    /// URL'nin yönlendirme zincirini güvenli şekilde izler; zaman aşımı, DNS veya SSRF engellerinde <c>Unverified</c> bulgu üretir.
    /// </summary>
    public async Task<RedirectAnalysisResult> AnalyzeAsync(
        ParsedPayload payload,
        bool traceRedirects = true,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(payload);

        if (payload.PayloadType != PayloadType.Url ||
            string.IsNullOrWhiteSpace(payload.NormalizedUrl) ||
            !Uri.TryCreate(payload.NormalizedUrl, UriKind.Absolute, out var initialUri))
        {
            return new RedirectAnalysisResult(null, []);
        }

        if (!traceRedirects)
        {
            var skippedFinding = TechnicalFinding.CreateUnverified(
                FindingCodes.RedirectCheckSkipped,
                FindingCategory.Redirect,
                payload.NormalizedUrl,
                nameof(RedirectTraceAnalyzer),
                "Yönlendirme zinciri izleme kullanıcı veya istek ayarı nedeniyle atlandı.");

            return new RedirectAnalysisResult(null, [skippedFinding]);
        }

        var hops = new List<RedirectHop>();
        var findings = new List<TechnicalFinding>();
        var visited = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        var currentUri = initialUri;
        string? finalUrl = null;
        var completed = false;
        var crossedDomain = false;
        var downgradedToHttp = false;
        string? downgradeTargetUrl = null;
        var blockedBySsrf = false;
        var timedOut = false;
        string? terminationReason = null;

        var initialRegistrable = DomainAnalyzer.GetRegistrableDomain(initialUri.DnsSafeHost);
        var redirectTransitions = 0;

        while (true)
        {
            var stepIndex = hops.Count + 1;
            var sw = Stopwatch.StartNew();

            var ssrfResult = await _ssrfGuard.ValidateUriAsync(currentUri, cancellationToken).ConfigureAwait(false);
            if (ssrfResult.Outcome == SsrfValidationOutcome.Blocked)
            {
                sw.Stop();
                blockedBySsrf = true;
                terminationReason = ssrfResult.Reason ?? "SSRF koruması tarafından engellendi.";

                hops.Add(new RedirectHop(
                    stepIndex,
                    currentUri.AbsoluteUri,
                    currentUri.DnsSafeHost,
                    null,
                    null,
                    VerificationStatus.Unverified,
                    terminationReason,
                    sw.ElapsedMilliseconds));

                findings.Add(TechnicalFinding.CreateUnverified(
                    FindingCodes.RedirectCheckSsrfBlocked,
                    FindingCategory.Security,
                    currentUri.AbsoluteUri,
                    nameof(RedirectTraceAnalyzer),
                    terminationReason));
                break;
            }

            if (ssrfResult.Outcome == SsrfValidationOutcome.DnsFailed)
            {
                sw.Stop();
                terminationReason = ssrfResult.Reason ?? "DNS çözümlemesi başarısız oldu.";

                hops.Add(new RedirectHop(
                    stepIndex,
                    currentUri.AbsoluteUri,
                    currentUri.DnsSafeHost,
                    null,
                    null,
                    VerificationStatus.Unverified,
                    terminationReason,
                    sw.ElapsedMilliseconds));

                findings.Add(TechnicalFinding.CreateUnverified(
                    FindingCodes.RedirectCheckDnsFailed,
                    FindingCategory.Redirect,
                    currentUri.AbsoluteUri,
                    nameof(RedirectTraceAnalyzer),
                    terminationReason));
                break;
            }

            if (!visited.Add(currentUri.AbsoluteUri))
            {
                sw.Stop();
                terminationReason = "Yönlendirme döngüsü tespit edildi.";
                hops.Add(new RedirectHop(
                    stepIndex,
                    currentUri.AbsoluteUri,
                    currentUri.DnsSafeHost,
                    null,
                    null,
                    VerificationStatus.Verified,
                    terminationReason,
                    sw.ElapsedMilliseconds));
                break;
            }

            HttpResponseMessage? response = null;
            try
            {
                using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                timeoutCts.CancelAfter(_ssrfGuard.Options.RequestTimeout);

                response = await SendProbeAsync(currentUri, timeoutCts.Token).ConfigureAwait(false);
                sw.Stop();

                var statusCode = (int)response.StatusCode;
                var locationHeader = TryGetLocationHeader(response);

                if (IsRedirectStatusCode(statusCode) && !string.IsNullOrWhiteSpace(locationHeader))
                {
                    if (!Uri.TryCreate(currentUri, locationHeader, out var nextUri))
                    {
                        terminationReason = $"Geçersiz Location başlığı: {locationHeader}";
                        hops.Add(new RedirectHop(
                            stepIndex,
                            currentUri.AbsoluteUri,
                            currentUri.DnsSafeHost,
                            statusCode,
                            locationHeader,
                            VerificationStatus.Unverified,
                            terminationReason,
                            sw.ElapsedMilliseconds));

                        findings.Add(TechnicalFinding.CreateUnverified(
                            FindingCodes.RedirectCheckNetworkError,
                            FindingCategory.Redirect,
                            currentUri.AbsoluteUri,
                            nameof(RedirectTraceAnalyzer),
                            terminationReason));
                        break;
                    }

                    hops.Add(new RedirectHop(
                        stepIndex,
                        currentUri.AbsoluteUri,
                        currentUri.DnsSafeHost,
                        statusCode,
                        nextUri.AbsoluteUri,
                        VerificationStatus.Verified,
                        elapsedMs: sw.ElapsedMilliseconds));

                    redirectTransitions++;

                    var nextRegistrable = DomainAnalyzer.GetRegistrableDomain(nextUri.DnsSafeHost);
                    if (!string.Equals(initialRegistrable, nextRegistrable, StringComparison.OrdinalIgnoreCase))
                    {
                        crossedDomain = true;
                    }

                    if (currentUri.Scheme.Equals(Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase) &&
                        nextUri.Scheme.Equals(Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase))
                    {
                        downgradedToHttp = true;
                        downgradeTargetUrl ??= nextUri.AbsoluteUri;
                    }

                    if (redirectTransitions >= _ssrfGuard.Options.MaxRedirectHops)
                    {
                        terminationReason = $"Maksimum yönlendirme sınırı ({_ssrfGuard.Options.MaxRedirectHops}) aşıldı.";
                        findings.Add(TechnicalFinding.CreateVerified(
                            FindingCodes.RedirectMaxHopsExceeded,
                            FindingCategory.Redirect,
                            $"{redirectTransitions} yönlendirme (son hedef: {nextUri.AbsoluteUri})",
                            nameof(RedirectTraceAnalyzer)));
                        break;
                    }

                    currentUri = nextUri;
                    continue;
                }

                hops.Add(new RedirectHop(
                    stepIndex,
                    currentUri.AbsoluteUri,
                    currentUri.DnsSafeHost,
                    statusCode,
                    null,
                    VerificationStatus.Verified,
                    elapsedMs: sw.ElapsedMilliseconds));

                finalUrl = currentUri.AbsoluteUri;
                completed = true;
                break;
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                sw.Stop();
                timedOut = true;
                terminationReason = $"İstek zaman aşımına uğradı ({_ssrfGuard.Options.RequestTimeout.TotalMilliseconds:0} ms).";

                hops.Add(new RedirectHop(
                    stepIndex,
                    currentUri.AbsoluteUri,
                    currentUri.DnsSafeHost,
                    null,
                    null,
                    VerificationStatus.Unverified,
                    terminationReason,
                    sw.ElapsedMilliseconds));

                findings.Add(TechnicalFinding.CreateUnverified(
                    FindingCodes.RedirectCheckTimeout,
                    FindingCategory.Redirect,
                    currentUri.AbsoluteUri,
                    nameof(RedirectTraceAnalyzer),
                    terminationReason));
                break;
            }
            catch (HttpRequestException ex)
            {
                sw.Stop();
                var isDnsError = ex.InnerException is SocketException;
                terminationReason = isDnsError
                    ? $"DNS/bağlantı hatası: {ex.Message}"
                    : $"Ağ hatası: {ex.Message}";

                hops.Add(new RedirectHop(
                    stepIndex,
                    currentUri.AbsoluteUri,
                    currentUri.DnsSafeHost,
                    null,
                    null,
                    VerificationStatus.Unverified,
                    terminationReason,
                    sw.ElapsedMilliseconds));

                findings.Add(TechnicalFinding.CreateUnverified(
                    isDnsError ? FindingCodes.RedirectCheckDnsFailed : FindingCodes.RedirectCheckNetworkError,
                    FindingCategory.Redirect,
                    currentUri.AbsoluteUri,
                    nameof(RedirectTraceAnalyzer),
                    terminationReason));
                break;
            }
            finally
            {
                response?.Dispose();
            }
        }

        if (redirectTransitions >= 1)
        {
            var chainTarget = finalUrl ?? hops[^1].LocationHeader ?? hops[^1].Url;
            findings.Add(TechnicalFinding.CreateVerified(
                FindingCodes.RedirectChainDetected,
                FindingCategory.Redirect,
                $"{redirectTransitions} yönlendirme -> {chainTarget}",
                nameof(RedirectTraceAnalyzer)));
        }

        if (crossedDomain)
        {
            var lastTarget = finalUrl ?? hops.LastOrDefault(h => h.LocationHeader is not null)?.LocationHeader ?? currentUri.AbsoluteUri;
            findings.Add(TechnicalFinding.CreateVerified(
                FindingCodes.RedirectCrossDomain,
                FindingCategory.Redirect,
                $"{initialRegistrable} -> {lastTarget}",
                nameof(RedirectTraceAnalyzer)));
        }

        if (downgradedToHttp)
        {
            findings.Add(TechnicalFinding.CreateVerified(
                FindingCodes.RedirectDowngradeToHttp,
                FindingCategory.Redirect,
                downgradeTargetUrl ?? currentUri.AbsoluteUri,
                nameof(RedirectTraceAnalyzer)));
        }

        var trace = new RedirectTrace(
            initialUrl: initialUri.AbsoluteUri,
            finalUrl: finalUrl,
            hops: hops,
            completed: completed,
            crossedDomain: crossedDomain,
            blockedBySsrfGuard: blockedBySsrf,
            timedOut: timedOut,
            terminationReason: terminationReason);

        return new RedirectAnalysisResult(trace, findings);
    }

    public void Dispose()
    {
        _httpClient.Dispose();
    }

    private async Task<HttpResponseMessage> SendProbeAsync(Uri uri, CancellationToken cancellationToken)
    {
        using var headRequest = new HttpRequestMessage(HttpMethod.Head, uri);
        var headResponse = await _httpClient.SendAsync(
            headRequest,
            HttpCompletionOption.ResponseHeadersRead,
            cancellationToken).ConfigureAwait(false);

        if (headResponse.StatusCode is not (HttpStatusCode.MethodNotAllowed or HttpStatusCode.NotImplemented))
        {
            return headResponse;
        }

        headResponse.Dispose();
        using var getRequest = new HttpRequestMessage(HttpMethod.Get, uri);
        return await _httpClient.SendAsync(
            getRequest,
            HttpCompletionOption.ResponseHeadersRead,
            cancellationToken).ConfigureAwait(false);
    }

    private static bool IsRedirectStatusCode(int statusCode) =>
        statusCode is 301 or 302 or 303 or 307 or 308;

    private static string? TryGetLocationHeader(HttpResponseMessage response)
    {
        if (response.Headers.Location is not null)
        {
            return response.Headers.Location.OriginalString;
        }

        return response.Headers.TryGetValues("Location", out var values)
            ? values.FirstOrDefault()
            : null;
    }
}
