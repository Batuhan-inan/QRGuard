using System.Net;
using System.Net.Sockets;
using QRGuard.Core.Analyzers;
using QRGuard.Core.Models;
using QRGuard.Core.Parsing;
using QRGuard.Core.Security;

namespace QRGuard.Tests;

public class AnalyzersTests
{
    private readonly QrPayloadParser _parser = new();
    private readonly UrlLexicalAnalyzer _lexicalAnalyzer = new();
    private readonly DomainAnalyzer _domainAnalyzer = new();
    private readonly ShortenerAnalyzer _shortenerAnalyzer = new();

    private static SsrfGuard CreatePublicDnsGuard(SsrfGuardOptions? options = null) =>
        new(options, (_, _) => Task.FromResult(new[] { IPAddress.Parse("93.184.216.34") }));

    [Theory]
    [InlineData("https://www.google.com/search?q=qr+security")]
    [InlineData("https://www.paypal.com/us/home")]
    [InlineData("https://www.turkiye.gov.tr/")]
    public void BenignOfficialUrls_ProduceZeroFalsePositiveFindings(string url)
    {
        var payload = _parser.Parse(url);
        var findings = new List<TechnicalFinding>();
        findings.AddRange(_parser.ExtractPayloadFindings(payload));
        findings.AddRange(_lexicalAnalyzer.Analyze(payload));
        findings.AddRange(_domainAnalyzer.Analyze(payload));
        findings.AddRange(_shortenerAnalyzer.Analyze(payload));

        Assert.Empty(findings);
    }

    [Theory]
    [InlineData("https://www.paypal.com/signin")]
    [InlineData("https://www.turkiye.gov.tr/giris")]
    [InlineData("https://www.garantibbva.com.tr/")]
    public void DomainAnalyzer_DoesNotFlagOfficialBrandDomains(string url)
    {
        var findings = _domainAnalyzer.Analyze(_parser.Parse(url));
        Assert.DoesNotContain(findings, f => f.Code == FindingCodes.DomainBrandImpersonation);
    }

    [Fact]
    public void UrlLexicalAnalyzer_DetectsIpHost_NonHttps_Port_AndKeywords()
    {
        var payload = _parser.Parse("http://192.168.1.50:8080/login/verify");
        var findings = _lexicalAnalyzer.Analyze(payload);

        var codes = findings.Select(f => f.Code).ToHashSet();
        Assert.Contains(FindingCodes.UrlNonHttpsScheme, codes);
        Assert.Contains(FindingCodes.UrlUsesIpHost, codes);
        Assert.Contains(FindingCodes.UrlSuspiciousPort, codes);
        Assert.Contains(FindingCodes.UrlSuspiciousKeyword, codes);
        Assert.All(findings, f =>
        {
            Assert.True(f.IsVerified);
            Assert.False(string.IsNullOrWhiteSpace(f.ObservedValue));
        });
    }

    [Fact]
    public void UrlLexicalAnalyzer_DetectsAtSymbol_Length_Entropy_Subdomains_Query_AndEncoding()
    {
        var payload = _parser.Parse(
            "https://user@a.b.c.example.com/k9X2mQ8pL4zR7vT1wN6yB3cF5hJ0sD%2e%2f%40%2e?p1=1&p2=2&p3=3&p4=4&p5=5&extra=longvalue12345");
        var findings = _lexicalAnalyzer.Analyze(payload);
        var codes = findings.Select(f => f.Code).ToHashSet();

        Assert.Contains(FindingCodes.UrlHasAtSymbol, codes);
        Assert.Contains(FindingCodes.UrlExcessiveLength, codes);
        Assert.Contains(FindingCodes.UrlHighEntropy, codes);
        Assert.Contains(FindingCodes.UrlExcessiveSubdomains, codes);
        Assert.Contains(FindingCodes.UrlExcessiveQueryParams, codes);
        Assert.Contains(FindingCodes.UrlEncodedObfuscation, codes);
    }

    [Fact]
    public void DomainAnalyzer_DetectsPunycode_UnicodeIdn_SuspiciousTld_BrandImpersonation_Hyphens_AndNumeric()
    {
        var punycodeFindings = _domainAnalyzer.Analyze(_parser.Parse("https://xn--80ak6aa92e.com/login"));
        Assert.Contains(punycodeFindings, f => f.Code == FindingCodes.DomainPunycodeIdn);

        var unicodeFindings = _domainAnalyzer.Analyze(_parser.Parse("https://аррӏе.com/login"));
        Assert.Contains(unicodeFindings, f => f.Code == FindingCodes.DomainPunycodeIdn);

        var impersonationFindings = _domainAnalyzer.Analyze(_parser.Parse("https://paypa1-secure-check-now.xyz/"));
        var codes = impersonationFindings.Select(f => f.Code).ToHashSet();
        Assert.Contains(FindingCodes.DomainSuspiciousTld, codes);
        Assert.Contains(FindingCodes.DomainBrandImpersonation, codes);
        Assert.Contains(FindingCodes.DomainExcessiveHyphens, codes);

        var numericFindings = _domainAnalyzer.Analyze(_parser.Parse("https://123456ab.com/"));
        Assert.Contains(numericFindings, f => f.Code == FindingCodes.DomainNumericHeavy);
    }

    [Theory]
    [InlineData("https://bit.ly/3xYzAbC", true)]
    [InlineData("https://tinyurl.com/abc", true)]
    [InlineData("https://kisa.link/test", true)]
    [InlineData("https://example.com/test", false)]
    public void ShortenerAnalyzer_DetectsKnownShorteners(string url, bool expectedDetected)
    {
        var payload = _parser.Parse(url);
        var findings = _shortenerAnalyzer.Analyze(payload);

        if (expectedDetected)
        {
            var finding = Assert.Single(findings);
            Assert.Equal(FindingCodes.UrlShortenerDetected, finding.Code);
            Assert.True(finding.IsVerified);
        }
        else
        {
            Assert.Empty(findings);
        }
    }

    [Fact]
    public async Task RedirectTraceAnalyzer_TracesMultiHopCrossDomainAndHttpDowngrade()
    {
        using var handler = new StubHttpMessageHandler((req, _) =>
        {
            var url = req.RequestUri!.AbsoluteUri;
            if (url == "https://bit.ly/go")
            {
                var r = new HttpResponseMessage(HttpStatusCode.MovedPermanently);
                r.Headers.Location = new Uri("http://tracking.evil.xyz/step");
                return Task.FromResult(r);
            }

            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK));
        });

        using var analyzer = new RedirectTraceAnalyzer(CreatePublicDnsGuard(), handler);
        var result = await analyzer.AnalyzeAsync(_parser.Parse("https://bit.ly/go"));

        Assert.NotNull(result.Trace);
        Assert.True(result.Trace.Completed);
        Assert.True(result.Trace.CrossedDomain);
        Assert.Equal(2, result.Trace.HopCount);
        Assert.Equal("http://tracking.evil.xyz/step", result.Trace.FinalUrl);

        var codes = result.Findings.Select(f => f.Code).ToHashSet();
        Assert.Contains(FindingCodes.RedirectChainDetected, codes);
        Assert.Contains(FindingCodes.RedirectCrossDomain, codes);
        Assert.Contains(FindingCodes.RedirectDowngradeToHttp, codes);
        Assert.All(result.Findings, f => Assert.True(f.IsVerified));
    }

    [Fact]
    public async Task RedirectTraceAnalyzer_BlocksSsrfRedirectHop_WithoutMakingRequestToInternalTarget()
    {
        var requestedUrls = new List<string>();
        using var handler = new StubHttpMessageHandler((req, _) =>
        {
            requestedUrls.Add(req.RequestUri!.AbsoluteUri);
            if (req.RequestUri.AbsoluteUri == "https://bit.ly/trap")
            {
                var r = new HttpResponseMessage(HttpStatusCode.Found);
                r.Headers.Location = new Uri("http://127.0.0.1/admin");
                return Task.FromResult(r);
            }

            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK));
        });

        using var analyzer = new RedirectTraceAnalyzer(CreatePublicDnsGuard(), handler);
        var result = await analyzer.AnalyzeAsync(_parser.Parse("https://bit.ly/trap"));

        Assert.Single(requestedUrls);
        Assert.Equal("https://bit.ly/trap", requestedUrls[0]);

        Assert.NotNull(result.Trace);
        Assert.True(result.Trace.BlockedBySsrfGuard);
        Assert.False(result.Trace.Completed);

        var ssrfFinding = Assert.Single(result.Findings, f => f.Code == FindingCodes.RedirectCheckSsrfBlocked);
        Assert.True(ssrfFinding.IsUnverified);
        Assert.Equal(FindingCategory.Security, ssrfFinding.Category);
    }

    [Fact]
    public async Task RedirectTraceAnalyzer_BlocksDirectSsrfUrl_AndHandlesTimeoutDnsAndSkipAsUnverified()
    {
        // 1. Direct SSRF block
        var httpCalled = false;
        using var noCallHandler = new StubHttpMessageHandler((_, _) =>
        {
            httpCalled = true;
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK));
        });
        using var directSsrfAnalyzer = new RedirectTraceAnalyzer(CreatePublicDnsGuard(), noCallHandler);
        var ssrfResult = await directSsrfAnalyzer.AnalyzeAsync(_parser.Parse("http://169.254.169.254/latest/meta-data/"));
        Assert.False(httpCalled);
        Assert.Contains(ssrfResult.Findings, f => f.Code == FindingCodes.RedirectCheckSsrfBlocked && f.IsUnverified);

        // 2. Timeout -> Unverified
        using var slowHandler = new StubHttpMessageHandler(async (_, ct) =>
        {
            await Task.Delay(TimeSpan.FromSeconds(5), ct);
            return new HttpResponseMessage(HttpStatusCode.OK);
        });
        var shortTimeoutGuard = CreatePublicDnsGuard(new SsrfGuardOptions { RequestTimeout = TimeSpan.FromMilliseconds(40) });
        using var timeoutAnalyzer = new RedirectTraceAnalyzer(shortTimeoutGuard, slowHandler);
        var timeoutResult = await timeoutAnalyzer.AnalyzeAsync(_parser.Parse("https://slow.example/"));
        Assert.True(timeoutResult.Trace!.TimedOut);
        Assert.Contains(timeoutResult.Findings, f => f.Code == FindingCodes.RedirectCheckTimeout && f.IsUnverified);

        // 3. DNS Failure -> Unverified
        var failingDnsGuard = new SsrfGuard(dnsResolver: (_, _) => throw new SocketException((int)SocketError.HostNotFound));
        using var dnsFailAnalyzer = new RedirectTraceAnalyzer(failingDnsGuard, noCallHandler);
        var dnsResult = await dnsFailAnalyzer.AnalyzeAsync(_parser.Parse("https://missing.example/"));
        Assert.Contains(dnsResult.Findings, f => f.Code == FindingCodes.RedirectCheckDnsFailed && f.IsUnverified);

        // 4. Trace skipped -> Unverified
        var skipResult = await directSsrfAnalyzer.AnalyzeAsync(_parser.Parse("https://example.com/"), traceRedirects: false);
        Assert.Null(skipResult.Trace);
        var skipFinding = Assert.Single(skipResult.Findings);
        Assert.Equal(FindingCodes.RedirectCheckSkipped, skipFinding.Code);
        Assert.True(skipFinding.IsUnverified);
    }

    [Fact]
    public async Task RedirectTraceAnalyzer_EmitsMaxHopsExceeded_WhenRedirectLimitReached()
    {
        using var handler = new StubHttpMessageHandler((req, _) =>
        {
            var r = new HttpResponseMessage(HttpStatusCode.Found);
            var step = req.RequestUri!.AbsolutePath.Trim('/');
            var nextStep = int.TryParse(step, out var n) ? n + 1 : 1;
            r.Headers.Location = new Uri($"https://loop.example/{nextStep}");
            return Task.FromResult(r);
        });

        var guard = CreatePublicDnsGuard(new SsrfGuardOptions { MaxRedirectHops = 2 });
        using var analyzer = new RedirectTraceAnalyzer(guard, handler);
        var result = await analyzer.AnalyzeAsync(_parser.Parse("https://loop.example/0"));

        Assert.Contains(result.Findings, f => f.Code == FindingCodes.RedirectMaxHopsExceeded && f.IsVerified);
        Assert.Equal(2, result.Trace!.HopCount);
    }

    private sealed class StubHttpMessageHandler : HttpMessageHandler
    {
        private readonly Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> _handler;

        public StubHttpMessageHandler(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> handler)
        {
            _handler = handler;
        }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            _handler(request, cancellationToken);
    }
}
