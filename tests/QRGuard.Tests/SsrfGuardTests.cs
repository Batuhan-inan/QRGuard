using System.Net;
using System.Net.Sockets;
using QRGuard.Core.Security;

namespace QRGuard.Tests;

public class SsrfGuardTests
{
    [Theory]
    [InlineData("localhost")]
    [InlineData("sub.localhost")]
    [InlineData("printer.local")]
    [InlineData("service.internal")]
    [InlineData("gateway.home.arpa")]
    [InlineData("metadata.google.internal")]
    [InlineData("LOCALHOST.")]
    public void IsBlockedHostName_BlocksLocalAndInternalNames(string host)
    {
        Assert.True(SsrfGuard.IsBlockedHostName(host));
    }

    [Theory]
    [InlineData("127.0.0.1", true)]
    [InlineData("127.255.0.1", true)]
    [InlineData("10.0.0.1", true)]
    [InlineData("172.16.0.1", true)]
    [InlineData("172.31.255.254", true)]
    [InlineData("192.168.1.10", true)]
    [InlineData("169.254.169.254", true)]
    [InlineData("0.0.0.0", true)]
    [InlineData("100.64.0.1", true)]
    [InlineData("224.0.0.1", true)]
    [InlineData("::1", true)]
    [InlineData("::", true)]
    [InlineData("fe80::1", true)]
    [InlineData("fc00::1", true)]
    [InlineData("fd12:3456:789a::1", true)]
    [InlineData("::ffff:127.0.0.1", true)]
    [InlineData("::ffff:10.0.0.5", true)]
    [InlineData("::ffff:169.254.169.254", true)]
    [InlineData("8.8.8.8", false)]
    [InlineData("1.1.1.1", false)]
    [InlineData("172.32.0.1", false)]
    [InlineData("192.169.1.1", false)]
    [InlineData("93.184.216.34", false)]
    [InlineData("2606:4700:4700::1111", false)]
    public void IsBlockedIpAddress_ClassifiesInternalAndPublicIps(string ipText, bool expectedBlocked)
    {
        var ip = IPAddress.Parse(ipText);
        Assert.Equal(expectedBlocked, SsrfGuard.IsBlockedIpAddress(ip));
    }

    [Fact]
    public async Task ValidateUriAsync_BlocksNonHttpSchemes_AndPrivateIpLiterals_WithoutDnsCall()
    {
        var dnsCalled = false;
        var guard = new SsrfGuard(dnsResolver: (_, _) =>
        {
            dnsCalled = true;
            return Task.FromResult(Array.Empty<IPAddress>());
        });

        var ftpResult = await guard.ValidateUriAsync(new Uri("ftp://example.com/file"));
        Assert.Equal(SsrfValidationOutcome.Blocked, ftpResult.Outcome);

        var metadataResult = await guard.ValidateUriAsync(new Uri("http://169.254.169.254/latest/meta-data/"));
        Assert.Equal(SsrfValidationOutcome.Blocked, metadataResult.Outcome);

        var loopbackResult = await guard.ValidateUriAsync(new Uri("http://[::1]:8080/admin"));
        Assert.Equal(SsrfValidationOutcome.Blocked, loopbackResult.Outcome);

        Assert.False(dnsCalled);
    }

    [Fact]
    public async Task ValidateUriAsync_BlocksDomainResolvingToPrivateIp_EvenWhenMixedWithPublicIp()
    {
        var guard = new SsrfGuard(dnsResolver: (_, _) =>
            Task.FromResult(new[]
            {
                IPAddress.Parse("93.184.216.34"),
                IPAddress.Parse("10.0.0.12")
            }));

        var result = await guard.ValidateUriAsync(new Uri("https://rebind.example.com/"));

        Assert.Equal(SsrfValidationOutcome.Blocked, result.Outcome);
        Assert.False(result.IsAllowed);
    }

    [Fact]
    public async Task ValidateUriAsync_ReturnsDnsFailed_WhenResolverThrowsOrReturnsEmpty()
    {
        var throwingGuard = new SsrfGuard(dnsResolver: (_, _) =>
            throw new SocketException((int)SocketError.HostNotFound));

        var failedResult = await throwingGuard.ValidateUriAsync(new Uri("https://missing.invalid/"));
        Assert.Equal(SsrfValidationOutcome.DnsFailed, failedResult.Outcome);

        var emptyGuard = new SsrfGuard(dnsResolver: (_, _) =>
            Task.FromResult(Array.Empty<IPAddress>()));

        var emptyResult = await emptyGuard.ValidateUriAsync(new Uri("https://empty.invalid/"));
        Assert.Equal(SsrfValidationOutcome.DnsFailed, emptyResult.Outcome);
    }

    [Fact]
    public async Task ValidateUriAsync_AllowsPublicDomain_WhenResolvedToPublicIp()
    {
        var guard = new SsrfGuard(dnsResolver: (_, _) =>
            Task.FromResult(new[] { IPAddress.Parse("93.184.216.34") }));

        var result = await guard.ValidateUriAsync(new Uri("https://example.com/"));

        Assert.Equal(SsrfValidationOutcome.Allowed, result.Outcome);
        Assert.True(result.IsAllowed);
        Assert.Single(result.ResolvedAddresses!);
    }
}
