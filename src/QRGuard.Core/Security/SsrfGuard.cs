using System.Net;
using System.Net.Sockets;

namespace QRGuard.Core.Security;

/// <summary>
/// SSRF doğrulama sonucu durumu.
/// </summary>
public enum SsrfValidationOutcome
{
    Allowed = 0,
    Blocked = 1,
    DnsFailed = 2
}

/// <summary>
/// Tek bir URI hedefinin SSRF kontrol sonucunu taşır.
/// </summary>
public sealed record SsrfValidationResult(
    SsrfValidationOutcome Outcome,
    string? Reason = null,
    IReadOnlyList<IPAddress>? ResolvedAddresses = null)
{
    public bool IsAllowed => Outcome == SsrfValidationOutcome.Allowed;
}

/// <summary>
/// Yönlendirme izleme ve SSRF koruma sınırlarını yapılandırır.
/// </summary>
public sealed class SsrfGuardOptions
{
    public int MaxRedirectHops { get; init; } = 5;
    public TimeSpan RequestTimeout { get; init; } = TimeSpan.FromSeconds(5);
}

/// <summary>
/// Test edilebilir DNS çözümleme temsilcisi.
/// </summary>
public delegate Task<IPAddress[]> DnsResolverAsync(string host, CancellationToken cancellationToken);

/// <summary>
/// Dahili ağlara, loopback arayüzlerine, link-local meta veri adreslerine ve özel IP aralıklarına erişimi engeller.
/// </summary>
public sealed class SsrfGuard
{
    private readonly DnsResolverAsync _dnsResolver;

    public SsrfGuardOptions Options { get; }

    public SsrfGuard(SsrfGuardOptions? options = null, DnsResolverAsync? dnsResolver = null)
    {
        Options = options ?? new SsrfGuardOptions();
        if (Options.MaxRedirectHops < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(options), "MaxRedirectHops cannot be negative.");
        }

        if (Options.RequestTimeout <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(options), "RequestTimeout must be positive.");
        }

        _dnsResolver = dnsResolver ?? ((host, ct) => Dns.GetHostAddressesAsync(host, ct));
    }

    /// <summary>
    /// Verilen URI'nin şema, alan adı ve çözümlenen tüm IP adresleri açısından dış ağa güvenli olup olmadığını doğrular.
    /// </summary>
    public async Task<SsrfValidationResult> ValidateUriAsync(Uri? uri, CancellationToken cancellationToken = default)
    {
        if (uri is null || !uri.IsAbsoluteUri)
        {
            return new SsrfValidationResult(SsrfValidationOutcome.Blocked, "Hedef geçerli bir mutlak URI değil.");
        }

        if (!uri.Scheme.Equals(Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase) &&
            !uri.Scheme.Equals(Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
        {
            return new SsrfValidationResult(
                SsrfValidationOutcome.Blocked,
                $"SSRF koruması yalnızca HTTP/HTTPS şemalarına izin verir (alınan: {uri.Scheme}).");
        }

        var host = uri.DnsSafeHost;
        if (string.IsNullOrWhiteSpace(host))
        {
            return new SsrfValidationResult(SsrfValidationOutcome.Blocked, "Hedef URI geçerli bir host içermiyor.");
        }

        if (IsBlockedHostName(host))
        {
            return new SsrfValidationResult(
                SsrfValidationOutcome.Blocked,
                $"Dahili veya yerel alan adı engellendi: {host}");
        }

        if (IPAddress.TryParse(host, out var literalIp))
        {
            if (IsBlockedIpAddress(literalIp))
            {
                return new SsrfValidationResult(
                    SsrfValidationOutcome.Blocked,
                    $"Özel veya dahili IP adresi engellendi: {literalIp}");
            }

            return new SsrfValidationResult(SsrfValidationOutcome.Allowed, ResolvedAddresses: [literalIp]);
        }

        IPAddress[] resolved;
        try
        {
            resolved = await _dnsResolver(host, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (SocketException ex)
        {
            return new SsrfValidationResult(
                SsrfValidationOutcome.DnsFailed,
                $"DNS çözümlemesi başarısız oldu ({host}): {ex.Message}");
        }

        if (resolved.Length == 0)
        {
            return new SsrfValidationResult(
                SsrfValidationOutcome.DnsFailed,
                $"DNS çözümlemesi hiç IP adresi döndürmedi: {host}");
        }

        foreach (var address in resolved)
        {
            if (IsBlockedIpAddress(address))
            {
                return new SsrfValidationResult(
                    SsrfValidationOutcome.Blocked,
                    $"Alan adı ({host}) dahili/özel IP adresine çözümlendi: {address}",
                    resolved);
            }
        }

        return new SsrfValidationResult(SsrfValidationOutcome.Allowed, ResolvedAddresses: resolved);
    }

    /// <summary>
    /// Bilinen yerel veya dahili ağ alan adlarını kontrol eder.
    /// </summary>
    public static bool IsBlockedHostName(string host)
    {
        if (string.IsNullOrWhiteSpace(host))
        {
            return true;
        }

        var normalized = host.Trim().TrimEnd('.').ToLowerInvariant();
        if (normalized is "localhost" or "ip6-localhost" or "ip6-loopback" or "metadata.google.internal")
        {
            return true;
        }

        return normalized.EndsWith(".localhost", StringComparison.Ordinal) ||
               normalized.EndsWith(".local", StringComparison.Ordinal) ||
               normalized.EndsWith(".internal", StringComparison.Ordinal) ||
               normalized.EndsWith(".home.arpa", StringComparison.Ordinal);
    }

    /// <summary>
    /// Verilen IPv4, IPv6 veya IPv4-eşlenmiş IPv6 adresinin özel/dahili/ayrılmış aralıkta olup olmadığını kontrol eder.
    /// </summary>
    public static bool IsBlockedIpAddress(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);

        if (address.IsIPv4MappedToIPv6)
        {
            address = address.MapToIPv4();
        }

        if (address.AddressFamily == AddressFamily.InterNetwork)
        {
            var bytes = address.GetAddressBytes();
            return bytes[0] switch
            {
                0 => true,                                            // 0.0.0.0/8 ("this network")
                10 => true,                                           // 10.0.0.0/8 (RFC 1918)
                100 when bytes[1] >= 64 && bytes[1] <= 127 => true,   // 100.64.0.0/10 (CGNAT)
                127 => true,                                          // 127.0.0.0/8 (loopback)
                169 when bytes[1] == 254 => true,                     // 169.254.0.0/16 (link-local & cloud metadata)
                172 when bytes[1] >= 16 && bytes[1] <= 31 => true,    // 172.16.0.0/12 (RFC 1918)
                192 when bytes[1] == 168 => true,                     // 192.168.0.0/16 (RFC 1918)
                >= 224 => true,                                       // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved
                _ => false
            };
        }

        if (address.AddressFamily == AddressFamily.InterNetworkV6)
        {
            if (IPAddress.IsLoopback(address) ||
                address.Equals(IPAddress.IPv6Any) ||
                address.Equals(IPAddress.IPv6None) ||
                address.IsIPv6LinkLocal ||
                address.IsIPv6SiteLocal ||
                address.IsIPv6Multicast)
            {
                return true;
            }

            var bytes = address.GetAddressBytes();
            // fc00::/7 Unique Local Addresses
            if ((bytes[0] & 0xFE) == 0xFC)
            {
                return true;
            }
        }

        return false;
    }
}
