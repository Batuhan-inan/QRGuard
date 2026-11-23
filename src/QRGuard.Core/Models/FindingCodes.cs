namespace QRGuard.Core.Models;

/// <summary>
/// Analizörler, kural motoru ve açıklama şablonları tarafından kullanılan ortak bulgu kodları.
/// </summary>
public static class FindingCodes
{
    // Lexical (URL yapısı)
    public const string UrlUsesIpHost = "URL_USES_IP_HOST";
    public const string UrlHasAtSymbol = "URL_HAS_AT_SYMBOL";
    public const string UrlExcessiveLength = "URL_EXCESSIVE_LENGTH";
    public const string UrlHighEntropy = "URL_HIGH_ENTROPY";
    public const string UrlNonHttpsScheme = "URL_NON_HTTPS_SCHEME";
    public const string UrlSuspiciousPort = "URL_SUSPICIOUS_PORT";
    public const string UrlSuspiciousKeyword = "URL_SUSPICIOUS_KEYWORD";
    public const string UrlExcessiveSubdomains = "URL_EXCESSIVE_SUBDOMAINS";
    public const string UrlExcessiveQueryParams = "URL_EXCESSIVE_QUERY_PARAMS";
    public const string UrlEncodedObfuscation = "URL_ENCODED_OBFUSCATION";

    // Domain
    public const string DomainPunycodeIdn = "DOMAIN_PUNYCODE_IDN";
    public const string DomainSuspiciousTld = "DOMAIN_SUSPICIOUS_TLD";
    public const string DomainBrandImpersonation = "DOMAIN_BRAND_IMPERSONATION";
    public const string DomainExcessiveHyphens = "DOMAIN_EXCESSIVE_HYPHENS";
    public const string DomainNumericHeavy = "DOMAIN_NUMERIC_HEAVY";

    // Shortener
    public const string UrlShortenerDetected = "URL_SHORTENER_DETECTED";

    // Redirect
    public const string RedirectChainDetected = "REDIRECT_CHAIN_DETECTED";
    public const string RedirectCrossDomain = "REDIRECT_CROSS_DOMAIN";
    public const string RedirectDowngradeToHttp = "REDIRECT_DOWNGRADE_TO_HTTP";
    public const string RedirectMaxHopsExceeded = "REDIRECT_MAX_HOPS_EXCEEDED";

    // Payload
    public const string PayloadNonUrlAction = "PAYLOAD_NON_URL_ACTION";
    public const string PayloadMalformedUrl = "PAYLOAD_MALFORMED_URL";

    // Unverified / Security
    public const string RedirectCheckSsrfBlocked = "REDIRECT_CHECK_SSRF_BLOCKED";
    public const string RedirectCheckTimeout = "REDIRECT_CHECK_TIMEOUT";
    public const string RedirectCheckDnsFailed = "REDIRECT_CHECK_DNS_FAILED";
    public const string RedirectCheckNetworkError = "REDIRECT_CHECK_NETWORK_ERROR";
    public const string RedirectCheckSkipped = "REDIRECT_CHECK_SKIPPED";

    private static readonly HashSet<string> AllCodes = new(StringComparer.Ordinal)
    {
        UrlUsesIpHost,
        UrlHasAtSymbol,
        UrlExcessiveLength,
        UrlHighEntropy,
        UrlNonHttpsScheme,
        UrlSuspiciousPort,
        UrlSuspiciousKeyword,
        UrlExcessiveSubdomains,
        UrlExcessiveQueryParams,
        UrlEncodedObfuscation,
        DomainPunycodeIdn,
        DomainSuspiciousTld,
        DomainBrandImpersonation,
        DomainExcessiveHyphens,
        DomainNumericHeavy,
        UrlShortenerDetected,
        RedirectChainDetected,
        RedirectCrossDomain,
        RedirectDowngradeToHttp,
        RedirectMaxHopsExceeded,
        PayloadNonUrlAction,
        PayloadMalformedUrl,
        RedirectCheckSsrfBlocked,
        RedirectCheckTimeout,
        RedirectCheckDnsFailed,
        RedirectCheckNetworkError,
        RedirectCheckSkipped
    };

    /// <summary>
    /// Tanımlı tüm bulgu kodlarının salt okunur kümesi.
    /// </summary>
    public static IReadOnlySet<string> All => AllCodes;

    /// <summary>
    /// Verilen bulgu kodunun katalogda tanımlı olup olmadığını kontrol eder.
    /// </summary>
    public static bool IsKnown(string? code) =>
        !string.IsNullOrWhiteSpace(code) && AllCodes.Contains(code);
}
