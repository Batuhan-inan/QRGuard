using System.Collections.ObjectModel;
using System.Text.Json.Serialization;

namespace QRGuard.Core.Models;

/// <summary>
/// QR kodundan okunan ham metin ve ayrıştırılmış bileşenleri temsil eder.
/// </summary>
public sealed record ParsedPayload
{
    public string RawText { get; }
    public PayloadType PayloadType { get; }
    public string? NormalizedUrl { get; }
    public string? Scheme { get; }
    public string? Host { get; }
    public int? Port { get; }
    public string? Path { get; }
    public string? Query { get; }
    public string? Fragment { get; }
    public bool HasUserInfo { get; }
    public IReadOnlyDictionary<string, string> Metadata { get; }

    [JsonConstructor]
    public ParsedPayload(
        string rawText,
        PayloadType payloadType,
        string? normalizedUrl = null,
        string? scheme = null,
        string? host = null,
        int? port = null,
        string? path = null,
        string? query = null,
        string? fragment = null,
        bool hasUserInfo = false,
        IReadOnlyDictionary<string, string>? metadata = null)
    {
        ArgumentNullException.ThrowIfNull(rawText);
        if (!Enum.IsDefined(payloadType))
        {
            throw new ArgumentOutOfRangeException(nameof(payloadType), payloadType, "Invalid payload type.");
        }

        if (port is < 1 or > 65535)
        {
            throw new ArgumentOutOfRangeException(nameof(port), port, "Port must be between 1 and 65535.");
        }

        RawText = rawText;
        PayloadType = payloadType;
        NormalizedUrl = normalizedUrl;
        Scheme = scheme;
        Host = host;
        Port = port;
        Path = path;
        Query = query;
        Fragment = fragment;
        HasUserInfo = hasUserInfo;
        Metadata = metadata is null
            ? new ReadOnlyDictionary<string, string>(new Dictionary<string, string>(StringComparer.Ordinal))
            : new ReadOnlyDictionary<string, string>(new Dictionary<string, string>(metadata, StringComparer.Ordinal));
    }
}
