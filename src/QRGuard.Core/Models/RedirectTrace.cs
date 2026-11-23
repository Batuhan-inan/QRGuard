using System.Text.Json.Serialization;

namespace QRGuard.Core.Models;

/// <summary>
/// Yönlendirme zincirindeki tek bir HTTP adımını temsil eder.
/// </summary>
public sealed class RedirectHop
{
    public int StepIndex { get; }
    public string Url { get; }
    public string? Host { get; }
    public int? StatusCode { get; }
    public string? LocationHeader { get; }
    public VerificationStatus Status { get; }
    public string? Note { get; }
    public long ElapsedMs { get; }

    [JsonConstructor]
    public RedirectHop(
        int stepIndex,
        string url,
        string? host = null,
        int? statusCode = null,
        string? locationHeader = null,
        VerificationStatus status = VerificationStatus.Verified,
        string? note = null,
        long elapsedMs = 0)
    {
        if (stepIndex < 1)
        {
            throw new ArgumentOutOfRangeException(nameof(stepIndex), stepIndex, "Step index must be at least 1.");
        }

        ArgumentException.ThrowIfNullOrWhiteSpace(url);

        if (!Enum.IsDefined(status))
        {
            throw new ArgumentOutOfRangeException(nameof(status), status, "Invalid verification status.");
        }

        if (elapsedMs < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(elapsedMs), elapsedMs, "Elapsed milliseconds cannot be negative.");
        }

        StepIndex = stepIndex;
        Url = url.Trim();
        Host = host;
        StatusCode = statusCode;
        LocationHeader = locationHeader;
        Status = status;
        Note = note;
        ElapsedMs = elapsedMs;
    }
}

/// <summary>
/// Bir URL'nin yönlendirme zinciri izleme sonucunu taşır.
/// </summary>
public sealed class RedirectTrace
{
    public string InitialUrl { get; }
    public string? FinalUrl { get; }
    public IReadOnlyList<RedirectHop> Hops { get; }
    public bool Completed { get; }
    public bool CrossedDomain { get; }
    public bool BlockedBySsrfGuard { get; }
    public bool TimedOut { get; }
    public string? TerminationReason { get; }

    [JsonIgnore]
    public int HopCount => Hops.Count;

    [JsonConstructor]
    public RedirectTrace(
        string initialUrl,
        string? finalUrl = null,
        IReadOnlyList<RedirectHop>? hops = null,
        bool completed = false,
        bool crossedDomain = false,
        bool blockedBySsrfGuard = false,
        bool timedOut = false,
        string? terminationReason = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(initialUrl);

        InitialUrl = initialUrl.Trim();
        FinalUrl = finalUrl;
        Hops = hops is null ? Array.Empty<RedirectHop>() : Array.AsReadOnly(hops.ToArray());
        Completed = completed;
        CrossedDomain = crossedDomain;
        BlockedBySsrfGuard = blockedBySsrfGuard;
        TimedOut = timedOut;
        TerminationReason = terminationReason;
    }
}
