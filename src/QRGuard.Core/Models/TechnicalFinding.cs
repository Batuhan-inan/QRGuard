using System.Collections.ObjectModel;
using System.Text.Json.Serialization;

namespace QRGuard.Core.Models;

/// <summary>
/// Analizörler tarafından üretilen, doğrulanmış veya doğrulanamamış tekil teknik gözlem sözleşmesi.
/// </summary>
public sealed record TechnicalFinding
{
    public string Code { get; }
    public FindingCategory Category { get; }
    public VerificationStatus Status { get; }
    public string ObservedValue { get; }
    public string SourceAnalyzer { get; }
    public string? FailureReason { get; }
    public IReadOnlyDictionary<string, string> EvidenceMetadata { get; }

    [JsonIgnore]
    public bool IsVerified => Status == VerificationStatus.Verified;

    [JsonIgnore]
    public bool IsUnverified => Status == VerificationStatus.Unverified;

    [JsonConstructor]
    public TechnicalFinding(
        string code,
        FindingCategory category,
        VerificationStatus status,
        string observedValue,
        string sourceAnalyzer,
        string? failureReason = null,
        IReadOnlyDictionary<string, string>? evidenceMetadata = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(code);
        ArgumentException.ThrowIfNullOrWhiteSpace(observedValue);
        ArgumentException.ThrowIfNullOrWhiteSpace(sourceAnalyzer);

        if (!Enum.IsDefined(category))
        {
            throw new ArgumentOutOfRangeException(nameof(category), category, "Invalid finding category.");
        }

        if (!Enum.IsDefined(status))
        {
            throw new ArgumentOutOfRangeException(nameof(status), status, "Invalid verification status.");
        }

        if (status == VerificationStatus.Verified && !string.IsNullOrWhiteSpace(failureReason))
        {
            throw new ArgumentException("Verified findings cannot specify a failure reason.", nameof(failureReason));
        }

        if (status == VerificationStatus.Unverified && string.IsNullOrWhiteSpace(failureReason))
        {
            throw new ArgumentException("Unverified findings must specify a non-empty failure reason.", nameof(failureReason));
        }

        Code = code.Trim();
        Category = category;
        Status = status;
        ObservedValue = observedValue.Trim();
        SourceAnalyzer = sourceAnalyzer.Trim();
        FailureReason = status == VerificationStatus.Unverified ? failureReason!.Trim() : null;
        EvidenceMetadata = evidenceMetadata is null
            ? new ReadOnlyDictionary<string, string>(new Dictionary<string, string>(StringComparer.Ordinal))
            : new ReadOnlyDictionary<string, string>(new Dictionary<string, string>(evidenceMetadata, StringComparer.Ordinal));
    }

    /// <summary>
    /// Gerçekten gözlemlenmiş ve doğrulanmış bir teknik bulgu oluşturur.
    /// </summary>
    public static TechnicalFinding CreateVerified(
        string code,
        FindingCategory category,
        string observedValue,
        string sourceAnalyzer,
        IReadOnlyDictionary<string, string>? evidenceMetadata = null) =>
        new(
            code,
            category,
            VerificationStatus.Verified,
            observedValue,
            sourceAnalyzer,
            failureReason: null,
            evidenceMetadata: evidenceMetadata);

    /// <summary>
    /// Zaman aşımı, DNS hatası veya SSRF engeli gibi nedenlerle tamamlanamayan bir kontrolü oluşturur.
    /// </summary>
    public static TechnicalFinding CreateUnverified(
        string code,
        FindingCategory category,
        string observedValue,
        string sourceAnalyzer,
        string failureReason,
        IReadOnlyDictionary<string, string>? evidenceMetadata = null) =>
        new(
            code,
            category,
            VerificationStatus.Unverified,
            observedValue,
            sourceAnalyzer,
            failureReason: failureReason,
            evidenceMetadata: evidenceMetadata);
}
