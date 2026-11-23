using System.Text;
using QRGuard.Core.Models;

namespace QRGuard.Core.Parsing;

/// <summary>
/// QR kod içerisinden okunan ham metni türlere ayırır ve URL bileşenlerini ham metni bozmadan çözümler.
/// </summary>
public sealed class QrPayloadParser
{
    private static readonly string[] DangerousSchemes = ["javascript:", "data:", "file:"];
    private static readonly string[] ExplicitUrlSchemes = ["http://", "https://", "ftp://"];

    /// <summary>
    /// Ham QR metnini sınıflandırıp <see cref="ParsedPayload"/> sözleşmesine dönüştürür.
    /// </summary>
    public ParsedPayload Parse(string? rawText)
    {
        var preservedRaw = rawText ?? string.Empty;
        if (string.IsNullOrWhiteSpace(preservedRaw))
        {
            return new ParsedPayload(preservedRaw, PayloadType.Unknown);
        }

        var trimmed = preservedRaw.Trim();

        if (trimmed.StartsWith("WIFI:", StringComparison.OrdinalIgnoreCase))
        {
            return ParseWifi(preservedRaw, trimmed);
        }

        if (trimmed.StartsWith("SMSTO:", StringComparison.OrdinalIgnoreCase) ||
            trimmed.StartsWith("SMS:", StringComparison.OrdinalIgnoreCase))
        {
            return ParseSms(preservedRaw, trimmed);
        }

        if (trimmed.StartsWith("TEL:", StringComparison.OrdinalIgnoreCase))
        {
            return ParseTel(preservedRaw, trimmed);
        }

        if (trimmed.StartsWith("MAILTO:", StringComparison.OrdinalIgnoreCase))
        {
            return ParseMailto(preservedRaw, trimmed);
        }

        if (trimmed.StartsWith("BEGIN:VCARD", StringComparison.OrdinalIgnoreCase))
        {
            return ParseVCard(preservedRaw, trimmed);
        }

        if (LooksLikeUrl(trimmed, out var isDangerousScheme, out var isImplicitWww))
        {
            return ParseUrl(preservedRaw, trimmed, isDangerousScheme, isImplicitWww);
        }

        return new ParsedPayload(preservedRaw, PayloadType.PlainText);
    }

    /// <summary>
    /// Ayrıştırılmış QR içeriğinin kendisinden kaynaklanan doğrudan payload bulgularını üretir.
    /// </summary>
    public IReadOnlyList<TechnicalFinding> ExtractPayloadFindings(ParsedPayload payload)
    {
        ArgumentNullException.ThrowIfNull(payload);

        var findings = new List<TechnicalFinding>();

        if (payload.PayloadType is PayloadType.Wifi or PayloadType.Sms or PayloadType.Tel or PayloadType.Mailto)
        {
            var observed = payload.PayloadType switch
            {
                PayloadType.Wifi => BuildSummary("WIFI", payload.Metadata.GetValueOrDefault("ssid")),
                PayloadType.Sms => BuildSummary("SMS", payload.Metadata.GetValueOrDefault("recipient")),
                PayloadType.Tel => BuildSummary("TEL", payload.Metadata.GetValueOrDefault("phoneNumber")),
                PayloadType.Mailto => BuildSummary("MAILTO", payload.Metadata.GetValueOrDefault("recipient")),
                _ => payload.PayloadType.ToString()
            };

            findings.Add(TechnicalFinding.CreateVerified(
                FindingCodes.PayloadNonUrlAction,
                FindingCategory.Payload,
                observed,
                nameof(QrPayloadParser),
                payload.Metadata));
        }

        if (payload.PayloadType == PayloadType.Url &&
            payload.Metadata.TryGetValue("malformedUrl", out var malformed) &&
            string.Equals(malformed, "true", StringComparison.Ordinal))
        {
            findings.Add(TechnicalFinding.CreateVerified(
                FindingCodes.PayloadMalformedUrl,
                FindingCategory.Payload,
                payload.RawText.Trim(),
                nameof(QrPayloadParser),
                payload.Metadata));
        }

        return findings;
    }

    private static string BuildSummary(string prefix, string? target) =>
        string.IsNullOrWhiteSpace(target) ? prefix : $"{prefix}: {target}";

    private static ParsedPayload ParseWifi(string rawText, string trimmed)
    {
        var body = trimmed[5..];
        var fields = SplitUnescapedWifiFields(body);
        var metadata = new Dictionary<string, string>(StringComparer.Ordinal);

        if (fields.TryGetValue("S", out var ssid) && !string.IsNullOrEmpty(ssid))
        {
            metadata["ssid"] = ssid;
        }

        if (fields.TryGetValue("T", out var security) && !string.IsNullOrEmpty(security))
        {
            metadata["security"] = security;
        }

        if (fields.TryGetValue("H", out var hidden) && !string.IsNullOrEmpty(hidden))
        {
            metadata["hidden"] = hidden;
        }

        metadata["passwordPresent"] = fields.TryGetValue("P", out var pwd) && !string.IsNullOrEmpty(pwd)
            ? "true"
            : "false";

        return new ParsedPayload(rawText, PayloadType.Wifi, metadata: metadata);
    }

    private static Dictionary<string, string> SplitUnescapedWifiFields(string body)
    {
        var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var current = new StringBuilder();
        var escaped = false;

        foreach (var ch in body)
        {
            if (escaped)
            {
                current.Append(ch);
                escaped = false;
                continue;
            }

            if (ch == '\\')
            {
                escaped = true;
                continue;
            }

            if (ch == ';')
            {
                AddWifiField(result, current.ToString());
                current.Clear();
                continue;
            }

            current.Append(ch);
        }

        if (current.Length > 0)
        {
            AddWifiField(result, current.ToString());
        }

        return result;
    }

    private static void AddWifiField(Dictionary<string, string> target, string token)
    {
        var sep = token.IndexOf(':');
        if (sep <= 0)
        {
            return;
        }

        var key = token[..sep].Trim();
        var value = token[(sep + 1)..];
        if (!string.IsNullOrEmpty(key))
        {
            target[key] = value;
        }
    }

    private static ParsedPayload ParseSms(string rawText, string trimmed)
    {
        var isSmsto = trimmed.StartsWith("SMSTO:", StringComparison.OrdinalIgnoreCase);
        var remainder = isSmsto ? trimmed[6..] : trimmed[4..];
        var metadata = new Dictionary<string, string>(StringComparer.Ordinal);

        var queryIdx = remainder.IndexOf("?body=", StringComparison.OrdinalIgnoreCase);
        if (!isSmsto && queryIdx >= 0)
        {
            var recipient = remainder[..queryIdx].Trim();
            var body = Uri.UnescapeDataString(remainder[(queryIdx + 6)..]);
            if (!string.IsNullOrEmpty(recipient))
            {
                metadata["recipient"] = recipient;
            }

            if (!string.IsNullOrEmpty(body))
            {
                metadata["body"] = body;
            }
        }
        else
        {
            var sep = remainder.IndexOf(':');
            if (sep >= 0)
            {
                var recipient = remainder[..sep].Trim();
                var body = remainder[(sep + 1)..];
                if (!string.IsNullOrEmpty(recipient))
                {
                    metadata["recipient"] = recipient;
                }

                if (!string.IsNullOrEmpty(body))
                {
                    metadata["body"] = body;
                }
            }
            else if (!string.IsNullOrWhiteSpace(remainder))
            {
                metadata["recipient"] = remainder.Trim();
            }
        }

        return new ParsedPayload(rawText, PayloadType.Sms, metadata: metadata);
    }

    private static ParsedPayload ParseTel(string rawText, string trimmed)
    {
        var phone = trimmed[4..].Trim();
        var metadata = new Dictionary<string, string>(StringComparer.Ordinal);
        if (!string.IsNullOrEmpty(phone))
        {
            metadata["phoneNumber"] = phone;
        }

        return new ParsedPayload(rawText, PayloadType.Tel, metadata: metadata);
    }

    private static ParsedPayload ParseMailto(string rawText, string trimmed)
    {
        var remainder = trimmed[7..];
        var metadata = new Dictionary<string, string>(StringComparer.Ordinal);
        var qIdx = remainder.IndexOf('?');

        var recipient = (qIdx >= 0 ? remainder[..qIdx] : remainder).Trim();
        if (!string.IsNullOrEmpty(recipient))
        {
            metadata["recipient"] = recipient;
        }

        if (qIdx >= 0 && qIdx + 1 < remainder.Length)
        {
            var query = remainder[(qIdx + 1)..];
            foreach (var pair in query.Split('&', StringSplitOptions.RemoveEmptyEntries))
            {
                var eq = pair.IndexOf('=');
                if (eq > 0)
                {
                    var key = pair[..eq];
                    var val = Uri.UnescapeDataString(pair[(eq + 1)..].Replace('+', ' '));
                    if (key.Equals("subject", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrEmpty(val))
                    {
                        metadata["subject"] = val;
                    }
                }
            }
        }

        return new ParsedPayload(rawText, PayloadType.Mailto, metadata: metadata);
    }

    private static ParsedPayload ParseVCard(string rawText, string trimmed)
    {
        var metadata = new Dictionary<string, string>(StringComparer.Ordinal);
        var lines = trimmed.Split(["\r\n", "\n", "\r"], StringSplitOptions.RemoveEmptyEntries);

        foreach (var line in lines)
        {
            var colonIdx = line.IndexOf(':');
            if (colonIdx <= 0)
            {
                continue;
            }

            var propName = line[..colonIdx].Split(';')[0].Trim();
            var value = line[(colonIdx + 1)..].Trim();
            if (string.IsNullOrEmpty(value))
            {
                continue;
            }

            if (propName.Equals("FN", StringComparison.OrdinalIgnoreCase))
            {
                metadata["fullName"] = value;
            }
            else if (propName.Equals("ORG", StringComparison.OrdinalIgnoreCase))
            {
                metadata["organization"] = value;
            }
        }

        return new ParsedPayload(rawText, PayloadType.VCard, metadata: metadata);
    }

    private static bool LooksLikeUrl(string trimmed, out bool isDangerousScheme, out bool isImplicitWww)
    {
        isDangerousScheme = DangerousSchemes.Any(s => trimmed.StartsWith(s, StringComparison.OrdinalIgnoreCase));
        if (isDangerousScheme)
        {
            isImplicitWww = false;
            return true;
        }

        var hasWhitespace = trimmed.Any(char.IsWhiteSpace);
        if (ExplicitUrlSchemes.Any(s => trimmed.StartsWith(s, StringComparison.OrdinalIgnoreCase)))
        {
            isImplicitWww = false;
            return true;
        }

        if (!hasWhitespace && trimmed.StartsWith("www.", StringComparison.OrdinalIgnoreCase))
        {
            isImplicitWww = true;
            return true;
        }

        isImplicitWww = false;
        return false;
    }

    private static ParsedPayload ParseUrl(string rawText, string trimmed, bool isDangerousScheme, bool isImplicitWww)
    {
        var metadata = new Dictionary<string, string>(StringComparer.Ordinal);

        if (isDangerousScheme)
        {
            var colonIdx = trimmed.IndexOf(':');
            var scheme = colonIdx > 0 ? trimmed[..colonIdx].ToLowerInvariant() : null;
            metadata["dangerousScheme"] = "true";
            return new ParsedPayload(
                rawText,
                PayloadType.Url,
                normalizedUrl: trimmed,
                scheme: scheme,
                metadata: metadata);
        }

        var candidate = isImplicitWww ? $"https://{trimmed}" : trimmed;
        if (isImplicitWww)
        {
            metadata["implicitScheme"] = "true";
        }

        if (trimmed.Any(char.IsWhiteSpace) ||
            !Uri.TryCreate(candidate, UriKind.Absolute, out var uri) ||
            string.IsNullOrWhiteSpace(uri.Host))
        {
            metadata["malformedUrl"] = "true";
            return new ParsedPayload(rawText, PayloadType.Url, metadata: metadata);
        }

        var hasUserInfo = !string.IsNullOrEmpty(uri.UserInfo) || AuthorityContainsAt(candidate);
        if (!string.IsNullOrEmpty(uri.IdnHost))
        {
            metadata["idnHost"] = uri.IdnHost.ToLowerInvariant();
        }

        if (!uri.IsDefaultPort && uri.Port > 0)
        {
            metadata["explicitPort"] = "true";
        }

        return new ParsedPayload(
            rawText: rawText,
            payloadType: PayloadType.Url,
            normalizedUrl: uri.AbsoluteUri,
            scheme: uri.Scheme.ToLowerInvariant(),
            host: uri.Host.ToLowerInvariant(),
            port: uri.Port is >= 1 and <= 65535 ? uri.Port : null,
            path: uri.AbsolutePath,
            query: uri.Query,
            fragment: uri.Fragment,
            hasUserInfo: hasUserInfo,
            metadata: metadata);
    }

    private static bool AuthorityContainsAt(string candidate)
    {
        var schemeEnd = candidate.IndexOf("://", StringComparison.Ordinal);
        if (schemeEnd < 0)
        {
            return false;
        }

        var authorityStart = schemeEnd + 3;
        var authorityEnd = candidate.IndexOfAny(['/', '?', '#'], authorityStart);
        var authority = authorityEnd >= 0
            ? candidate[authorityStart..authorityEnd]
            : candidate[authorityStart..];

        return authority.Contains('@', StringComparison.Ordinal);
    }
}
