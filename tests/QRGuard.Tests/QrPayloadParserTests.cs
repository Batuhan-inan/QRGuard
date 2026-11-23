using QRGuard.Core.Models;
using QRGuard.Core.Parsing;

namespace QRGuard.Tests;

public class QrPayloadParserTests
{
    private readonly QrPayloadParser _parser = new();

    [Fact]
    public void Parse_StandardUrl_ExtractsComponents_AndPreservesRawText()
    {
        const string raw = "  https://example.com:8443/account/info?tab=security#top  ";
        var parsed = _parser.Parse(raw);

        Assert.Equal(raw, parsed.RawText);
        Assert.Equal(PayloadType.Url, parsed.PayloadType);
        Assert.Equal("https", parsed.Scheme);
        Assert.Equal("example.com", parsed.Host);
        Assert.Equal(8443, parsed.Port);
        Assert.Equal("/account/info", parsed.Path);
        Assert.Equal("?tab=security", parsed.Query);
        Assert.Equal("#top", parsed.Fragment);
        Assert.False(parsed.HasUserInfo);
        Assert.Equal("true", parsed.Metadata["explicitPort"]);
        Assert.Empty(_parser.ExtractPayloadFindings(parsed));
    }

    [Fact]
    public void Parse_ImplicitWwwUrl_NormalizesToHttps()
    {
        var parsed = _parser.Parse("www.example.com/path?a=1");

        Assert.Equal(PayloadType.Url, parsed.PayloadType);
        Assert.Equal("https://www.example.com/path?a=1", parsed.NormalizedUrl);
        Assert.Equal("www.example.com", parsed.Host);
        Assert.Equal("true", parsed.Metadata["implicitScheme"]);
    }

    [Fact]
    public void Parse_UrlWithUserInfo_SetsHasUserInfoTrue()
    {
        var parsed = _parser.Parse("https://paypal.com@evil.example/login");

        Assert.Equal(PayloadType.Url, parsed.PayloadType);
        Assert.True(parsed.HasUserInfo);
        Assert.Equal("evil.example", parsed.Host);
    }

    [Fact]
    public void Parse_DangerousSchemeUrl_MarksDangerousScheme()
    {
        var parsed = _parser.Parse("javascript:alert(1)");

        Assert.Equal(PayloadType.Url, parsed.PayloadType);
        Assert.Equal("javascript", parsed.Scheme);
        Assert.Equal("true", parsed.Metadata["dangerousScheme"]);
    }

    [Fact]
    public void Parse_MalformedUrl_EmitsPayloadMalformedUrlFinding()
    {
        var parsed = _parser.Parse("http://not valid url");

        Assert.Equal(PayloadType.Url, parsed.PayloadType);
        Assert.Null(parsed.NormalizedUrl);
        Assert.Equal("true", parsed.Metadata["malformedUrl"]);

        var findings = _parser.ExtractPayloadFindings(parsed);
        var finding = Assert.Single(findings);
        Assert.Equal(FindingCodes.PayloadMalformedUrl, finding.Code);
        Assert.True(finding.IsVerified);
    }

    [Fact]
    public void Parse_WifiPayload_ExtractsFieldsWithoutExposingPassword()
    {
        var parsed = _parser.Parse(@"WIFI:T:WPA;S:Cafe\;Guest;P:SuperSecret123;H:true;;");

        Assert.Equal(PayloadType.Wifi, parsed.PayloadType);
        Assert.Equal("Cafe;Guest", parsed.Metadata["ssid"]);
        Assert.Equal("WPA", parsed.Metadata["security"]);
        Assert.Equal("true", parsed.Metadata["hidden"]);
        Assert.Equal("true", parsed.Metadata["passwordPresent"]);
        Assert.DoesNotContain("SuperSecret123", parsed.Metadata.Values);

        var findings = _parser.ExtractPayloadFindings(parsed);
        var finding = Assert.Single(findings);
        Assert.Equal(FindingCodes.PayloadNonUrlAction, finding.Code);
        Assert.Equal(FindingCategory.Payload, finding.Category);
        Assert.True(finding.IsVerified);
    }

    [Theory]
    [InlineData("SMSTO:+905551112233:Onay kodu", PayloadType.Sms, "recipient", "+905551112233")]
    [InlineData("TEL:+905551112233", PayloadType.Tel, "phoneNumber", "+905551112233")]
    [InlineData("MAILTO:destek@example.com?subject=Yardim%20Talebi", PayloadType.Mailto, "recipient", "destek@example.com")]
    public void Parse_ActionPayloads_ExtractMetadataAndNonUrlFinding(
        string raw,
        PayloadType expectedType,
        string metaKey,
        string expectedValue)
    {
        var parsed = _parser.Parse(raw);

        Assert.Equal(expectedType, parsed.PayloadType);
        Assert.Equal(expectedValue, parsed.Metadata[metaKey]);

        var findings = _parser.ExtractPayloadFindings(parsed);
        var finding = Assert.Single(findings);
        Assert.Equal(FindingCodes.PayloadNonUrlAction, finding.Code);
        Assert.True(finding.IsVerified);
    }

    [Fact]
    public void Parse_VCard_PlainText_And_Unknown()
    {
        var vcard = _parser.Parse("BEGIN:VCARD\nVERSION:3.0\nFN:Ada Lovelace\nORG:Analytical Engine\nEND:VCARD");
        Assert.Equal(PayloadType.VCard, vcard.PayloadType);
        Assert.Equal("Ada Lovelace", vcard.Metadata["fullName"]);
        Assert.Equal("Analytical Engine", vcard.Metadata["organization"]);

        var plain = _parser.Parse("Masa 12 - Menü Kodu");
        Assert.Equal(PayloadType.PlainText, plain.PayloadType);

        var empty = _parser.Parse("   ");
        Assert.Equal(PayloadType.Unknown, empty.PayloadType);
    }
}
