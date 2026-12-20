using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using LinearJeph.Lof;
using Xunit;

namespace LinearJeph.Lof.Tests;

public class MoneyTests
{
    [Fact] public void AddOverflowThrows() => Assert.Throws<OverflowException>(() => Money.Add(long.MaxValue, 1));
    [Fact] public void SubOverflowThrows() => Assert.Throws<OverflowException>(() => Money.Sub(long.MinValue, 1));
    [Fact] public void MulOverflowThrows() => Assert.Throws<OverflowException>(() => Money.Mul(long.MaxValue, 2));
    [Fact] public void AddWorks() => Assert.Equal(1235, Money.Add(1230, 5));
    [Fact] public void FormatMinValue() => Assert.StartsWith("-92233720368547758.08", Money.Format(long.MinValue));
    [Fact] public void FeeOverflowThrows() => Assert.Throws<OverflowException>(() => Money.FeeBps(long.MaxValue, 10000));
    [Fact] public void AllocateZeroRatiosThrows() => Assert.Throws<ArgumentException>(() => Money.Allocate(10, 0, 0));
    [Fact] public void AllocateNegativeThrows() => Assert.Throws<ArgumentException>(() => Money.Allocate(-1, 1, 1));
    [Fact] public void ParseTooLongThrows() => Assert.ThrowsAny<Exception>(() => Money.Parse("12345678901234567"));
    [Fact] public void ParseUnicodeDigitsRejected() => Assert.False(Money.TryParse("١٢", out _));
}

public class IdentifierTests
{
    [Fact] public void MaskUnknownKindThrows() => Assert.Throws<ArgumentException>(() => Identifiers.Mask("ip", "1.2.3.4"));
    [Fact] public void UnknownKindThrows() => Assert.Throws<ArgumentException>(() => Identifiers.Normalize("passport", "x"));
    [Fact] public void IsTokenRejectsShortAndUpper() { Assert.False(Identifiers.IsToken("lofh1_abc")); Assert.False(Identifiers.IsToken("lofh1_" + new string('A', 64))); Assert.False(Identifiers.IsToken(null)); }
    [Fact] public void Ipv4LeadingZeroRejected() => Assert.Throws<ArgumentException>(() => Identifiers.Normalize("ip", "01.2.3.4"));
    [Fact] public void Ipv6DoubleCompressionRejected() => Assert.Throws<ArgumentException>(() => Identifiers.Normalize("ip", "1::2::3"));
    [Fact] public void Ipv6Loopback() => Assert.Equal("::1", Identifiers.Normalize("ip", "0:0:0:0:0:0:0:1"));
    [Fact] public void DeviceTooLongRejected() => Assert.Throws<ArgumentException>(() => Identifiers.Normalize("device", new string('x', 257)));
    [Fact] public void EmailTwoAtsRejected() => Assert.Throws<ArgumentException>(() => Identifiers.Normalize("email", "a@b@c.com"));
    [Fact] public void NubanBadSerialThrows() => Assert.Throws<ArgumentException>(() => Nuban.CheckDigit("058", "12"));
    [Fact] public void NubanCheckDigitMatches() => Assert.Equal(5, Nuban.CheckDigit("058", "012345678"));
}

public class CryptoTests
{
    // Produced by the Java SDK (LofCrypto.hashPin) and by Python hashlib.pbkdf2_hmac: cross-verified.
    private const string JavaHash = "pbkdf2-sha256$600000$hLFuBqBXkMRmcM+lieplZw==$Ddc8cKbgTuDy1OBMZeZHgfBg/+QcgyWtH10KRSBdhKM=";
    private const string SharedHash = "pbkdf2-sha256$600000$AAECAwQFBgcICQoLDA0ODw==$k5IuOfF746yC7knkG2ibL4Jf/LmxjGRAY1DJK0+jxZw=";
    private const string JavaSealed = "lofe1.LwX3wWMeIb1Ec7Ay.3I2wkQ/wGjHwTsYhI5LscZczfrOloV6gYAM=";
    private static byte[] Key => Enumerable.Range(0, 32).Select(i => (byte)i).ToArray();

    [Fact] public void PinRoundTrip() { var h = LofCrypto.HashPin("4821"); Assert.StartsWith("pbkdf2-sha256$600000$", h); Assert.True(LofCrypto.VerifyPin("4821", h)); Assert.False(LofCrypto.VerifyPin("4822", h)); }
    [Fact] public void PinSaltsDiffer() => Assert.NotEqual(LofCrypto.HashPin("1234"), LofCrypto.HashPin("1234"));
    [Fact] public void VerifiesJavaProducedHash() => Assert.True(LofCrypto.VerifyPin("héllo-PIN-9", JavaHash));
    [Fact] public void VerifiesSharedKnownAnswer() => Assert.True(LofCrypto.VerifyPin("123456", SharedHash));
    [Fact] public void KnownAnswerWrongPin() => Assert.False(LofCrypto.VerifyPin("123457", SharedHash));
    [Fact] public void ScryptHashRejected() => Assert.False(LofCrypto.VerifyPin("1234", "scrypt$32768$8$1$c2FsdA==$aGFzaA=="));
    [Fact] public void HugeIterationRejected() => Assert.False(LofCrypto.VerifyPin("1234", "pbkdf2-sha256$99999999$AAAA$AAAA"));
    [Fact] public void MalformedBase64Rejected() => Assert.False(LofCrypto.VerifyPin("1234", "pbkdf2-sha256$600000$!!$!!"));
    [Fact] public void EmptyPinThrows() => Assert.Throws<ArgumentException>(() => LofCrypto.HashPin(""));
    [Fact] public void OpensJavaSealed() => Assert.Equal("hello kobo", System.Text.Encoding.UTF8.GetString(LofCrypto.Open(Key, JavaSealed, "aad"u8.ToArray())));
    [Fact] public void SealRoundTrip() { var s = LofCrypto.Seal(Key, "x"u8.ToArray(), "a"u8.ToArray()); Assert.StartsWith("lofe1.", s); Assert.Equal("x"u8.ToArray(), LofCrypto.Open(Key, s, "a"u8.ToArray())); }
    [Fact] public void SealWrongAadFails() { var s = LofCrypto.Seal(Key, "x"u8.ToArray(), "a"u8.ToArray()); var e = Assert.Throws<LofException>(() => LofCrypto.Open(Key, s, "b"u8.ToArray())); Assert.Equal("decrypt_failed", e.Code); }
    [Fact] public void SealTamperFails() { var s = LofCrypto.Seal(Key, "secret"u8.ToArray()); var i = s.LastIndexOf('.') + 2; var t = s[..i] + (s[i] == 'A' ? "B" : "A") + s[(i + 1)..]; Assert.Throws<LofException>(() => LofCrypto.Open(Key, t)); }
    [Fact] public void SealWrongKeyFails() { var s = LofCrypto.Seal(Key, "x"u8.ToArray()); var k2 = Key; k2[0] ^= 1; Assert.Throws<LofException>(() => LofCrypto.Open(k2, s)); }
    [Fact] public void SealShortKeyThrows() => Assert.Throws<ArgumentException>(() => LofCrypto.Seal(new byte[16], "x"u8.ToArray()));
    [Fact] public void OpenMalformedFails() => Assert.Throws<LofException>(() => LofCrypto.Open(Key, "nope"));
    [Fact] public void WebhookMultipleV1() { var h = LofCrypto.SignWebhook("s", "b", 100); Assert.True(LofCrypto.VerifyWebhook("s", "b", "v1=00," + h, 100)); }
    [Fact] public void WebhookMissingTimestamp() => Assert.False(LofCrypto.VerifyWebhook("s", "b", "v1=00", 100));
    [Fact] public void WebhookClientAlias() { var h = LofCrypto.SignWebhook("s", "b", 100); Assert.True(LofClient.WebhooksApi.Verify("s", "b", h, 150)); }
}

public class ExtrasTests
{
    private sealed class Dto { [JsonConverter(typeof(KoboJsonConverter))] public long AmountKobo { get; set; } }
    private sealed class BadEntity { public decimal Balance { get; set; } public double FeeRate { get; set; } public string Name { get; set; } = ""; public long OkKobo { get; set; } }

    [Fact] public void KoboConverterAcceptsInteger() => Assert.Equal(1230, JsonSerializer.Deserialize<Dto>("{\"AmountKobo\":1230}")!.AmountKobo);
    [Fact] public void KoboConverterRejectsFraction() => Assert.Throws<JsonException>(() => JsonSerializer.Deserialize<Dto>("{\"AmountKobo\":12.5}"));
    [Fact] public void KoboConverterRejectsString() => Assert.Throws<JsonException>(() => JsonSerializer.Deserialize<Dto>("{\"AmountKobo\":\"12\"}"));
    [Fact] public void KoboConverterWritesInteger() => Assert.Equal("{\"AmountKobo\":5}", JsonSerializer.Serialize(new Dto { AmountKobo = 5 }));
    [Fact] public void MoneyGuardRejectsFloatKobo() => Assert.Throws<ArgumentException>(() => MoneyGuard.AssertNoFloatMoney(JsonNode.Parse("{\"a\":{\"amount_kobo\":10.5}}")));
    [Fact] public void MoneyGuardAllowsIntegers() => MoneyGuard.AssertNoFloatMoney(JsonNode.Parse("{\"amount_kobo\":1050,\"score\":0.5}"));
    [Fact] public void MoneyGuardRejectsDecimalInArray() => Assert.Throws<ArgumentException>(() => MoneyGuard.AssertNoFloatMoney(JsonNode.Parse("[{\"balance_kobo\":1.0e3}]")));
    [Fact] public void MoneyAuditFindsFloatMoney()
    {
        var f = MoneyAudit.FindFloatMoney(typeof(ExtrasTests).Assembly).Where(x => x.Type.Contains("BadEntity")).Select(x => x.Member).OrderBy(x => x).ToList();
        Assert.Equal(new[] { "Balance", "FeeRate" }, f);
    }
    [Fact] public void RedactorScrubsEverything()
    {
        var s = PiiRedactor.Redact("bvn 22212345678 phone 08031234567 mail ada@example.ng key ljk_" + "abcdefgh12345678 card 4111111111111111");
        Assert.DoesNotContain("22212345678", s); Assert.DoesNotContain("08031234567", s); Assert.DoesNotContain("ada@", s);
        Assert.DoesNotContain("abcdefgh12345678", s); Assert.DoesNotContain("4111111111111111", s);
    }
    [Fact] public void RedactorLeavesPlainText() => Assert.Equal("transfer ok id=abc", PiiRedactor.Redact("transfer ok id=abc"));
    [Fact] public void RedactorIdempotent() { var a = PiiRedactor.Redact("x 22212345678"); Assert.Equal(a, PiiRedactor.Redact(a)); }
    [Fact] public void RedactorScrubsJwt() => Assert.Contains("[jwt-redacted]", PiiRedactor.Redact("t eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcdefghijk"));
}
