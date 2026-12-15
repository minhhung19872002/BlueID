using System.Security.Cryptography;
using System.Text;
using BlueID.Application.Auth;
using BlueID.Application.Common;
using BlueID.Application.OAuth;
using BlueID.Domain;
using BlueID.Infrastructure.Security;
using BlueID.Infrastructure.WebAuthn;
using BlueID.Tests.Shared;

namespace BlueID.UnitTests;

public sealed class TotpTests
{
    private static readonly byte[] Sha1Secret = Encoding.ASCII.GetBytes("12345678901234567890");

    // RFC 6238 Appendix B (8 digits).
    [Theory]
    [InlineData(59L, "94287082")]
    [InlineData(1111111109L, "07081804")]
    [InlineData(1111111111L, "14050471")]
    [InlineData(1234567890L, "89005924")]
    [InlineData(2000000000L, "69279037")]
    [InlineData(20000000000L, "65353130")]
    public void Rfc6238_sha1_vectors(long unixTime, string expected) =>
        Totp.Code(Sha1Secret, unixTime / 30, 8).Should().Be(expected);

    [Fact]
    public void Rfc6238_sha256_and_sha512_vectors()
    {
        Totp.Code(Encoding.ASCII.GetBytes("12345678901234567890123456789012"), 59 / 30, 8, HashAlgorithmName.SHA256).Should().Be("46119246");
        Totp.Code(Encoding.ASCII.GetBytes("1234567890123456789012345678901234567890123456789012345678901234"), 59 / 30, 8, HashAlgorithmName.SHA512)
            .Should().Be("90693936");
    }

    // RFC 4226 Appendix D (HOTP, 6 digits).
    [Fact]
    public void Rfc4226_hotp_vectors() =>
        Enumerable.Range(0, 10).Select(c => Totp.Code(Sha1Secret, c)).Should()
            .Equal("755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871", "520489");

    [Fact]
    public void Match_accepts_one_step_either_side_and_nothing_further()
    {
        var now = DateTimeOffset.FromUnixTimeSeconds(1_800_000_000);
        var step = Totp.StepAt(now);
        Totp.Match(Sha1Secret, Totp.Code(Sha1Secret, step), now).Should().Be(step);
        Totp.Match(Sha1Secret, Totp.Code(Sha1Secret, step - 1), now).Should().Be(step - 1);
        Totp.Match(Sha1Secret, Totp.Code(Sha1Secret, step + 1), now).Should().Be(step + 1);
        Totp.Match(Sha1Secret, Totp.Code(Sha1Secret, step - 2), now).Should().BeNull();
        Totp.Match(Sha1Secret, Totp.Code(Sha1Secret, step + 2), now).Should().BeNull();
        var code = Totp.Code(Sha1Secret, step);
        Totp.Match(Sha1Secret, code[..3] + " " + code[3..], now).Should().Be(step, "people type the code with a space");
        Totp.Match(Sha1Secret, "12345a", now).Should().BeNull();
        Totp.Match(Sha1Secret, "", now).Should().BeNull();
    }

    [Fact]
    public void Base32_follows_rfc4648_and_round_trips()
    {
        Base32.Encode(Encoding.ASCII.GetBytes("foobar")).Should().Be("MZXW6YTBOI");
        Base32.Encode(Encoding.ASCII.GetBytes("f")).Should().Be("MY");
        var secret = Totp.NewSecret();
        Base32.Decode(Base32.Encode(secret)).Should().Equal(secret);
        Totp.OtpAuthUri("BlueID", "an@acme.test", secret).Should()
            .StartWith("otpauth://totp/BlueID:an%40acme.test?secret=").And.Contain("&issuer=BlueID&algorithm=SHA1&digits=6&period=30");
    }
}

public sealed class CborTests
{
    // RFC 8949 Appendix A.
    [Theory]
    [InlineData("00", 0L)]
    [InlineData("17", 23L)]
    [InlineData("1818", 24L)]
    [InlineData("1903e8", 1000L)]
    [InlineData("1a000f4240", 1000000L)]
    [InlineData("20", -1L)]
    [InlineData("3903e7", -1000L)]
    public void Integers(string hex, long expected) => Cbor.Decode(Convert.FromHexString(hex)).Should().Be(expected);

    [Fact]
    public void Strings_arrays_maps_and_simple_values()
    {
        Cbor.Decode(Convert.FromHexString("4401020304")).Should().BeEquivalentTo(new byte[] { 1, 2, 3, 4 });
        Cbor.Decode(Convert.FromHexString("6449455446")).Should().Be("IETF");
        Cbor.Decode(Convert.FromHexString("62c3bc")).Should().Be("ü");
        Cbor.Decode(Convert.FromHexString("83010203")).Should().BeEquivalentTo(new List<object?> { 1L, 2L, 3L });
        var map = (CborMap)Cbor.Decode(Convert.FromHexString("a201020304"))!;
        map.Get<long>(1L).Should().Be(2);
        map.Get<long>(3L).Should().Be(4);
        Cbor.Decode(Convert.FromHexString("f4")).Should().Be(false);
        Cbor.Decode(Convert.FromHexString("f5")).Should().Be(true);
        Cbor.Decode(Convert.FromHexString("f6")).Should().BeNull();
    }

    [Theory]
    [InlineData("5f42010243030405ff", "indefinite byte string")]
    [InlineData("9f0102ff", "indefinite array")]
    [InlineData("c074323031332d30332d32315432303a30343a30305a", "tag")]
    [InlineData("f93c00", "half float")]
    [InlineData("fb3ff199999999999a", "double")]
    [InlineData("a201020103", "duplicate map key")]
    [InlineData("0000", "trailing bytes")]
    [InlineData("4401", "truncated byte string")]
    [InlineData("62c328", "invalid UTF-8")]
    [InlineData("a1f502", "boolean map key")]
    [InlineData("1bffffffffffffffff", "integer beyond long")]
    [InlineData("", "empty input")]
    public void Odd_input_is_refused(string hex, string why) =>
        FluentActions.Invoking(() => Cbor.Decode(Convert.FromHexString(hex))).Should().Throw<CborException>(why);

    [Fact]
    public void Deep_nesting_is_refused() =>
        FluentActions.Invoking(() => Cbor.Decode(Enumerable.Repeat((byte)0x81, 40).Append((byte)0x00).ToArray())).Should().Throw<CborException>();

    [Fact]
    public void Huge_declared_length_is_refused_without_allocating() =>
        FluentActions.Invoking(() => Cbor.Decode(Convert.FromHexString("9b7fffffffffffffff"))).Should().Throw<CborException>();
}

public sealed class WebAuthnVerifierTests
{
    private static readonly RelyingParty Rp = new("id.blue.test", "https://id.blue.test:54443");
    private readonly byte[] _challenge = RandomNumberGenerator.GetBytes(32);

    [Theory]
    [InlineData(false, "none")]
    [InlineData(true, "none")]
    [InlineData(false, "packed")]
    [InlineData(true, "packed")]
    public void Good_registration_and_assertion_verify(bool rsa, string fmt)
    {
        using var a = new SoftAuthenticator(rsa);
        var (cd, att) = a.Register(Rp.Id, Rp.Origin, _challenge, fmt);
        var r = WebAuthnVerifier.VerifyRegistration(Rp, _challenge, cd, att, true, false);
        r.CredentialId.Should().Equal(a.CredentialId);
        r.Aaguid.Should().Be(a.Aaguid);
        r.UserVerified.Should().BeTrue();
        r.Format.Should().Be(fmt);

        var challenge2 = RandomNumberGenerator.GetBytes(32);
        var (cd2, ad, sig) = a.Assert(Rp.Id, Rp.Origin, challenge2);
        var assertion = WebAuthnVerifier.VerifyAssertion(Rp, challenge2, a.CredentialId, cd2, ad, sig, r.PublicKey, true);
        assertion.SignCount.Should().Be(a.Counter);
    }

    [Fact]
    public void Full_packed_attestation_with_certificate_verifies()
    {
        using var a = new SoftAuthenticator();
        var (cd, att) = a.Register(Rp.Id, Rp.Origin, _challenge, "packed-x5c");
        WebAuthnVerifier.VerifyRegistration(Rp, _challenge, cd, att, true, requireAttestation: true).AttestationVerified.Should().BeTrue();
    }

    [Fact]
    public void Attestation_required_refuses_none_and_self_attestation()
    {
        using var a = new SoftAuthenticator();
        foreach (var fmt in new[] { "none", "packed" })
        {
            var (cd, att) = a.Register(Rp.Id, Rp.Origin, _challenge, fmt);
            Code(() => WebAuthnVerifier.VerifyRegistration(Rp, _challenge, cd, att, true, true)).Should().Be("attestation_required");
        }
    }

    [Fact]
    public void Broken_registrations_are_refused_with_the_right_reason()
    {
        using var a = new SoftAuthenticator();
        string Reg(Func<SoftAuthenticator, (byte[], byte[])> make, bool uv = true)
        {
            var (cd, att) = make(a);
            return Code(() => WebAuthnVerifier.VerifyRegistration(Rp, _challenge, cd, att, uv, false));
        }

        Reg(x => x.Register(Rp.Id, "https://id.blue.test.evil.example", _challenge)).Should().Be("origin_mismatch");
        Reg(x => x.Register(Rp.Id, "https://id.blue.test", _challenge)).Should().Be("origin_mismatch", "the port is part of the origin");
        Reg(x => x.Register(Rp.Id, Rp.Origin, RandomNumberGenerator.GetBytes(32))).Should().Be("challenge_mismatch");
        Reg(x => x.Register(Rp.Id, Rp.Origin, _challenge, type: "webauthn.get")).Should().Be("client_data_type");
        Reg(x => x.Register(Rp.Id, Rp.Origin, _challenge, crossOrigin: true)).Should().Be("cross_origin");
        Reg(x => x.Register(Rp.Id, Rp.Origin, _challenge, rpIdInAuthData: "blue.test")).Should().Be("rp_id_mismatch");
        Reg(x => x.Register(Rp.Id, Rp.Origin, _challenge, flags: SoftAuthenticator.Uv)).Should().Be("user_not_present");
        Reg(x => x.Register(Rp.Id, Rp.Origin, _challenge, flags: SoftAuthenticator.Up)).Should().Be("user_not_verified");
        Reg(x => x.Register(Rp.Id, Rp.Origin, _challenge, flags: SoftAuthenticator.Up | SoftAuthenticator.Uv | SoftAuthenticator.Bs)).Should().Be("backup_flags_invalid");
        Reg(x => x.Register(Rp.Id, Rp.Origin, _challenge, "packed-badsig")).Should().Be("packed_self_signature_invalid");
        Reg(x => x.Register(Rp.Id, Rp.Origin, _challenge, tamper: ad => [.. ad, 0x00])).Should().Be("authenticator_data_trailing_bytes");
    }

    [Fact]
    public void Broken_assertions_are_refused()
    {
        using var a = new SoftAuthenticator();
        var (cd, att) = a.Register(Rp.Id, Rp.Origin, _challenge);
        var key = WebAuthnVerifier.VerifyRegistration(Rp, _challenge, cd, att, true, false).PublicKey;
        var c = RandomNumberGenerator.GetBytes(32);

        var (cd1, ad1, sig1) = a.Assert(Rp.Id, Rp.Origin, c);
        sig1[^1] ^= 0x01;
        Code(() => WebAuthnVerifier.VerifyAssertion(Rp, c, a.CredentialId, cd1, ad1, sig1, key, true)).Should().BeOneOf("signature_invalid");

        var (cd2, ad2, sig2) = a.Assert("evil.test", Rp.Origin, c);
        Code(() => WebAuthnVerifier.VerifyAssertion(Rp, c, a.CredentialId, cd2, ad2, sig2, key, true)).Should().Be("rp_id_mismatch");

        var (cd3, ad3, sig3) = a.Assert(Rp.Id, Rp.Origin, c, flags: SoftAuthenticator.Up);
        Code(() => WebAuthnVerifier.VerifyAssertion(Rp, c, a.CredentialId, cd3, ad3, sig3, key, true)).Should().Be("user_not_verified");
        WebAuthnVerifier.VerifyAssertion(Rp, c, a.CredentialId, cd3, ad3, sig3, key, false).UserVerified.Should().BeFalse("UV is optional for a second factor");

        var (cd4, ad4, sig4) = a.Assert(Rp.Id, Rp.Origin, c, type: "webauthn.create");
        Code(() => WebAuthnVerifier.VerifyAssertion(Rp, c, a.CredentialId, cd4, ad4, sig4, key, true)).Should().Be("client_data_type");

        // Another key signing for the same credential id.
        using var other = new SoftAuthenticator();
        var (cd5, ad5, sig5) = other.Assert(Rp.Id, Rp.Origin, c);
        Code(() => WebAuthnVerifier.VerifyAssertion(Rp, c, a.CredentialId, cd5, ad5, sig5, key, true)).Should().Be("signature_invalid");
    }

    [Fact]
    public void Counter_must_grow_unless_both_are_zero()
    {
        WebAuthnVerifier.CounterAcceptable(0, 0).Should().BeTrue();
        WebAuthnVerifier.CounterAcceptable(5, 6).Should().BeTrue();
        WebAuthnVerifier.CounterAcceptable(5, 5).Should().BeFalse();
        WebAuthnVerifier.CounterAcceptable(5, 0).Should().BeFalse();
        WebAuthnVerifier.CounterAcceptable(0, 3).Should().BeTrue();
    }

    [Fact]
    public void Unsupported_or_weak_keys_are_refused()
    {
        using var p384 = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var p = p384.ExportParameters(false);
        var key = CborWriter.Encode(new List<KeyValuePair<object, object?>> { new(1L, 2L), new(3L, -35L), new(-1L, 2L), new(-2L, p.Q.X!), new(-3L, p.Q.Y!) });
        Code(() => Cose.Algorithm(key)).Should().Be("cose_algorithm_unsupported");
        using var small = RSA.Create(1024);
        Code(() => Cose.Algorithm(Cose.FromRsa(small))).Should().Be("cose_rsa_too_small");
        var offCurve = CborWriter.Encode(new List<KeyValuePair<object, object?>>
            { new(1L, 2L), new(3L, -7L), new(-1L, 1L), new(-2L, new byte[32]), new(-3L, Enumerable.Repeat((byte)1, 32).ToArray()) });
        Code(() => Cose.Algorithm(offCurve)).Should().Be("cose_point_invalid");
    }

    private static string Code(Action a)
    {
        try
        {
            a();
            return "accepted";
        }
        catch (WebAuthnException ex)
        {
            return ex.Code;
        }
    }
}

public sealed class PasswordRuleTests
{
    private static readonly PasswordPolicy Defaults = new();

    private static string[] Codes(string pw, PasswordPolicy? policy = null, User? user = null) =>
        PasswordRules.Check(pw, policy ?? Defaults, user).Select(e => e.Code).ToArray();

    [Fact]
    public void Length_is_counted_in_characters_people_see()
    {
        Codes("short").Should().Equal("password_too_short");
        Codes("plenty of words here").Should().BeEmpty();
        // Grapheme clusters, not UTF-16 units: 11 emoji are 11 characters.
        Codes(string.Concat(Enumerable.Repeat("👍🏽", 11))).Should().Equal("password_too_short");
        Codes(new string('x', 300) + "y").Should().Equal("password_too_long");
        Codes("ten chars!", new PasswordPolicy { MinLength = 4 }).Should().BeEmpty("the floor is 8 whatever the tenant sets");
        Codes("seven77", new PasswordPolicy { MinLength = 4 }).Should().Equal("password_too_short");
    }

    [Fact]
    public void Common_and_breached_passwords_are_refused_also_with_a_suffix()
    {
        PasswordBlocklist.Count.Should().BeGreaterThan(40_000);
        Codes("password1234").Should().Contain("password_common");
        Codes("Password2026!").Should().Contain("password_common", "a listed word plus digits and symbols is still listed");
        Codes("iloveyou123456").Should().Contain("password_common");
        Codes("anhyeuem123").Should().BeEquivalentTo(["password_too_short"]);
        Codes("anhyeuem123456").Should().Contain("password_common", "Vietnamese favourites are listed too");
        Codes("password1234", new PasswordPolicy { BlocklistEnabled = false }).Should().BeEmpty();
    }

    [Fact]
    public void Own_name_and_classes()
    {
        var user = new User { UserPrincipalName = "nguyen.van.an@acme.test", DisplayName = "Nguyễn Văn An" };
        Codes("nguyen-is-my-pass", user: user).Should().Contain("password_contains_name");
        Codes("long enough phrase", new PasswordPolicy { RequireClasses = 3 }).Should().Contain("password_too_few_classes");
        Codes("Long enough phrase 7", new PasswordPolicy { RequireClasses = 3 }).Should().BeEmpty();
    }

    [Fact]
    public void The_organisations_banned_words_are_found_through_case_swaps_and_punctuation()
    {
        // Contract 1.40, docs/00 D87, docs/13 row 4e.
        var policy = new PasswordPolicy { BannedWords = ["BlueStar", "Hà Nội"] };
        Codes("Bluestar2026 rocks", policy).Should().Contain("password_banned_word");
        Codes("my b1ue-$tar phrase", policy).Should().Contain("password_banned_word", "1→l, $→s, the hyphen is ignored");
        Codes("trip to hanoi again", policy).Should().BeEmpty("Hà Nội folds to hànội, not hanoi: accents are kept (a different word)");
        Codes("going to hà nội soon", policy).Should().Contain("password_banned_word");
        Codes("Bluestar2026 rocks").Should().BeEmpty("no list, no refusal");

        BannedWords.Clean(["  Acme  ", "ACME", "a-c-m-e corp"]).Should().Equal("Acme", "a-c-m-e corp");
        FluentActions.Invoking(() => BannedWords.Clean(["abc"])).Should().Throw<ValidationFailedException>();
        FluentActions.Invoking(() => BannedWords.Clean(Enumerable.Range(0, 1001).Select(i => "word" + i))).Should().Throw<ValidationFailedException>();
    }
}

public sealed class AssuranceTests
{
    [Fact]
    public void Amr_and_acr_follow_rfc8176_and_the_contract()
    {
        SignInFinisherAmr(["pwd"], []).Should().BeEquivalentTo(["pwd"]);
        SignInFinisherAmr(["pwd"], ["otp"]).Should().BeEquivalentTo(["pwd", "otp", "mfa"]);
        SignInFinisherAmr(["pwd"], ["hwk"]).Should().BeEquivalentTo(["pwd", "hwk", "mfa"]);
        SignInFinisherAmr(["hwk", "user"], []).Should().BeEquivalentTo(["hwk", "user", "mfa"]);
        SignInFinisherAmr(["hwk"], []).Should().BeEquivalentTo(["hwk"], "a key without user verification is one factor");
        TokenClaims.AcrOf(["pwd"]).Should().Be(TokenClaims.AcrSingleFactor);
        TokenClaims.AcrOf(["pwd", "otp", "mfa"]).Should().Be(TokenClaims.AcrMultiFactor);
        TokenClaims.AcrOf(["hwk", "user", "mfa"]).Should().Be(TokenClaims.AcrPhishingResistant);
        TokenClaims.Satisfies(["pwd", "otp", "mfa"], TokenClaims.AcrMultiFactor).Should().BeTrue();
        TokenClaims.Satisfies(["pwd", "otp", "mfa"], TokenClaims.AcrPhishingResistant).Should().BeFalse();
        TokenClaims.Satisfies(["hwk", "user", "mfa"], TokenClaims.AcrMultiFactor).Should().BeTrue();
        TokenClaims.Satisfies(["pwd"], TokenClaims.AcrMultiFactor).Should().BeFalse();
    }

    [Fact]
    public void Recovery_codes_are_ten_distinct_codes_of_about_fifty_bits()
    {
        var codes = MfaService.NewRecoveryCodes();
        codes.Should().HaveCount(10).And.OnlyHaveUniqueItems();
        codes.Should().AllSatisfy(c => c.Should().MatchRegex("^[a-hjkmnp-z2-9]{5}-[a-hjkmnp-z2-9]{5}$"));
    }

    // SignInFinisher lives in the Web project; the rule is mirrored here through the Application-level helper.
    private static string[] SignInFinisherAmr(string[] first, string[] second) => AmrRules.Combine(first, second);
}
