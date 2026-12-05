using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography.Xml;
using System.Text;
using System.Web;
using System.Xml;
using BlueID.Application.Apps;
using BlueID.Application.Federation;
using BlueID.Domain;

namespace BlueID.UnitTests;

/// <summary>
/// docs/00 D51: encrypted assertions (decrypted only inside a verified Response, RSA-OAEP only), the HTTP-Redirect signature, Single
/// Logout messages, and the metadata that announces them.
/// </summary>
public sealed class SamlLogoutAndEncryptionTests
{
    private const string Idp = "https://idp.doitac.test/realms/doitac";
    private const string Sp = "https://id.test/federation/saml/metadata";
    private const string Acs = "https://id.test/federation/saml/acs";
    private const string RequestId = "_req123";
    private static readonly DateTimeOffset Now = new(2026, 12, 5, 10, 0, 0, TimeSpan.Zero);
    private static readonly X509Certificate2 IdpCert = MakeCert("CN=idp");
    private static readonly X509Certificate2 SpCert = MakeCert("CN=sp");
    private static readonly X509Certificate2 OtherCert = MakeCert("CN=other");

    private static X509Certificate2 MakeCert(string name)
    {
        using var rsa = RSA.Create(2048);
        var req = new CertificateRequest(name, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        return req.CreateSelfSigned(Now.AddDays(-1), Now.AddYears(1));
    }

    private static SamlExpectation Expect(params RSA[] keys) => new(Idp, [IdpCert], Sp, Acs, RequestId, Now, keys.Length == 0 ? null : keys);

    private static string AssertionXml(string id = "_a1") =>
        $"""<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="{id}" Version="2.0" IssueInstant="2026-12-05T10:00:00Z"><saml:Issuer>{Idp}</saml:Issuer><saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:2.0:nameid-format:persistent" NameQualifier="{Idp}" SPNameQualifier="{Sp}">an.nguyen</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData InResponseTo="{RequestId}" Recipient="{Acs}" NotOnOrAfter="2026-12-05T10:05:00Z"/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotBefore="2026-12-05T09:59:00Z" NotOnOrAfter="2026-12-05T10:05:00Z"><saml:AudienceRestriction><saml:Audience>{Sp}</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AuthnStatement AuthnInstant="2026-12-05T10:00:00Z" SessionIndex="idx-77"><saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement><saml:AttributeStatement><saml:Attribute Name="email"><saml:AttributeValue>an.nguyen@doitac.test</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion>""";

    private static XmlDocument ResponseDoc(string inner) => Doc(
        $"""<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_resp1" Version="2.0" IssueInstant="2026-12-05T10:00:00Z" Destination="{Acs}" InResponseTo="{RequestId}"><saml:Issuer>{Idp}</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>{inner}</samlp:Response>""");

    private static XmlDocument Doc(string xml)
    {
        var d = new XmlDocument { PreserveWhitespace = true };
        d.LoadXml(xml);
        return d;
    }

    private static void Sign(XmlDocument doc, XmlElement element, X509Certificate2? cert = null)
    {
        var signed = new SignedXml(element) { SigningKey = (cert ?? IdpCert).GetRSAPrivateKey() };
        signed.SignedInfo!.CanonicalizationMethod = SignedXml.XmlDsigExcC14NTransformUrl;
        signed.SignedInfo.SignatureMethod = SignedXml.XmlDsigRSASHA256Url;
        var reference = new Reference("#" + element.GetAttribute("ID")) { DigestMethod = SignedXml.XmlDsigSHA256Url };
        reference.AddTransform(new XmlDsigEnvelopedSignatureTransform());
        reference.AddTransform(new XmlDsigExcC14NTransform());
        signed.AddReference(reference);
        signed.ComputeSignature();
        element.InsertAfter(doc.ImportNode(signed.GetXml(), true), element.GetElementsByTagName("Issuer", SamlResponseValidator.Assertion)[0]);
    }

    private static string B64(XmlDocument d) => Convert.ToBase64String(Encoding.UTF8.GetBytes(d.OuterXml));

    /// <summary>A Response holding the (signed) assertion encrypted to the SP; the Response itself signed unless told otherwise.</summary>
    private static XmlDocument EncryptedResponse(SamlEncryptionMethod method = SamlEncryptionMethod.Aes256Gcm, bool signResponse = true, string? encrypted = null)
    {
        var a = Doc(AssertionXml());
        Sign(a, a.DocumentElement!);
        var d = ResponseDoc(encrypted ?? SamlEncryption.Encrypt(a.OuterXml, SpCert, method));
        if (signResponse)
        {
            Sign(d, d.DocumentElement!);
        }

        return d;
    }

    private static string Refused(XmlDocument d, SamlExpectation e)
    {
        var act = () => SamlResponseValidator.Validate(B64(d), e);
        return act.Should().Throw<SamlException>().Which.Code;
    }

    [Theory]
    [InlineData(SamlEncryptionMethod.Aes256Gcm)]
    [InlineData(SamlEncryptionMethod.Aes256Cbc)]
    public void An_encrypted_assertion_in_a_signed_response_is_read_with_the_sp_key(SamlEncryptionMethod method)
    {
        using var other = OtherCert.GetRSAPrivateKey()!;
        using var sp = SpCert.GetRSAPrivateKey()!;
        var a = SamlResponseValidator.Validate(B64(EncryptedResponse(method)), Expect(other, sp));
        a.Encrypted.Should().BeTrue();
        a.NameId.Should().Be("an.nguyen");
        a.SessionIndex.Should().Be("idx-77");
        a.NameIdFormat.Should().Be("urn:oasis:names:tc:SAML:2.0:nameid-format:persistent");
        a.NameQualifier.Should().Be(Idp);
        a.SpNameQualifier.Should().Be(Sp);
        a.Attributes["email"].Should().Equal("an.nguyen@doitac.test");
    }

    [Fact]
    public void Encryption_is_refused_without_a_verified_response_signature()
    {
        using var sp = SpCert.GetRSAPrivateKey()!;
        // Only the assertion inside is signed: the ciphertext itself is unauthenticated (CBC padding oracle) — never decrypted.
        Refused(EncryptedResponse(signResponse: false), Expect(sp)).Should().Be("saml_encrypted_assertion_unsigned");
        // Signed by someone else.
        var d = EncryptedResponse(signResponse: false);
        Sign(d, d.DocumentElement!, OtherCert);
        Refused(d, Expect(sp)).Should().Be("saml_signature_invalid");
        // A changed ciphertext breaks the Response signature before decryption is tried.
        var t = EncryptedResponse();
        var value = (XmlElement)t.GetElementsByTagName("CipherValue", SamlEncryption.XmlEnc)[1]!;
        var bytes = Convert.FromBase64String(value.InnerText);
        bytes[^20] ^= 1;
        value.InnerText = Convert.ToBase64String(bytes);
        Refused(t, Expect(sp)).Should().Be("saml_signature_invalid");
    }

    [Fact]
    public void Without_sp_keys_or_with_the_wrong_key_an_encrypted_assertion_is_refused()
    {
        Refused(EncryptedResponse(), Expect()).Should().Be("saml_encrypted_assertion_unsupported");
        using var other = OtherCert.GetRSAPrivateKey()!;
        Refused(EncryptedResponse(), Expect(other)).Should().Be("saml_decryption_failed");
    }

    [Fact]
    public void Rsa_pkcs1_v15_key_transport_is_refused()
    {
        using var sp = SpCert.GetRSAPrivateKey()!;
        var encrypted = Handmade(SpCert, "http://www.w3.org/2001/04/xmlenc#rsa-1_5", RSAEncryptionPadding.Pkcs1, digest: null, mgf: null, sibling: false);
        Refused(EncryptedResponse(encrypted: encrypted), Expect(sp)).Should().Be("saml_encryption_algorithm");
    }

    [Fact]
    public void Xmlenc11_oaep_with_sha256_and_a_sibling_encrypted_key_is_read()
    {
        using var sp = SpCert.GetRSAPrivateKey()!;
        var encrypted = Handmade(SpCert, SamlEncryption.RsaOaep, RSAEncryptionPadding.OaepSHA256, SignedXml.XmlDsigSHA256Url, SamlEncryption.Mgf1Sha256,
            sibling: true);
        SamlResponseValidator.Validate(B64(EncryptedResponse(encrypted: encrypted)), Expect(sp)).NameId.Should().Be("an.nguyen");
        // A digest/MGF pair .NET cannot do is refused, not misread.
        var mixed = Handmade(SpCert, SamlEncryption.RsaOaep, RSAEncryptionPadding.OaepSHA256, SignedXml.XmlDsigSHA256Url, SamlEncryption.Mgf1Sha1, sibling: false);
        Refused(EncryptedResponse(encrypted: mixed), Expect(sp)).Should().Be("saml_encryption_algorithm");
    }

    [Fact]
    public void Decrypted_content_must_be_exactly_one_valid_assertion()
    {
        using var sp = SpCert.GetRSAPrivateKey()!;
        var a = Doc(AssertionXml());
        Sign(a, a.DocumentElement!);
        var two = SamlEncryption.Encrypt(a.OuterXml + AssertionXml("_a2"), SpCert, SamlEncryptionMethod.Aes256Gcm);
        Refused(EncryptedResponse(encrypted: two), Expect(sp)).Should().Be("saml_assertion_count");
        // An assertion whose own signature was made by another key fails even inside a good Response signature.
        var forged = Doc(AssertionXml());
        Sign(forged, forged.DocumentElement!, OtherCert);
        Refused(EncryptedResponse(encrypted: SamlEncryption.Encrypt(forged.OuterXml, SpCert, SamlEncryptionMethod.Aes256Gcm)), Expect(sp))
            .Should().Be("saml_signature_invalid");
        // Something else than an assertion.
        var notAssertion = SamlEncryption.Encrypt("<x xmlns=\"urn:x\"/>", SpCert, SamlEncryptionMethod.Aes256Gcm);
        Refused(EncryptedResponse(encrypted: notAssertion), Expect(sp)).Should().Be("saml_assertion_count");
        // A DTD smuggled into the plaintext.
        var dtd = SamlEncryption.Encrypt("<!DOCTYPE x [<!ENTITY e \"boom\">]>" + AssertionXml(), SpCert, SamlEncryptionMethod.Aes256Gcm);
        Refused(EncryptedResponse(encrypted: dtd), Expect(sp)).Should().Be("saml_decryption_failed");
    }

    [Fact]
    public void The_idp_response_encrypted_for_an_sp_is_read_by_the_sp_validator()
    {
        var app = new SamlApplication { EntityId = Sp, AcsUrl = Acs, EncryptionMethod = SamlEncryptionMethod.Aes256Gcm };
        var user = new User { UserPrincipalName = "an@doitac.test", DisplayName = "An" };
        var input = new SamlIdpMessages.ResponseInput(Idp, app, Acs, RequestId, user, Guid.NewGuid(), Now, false, [("email", ["an@doitac.test"])], Now);
        var b64 = SamlIdpMessages.Response(input, IdpCert, SpCert);
        Encoding.UTF8.GetString(Convert.FromBase64String(b64)).Should().NotContain("an@doitac.test", "the assertion travels encrypted");
        using var sp = SpCert.GetRSAPrivateKey()!;
        var a = SamlResponseValidator.Validate(b64, Expect(sp));
        a.NameId.Should().Be("an@doitac.test");
        a.Encrypted.Should().BeTrue();
        a.SessionIndex.Should().StartWith("_");
    }

    [Fact]
    public void Redirect_binding_signatures_cover_the_parameters_as_sent()
    {
        using var key = SpCert.GetRSAPrivateKey()!;
        var url = SamlBinding.RedirectUrl("https://idp.example/slo?tenant=a", "SAMLRequest", "<x/>", "relay & state", key);
        var query = new Uri(url).Query;
        SamlBinding.VerifyRedirect(query, "SAMLRequest", [OtherCert, SpCert]).Should().BeTrue();
        SamlBinding.VerifyRedirect(SamlBinding.RedirectUrl("https://x", "SAMLRequest", "<x/>", "r", null), "SAMLRequest", [SpCert]).Should().BeFalse();

        var act = () => SamlBinding.VerifyRedirect(query.Replace("RelayState=relay", "RelayState=other", StringComparison.Ordinal), "SAMLRequest", [SpCert]);
        act.Should().Throw<SamlException>().Which.Code.Should().Be("saml_signature_invalid");
        act = () => SamlBinding.VerifyRedirect(query, "SAMLRequest", [OtherCert]);
        act.Should().Throw<SamlException>().Which.Code.Should().Be("saml_signature_invalid");
        act = () => SamlBinding.VerifyRedirect(query + "&RelayState=again", "SAMLRequest", [SpCert]);
        act.Should().Throw<SamlException>().Which.Code.Should().Be("saml_signature_invalid");
        // SHA-1 is not taken.
        var sha1 = query.Replace(HttpUtility.UrlEncode(SamlBinding.RsaSha256).Replace("%3a", "%3A", StringComparison.Ordinal).Replace("%2f", "%2F", StringComparison.Ordinal),
            Uri.EscapeDataString(SignedXml.XmlDsigRSASHA1Url), StringComparison.Ordinal);
        sha1.Should().NotBe(query);
        act = () => SamlBinding.VerifyRedirect(sha1, "SAMLRequest", [SpCert]);
        act.Should().Throw<SamlException>().Which.Code.Should().Be("saml_signature_algorithm");
        // Reading it back.
        SamlBinding.ReadRedirect(HttpUtility.ParseQueryString(query)["SAMLRequest"])!.DocumentElement!.LocalName.Should().Be("x");
    }

    [Fact]
    public void Logout_messages_round_trip_and_are_checked_on_receipt()
    {
        var xml = SamlLogout.Request("_l1", Sp, "https://idp.example/slo", "an.nguyen", "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent", Idp, Sp, "idx-77", Now);
        var m = SamlLogout.Parse(Doc(xml))!;
        m.IsRequest.Should().BeTrue();
        m.Issuer.Should().Be(Sp);
        m.NameId.Should().Be("an.nguyen");
        m.SessionIndexes.Should().Equal("idx-77");
        Doc(xml).DocumentElement!.SelectSingleNode("//*[local-name()='NameID']/@NameQualifier")!.Value.Should().Be(Idp);
        SamlLogout.CheckReceived(m, "https://idp.example/slo", Now);
        var act = () => SamlLogout.CheckReceived(m, "https://elsewhere.example/slo", Now);
        act.Should().Throw<SamlException>().Which.Code.Should().Be("saml_destination");
        act = () => SamlLogout.CheckReceived(m, "https://idp.example/slo", Now.AddMinutes(10));
        act.Should().Throw<SamlException>().Which.Code.Should().Be("saml_expired");

        var r = SamlLogout.Parse(Doc(SamlLogout.Response("_r1", Idp, Acs, "_l1", SamlLogout.Success, Now)))!;
        r.IsRequest.Should().BeFalse();
        r.InResponseTo.Should().Be("_l1");
        r.Success.Should().BeTrue();
        SamlLogout.Parse(Doc(SamlLogout.Response("_r2", Idp, Acs, "_l1", SamlLogout.Requester, Now)))!.Success.Should().BeFalse();
        SamlLogout.Parse(Doc("<samlp:LogoutRequest xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" ID=\"_x\"/>")).Should().BeNull("no Issuer");
        SamlLogout.Parse(Doc("<samlp:AuthnRequest xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" ID=\"_x\"/>")).Should().BeNull();
    }

    [Fact]
    public void Post_binding_signatures_sit_in_the_root_only()
    {
        var d = Doc(SamlLogout.Request("_l2", Sp, "https://idp.example/slo", "an", null, null, null, null, Now));
        SamlBinding.VerifyPost(d, [IdpCert]).Should().BeFalse();
        Sign(d, d.DocumentElement!);
        SamlBinding.VerifyPost(d, [OtherCert, IdpCert]).Should().BeTrue();
        var act = () => SamlBinding.VerifyPost(d, [OtherCert]);
        act.Should().Throw<SamlException>().Which.Code.Should().Be("saml_signature_invalid");
        // Changing the NameID after signing.
        var changed = Doc(d.OuterXml);
        changed.GetElementsByTagName("NameID", SamlResponseValidator.Assertion)[0]!.InnerText = "someone.else";
        act = () => SamlBinding.VerifyPost(changed, [IdpCert]);
        act.Should().Throw<SamlException>().Which.Code.Should().Be("saml_signature_invalid");
    }

    [Fact]
    public void Metadata_announces_keys_and_single_logout_both_ways()
    {
        var sp = SamlMessages.SpMetadata(Sp, Acs, "https://id.test/federation/saml/slo", [SpCert]);
        var read = SamlMessages.ReadSpMetadata(sp);
        read.EntityId.Should().Be(Sp);
        read.AcsUrl.Should().Be(Acs);
        read.SloUrl.Should().Be("https://id.test/federation/saml/slo");
        read.SigningCertificate.Should().Be(Convert.ToBase64String(SpCert.RawData));
        read.EncryptionCertificate.Should().Be(Convert.ToBase64String(SpCert.RawData));

        var idp = SamlIdpMessages.Metadata(Idp, "https://id.test/saml/t/sso", [IdpCert], "https://id.test/saml/t/slo")
            .Replace("WantAuthnRequestsSigned=\"false\"", "WantAuthnRequestsSigned=\"true\"", StringComparison.Ordinal);
        var m = SamlMessages.ReadIdpMetadata(idp);
        m.SloUrl.Should().Be("https://id.test/saml/t/slo");
        m.WantsSignedRequests.Should().BeTrue();
        SamlMessages.ParseIdpMetadata(idp).SsoUrl.Should().Be("https://id.test/saml/t/sso");
    }

    [Fact]
    public void A_signed_authn_request_verifies_with_the_sp_certificate()
    {
        using var key = SpCert.GetRSAPrivateKey()!;
        var (url, id) = SamlMessages.AuthnRequest("https://idp.example/sso", Sp, Acs, "relay", Now, key);
        SamlBinding.VerifyRedirect(new Uri(url).Query, "SAMLRequest", [SpCert]).Should().BeTrue();
        SamlIdpMessages.ParseAuthnRequest(HttpUtility.ParseQueryString(new Uri(url).Query)["SAMLRequest"], deflated: true)!.Id.Should().Be(id);
    }

    /// <summary>An EncryptedAssertion made by hand, for key transports BlueID never writes itself.</summary>
    private static string Handmade(X509Certificate2 recipient, string transport, RSAEncryptionPadding padding, string? digest, string? mgf, bool sibling)
    {
        var a = Doc(AssertionXml());
        Sign(a, a.DocumentElement!);
        var key = RandomNumberGenerator.GetBytes(32);
        var nonce = RandomNumberGenerator.GetBytes(12);
        var plain = Encoding.UTF8.GetBytes(a.OuterXml);
        var body = new byte[plain.Length];
        var tag = new byte[16];
        using (var gcm = new AesGcm(key, 16))
        {
            gcm.Encrypt(nonce, plain, body, tag);
        }

        using var rsa = recipient.GetRSAPublicKey()!;
        var wrapped = Convert.ToBase64String(rsa.Encrypt(key, padding));
        var method = $"<xenc:EncryptionMethod Algorithm=\"{transport}\">" + (digest is null ? "" : $"<ds:DigestMethod xmlns:ds=\"{SamlResponseValidator.DSig}\" Algorithm=\"{digest}\"/>") +
                     (mgf is null ? "" : $"<xenc11:MGF xmlns:xenc11=\"{SamlEncryption.XmlEnc11}\" Algorithm=\"{mgf}\"/>") + "</xenc:EncryptionMethod>";
        var encryptedKey = $"<xenc:EncryptedKey xmlns:xenc=\"{SamlEncryption.XmlEnc}\" Id=\"k1\">{method}<xenc:CipherData><xenc:CipherValue>{wrapped}</xenc:CipherValue></xenc:CipherData></xenc:EncryptedKey>";
        var data = $"<xenc:EncryptedData xmlns:xenc=\"{SamlEncryption.XmlEnc}\" Type=\"{SamlEncryption.XmlEnc}Element\"><xenc:EncryptionMethod Algorithm=\"{SamlEncryption.Aes256Gcm}\"/>" +
                   (sibling ? $"<ds:KeyInfo xmlns:ds=\"{SamlResponseValidator.DSig}\"><ds:RetrievalMethod URI=\"#k1\" Type=\"http://www.w3.org/2001/04/xmlenc#EncryptedKey\"/></ds:KeyInfo>"
                       : $"<ds:KeyInfo xmlns:ds=\"{SamlResponseValidator.DSig}\">{encryptedKey}</ds:KeyInfo>") +
                   $"<xenc:CipherData><xenc:CipherValue>{Convert.ToBase64String([.. nonce, .. body, .. tag])}</xenc:CipherValue></xenc:CipherData></xenc:EncryptedData>";
        return $"<saml:EncryptedAssertion xmlns:saml=\"{SamlResponseValidator.Assertion}\">{data}{(sibling ? encryptedKey : "")}</saml:EncryptedAssertion>";
    }
}
