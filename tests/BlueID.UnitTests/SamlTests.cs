using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography.Xml;
using System.Text;
using System.Xml;
using BlueID.Application.Federation;

namespace BlueID.UnitTests;

/// <summary>
/// SAML SP checks (PROMPT 6.9, docs/00 D24): a correct Response passes; the XML Signature Wrapping family (XSW1–8, after
/// Somorovsky et al., "On Breaking SAML", 2012) and the other classic mistakes are refused.
/// </summary>
public sealed class SamlTests
{
    private const string Idp = "https://idp.doitac.test/realms/doitac";
    private const string Sp = "https://id.test/federation/saml/metadata";
    private const string Acs = "https://id.test/federation/saml/acs";
    private const string RequestId = "_req123";
    private static readonly DateTimeOffset Now = new(2026, 11, 29, 10, 0, 0, TimeSpan.Zero);
    private static readonly X509Certificate2 IdpCert = MakeCert("CN=idp");
    private static readonly X509Certificate2 OtherCert = MakeCert("CN=attacker");

    private static X509Certificate2 MakeCert(string name)
    {
        using var rsa = RSA.Create(2048);
        var req = new CertificateRequest(name, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        return req.CreateSelfSigned(Now.AddDays(-1), Now.AddYears(1));
    }

    private static SamlExpectation Expect(X509Certificate2? cert = null) => new(Idp, [cert ?? IdpCert], Sp, Acs, RequestId, Now);

    private static string AssertionXml(string id, string nameId = "an.nguyen", string audience = Sp, string recipient = Acs, string? notOnOrAfter = null) =>
        $"""<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="{id}" Version="2.0" IssueInstant="2026-11-29T10:00:00Z"><saml:Issuer>{Idp}</saml:Issuer><saml:Subject><saml:NameID>{nameId}</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData InResponseTo="{RequestId}" Recipient="{recipient}" NotOnOrAfter="{notOnOrAfter ?? "2026-11-29T10:05:00Z"}"/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotBefore="2026-11-29T09:59:00Z" NotOnOrAfter="{notOnOrAfter ?? "2026-11-29T10:05:00Z"}"><saml:AudienceRestriction><saml:Audience>{audience}</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AuthnStatement AuthnInstant="2026-11-29T10:00:00Z"><saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement><saml:AttributeStatement><saml:Attribute Name="email"><saml:AttributeValue>{nameId}@doitac.test</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion>""";

    private static XmlDocument ResponseDoc(string assertionXml) =>
        Doc($"""<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_resp1" Version="2.0" IssueInstant="2026-11-29T10:00:00Z" Destination="{Acs}" InResponseTo="{RequestId}"><saml:Issuer>{Idp}</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>{assertionXml}</samlp:Response>""");

    private static XmlDocument Doc(string xml)
    {
        var d = new XmlDocument { PreserveWhitespace = true };
        d.LoadXml(xml);
        return d;
    }

    /// <summary>Enveloped RSA-SHA256 signature over the element with this ID, inserted after its Issuer.</summary>
    private static void Sign(XmlDocument doc, XmlElement element, X509Certificate2? cert = null, string digest = SignedXml.XmlDsigSHA256Url,
        string method = SignedXml.XmlDsigRSASHA256Url)
    {
        var signed = new SignedXml(element) { SigningKey = (cert ?? IdpCert).GetRSAPrivateKey() };
        signed.SignedInfo!.CanonicalizationMethod = SignedXml.XmlDsigExcC14NTransformUrl;
        signed.SignedInfo.SignatureMethod = method;
        var reference = new Reference("#" + element.GetAttribute("ID")) { DigestMethod = digest };
        reference.AddTransform(new XmlDsigEnvelopedSignatureTransform());
        reference.AddTransform(new XmlDsigExcC14NTransform());
        signed.AddReference(reference);
        signed.ComputeSignature();
        var sig = doc.ImportNode(signed.GetXml(), true);
        var issuer = element.GetElementsByTagName("Issuer", SamlResponseValidator.Assertion)[0];
        element.InsertAfter(sig, issuer);
    }

    private static XmlElement AssertionOf(XmlDocument d) => (XmlElement)d.GetElementsByTagName("Assertion", SamlResponseValidator.Assertion)[0]!;

    private static string B64(XmlDocument d) => Convert.ToBase64String(Encoding.UTF8.GetBytes(d.OuterXml));

    private static XmlDocument SignedAssertionResponse(string nameId = "an.nguyen")
    {
        var d = ResponseDoc(AssertionXml("_a1", nameId));
        Sign(d, AssertionOf(d));
        return d;
    }

    private static string Refused(XmlDocument d, SamlExpectation? e = null)
    {
        var act = () => SamlResponseValidator.Validate(B64(d), e ?? Expect());
        return act.Should().Throw<SamlException>().Which.Code;
    }

    [Fact]
    public void A_signed_assertion_from_the_configured_idp_passes()
    {
        var a = SamlResponseValidator.Validate(B64(SignedAssertionResponse()), Expect());
        a.NameId.Should().Be("an.nguyen");
        a.Id.Should().Be("_a1");
        a.Attributes["email"].Should().Equal("an.nguyen@doitac.test");
    }

    [Fact]
    public void A_signed_response_covers_its_assertion()
    {
        var d = ResponseDoc(AssertionXml("_a1"));
        Sign(d, d.DocumentElement!);
        SamlResponseValidator.Validate(B64(d), Expect()).NameId.Should().Be("an.nguyen");
    }

    [Fact]
    public void Unsigned_tampered_wrong_key_and_weak_algorithms_are_refused()
    {
        Refused(ResponseDoc(AssertionXml("_a1"))).Should().Be("saml_unsigned");

        var tampered = SignedAssertionResponse();
        AssertionOf(tampered).GetElementsByTagName("NameID", SamlResponseValidator.Assertion)[0]!.InnerText = "admin";
        Refused(tampered).Should().Be("saml_signature_invalid");

        var otherKey = ResponseDoc(AssertionXml("_a1"));
        Sign(otherKey, AssertionOf(otherKey), OtherCert);
        Refused(otherKey).Should().Be("saml_signature_invalid", "only the configured certificate counts, never one in the message");

        var sha1 = ResponseDoc(AssertionXml("_a1"));
        Sign(sha1, AssertionOf(sha1), digest: SignedXml.XmlDsigSHA1Url, method: SignedXml.XmlDsigRSASHA1Url);
        Refused(sha1).Should().Be("saml_signature_algorithm");
    }

    [Fact]
    public void Conditions_audience_recipient_time_and_request_are_checked()
    {
        XmlDocument With(string xml)
        {
            var d = ResponseDoc(xml);
            Sign(d, AssertionOf(d));
            return d;
        }

        Refused(With(AssertionXml("_a1", audience: "https://other.sp"))).Should().Be("saml_audience");
        Refused(With(AssertionXml("_a1", recipient: "https://evil.test/acs"))).Should().Be("saml_subject_confirmation");
        Refused(With(AssertionXml("_a1", notOnOrAfter: "2026-11-29T09:50:00Z"))).Should().Be("saml_subject_confirmation");
        Refused(SignedAssertionResponse(), Expect() with { InResponseTo = "_another" }).Should().Be("saml_in_response_to");
        Refused(SignedAssertionResponse(), Expect() with { IdpEntityId = "https://other.idp" }).Should().Be("saml_issuer");
    }

    [Fact]
    public void Dtd_and_external_entities_are_refused()
    {
        var xxe = "<?xml version=\"1.0\"?><!DOCTYPE r [<!ENTITY x SYSTEM \"file:///etc/passwd\">]>" + SignedAssertionResponse().OuterXml;
        var act = () => SamlResponseValidator.Validate(Convert.ToBase64String(Encoding.UTF8.GetBytes(xxe)), Expect());
        act.Should().Throw<SamlException>().Which.Code.Should().Be("saml_malformed");
    }

    // ---- XML Signature Wrapping. Each variant keeps a validly signed original somewhere and adds an evil part. ----

    private static (XmlDocument Doc, XmlElement Original, XmlElement Evil) EvilCopy()
    {
        var d = SignedAssertionResponse();
        var original = AssertionOf(d);
        var evil = (XmlElement)original.CloneNode(true);
        evil.RemoveChild(evil.GetElementsByTagName("Signature", SignedXml.XmlDsigNamespaceUrl)[0]!);
        evil.GetElementsByTagName("NameID", SamlResponseValidator.Assertion)[0]!.InnerText = "admin";
        return (d, original, evil);
    }

    [Fact]
    public void Xsw1_and_xsw2_evil_response_wrapping_the_signed_response_are_refused()
    {
        // XSW1/2: the signed Response travels inside (or next to) an unsigned evil Response.
        foreach (var inSignature in new[] { true, false })
        {
            var signed = ResponseDoc(AssertionXml("_a1"));
            Sign(signed, signed.DocumentElement!);
            var evil = ResponseDoc(AssertionXml("_evil", "admin"));
            evil.DocumentElement!.SetAttribute("ID", "_evilresp");
            var sig = (XmlElement)evil.ImportNode(signed.DocumentElement!.GetElementsByTagName("Signature", SignedXml.XmlDsigNamespaceUrl)[0]!, true);
            evil.DocumentElement.InsertAfter(sig, evil.DocumentElement.FirstChild);
            var copy = evil.ImportNode(signed.DocumentElement!, true);
            if (inSignature)
            {
                var obj = evil.CreateElement("ds", "Object", SignedXml.XmlDsigNamespaceUrl);
                obj.AppendChild(copy);
                sig.AppendChild(obj);
            }
            else
            {
                evil.DocumentElement.AppendChild(copy);
            }

            Refused(evil).Should().BeOneOf("saml_assertion_count", "saml_signature_reference", "saml_signature_misplaced", "saml_duplicate_id");
        }
    }

    [Fact]
    public void Xsw3_and_xsw4_a_second_assertion_beside_or_around_the_signed_one_is_refused()
    {
        var (d3, original3, evil3) = EvilCopy();
        evil3.SetAttribute("ID", "_evil");
        d3.DocumentElement!.InsertBefore(evil3, original3);
        Refused(d3).Should().Be("saml_assertion_count");

        var (d4, original4, evil4) = EvilCopy();
        evil4.SetAttribute("ID", "_evil");
        d4.DocumentElement!.ReplaceChild(evil4, original4);
        evil4.AppendChild(original4);
        Refused(d4).Should().Be("saml_assertion_count");
    }

    [Fact]
    public void Xsw5_to_xsw8_signature_moved_onto_an_evil_assertion_is_refused()
    {
        // XSW5: the evil assertion carries the original's signature; the original disappears.
        var (d5, original5, evil5) = EvilCopy();
        var sig5 = original5.GetElementsByTagName("Signature", SignedXml.XmlDsigNamespaceUrl)[0]!;
        evil5.InsertAfter(sig5.CloneNode(true), evil5.FirstChild);
        d5.DocumentElement!.ReplaceChild(evil5, original5);
        Refused(d5).Should().Be("saml_signature_invalid");

        // XSW6: as 5, with the original tucked into the signature's Object.
        var (d6, original6, evil6) = EvilCopy();
        var sig6 = (XmlElement)original6.GetElementsByTagName("Signature", SignedXml.XmlDsigNamespaceUrl)[0]!.CloneNode(true);
        evil6.SetAttribute("ID", "_evil");
        evil6.InsertAfter(sig6, evil6.FirstChild);
        d6.DocumentElement!.ReplaceChild(evil6, original6);
        var obj6 = d6.CreateElement("ds", "Object", SignedXml.XmlDsigNamespaceUrl);
        obj6.AppendChild(original6);
        sig6.AppendChild(obj6);
        Refused(d6).Should().BeOneOf("saml_assertion_count", "saml_signature_reference");

        // XSW7: the original goes into an Extensions element, the evil assertion is the visible one.
        var (d7, original7, evil7) = EvilCopy();
        evil7.SetAttribute("ID", "_evil");
        var ext = d7.CreateElement("samlp", "Extensions", SamlResponseValidator.Protocol);
        d7.DocumentElement!.ReplaceChild(ext, original7);
        ext.AppendChild(original7);
        d7.DocumentElement.AppendChild(evil7);
        Refused(d7).Should().BeOneOf("saml_assertion_count", "saml_signature_misplaced");

        // XSW8: the original sits in an Object of a signature placed on the evil assertion.
        var (d8, original8, evil8) = EvilCopy();
        evil8.SetAttribute("ID", "_evil");
        var sig8 = (XmlElement)original8.GetElementsByTagName("Signature", SignedXml.XmlDsigNamespaceUrl)[0]!.CloneNode(true);
        var obj8 = d8.CreateElement("ds", "Object", SignedXml.XmlDsigNamespaceUrl);
        sig8.AppendChild(obj8);
        evil8.InsertAfter(sig8, evil8.FirstChild);
        d8.DocumentElement!.ReplaceChild(evil8, original8);
        obj8.AppendChild(original8);
        Refused(d8).Should().BeOneOf("saml_assertion_count", "saml_signature_reference");
    }

    [Fact]
    public void A_duplicated_id_is_refused()
    {
        var (d, _, evil) = EvilCopy();
        d.DocumentElement!.AppendChild(d.CreateElement("samlp", "Extensions", SamlResponseValidator.Protocol))!.AppendChild(evil);
        Refused(d).Should().Be("saml_duplicate_id");
    }

    [Fact]
    public void Idp_metadata_gives_entity_sso_url_and_certificates()
    {
        var cert = Convert.ToBase64String(IdpCert.RawData);
        var xml = $"""<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="{Idp}"><md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{cert}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor><md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.doitac.test/sso"/></md:IDPSSODescriptor></md:EntityDescriptor>""";
        var (entity, sso, certs) = SamlMessages.ParseIdpMetadata(xml);
        entity.Should().Be(Idp);
        sso.Should().Be("https://idp.doitac.test/sso");
        certs.Should().Equal(cert);
    }

    /// <summary>
    /// PROMPT 10 "Fuzz … SAML": edits of a signed response's XML (bytes and whole elements) end as a SamlException, or — when the
    /// edit changed nothing the signature covers — as the same identity. Never another exception, never someone else.
    /// </summary>
    [Fact]
    public void Edited_responses_fail_only_as_a_saml_refusal_and_never_name_someone_else()
    {
        var rnd = FuzzTests.Seeded(2026_1129);
        var xml = Encoding.UTF8.GetBytes(SignedAssertionResponse().OuterXml);
        var pieces = new[]
        {
            "<saml:Assertion>", "</saml:Assertion>", "<saml:NameID>mallory</saml:NameID>", "<!--x-->", "<!DOCTYPE r [<!ENTITY e SYSTEM \"file:///etc/passwd\">]>",
            "&e;", " ID=\"_a1\"", "<ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"/>", "<![CDATA[x]]>", " ", "<?pi x?>",
        };
        for (var i = 0; i < FuzzTests.Rounds(3_000); i++)
        {
            byte[] edited;
            if (i % 3 == 0)
            {
                var text = Encoding.UTF8.GetString(xml);
                var at = rnd.Next(text.Length);
                edited = Encoding.UTF8.GetBytes(text.Insert(at, pieces[rnd.Next(pieces.Length)]));
            }
            else
            {
                edited = FuzzTests.Mutate(rnd, xml);
            }

            try
            {
                var a = SamlResponseValidator.Validate(Convert.ToBase64String(edited), Expect());
                a.NameId.Should().Be("an.nguyen", "an edit outside what the signature covers cannot change who signs in");
            }
            catch (SamlException)
            {
            }
        }
    }
}
