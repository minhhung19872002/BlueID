using System.Globalization;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography.Xml;
using System.Text;
using System.Xml;

namespace BlueID.Application.Federation;

/// <summary>A refused SAML message; Code is logged, never shown with details to the person.</summary>
public sealed class SamlException(string code) : Exception(code)
{
    public string Code { get; } = code;
}

/// <summary>What BlueID expects of a Response to one of its AuthnRequests.</summary>
/// <summary>DecryptionKeys: BlueID's SP keys; without them an EncryptedAssertion is refused.</summary>
public sealed record SamlExpectation(string IdpEntityId, IReadOnlyList<X509Certificate2> Certificates, string SpEntityId, string AcsUrl, string? InResponseTo,
    DateTimeOffset Now, IReadOnlyList<RSA>? DecryptionKeys = null);

/// <summary>The one assertion of a verified Response.</summary>
public sealed record SamlAssertion(string Id, string NameId, IReadOnlyDictionary<string, IReadOnlyList<string>> Attributes, string? AuthnContextClassRef,
    DateTimeOffset NotOnOrAfter, string? NameIdFormat = null, string? NameQualifier = null, string? SpNameQualifier = null, string? SessionIndex = null,
    bool Encrypted = false);

/// <summary>
/// SAML 2.0 Web Browser SSO, POST binding (PROMPT 6.9, docs/00 D24). Signature checking is .NET's SignedXml; everything
/// around it is what stops XML Signature Wrapping: no DTD or external entities, IDs unique in the document, exactly one
/// Assertion and it is a direct child of the Response, signatures only as direct children of the element they sign, one
/// Reference whose URI is exactly that element's ID, only enveloped + exclusive c14n transforms, RSA with SHA-256/512, the
/// IdP's configured certificate only (never one carried in the message). Data is read only from the element that was verified.
/// An EncryptedAssertion (docs/00 D51) is accepted only inside a Response whose own signature is verified first, then decrypted
/// with BlueID's SP keys and put in its place; from there on the same rules apply to the assertion it held.
/// </summary>
public static class SamlResponseValidator
{
    public const string Protocol = "urn:oasis:names:tc:SAML:2.0:protocol";
    public const string Assertion = "urn:oasis:names:tc:SAML:2.0:assertion";
    public const string DSig = SignedXml.XmlDsigNamespaceUrl;
    public const int MaxBytes = 256 * 1024;
    private static readonly TimeSpan Skew = TimeSpan.FromMinutes(2);
    private static readonly string[] AllowedTransforms = [SignedXml.XmlDsigEnvelopedSignatureTransformUrl, SignedXml.XmlDsigExcC14NTransformUrl];
    private static readonly string[] AllowedSignatureMethods = [SignedXml.XmlDsigRSASHA256Url, SignedXml.XmlDsigRSASHA512Url];
    private static readonly string[] AllowedDigests = [SignedXml.XmlDsigSHA256Url, SignedXml.XmlDsigSHA512Url];

    public static SamlAssertion Validate(string base64Response, SamlExpectation e)
    {
        var doc = Load(base64Response);
        var ns = Namespaces(doc);
        var response = doc.DocumentElement;
        if (response is null || response.LocalName != "Response" || response.NamespaceURI != Protocol)
        {
            throw new SamlException("saml_not_a_response");
        }

        // Unique IDs: a duplicate is how a wrapped copy gets resolved instead of the signed element.
        RequireUniqueIds(doc);
        var encrypted = doc.GetElementsByTagName("EncryptedAssertion", Assertion);
        var encryptedAssertion = false;
        bool signedResponse;
        bool signedAssertion;
        XmlElement assertion;
        if (encrypted.Count > 0)
        {
            if (e.DecryptionKeys is not { Count: > 0 })
            {
                throw new SamlException("saml_encrypted_assertion_unsupported");
            }

            if (encrypted.Count != 1 || encrypted[0]!.ParentNode != response || doc.GetElementsByTagName("Assertion", Assertion).Count != 0)
            {
                throw new SamlException("saml_assertion_count");
            }

            // The ciphertext must be covered by a verified signature before it is touched (no oracle on unsigned input).
            signedResponse = false;
            foreach (XmlElement sig in doc.GetElementsByTagName("Signature", DSig))
            {
                if (sig.ParentNode != response || signedResponse)
                {
                    throw new SamlException("saml_signature_misplaced");
                }

                signedResponse = Verify(response, sig, e.Certificates);
            }

            if (!signedResponse)
            {
                throw new SamlException("saml_encrypted_assertion_unsigned");
            }

            var holder = (XmlElement)encrypted[0]!;
            assertion = SamlEncryption.Decrypt(holder, e.DecryptionKeys);
            if (assertion.LocalName != "Assertion" || assertion.NamespaceURI != Assertion)
            {
                throw new SamlException("saml_assertion_count");
            }

            response.ReplaceChild(assertion, holder);
            encryptedAssertion = true;
            RequireUniqueIds(doc);
            // A signature inside the decrypted assertion may only be its own, and must hold.
            signedAssertion = false;
            foreach (XmlElement sig in assertion.GetElementsByTagName("Signature", DSig))
            {
                if (sig.ParentNode != assertion || signedAssertion)
                {
                    throw new SamlException("saml_signature_misplaced");
                }

                signedAssertion = Verify(assertion, sig, e.Certificates);
            }
        }
        else
        {
            var assertions = doc.GetElementsByTagName("Assertion", Assertion);
            if (assertions.Count != 1 || assertions[0]!.ParentNode != response)
            {
                throw new SamlException("saml_assertion_count");
            }

            assertion = (XmlElement)assertions[0]!;
            // Signatures may only sit directly in the Response or the Assertion, signing their parent.
            signedResponse = false;
            signedAssertion = false;
            foreach (XmlElement sig in doc.GetElementsByTagName("Signature", DSig))
            {
                if (sig.ParentNode == response && !signedResponse)
                {
                    signedResponse = Verify(response, sig, e.Certificates);
                }
                else if (sig.ParentNode == assertion && !signedAssertion)
                {
                    signedAssertion = Verify(assertion, sig, e.Certificates);
                }
                else
                {
                    throw new SamlException("saml_signature_misplaced");
                }
            }
        }

        if (!signedResponse && !signedAssertion)
        {
            throw new SamlException("saml_unsigned");
        }

        // The Response envelope.
        if (response.GetAttribute("Destination") is { Length: > 0 } destination && destination != e.AcsUrl)
        {
            throw new SamlException("saml_destination");
        }

        if (e.InResponseTo is not null && response.GetAttribute("InResponseTo") != e.InResponseTo)
        {
            throw new SamlException("saml_in_response_to");
        }

        if (response.SelectSingleNode("samlp:Status/samlp:StatusCode/@Value", ns)?.Value != "urn:oasis:names:tc:SAML:2.0:status:Success")
        {
            throw new SamlException("saml_status");
        }

        if (response.SelectSingleNode("saml:Issuer", ns) is { } responseIssuer && responseIssuer.InnerText.Trim() != e.IdpEntityId)
        {
            throw new SamlException("saml_issuer");
        }

        // The assertion itself (the verified element: nothing is read from anywhere else).
        if (assertion.SelectSingleNode("saml:Issuer", ns)?.InnerText.Trim() != e.IdpEntityId)
        {
            throw new SamlException("saml_issuer");
        }

        var nameIdElement = assertion.SelectSingleNode("saml:Subject/saml:NameID", ns) as XmlElement;
        var nameId = nameIdElement?.InnerText.Trim();
        if (string.IsNullOrEmpty(nameId) || nameId.Length > 512)
        {
            throw new SamlException("saml_subject");
        }

        var confirmed = false;
        DateTimeOffset notOnOrAfter = DateTimeOffset.MaxValue;
        foreach (XmlElement sc in assertion.SelectNodes("saml:Subject/saml:SubjectConfirmation[@Method='urn:oasis:names:tc:SAML:2.0:cm:bearer']", ns)!)
        {
            if (sc.SelectSingleNode("saml:SubjectConfirmationData", ns) is not XmlElement data)
            {
                continue;
            }

            var until = Time(data.GetAttribute("NotOnOrAfter"));
            if (data.GetAttribute("Recipient") == e.AcsUrl && until is { } u && u > e.Now - Skew &&
                (e.InResponseTo is null || data.GetAttribute("InResponseTo") == e.InResponseTo))
            {
                confirmed = true;
                notOnOrAfter = u;
            }
        }

        if (!confirmed)
        {
            throw new SamlException("saml_subject_confirmation");
        }

        if (assertion.SelectSingleNode("saml:Conditions", ns) is not XmlElement conditions)
        {
            throw new SamlException("saml_conditions");
        }

        if (Time(conditions.GetAttribute("NotBefore")) is { } nb && nb > e.Now + Skew ||
            Time(conditions.GetAttribute("NotOnOrAfter")) is { } na && na <= e.Now - Skew)
        {
            throw new SamlException("saml_expired");
        }

        var audiences = conditions.SelectNodes("saml:AudienceRestriction/saml:Audience", ns)!.Cast<XmlNode>().Select(a => a.InnerText.Trim()).ToList();
        if (!audiences.Contains(e.SpEntityId, StringComparer.Ordinal))
        {
            throw new SamlException("saml_audience");
        }

        var attributes = new Dictionary<string, IReadOnlyList<string>>(StringComparer.Ordinal);
        foreach (XmlElement a in assertion.SelectNodes("saml:AttributeStatement/saml:Attribute", ns)!)
        {
            attributes[a.GetAttribute("Name")] = a.SelectNodes("saml:AttributeValue", ns)!.Cast<XmlNode>().Select(v => v.InnerText).ToList();
        }

        var context = assertion.SelectSingleNode("saml:AuthnStatement/saml:AuthnContext/saml:AuthnContextClassRef", ns)?.InnerText.Trim();
        var sessionIndex = assertion.SelectSingleNode("saml:AuthnStatement/@SessionIndex", ns)?.Value;
        return new SamlAssertion(assertion.GetAttribute("ID"), nameId, attributes, context, notOnOrAfter, Attr(nameIdElement!, "Format"),
            Attr(nameIdElement!, "NameQualifier"), Attr(nameIdElement!, "SPNameQualifier"), sessionIndex is { Length: > 0 and <= 256 } ? sessionIndex : null,
            encryptedAssertion);
    }

    private static string? Attr(XmlElement el, string name) => el.GetAttribute(name) is { Length: > 0 and <= 1024 } v ? v : null;

    public static void RequireUniqueIds(XmlDocument doc)
    {
        var ids = new HashSet<string>(StringComparer.Ordinal);
        foreach (XmlElement el in doc.SelectNodes("//*[@ID]")!)
        {
            if (!ids.Add(el.GetAttribute("ID")))
            {
                throw new SamlException("saml_duplicate_id");
            }
        }
    }

    /// <summary>
    /// A signature element SignedXml cannot even read (bad base64, broken key info, unknown structure) is an invalid signature, not
    /// an error page (found by fuzzing: FormatException / CryptographicException escaped from LoadXml).
    /// </summary>
    internal static bool Verify(XmlElement signedElement, XmlElement signature, IReadOnlyList<X509Certificate2> certificates)
    {
        try
        {
            return VerifyCore(signedElement, signature, certificates);
        }
        catch (Exception ex) when (ex is FormatException or System.Security.Cryptography.CryptographicException or XmlException or InvalidCastException or ArgumentException)
        {
            throw new SamlException("saml_signature_invalid");
        }
    }

    private static bool VerifyCore(XmlElement signedElement, XmlElement signature, IReadOnlyList<X509Certificate2> certificates)
    {
        var id = signedElement.GetAttribute("ID");
        if (string.IsNullOrEmpty(id))
        {
            throw new SamlException("saml_signature_reference");
        }

        var signed = new SignedXml(signedElement);
        signed.LoadXml(signature);
        if (signed.SignedInfo is not { } info || info.References.Count != 1 || info.References[0] is not Reference reference || reference.Uri != "#" + id)
        {
            throw new SamlException("saml_signature_reference");
        }

        if (!AllowedSignatureMethods.Contains(info.SignatureMethod, StringComparer.Ordinal) || !AllowedDigests.Contains(reference.DigestMethod, StringComparer.Ordinal))
        {
            throw new SamlException("saml_signature_algorithm");
        }

        foreach (Transform t in reference.TransformChain)
        {
            if (!AllowedTransforms.Contains(t.Algorithm, StringComparer.Ordinal))
            {
                throw new SamlException("saml_signature_transform");
            }
        }

        foreach (var cert in certificates)
        {
            if (cert.GetRSAPublicKey() is { } rsa && signed.CheckSignature(rsa))
            {
                return true;
            }
        }

        throw new SamlException("saml_signature_invalid");
    }

    private static XmlDocument Load(string base64)
    {
        byte[] bytes;
        try
        {
            bytes = Convert.FromBase64String(base64 ?? "");
        }
        catch (FormatException)
        {
            throw new SamlException("saml_malformed");
        }

        return LoadBytes(bytes);
    }

    /// <summary>A SAML message from bytes: no DTD, no resolver, size capped.</summary>
    public static XmlDocument LoadBytes(byte[] bytes)
    {
        if (bytes.Length is 0 or > MaxBytes)
        {
            throw new SamlException("saml_malformed");
        }

        // No DTD at all, no external resolution: XXE and entity expansion are impossible.
        var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null, MaxCharactersInDocument = MaxBytes * 2 };
        var doc = new XmlDocument { PreserveWhitespace = true, XmlResolver = null };
        try
        {
            using var reader = XmlReader.Create(new MemoryStream(bytes), settings);
            doc.Load(reader);
        }
        catch (XmlException)
        {
            throw new SamlException("saml_malformed");
        }

        return doc;
    }

    public static XmlNamespaceManager Namespaces(XmlDocument doc)
    {
        var ns = new XmlNamespaceManager(doc.NameTable);
        ns.AddNamespace("samlp", Protocol);
        ns.AddNamespace("saml", Assertion);
        ns.AddNamespace("ds", DSig);
        ns.AddNamespace("md", "urn:oasis:names:tc:SAML:2.0:metadata");
        return ns;
    }

    private static DateTimeOffset? Time(string value) =>
        DateTimeOffset.TryParse(value, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var t) ? t : null;
}

/// <summary>What an IdP's metadata says (docs/00 D24, D51).</summary>
public sealed record SamlIdpMetadata(string EntityId, string SsoUrl, IReadOnlyList<string> Certificates, string? SloUrl, bool WantsSignedRequests);

/// <summary>What an SP's metadata says (for SAML applications, docs/00 D51).</summary>
public sealed record SamlSpMetadata(string EntityId, string AcsUrl, string? SloUrl, string? SigningCertificate, string? EncryptionCertificate);

/// <summary>AuthnRequest (HTTP-Redirect binding), SP metadata, IdP and SP metadata import.</summary>
public static class SamlMessages
{
    private const string Redirect = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect";
    private const string Post = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST";

    /// <summary>The redirect URL to the IdP (signed when a key is given, docs/00 D51) and the request ID to expect back in InResponseTo.</summary>
    public static (string Url, string RequestId) AuthnRequest(string ssoUrl, string spEntityId, string acsUrl, string relayState, DateTimeOffset now,
        RSA? signingKey = null)
    {
        var id = "_" + Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16));
        var xml = $"""<samlp:AuthnRequest xmlns:samlp="{SamlResponseValidator.Protocol}" xmlns:saml="{SamlResponseValidator.Assertion}" ID="{id}" Version="2.0" IssueInstant="{now.UtcDateTime:yyyy-MM-ddTHH:mm:ssZ}" Destination="{Escape(ssoUrl)}" AssertionConsumerServiceURL="{Escape(acsUrl)}" ProtocolBinding="{Post}"><saml:Issuer>{Escape(spEntityId)}</saml:Issuer><samlp:NameIDPolicy AllowCreate="true"/></samlp:AuthnRequest>""";
        return (SamlBinding.RedirectUrl(ssoUrl, "SAMLRequest", xml, relayState, signingKey), id);
    }

    /// <summary>
    /// BlueID's SP metadata: the ACS, the SingleLogoutService, and its key for signing (AuthnRequest, LogoutRequest) and encryption
    /// (assertions); the active certificate first, a previous one during its grace period.
    /// </summary>
    public static string SpMetadata(string spEntityId, string acsUrl, string? sloUrl = null, IReadOnlyList<X509Certificate2>? certificates = null)
    {
        var keys = new StringBuilder();
        foreach (var use in new[] { "signing", "encryption" })
        {
            foreach (var c in certificates ?? [])
            {
                keys.Append($"<md:KeyDescriptor use=\"{use}\"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{Convert.ToBase64String(c.RawData)}</ds:X509Certificate></ds:X509Data></ds:KeyInfo>");
                if (use == "encryption")
                {
                    keys.Append($"<md:EncryptionMethod Algorithm=\"{SamlEncryption.Aes256Gcm}\"/><md:EncryptionMethod Algorithm=\"{SamlEncryption.Aes128Gcm}\"/>");
                    keys.Append($"<md:EncryptionMethod Algorithm=\"{SamlEncryption.Aes256Cbc}\"/><md:EncryptionMethod Algorithm=\"{SamlEncryption.Aes128Cbc}\"/>");
                    keys.Append($"<md:EncryptionMethod Algorithm=\"{SamlEncryption.RsaOaepMgf1p}\"/>");
                }

                keys.Append("</md:KeyDescriptor>");
            }
        }

        var slo = sloUrl is null ? "" : $"<md:SingleLogoutService Binding=\"{Redirect}\" Location=\"{Escape(sloUrl)}\"/><md:SingleLogoutService Binding=\"{Post}\" Location=\"{Escape(sloUrl)}\"/>";
        return $"""<?xml version="1.0" encoding="UTF-8"?><md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="{SamlResponseValidator.DSig}" entityID="{Escape(spEntityId)}"><md:SPSSODescriptor AuthnRequestsSigned="false" WantAssertionsSigned="true" protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">{keys}{slo}<md:NameIDFormat>urn:oasis:names:tc:SAML:2.0:nameid-format:persistent</md:NameIDFormat><md:AssertionConsumerService Binding="{Post}" Location="{Escape(acsUrl)}" index="0" isDefault="true"/></md:SPSSODescriptor></md:EntityDescriptor>""";
    }

    /// <summary>entityID, the HTTP-Redirect SSO URL and the signing certificates of an IdP's metadata.</summary>
    public static (string EntityId, string SsoUrl, IReadOnlyList<string> Certificates) ParseIdpMetadata(string xml)
    {
        var m = ReadIdpMetadata(xml);
        return (m.EntityId, m.SsoUrl, m.Certificates);
    }

    /// <summary>All BlueID reads from an IdP's metadata, including its HTTP-Redirect SingleLogoutService and WantAuthnRequestsSigned.</summary>
    public static SamlIdpMetadata ReadIdpMetadata(string xml)
    {
        var doc = LoadMetadata(xml);
        var ns = SamlResponseValidator.Namespaces(doc);
        var entity = doc.SelectSingleNode("//md:EntityDescriptor/@entityID", ns)?.Value;
        var sso = doc.SelectSingleNode($"//md:IDPSSODescriptor/md:SingleSignOnService[@Binding='{Redirect}']/@Location", ns)?.Value;
        var slo = doc.SelectSingleNode($"//md:IDPSSODescriptor/md:SingleLogoutService[@Binding='{Redirect}']/@Location", ns)?.Value;
        var wants = doc.SelectSingleNode("//md:IDPSSODescriptor/@WantAuthnRequestsSigned", ns)?.Value is "true" or "1";
        var certs = Certificates(doc, ns, "IDPSSODescriptor", "signing");
        if (string.IsNullOrEmpty(entity) || string.IsNullOrEmpty(sso) || certs.Count == 0)
        {
            throw new SamlException("saml_metadata_invalid");
        }

        return new SamlIdpMetadata(entity, sso, certs, string.IsNullOrEmpty(slo) ? null : slo, wants);
    }

    /// <summary>An SP's entityID, HTTP-POST ACS, HTTP-Redirect SingleLogoutService, signing and encryption certificates.</summary>
    public static SamlSpMetadata ReadSpMetadata(string xml)
    {
        var doc = LoadMetadata(xml);
        var ns = SamlResponseValidator.Namespaces(doc);
        var entity = doc.SelectSingleNode("//md:EntityDescriptor/@entityID", ns)?.Value;
        var acsNodes = doc.SelectNodes($"//md:SPSSODescriptor/md:AssertionConsumerService[@Binding='{Post}']", ns)!.Cast<XmlElement>().ToList();
        var acs = (acsNodes.FirstOrDefault(a => a.GetAttribute("isDefault") is "true" or "1") ?? acsNodes.FirstOrDefault())?.GetAttribute("Location");
        var slo = doc.SelectSingleNode($"//md:SPSSODescriptor/md:SingleLogoutService[@Binding='{Redirect}']/@Location", ns)?.Value;
        if (string.IsNullOrEmpty(entity) || string.IsNullOrEmpty(acs))
        {
            throw new SamlException("saml_metadata_invalid");
        }

        return new SamlSpMetadata(entity, acs, string.IsNullOrEmpty(slo) ? null : slo, Certificates(doc, ns, "SPSSODescriptor", "signing").FirstOrDefault(),
            Certificates(doc, ns, "SPSSODescriptor", "encryption").FirstOrDefault());
    }

    private static List<string> Certificates(XmlDocument doc, XmlNamespaceManager ns, string descriptor, string use) =>
        doc.SelectNodes($"//md:{descriptor}/md:KeyDescriptor[not(@use) or @use='{use}']/ds:KeyInfo/ds:X509Data/ds:X509Certificate", ns)!
            .Cast<XmlNode>().Select(n => string.Concat(n.InnerText.Where(c => !char.IsWhiteSpace(c)))).Distinct().ToList();

    private static XmlDocument LoadMetadata(string xml)
    {
        var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null, MaxCharactersInDocument = 1024 * 1024 };
        var doc = new XmlDocument { XmlResolver = null };
        try
        {
            using var reader = XmlReader.Create(new StringReader(xml ?? ""), settings);
            doc.Load(reader);
        }
        catch (XmlException)
        {
            throw new SamlException("saml_metadata_invalid");
        }

        return doc;
    }

    private static string Escape(string s) => System.Security.SecurityElement.Escape(s) ?? "";
}
