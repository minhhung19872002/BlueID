using System.Globalization;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography.Xml;
using System.Text;
using System.Xml;
using BlueID.Domain;

namespace BlueID.Application.Federation;

/// <summary>
/// The SAML bindings BlueID speaks besides the Response (docs/00 D51): HTTP-Redirect (deflated, query-string signature) and
/// HTTP-POST (enveloped XML signature) for AuthnRequest, LogoutRequest and LogoutResponse.
/// </summary>
public static class SamlBinding
{
    public const string RsaSha256 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
    public const string RsaSha512 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512";
    private const int MaxInflated = 256 * 1024;

    /// <summary>
    /// The redirect URL carrying a message (parameter SAMLRequest or SAMLResponse), signed when a key is given: the signature covers the
    /// URL-encoded parameters exactly as they are sent (SAML bindings 3.4.4.1).
    /// </summary>
    public static string RedirectUrl(string endpoint, string parameter, string xml, string? relayState, RSA? key)
    {
        using var buffer = new MemoryStream();
        using (var deflate = new DeflateStream(buffer, CompressionLevel.Optimal, leaveOpen: true))
        {
            deflate.Write(Encoding.UTF8.GetBytes(xml));
        }

        var query = new StringBuilder(parameter).Append('=').Append(Uri.EscapeDataString(Convert.ToBase64String(buffer.ToArray())));
        if (relayState is not null)
        {
            query.Append("&RelayState=").Append(Uri.EscapeDataString(relayState));
        }

        if (key is not null)
        {
            query.Append("&SigAlg=").Append(Uri.EscapeDataString(RsaSha256));
            var signature = key.SignData(Encoding.UTF8.GetBytes(query.ToString()), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            query.Append("&Signature=").Append(Uri.EscapeDataString(Convert.ToBase64String(signature)));
        }

        return endpoint + (endpoint.Contains('?', StringComparison.Ordinal) ? "&" : "?") + query;
    }

    /// <summary>
    /// Checks the query-string signature of a Redirect-binding message against the raw query (values as received, never re-encoded).
    /// False when unsigned; a signature that is present but wrong, uses another algorithm or is duplicated throws.
    /// </summary>
    public static bool VerifyRedirect(string? rawQuery, string parameter, IReadOnlyList<X509Certificate2> certificates)
    {
        var raw = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var pair in (rawQuery ?? "").TrimStart('?').Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            var eq = pair.IndexOf('=', StringComparison.Ordinal);
            var name = Uri.UnescapeDataString(eq < 0 ? pair : pair[..eq]);
            if (name is "SAMLRequest" or "SAMLResponse" or "RelayState" or "SigAlg" or "Signature" && !raw.TryAdd(name, eq < 0 ? "" : pair[(eq + 1)..]))
            {
                throw new SamlException("saml_signature_invalid");
            }
        }

        if (!raw.TryGetValue("Signature", out var signatureValue))
        {
            return false;
        }

        if (!raw.TryGetValue(parameter, out var message) || !raw.TryGetValue("SigAlg", out var sigAlgRaw))
        {
            throw new SamlException("saml_signature_invalid");
        }

        var hash = Uri.UnescapeDataString(sigAlgRaw.Replace('+', ' ')) switch
        {
            RsaSha256 => HashAlgorithmName.SHA256,
            RsaSha512 => HashAlgorithmName.SHA512,
            _ => throw new SamlException("saml_signature_algorithm"),
        };
        var signed = parameter + "=" + message + (raw.TryGetValue("RelayState", out var relay) ? "&RelayState=" + relay : "") + "&SigAlg=" + sigAlgRaw;
        byte[] signature;
        try
        {
            // '+' in a query is a space only for form encoding; base64 '+' sent unencoded must stay '+'.
            signature = Convert.FromBase64String(Uri.UnescapeDataString(signatureValue));
        }
        catch (FormatException)
        {
            throw new SamlException("saml_signature_invalid");
        }

        var data = Encoding.UTF8.GetBytes(signed);
        foreach (var cert in certificates)
        {
            using var rsa = cert.GetRSAPublicKey();
            if (rsa is not null && rsa.VerifyData(data, signature, hash, RSASignaturePadding.Pkcs1))
            {
                return true;
            }
        }

        throw new SamlException("saml_signature_invalid");
    }

    /// <summary>The XML of a Redirect-binding message (inflated with a size cap), or null.</summary>
    public static XmlDocument? ReadRedirect(string? value) => Read(value, deflated: true);

    /// <summary>The XML of a POST-binding message, or null.</summary>
    public static XmlDocument? ReadPost(string? value) => Read(value, deflated: false);

    private static XmlDocument? Read(string? value, bool deflated)
    {
        if (string.IsNullOrEmpty(value) || value.Length > MaxInflated)
        {
            return null;
        }

        try
        {
            var bytes = Convert.FromBase64String(value);
            if (deflated)
            {
                using var inflate = new DeflateStream(new MemoryStream(bytes), CompressionMode.Decompress);
                using var limited = new MemoryStream();
                var buffer = new byte[8192];
                int read;
                while ((read = inflate.Read(buffer)) > 0)
                {
                    if (limited.Length + read > MaxInflated)
                    {
                        return null;
                    }

                    limited.Write(buffer, 0, read);
                }

                bytes = limited.ToArray();
            }

            return SamlResponseValidator.LoadBytes(bytes);
        }
        catch (Exception e) when (e is FormatException or InvalidDataException or SamlException)
        {
            return null;
        }
    }

    /// <summary>
    /// The enveloped signature of a POST-binding message, which may only sit directly in the root and sign it (same rules as the
    /// Response, docs/00 D24). False when unsigned; a misplaced or wrong signature throws.
    /// </summary>
    public static bool VerifyPost(XmlDocument doc, IReadOnlyList<X509Certificate2> certificates)
    {
        var root = doc.DocumentElement ?? throw new SamlException("saml_malformed");
        SamlResponseValidator.RequireUniqueIds(doc);
        var signed = false;
        foreach (XmlElement sig in doc.GetElementsByTagName("Signature", SamlResponseValidator.DSig))
        {
            if (sig.ParentNode != root || signed)
            {
                throw new SamlException("saml_signature_misplaced");
            }

            signed = SamlResponseValidator.Verify(root, sig, certificates);
        }

        return signed;
    }
}

/// <summary>A LogoutRequest or LogoutResponse as read (the caller decides whether its signature was required and checked).</summary>
public sealed record SamlLogoutMessage(bool IsRequest, string Id, string Issuer, string? Destination, string? InResponseTo, bool Success, string? NameId,
    IReadOnlyList<string> SessionIndexes, DateTimeOffset? NotOnOrAfter);

/// <summary>SAML Single Logout messages (SAML core 3.7), docs/00 D51.</summary>
public static class SamlLogout
{
    public const string Success = "urn:oasis:names:tc:SAML:2.0:status:Success";
    public const string PartialLogout = "urn:oasis:names:tc:SAML:2.0:status:PartialLogout";
    public const string Requester = "urn:oasis:names:tc:SAML:2.0:status:Requester";
    private static readonly TimeSpan Skew = TimeSpan.FromMinutes(2);

    public static string NewId() => "_" + Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(20));

    public static string Request(string id, string issuer, string destination, string nameId, string? nameIdFormat, string? nameQualifier,
        string? spNameQualifier, string? sessionIndex, DateTimeOffset now)
    {
        var attributes = new StringBuilder();
        if (!string.IsNullOrEmpty(nameIdFormat))
        {
            attributes.Append(" Format=\"").Append(E(nameIdFormat)).Append('"');
        }

        if (!string.IsNullOrEmpty(nameQualifier))
        {
            attributes.Append(" NameQualifier=\"").Append(E(nameQualifier)).Append('"');
        }

        if (!string.IsNullOrEmpty(spNameQualifier))
        {
            attributes.Append(" SPNameQualifier=\"").Append(E(spNameQualifier)).Append('"');
        }

        var index = string.IsNullOrEmpty(sessionIndex) ? "" : $"<samlp:SessionIndex>{E(sessionIndex)}</samlp:SessionIndex>";
        return $"""<samlp:LogoutRequest xmlns:samlp="{SamlResponseValidator.Protocol}" xmlns:saml="{SamlResponseValidator.Assertion}" ID="{E(id)}" Version="2.0" IssueInstant="{T(now)}" Destination="{E(destination)}" NotOnOrAfter="{T(now.AddMinutes(5))}"><saml:Issuer>{E(issuer)}</saml:Issuer><saml:NameID{attributes}>{E(nameId)}</saml:NameID>{index}</samlp:LogoutRequest>""";
    }

    public static string Response(string id, string issuer, string destination, string inResponseTo, string status, DateTimeOffset now) =>
        $"""<samlp:LogoutResponse xmlns:samlp="{SamlResponseValidator.Protocol}" xmlns:saml="{SamlResponseValidator.Assertion}" ID="{E(id)}" Version="2.0" IssueInstant="{T(now)}" Destination="{E(destination)}" InResponseTo="{E(inResponseTo)}"><saml:Issuer>{E(issuer)}</saml:Issuer><samlp:Status><samlp:StatusCode Value="{E(status)}"/></samlp:Status></samlp:LogoutResponse>""";

    /// <summary>Reads a LogoutRequest or LogoutResponse; null when it is neither or lacks what SAML requires (ID, Issuer).</summary>
    public static SamlLogoutMessage? Parse(XmlDocument doc)
    {
        var root = doc.DocumentElement;
        if (root is null || root.NamespaceURI != SamlResponseValidator.Protocol || root.LocalName is not ("LogoutRequest" or "LogoutResponse"))
        {
            return null;
        }

        var ns = SamlResponseValidator.Namespaces(doc);
        var id = root.GetAttribute("ID");
        var issuer = root.SelectSingleNode("saml:Issuer", ns)?.InnerText.Trim();
        if (string.IsNullOrEmpty(id) || id.Length > 256 || string.IsNullOrEmpty(issuer))
        {
            return null;
        }

        var request = root.LocalName == "LogoutRequest";
        var status = root.SelectSingleNode("samlp:Status/samlp:StatusCode/@Value", ns)?.Value;
        var notOnOrAfter = DateTimeOffset.TryParse(root.GetAttribute("NotOnOrAfter"), CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var t) ? t : (DateTimeOffset?)null;
        return new SamlLogoutMessage(request, id, issuer, NonEmpty(root.GetAttribute("Destination")), NonEmpty(root.GetAttribute("InResponseTo")),
            status == Success, root.SelectSingleNode("saml:NameID", ns)?.InnerText.Trim(),
            root.SelectNodes("samlp:SessionIndex", ns)!.Cast<XmlNode>().Select(n => n.InnerText.Trim()).Where(v => v.Length > 0).ToList(), notOnOrAfter);
    }

    /// <summary>The checks every received message passes: addressed here (when it says), and a LogoutRequest still in time.</summary>
    public static void CheckReceived(SamlLogoutMessage m, string endpoint, DateTimeOffset now)
    {
        if (m.Destination is { } d && d != endpoint)
        {
            throw new SamlException("saml_destination");
        }

        if (m.IsRequest && m.NotOnOrAfter is { } until && until <= now - Skew)
        {
            throw new SamlException("saml_expired");
        }

        if (m.IsRequest && string.IsNullOrEmpty(m.NameId))
        {
            throw new SamlException("saml_subject");
        }
    }

    private static string? NonEmpty(string s) => s.Length > 0 ? s : null;

    private static string T(DateTimeOffset t) => t.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture);

    private static string E(string s) => System.Security.SecurityElement.Escape(s) ?? "";
}

/// <summary>
/// EncryptedAssertion (XML Encryption 1.1 as profiled by SAML), written with System.Security.Cryptography only (docs/00 D51). Key
/// transport RSA-OAEP only (never RSA PKCS#1 v1.5: Bleichenbacher); content AES-GCM, or AES-CBC for SPs that cannot read GCM. BlueID
/// decrypts only after the enclosing Response's signature has been verified (the ciphertext is signed), so a padding oracle has
/// nothing to work on; every decryption failure is the same error.
/// </summary>
public static class SamlEncryption
{
    public const string XmlEnc = "http://www.w3.org/2001/04/xmlenc#";
    public const string XmlEnc11 = "http://www.w3.org/2009/xmlenc11#";
    public const string Aes128Cbc = XmlEnc + "aes128-cbc";
    public const string Aes256Cbc = XmlEnc + "aes256-cbc";
    public const string Aes128Gcm = XmlEnc11 + "aes128-gcm";
    public const string Aes256Gcm = XmlEnc11 + "aes256-gcm";
    public const string RsaOaepMgf1p = XmlEnc + "rsa-oaep-mgf1p";
    public const string RsaOaep = XmlEnc11 + "rsa-oaep";
    public const string Mgf1Sha1 = XmlEnc11 + "mgf1sha1";
    public const string Mgf1Sha256 = XmlEnc11 + "mgf1sha256";

    /// <summary>The EncryptedAssertion element (as XML text) holding the given assertion, for the SP whose certificate is given.</summary>
    public static string Encrypt(string assertionXml, X509Certificate2 recipient, SamlEncryptionMethod method)
    {
        using var rsa = recipient.GetRSAPublicKey() ?? throw new SamlException("saml_encryption_certificate");
        var key = RandomNumberGenerator.GetBytes(32);
        var plain = Encoding.UTF8.GetBytes(assertionXml);
        byte[] cipher;
        string algorithm;
        if (method == SamlEncryptionMethod.Aes256Cbc)
        {
            using var aes = Aes.Create();
            aes.Key = key;
            var iv = RandomNumberGenerator.GetBytes(16);
            // PKCS#7 padding is one valid XML Encryption padding (last byte = pad length).
            cipher = [.. iv, .. aes.EncryptCbc(plain, iv, PaddingMode.PKCS7)];
            algorithm = Aes256Cbc;
        }
        else
        {
            var nonce = RandomNumberGenerator.GetBytes(12);
            var tag = new byte[16];
            var body = new byte[plain.Length];
            using var gcm = new AesGcm(key, 16);
            gcm.Encrypt(nonce, plain, body, tag);
            cipher = [.. nonce, .. body, .. tag];
            algorithm = Aes256Gcm;
        }

        var wrapped = rsa.Encrypt(key, RSAEncryptionPadding.OaepSHA1);
        CryptographicOperations.ZeroMemory(key);
        return $"""<saml:EncryptedAssertion xmlns:saml="{SamlResponseValidator.Assertion}"><xenc:EncryptedData xmlns:xenc="{XmlEnc}" Type="{XmlEnc}Element"><xenc:EncryptionMethod Algorithm="{algorithm}"/><ds:KeyInfo xmlns:ds="{SamlResponseValidator.DSig}"><xenc:EncryptedKey><xenc:EncryptionMethod Algorithm="{RsaOaepMgf1p}"><ds:DigestMethod Algorithm="{SignedXml.XmlDsigSHA1Url}"/></xenc:EncryptionMethod><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{Convert.ToBase64String(recipient.RawData)}</ds:X509Certificate></ds:X509Data></ds:KeyInfo><xenc:CipherData><xenc:CipherValue>{Convert.ToBase64String(wrapped)}</xenc:CipherValue></xenc:CipherData></xenc:EncryptedKey></ds:KeyInfo><xenc:CipherData><xenc:CipherValue>{Convert.ToBase64String(cipher)}</xenc:CipherValue></xenc:CipherData></xenc:EncryptedData></saml:EncryptedAssertion>""";
    }

    /// <summary>
    /// The decrypted content of an EncryptedAssertion, parsed in the namespace context of where it stood (no DTD, no resolver). Its key is
    /// in the EncryptedData's KeyInfo or a sibling EncryptedKey; each of BlueID's keys is tried.
    /// </summary>
    public static XmlElement Decrypt(XmlElement encryptedAssertion, IReadOnlyList<RSA> keys)
    {
        var doc = encryptedAssertion.OwnerDocument;
        var ns = SamlResponseValidator.Namespaces(doc);
        ns.AddNamespace("xenc", XmlEnc);
        ns.AddNamespace("xenc11", XmlEnc11);
        var data = encryptedAssertion.SelectNodes("xenc:EncryptedData", ns)!;
        if (data.Count != 1 || data[0] is not XmlElement encryptedData)
        {
            throw new SamlException("saml_decryption_failed");
        }

        var contentAlgorithm = encryptedData.SelectSingleNode("xenc:EncryptionMethod/@Algorithm", ns)?.Value;
        if (contentAlgorithm is not (Aes128Cbc or Aes256Cbc or Aes128Gcm or Aes256Gcm))
        {
            throw new SamlException("saml_encryption_algorithm");
        }
        var cipher = Base64(encryptedData.SelectSingleNode("xenc:CipherData/xenc:CipherValue", ns)?.InnerText);
        var encryptedKeys = encryptedData.SelectNodes("ds:KeyInfo/xenc:EncryptedKey", ns)!.Cast<XmlElement>()
            .Concat(encryptedAssertion.SelectNodes("xenc:EncryptedKey", ns)!.Cast<XmlElement>()).ToList();
        if (encryptedKeys.Count is 0 or > 4)
        {
            throw new SamlException("saml_decryption_failed");
        }

        var keyLength = contentAlgorithm is Aes128Cbc or Aes128Gcm ? 16 : 32;
        foreach (var encryptedKey in encryptedKeys)
        {
            var padding = KeyTransport(encryptedKey, ns);
            var wrapped = Base64(encryptedKey.SelectSingleNode("xenc:CipherData/xenc:CipherValue", ns)?.InnerText);
            foreach (var rsa in keys)
            {
                byte[] key;
                try
                {
                    key = rsa.Decrypt(wrapped, padding);
                }
                catch (CryptographicException)
                {
                    continue;
                }

                try
                {
                    if (key.Length != keyLength)
                    {
                        throw new SamlException("saml_decryption_failed");
                    }

                    return Parse(encryptedAssertion, ContentDecrypt(contentAlgorithm, key, cipher));
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(key);
                }
            }
        }

        throw new SamlException("saml_decryption_failed");
    }

    private static RSAEncryptionPadding KeyTransport(XmlElement encryptedKey, XmlNamespaceManager ns)
    {
        var method = encryptedKey.SelectSingleNode("xenc:EncryptionMethod", ns) as XmlElement ?? throw new SamlException("saml_encryption_algorithm");
        if (method.SelectSingleNode("xenc:OAEPparams", ns) is not null)
        {
            // A non-empty OAEP label is not supported by .NET's OAEP: refuse rather than misread.
            throw new SamlException("saml_encryption_algorithm");
        }

        var digest = method.SelectSingleNode("ds:DigestMethod/@Algorithm", ns)?.Value ?? SignedXml.XmlDsigSHA1Url;
        var mgf = method.SelectSingleNode("xenc11:MGF/@Algorithm", ns)?.Value ?? Mgf1Sha1;
        return (method.GetAttribute("Algorithm"), digest, mgf) switch
        {
            (RsaOaepMgf1p, SignedXml.XmlDsigSHA1Url, Mgf1Sha1) => RSAEncryptionPadding.OaepSHA1,
            (RsaOaep, SignedXml.XmlDsigSHA1Url, Mgf1Sha1) => RSAEncryptionPadding.OaepSHA1,
            (RsaOaep, SignedXml.XmlDsigSHA256Url, Mgf1Sha256) => RSAEncryptionPadding.OaepSHA256,
            // RSA PKCS#1 v1.5 (rsa-1_5) and mixed digest/MGF pairs .NET cannot do.
            _ => throw new SamlException("saml_encryption_algorithm"),
        };
    }

    private static byte[] ContentDecrypt(string algorithm, byte[] key, byte[] cipher)
    {
        try
        {
            if (algorithm is Aes128Gcm or Aes256Gcm)
            {
                if (cipher.Length < 12 + 16)
                {
                    throw new SamlException("saml_decryption_failed");
                }

                var plain = new byte[cipher.Length - 28];
                using var gcm = new AesGcm(key, 16);
                gcm.Decrypt(cipher.AsSpan(0, 12), cipher.AsSpan(12, plain.Length), cipher.AsSpan(cipher.Length - 16), plain);
                return plain;
            }

            if (cipher.Length < 32 || cipher.Length % 16 != 0)
            {
                throw new SamlException("saml_decryption_failed");
            }

            using var aes = Aes.Create();
            aes.Key = key;
            var padded = aes.DecryptCbc(cipher.AsSpan(16), cipher.AsSpan(0, 16), PaddingMode.None);
            // XML Encryption padding: the last byte counts the padding (1..16); the other padding bytes are arbitrary.
            var pad = padded[^1];
            if (pad is 0 or > 16)
            {
                throw new SamlException("saml_decryption_failed");
            }

            return padded[..^pad];
        }
        catch (CryptographicException)
        {
            throw new SamlException("saml_decryption_failed");
        }
    }

    private static XmlElement Parse(XmlElement context, byte[] plain)
    {
        // Prefixes declared above the EncryptedAssertion are in scope for its content (XML Encryption 4.3).
        var nsManager = new XmlNamespaceManager(new NameTable());
        for (var n = context as XmlNode; n is XmlElement el; n = n.ParentNode)
        {
            foreach (XmlAttribute a in el.Attributes)
            {
                if (a.NamespaceURI == "http://www.w3.org/2000/xmlns/")
                {
                    var prefix = a.Prefix == "xmlns" ? a.LocalName : "";
                    if (nsManager.LookupNamespace(prefix) is null || nsManager.LookupNamespace(prefix) == "")
                    {
                        nsManager.AddNamespace(prefix, a.Value);
                    }
                }
            }
        }

        var settings = new XmlReaderSettings
        {
            DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null, ConformanceLevel = ConformanceLevel.Fragment,
            MaxCharactersInDocument = SamlResponseValidator.MaxBytes * 2,
        };
        try
        {
            using var reader = XmlReader.Create(new MemoryStream(plain), settings, new XmlParserContext(null, nsManager, null, XmlSpace.Preserve));
            if (reader.MoveToContent() != XmlNodeType.Element)
            {
                throw new SamlException("saml_decryption_failed");
            }

            var found = (XmlElement)context.OwnerDocument.ReadNode(reader)!;
            // Exactly one element: anything after it but whitespace and comments is refused.
            while (!reader.EOF)
            {
                if (reader.NodeType is XmlNodeType.Element or XmlNodeType.Text or XmlNodeType.CDATA)
                {
                    throw new SamlException("saml_assertion_count");
                }

                reader.Read();
            }

            return found;
        }
        catch (XmlException)
        {
            throw new SamlException("saml_decryption_failed");
        }
    }

    private static byte[] Base64(string? value)
    {
        try
        {
            return Convert.FromBase64String(string.Concat((value ?? "").Where(c => !char.IsWhiteSpace(c))));
        }
        catch (FormatException)
        {
            throw new SamlException("saml_decryption_failed");
        }
    }
}
