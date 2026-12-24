using System.Globalization;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography.Xml;
using System.Text;
using System.Text.Json;
using System.Xml;
using BlueID.Application.Directory;
using BlueID.Application.Federation;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using BlueID.Infrastructure.Security;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Apps;

/// <summary>
/// SAML certificates (docs/00 D26, D51), RSA 3072, self-signed, 3 years, PKCS#12 encrypted with the master key (purpose
/// "saml-signing"), created on first use; a rotation makes a new one active and keeps the old one published (and usable for
/// decryption) for 30 days so partners can take the new metadata in time. Use Idp: one per tenant, signs what BlueID says as the
/// tenant's IdP. Use Sp: one for the whole deployment (kept in the platform tenant): BlueID as the SP of customers' IdPs signs its
/// AuthnRequests and LogoutRequests with it and decrypts assertions encrypted to it.
/// </summary>
public sealed class SamlCertificates(BlueIdDbContext db, MasterKey master, TimeProvider clock)
{
    public const string Purpose = "saml-signing";
    public static readonly TimeSpan Lifetime = TimeSpan.FromDays(3 * 365);
    public static readonly TimeSpan KeepPrevious = TimeSpan.FromDays(30);

    public async Task<X509Certificate2> ActiveAsync(Guid tenantId, CancellationToken ct, SamlKeyUse use = SamlKeyUse.Idp)
    {
        var row = await db.SamlCertificates.IgnoreQueryFilters().AsNoTracking()
            .FirstOrDefaultAsync(c => c.TenantId == tenantId && c.Use == use && c.Active && c.DeletedAt == null, ct);
        if (row is null)
        {
            await CreateAsync(tenantId, use, ct);
            row = await db.SamlCertificates.IgnoreQueryFilters().AsNoTracking().FirstAsync(c => c.TenantId == tenantId && c.Use == use && c.Active && c.DeletedAt == null, ct);
        }

        return Load(row);
    }

    /// <summary>Certificates to publish: the active one first, then previous ones still in their grace period.</summary>
    public async Task<IReadOnlyList<X509Certificate2>> PublishedAsync(Guid tenantId, CancellationToken ct, SamlKeyUse use = SamlKeyUse.Idp)
    {
        var active = await ActiveAsync(tenantId, ct, use);
        var since = clock.GetUtcNow() - KeepPrevious;
        var previous = await db.SamlCertificates.IgnoreQueryFilters().AsNoTracking()
            .Where(c => c.TenantId == tenantId && c.Use == use && !c.Active && c.DeletedAt == null && c.UpdatedAt > since).OrderByDescending(c => c.UpdatedAt).ToListAsync(ct);
        return [active, .. previous.Select(Load)];
    }

    public async Task RotateAsync(Guid tenantId, CancellationToken ct, SamlKeyUse use = SamlKeyUse.Idp)
    {
        await using var tx = await db.Database.BeginTransactionAsync(ct);
        await db.SamlCertificates.IgnoreQueryFilters().Where(c => c.TenantId == tenantId && c.Use == use && c.Active && c.DeletedAt == null)
            .ExecuteUpdateAsync(c => c.SetProperty(x => x.Active, false).SetProperty(x => x.UpdatedAt, clock.GetUtcNow()), ct);
        await CreateAsync(tenantId, use, ct);
        await tx.CommitAsync(ct);
    }

    /// <summary>BlueID's service-provider key: active first, then those still in their grace period (decryption tries them all).</summary>
    public async Task<IReadOnlyList<X509Certificate2>> ServiceProviderAsync(CancellationToken ct) =>
        await PublishedAsync(await PlatformTenantAsync(ct), ct, SamlKeyUse.Sp);

    public async Task RotateServiceProviderAsync(CancellationToken ct) => await RotateAsync(await PlatformTenantAsync(ct), ct, SamlKeyUse.Sp);

    private async Task<Guid> PlatformTenantAsync(CancellationToken ct) =>
        await db.Tenants.IgnoreQueryFilters().Where(t => t.Type == TenantType.Platform && t.DeletedAt == null).OrderBy(t => t.CreatedAt)
            .Select(t => (Guid?)t.Id).FirstOrDefaultAsync(ct) ?? throw new InvalidOperationException("No platform tenant: BlueID has not been seeded.");

    private async Task CreateAsync(Guid tenantId, SamlKeyUse use, CancellationToken ct)
    {
        var slug = await db.Tenants.IgnoreQueryFilters().Where(t => t.Id == tenantId).Select(t => t.Slug).FirstAsync(ct);
        using var rsa = RSA.Create(3072);
        var req = new CertificateRequest(use == SamlKeyUse.Sp ? "CN=BlueID SAML service provider" : $"CN=BlueID SAML {slug}", rsa, HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);
        // The SP key also receives encrypted assertions (key transport): partners that check key usage want KeyEncipherment on it.
        req.CertificateExtensions.Add(new X509KeyUsageExtension(use == SamlKeyUse.Sp
            ? X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment
            : X509KeyUsageFlags.DigitalSignature, true));
        var now = clock.GetUtcNow();
        using var cert = req.CreateSelfSigned(now.AddMinutes(-5), now + Lifetime);
        db.SamlCertificates.Add(new SamlCertificate
        {
            TenantId = tenantId, Use = use, Active = true, Thumbprint = cert.Thumbprint, NotAfter = cert.NotAfter.ToUniversalTime(),
            Pfx = master.Encrypt(Purpose, cert.Export(X509ContentType.Pkcs12)),
        });
        try
        {
            await db.SaveChangesAsync(ct);
        }
        catch (DbUpdateException)
        {
            // Two first uses at once: the other one won (ux_saml_certificates_active); use theirs.
            db.ChangeTracker.Clear();
        }
    }

    private X509Certificate2 Load(SamlCertificate row) =>
        X509CertificateLoader.LoadPkcs12(master.Decrypt(Purpose, row.Pfx), null, X509KeyStorageFlags.EphemeralKeySet | X509KeyStorageFlags.Exportable);
}

/// <summary>What a service provider asked for (SP-initiated) — null for IdP-initiated sign-in.</summary>
public sealed record SamlAuthnRequest(string Id, string Issuer, string? AcsUrl, bool ForceAuthn, XmlDocument? Document = null);

/// <summary>Attribute release rule of a SAML application.</summary>
public sealed record SamlAttributeRule(string Name, string Value);

/// <summary>SAML 2.0 IdP messages (PROMPT 6.11): reading AuthnRequests, writing signed Responses and the IdP metadata.</summary>
public static class SamlIdpMessages
{
    public const string PasswordContext = "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport";
    public const string MultiFactorContext = "http://schemas.microsoft.com/claims/multipleauthn";
    public static readonly string[] AttributeSources =
        ["email", "userPrincipalName", "givenName", "familyName", "displayName", "department", "jobTitle", "employeeId", "userId", "groups"];

    /// <summary>HTTP-Redirect (deflated) or HTTP-POST (plain) AuthnRequest; null when it is not one BlueID can read.</summary>
    public static SamlAuthnRequest? ParseAuthnRequest(string? samlRequest, bool deflated)
    {
        if (string.IsNullOrEmpty(samlRequest) || samlRequest.Length > 64 * 1024)
        {
            return null;
        }

        try
        {
            var bytes = Convert.FromBase64String(samlRequest);
            if (deflated)
            {
                using var inflate = new DeflateStream(new MemoryStream(bytes), CompressionMode.Decompress);
                using var limited = new MemoryStream();
                var buffer = new byte[8192];
                int read;
                while ((read = inflate.Read(buffer)) > 0)
                {
                    if (limited.Length + read > 256 * 1024)
                    {
                        return null;
                    }

                    limited.Write(buffer, 0, read);
                }

                bytes = limited.ToArray();
            }

            // Whitespace kept: a POST-binding request may carry an enveloped signature over it (docs/00 D51).
            var doc = new XmlDocument { XmlResolver = null, PreserveWhitespace = true };
            using (var reader = XmlReader.Create(new MemoryStream(bytes), new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null }))
            {
                doc.Load(reader);
            }

            var root = doc.DocumentElement;
            if (root is null || root.LocalName != "AuthnRequest" || root.NamespaceURI != SamlResponseValidator.Protocol)
            {
                return null;
            }

            var ns = SamlResponseValidator.Namespaces(doc);
            var issuer = root.SelectSingleNode("saml:Issuer", ns)?.InnerText.Trim();
            var id = root.GetAttribute("ID");
            if (string.IsNullOrEmpty(issuer) || string.IsNullOrEmpty(id) || id.Length > 256)
            {
                return null;
            }

            var acs = root.GetAttribute("AssertionConsumerServiceURL");
            return new SamlAuthnRequest(id, issuer, acs.Length > 0 ? acs : null,
                string.Equals(root.GetAttribute("ForceAuthn"), "true", StringComparison.OrdinalIgnoreCase), doc);
        }
        catch (Exception e) when (e is FormatException or XmlException or InvalidDataException)
        {
            return null;
        }
    }

    /// <summary>The SAML attribute values of a person under an application's rules.</summary>
    public static IReadOnlyList<(string Name, IReadOnlyList<string> Values)> Attributes(User u, IReadOnlyList<string> groupNames, string attributesJson)
    {
        var rules = JsonSerializer.Deserialize<List<SamlAttributeRule>>(attributesJson, JsonSerializerOptions.Web) ?? [];
        var list = new List<(string, IReadOnlyList<string>)>();
        foreach (var r in rules)
        {
            IReadOnlyList<string> values = r.Value switch
            {
                "email" or "userPrincipalName" => [u.UserPrincipalName],
                "givenName" => u.GivenName is { } g ? [g] : [],
                "familyName" => u.FamilyName is { } f ? [f] : [],
                "displayName" => [u.DisplayName],
                "department" => u.Department is { } d ? [d] : [],
                "jobTitle" => u.JobTitle is { } j ? [j] : [],
                "employeeId" => u.EmployeeId is { } e ? [e] : [],
                "userId" => [u.Id.ToString()],
                "groups" => groupNames,
                _ => [],
            };
            if (values.Count > 0)
            {
                list.Add((r.Name, values));
            }
        }

        return list;
    }

    /// <summary>The NameID an application gets for a person (and its Format): what a later LogoutRequest names too.</summary>
    public static (string Value, string Format) NameIdOf(SamlApplication app, User user) => app.NameIdFormat == SamlNameIdFormat.Persistent
        ? (user.Id.ToString(), "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent")
        : (user.UserPrincipalName, "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress");

    /// <summary>The SessionIndex BlueID gives in assertions: the session id, so a LogoutRequest names its session.</summary>
    public static string SessionIndexOf(Guid sessionId) => $"_{sessionId:N}";

    public static Guid? SessionOfIndex(string index) =>
        index.Length == 33 && index[0] == '_' && Guid.TryParseExact(index[1..], "N", out var g) ? g : null;

    public sealed record ResponseInput(string IdpEntityId, SamlApplication App, string AcsUrl, string? InResponseTo, User User, Guid SessionId, DateTimeOffset AuthnInstant,
        bool MultiFactor, IReadOnlyList<(string Name, IReadOnlyList<string> Values)> Attributes, DateTimeOffset Now);

    /// <summary>
    /// A Response with one Assertion, both signed (enveloped, exclusive c14n, RSA-SHA256), base64 for the POST binding. For an SP with an
    /// encryption certificate the signed assertion is encrypted to it (docs/00 D51) and the Response signature covers the ciphertext.
    /// </summary>
    public static string Response(ResponseInput i, X509Certificate2 cert, X509Certificate2? encryptFor = null)
    {
        static string T(DateTimeOffset t) => t.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ss.fffZ", CultureInfo.InvariantCulture);
        static string E(string s) => System.Security.SecurityElement.Escape(s) ?? "";
        var responseId = "_" + Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(20));
        var assertionId = "_" + Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(20));
        var (nameId, format) = NameIdOf(i.App, i.User);
        var inResponse = i.InResponseTo is null ? "" : $" InResponseTo=\"{E(i.InResponseTo)}\"";
        var attrs = new StringBuilder();
        foreach (var (name, values) in i.Attributes)
        {
            attrs.Append($"<saml:Attribute Name=\"{E(name)}\" NameFormat=\"urn:oasis:names:tc:SAML:2.0:attrname-format:basic\">");
            foreach (var v in values)
            {
                attrs.Append($"<saml:AttributeValue xsi:type=\"xs:string\">{E(v)}</saml:AttributeValue>");
            }

            attrs.Append("</saml:Attribute>");
        }

        var statement = attrs.Length > 0 ? $"<saml:AttributeStatement>{attrs}</saml:AttributeStatement>" : "";
        var xml = $"""<samlp:Response xmlns:samlp="{SamlResponseValidator.Protocol}" xmlns:saml="{SamlResponseValidator.Assertion}" ID="{responseId}" Version="2.0" IssueInstant="{T(i.Now)}" Destination="{E(i.AcsUrl)}"{inResponse}><saml:Issuer>{E(i.IdpEntityId)}</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status><saml:Assertion xmlns:xs="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" ID="{assertionId}" Version="2.0" IssueInstant="{T(i.Now)}"><saml:Issuer>{E(i.IdpEntityId)}</saml:Issuer><saml:Subject><saml:NameID Format="{format}">{E(nameId)}</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData{inResponse} Recipient="{E(i.AcsUrl)}" NotOnOrAfter="{T(i.Now.AddMinutes(5))}"/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotBefore="{T(i.Now.AddMinutes(-1))}" NotOnOrAfter="{T(i.Now.AddMinutes(5))}"><saml:AudienceRestriction><saml:Audience>{E(i.App.EntityId)}</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AuthnStatement AuthnInstant="{T(i.AuthnInstant)}" SessionIndex="{SessionIndexOf(i.SessionId)}"><saml:AuthnContext><saml:AuthnContextClassRef>{(i.MultiFactor ? MultiFactorContext : PasswordContext)}</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement>{statement}</saml:Assertion></samlp:Response>""";
        var doc = new XmlDocument { PreserveWhitespace = true, XmlResolver = null };
        doc.LoadXml(xml);
        var assertion = (XmlElement)doc.GetElementsByTagName("Assertion", SamlResponseValidator.Assertion)[0]!;
        Sign(doc, assertion, cert);
        if (encryptFor is not null)
        {
            var holder = new XmlDocument { PreserveWhitespace = true, XmlResolver = null };
            holder.LoadXml(SamlEncryption.Encrypt(assertion.OuterXml, encryptFor, i.App.EncryptionMethod));
            doc.DocumentElement!.ReplaceChild(doc.ImportNode(holder.DocumentElement!, true), assertion);
        }

        Sign(doc, doc.DocumentElement!, cert);
        return Convert.ToBase64String(Encoding.UTF8.GetBytes(doc.OuterXml));
    }

    /// <summary>Enveloped signature as the element's child right after its Issuer (where SAML schemas want it).</summary>
    private static void Sign(XmlDocument doc, XmlElement element, X509Certificate2 cert)
    {
        var signed = new SignedXml(element) { SigningKey = cert.GetRSAPrivateKey() };
        signed.SignedInfo!.CanonicalizationMethod = SignedXml.XmlDsigExcC14NTransformUrl;
        signed.SignedInfo.SignatureMethod = SignedXml.XmlDsigRSASHA256Url;
        var reference = new Reference("#" + element.GetAttribute("ID")) { DigestMethod = SignedXml.XmlDsigSHA256Url };
        reference.AddTransform(new XmlDsigEnvelopedSignatureTransform());
        reference.AddTransform(new XmlDsigExcC14NTransform());
        signed.AddReference(reference);
        var info = new KeyInfo();
        info.AddClause(new KeyInfoX509Data(cert));
        signed.KeyInfo = info;
        signed.ComputeSignature();
        var issuer = element.ChildNodes.OfType<XmlElement>().First(n => n.LocalName == "Issuer");
        element.InsertAfter(doc.ImportNode(signed.GetXml(), true), issuer);
    }

    public static string Metadata(string entityId, string ssoUrl, IReadOnlyList<X509Certificate2> certificates, string? sloUrl = null)
    {
        static string E(string s) => System.Security.SecurityElement.Escape(s) ?? "";
        var keys = string.Concat(certificates.Select(c =>
            $"<md:KeyDescriptor use=\"signing\"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{Convert.ToBase64String(c.RawData)}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>"));
        return $"""<?xml version="1.0" encoding="UTF-8"?><md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="{E(entityId)}"><md:IDPSSODescriptor WantAuthnRequestsSigned="false" protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">{keys}{(sloUrl is null ? "" : $"<md:SingleLogoutService Binding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect\" Location=\"{E(sloUrl)}\"/><md:SingleLogoutService Binding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST\" Location=\"{E(sloUrl)}\"/>")}<md:NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress</md:NameIDFormat><md:NameIDFormat>urn:oasis:names:tc:SAML:2.0:nameid-format:persistent</md:NameIDFormat><md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="{E(ssoUrl)}"/><md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="{E(ssoUrl)}"/></md:IDPSSODescriptor></md:EntityDescriptor>""";
    }
}

/// <summary>Whether a person may use an application (PROMPT 6.11): no assignment needed, or assigned directly or through a group.</summary>
public sealed class AppAccess(BlueIdDbContext db, GroupGraph graph)
{
    public async Task<bool> AllowedAsync(Guid appId, bool assignmentRequired, Guid userId, CancellationToken ct)
    {
        if (!assignmentRequired)
        {
            return true;
        }

        var assignments = await db.AppAssignments.IgnoreQueryFilters().AsNoTracking().Where(a => a.AppId == appId && a.DeletedAt == null).ToListAsync(ct);
        if (assignments.Any(a => a.UserId == userId))
        {
            return true;
        }

        var groups = assignments.Where(a => a.GroupId is not null).Select(a => a.GroupId!.Value).ToHashSet();
        return groups.Count > 0 && (await graph.GroupsOfUserAsync(userId, ct)).Any(groups.Contains);
    }

    /// <summary>Everyone assigned (directly or through groups, transitively), active members only.</summary>
    public async Task<IReadOnlyList<Guid>> AssignedUsersAsync(Guid tenantId, Guid appId, CancellationToken ct)
    {
        var assignments = await db.AppAssignments.IgnoreQueryFilters().AsNoTracking().Where(a => a.AppId == appId && a.DeletedAt == null).ToListAsync(ct);
        var users = assignments.Where(a => a.UserId is not null).Select(a => a.UserId!.Value).ToHashSet();
        foreach (var g in assignments.Where(a => a.GroupId is not null))
        {
            users.UnionWith(await graph.TransitiveUsersAsync(g.GroupId!.Value, ct));
        }

        return await db.Users.IgnoreQueryFilters().Where(u => u.TenantId == tenantId && users.Contains(u.Id) && u.DeletedAt == null && u.Status == UserStatus.Active)
            .Select(u => u.Id).ToListAsync(ct);
    }

    /// <summary>The groups assigned to the application, each with everyone in it (transitively): the same reach as the assignment itself.</summary>
    public async Task<IReadOnlyList<(Guid Id, string Name, IReadOnlyCollection<Guid> Users)>> AssignedGroupsAsync(Guid tenantId, Guid appId, CancellationToken ct)
    {
        var groups = await (from a in db.AppAssignments.IgnoreQueryFilters()
                            join g in db.Groups.IgnoreQueryFilters() on a.GroupId equals g.Id
                            where a.AppId == appId && a.DeletedAt == null && g.TenantId == tenantId && g.DeletedAt == null
                            orderby g.CreatedAt, g.Id
                            select new { g.Id, g.DisplayName }).ToListAsync(ct);
        var all = new List<(Guid, string, IReadOnlyCollection<Guid>)>();
        foreach (var g in groups.DistinctBy(g => g.Id))
        {
            all.Add((g.Id, g.DisplayName, [.. await graph.TransitiveUsersAsync(g.Id, ct)]));
        }

        return all;
    }
}
