namespace BlueID.Domain;

public enum SigningKeyStatus { Next, Active, Retiring, Retired }

/// <summary>
/// Token signing key (PROMPT 7): published in JWKS while NEXT (at least 48 h before use), ACTIVE (signs) and RETIRING
/// (until every token it signed has expired). The private key is encrypted at rest with the master key.
/// Platform-level: not tenant-owned.
/// </summary>
public sealed class SigningKey
{
    public Guid Id { get; set; } = Guid.CreateVersion7();
    public string Kid { get; set; } = "";
    public string Algorithm { get; set; } = "RS256";
    public byte[] PrivateKeyEncrypted { get; set; } = [];
    public string PublicJwk { get; set; } = "{}";
    public SigningKeyStatus Status { get; set; }
    public DateTimeOffset CreatedAt { get; set; }
    public DateTimeOffset? ActivatedAt { get; set; }
    public DateTimeOffset? RetireAt { get; set; }
}

public enum GroupClaims { None, Security, All }

/// <summary>A resource server (a product): scopes, app roles, licence SKUs, event endpoint (docs/05 3.1).</summary>
public sealed class ApiResource : Entity
{
    /// <summary>Absolute URI, the "aud" of its access tokens. Unique system-wide.</summary>
    public string Identifier { get; set; } = "";
    public string Name { get; set; } = "";
    /// <summary>jsonb: [{ value, description, adminConsentRequired }].</summary>
    public string Scopes { get; set; } = "[]";
    /// <summary>jsonb: [{ value, displayName, allowedMemberTypes }].</summary>
    public string AppRoles { get; set; } = "[]";
    /// <summary>jsonb: ["mail.standard", ...].</summary>
    public string LicenseSkus { get; set; } = "[]";
    public string? EventEndpoint { get; set; }
    /// <summary>
    /// Contract 1.19 (R4 of BlueMail, R3 of BlueDrive): where BlueID asks {base}/blueid/tenants/{tid}/status when the identifier is not an
    /// address that reaches the product (dev); null = the identifier itself. The status token's aud stays the identifier.
    /// </summary>
    public string? StatusBaseUrl { get; set; }
    /// <summary>Contract 1.20: jsonb { "sku": { "name": n } } — default limits of the resource's SKUs, declared by the product.</summary>
    public string SkuLimits { get; set; } = "{}";
    /// <summary>Contract 1.54: jsonb { "sku": [{ "id", "name" }] } — the apps inside a SKU an administrator may turn off, declared by the product.</summary>
    public string ServicePlans { get; set; } = "{}";
    /// <summary>Contract 1.80: jsonb [{ "name", "sku", "url" }] — the product's tiles in the portal's app launcher.</summary>
    public string LaunchTiles { get; set; } = "[]";
    /// <summary>The resource receives security events (pushed to EventEndpoint, or polled when it has none).</summary>
    public bool EventsEnabled { get; set; }
    /// <summary>jsonb array of event types it wants ("user.disabled"…); empty = all.</summary>
    public string EventTypes { get; set; } = "[]";
    /// <summary>Last time platform administrators were told that delivery to this resource fails (one notice per hour).</summary>
    public DateTimeOffset? LastFailureNoticeAt { get; set; }
    /// <summary>jsonb: { type: none|bearer, token }.</summary>
    public string EventAuth { get; set; } = "{}";
    public string TokenLifetimeOverrides { get; set; } = "{}";
    public GroupClaims GroupClaims { get; set; } = GroupClaims.None;
}

public enum ApplicationKind { Confidential, Public }

/// <summary>
/// BlueID's record of an OAuth client (PROMPT 4 apps.applications). The protocol side (secrets, redirect URIs,
/// permissions) lives in OpenIddict's oauth.applications under the same client_id; both are written together by
/// the application registry.
/// </summary>
/// <summary>
/// A tenant added another publisher's multi-tenant application (PROMPT 6.5 "thêm ứng dụng nhiều tenant của bên thứ ba"; the
/// service principal): only then may the tenant's people sign in to it. TenantId is the adding tenant.
/// </summary>
public sealed class TenantAppLink : Entity
{
    public Guid ApplicationId { get; set; }
}

public sealed class ClientApplication : Entity
{
    public string ClientId { get; set; } = "";
    public string Name { get; set; } = "";
    public string? Publisher { get; set; }
    public ApplicationKind Kind { get; set; }
    public bool MultiTenant { get; set; }
    public bool FirstParty { get; set; }
    public bool RequirePar { get; set; }
    public string? BackchannelLogoutUri { get; set; }
    /// <summary>docs/00 D14: exempt from the PKCE requirement; only honoured when BID_CONFORMANCE_MODE=true.</summary>
    public bool ConformanceTestClient { get; set; }
    /// <summary>docs/00 D16: client_secret_post accepted only when the application was registered for it (default off).</summary>
    public bool AllowClientSecretPost { get; set; }
    public bool Enabled { get; set; } = true;
    /// <summary>Only people assigned to the application (directly or through a group) may sign in to it (PROMPT 6.11).</summary>
    public bool AssignmentRequired { get; set; }
    /// <summary>The product resource this client belongs to: its events to poll, its app passwords to verify (docs/05 7.4, 10).</summary>
    public Guid? ResourceId { get; set; }
    /// <summary>
    /// "RS256" or "ES256": the algorithm of this application's id tokens and access tokens (docs/00 D20). Blue products' applications
    /// default to ES256 (D46); applications a tenant registers default to RS256, the OIDC Core default for id tokens.
    /// </summary>
    public string TokenSigningAlgorithm { get; set; } = "RS256";
    /// <summary>When the client secret stops working (PROMPT 6.5); reports warn 30 days before. Null = no secret / no expiry.</summary>
    public DateTimeOffset? SecretExpiresAt { get; set; }
    /// <summary>
    /// Contract 1.40 (docs/00 D86, docs/13 row 9c): the secret replaced by the last rotation, kept working until
    /// <see cref="PreviousSecretExpiresAt"/> so the application can be redeployed without an outage. OpenIddict's own hash format.
    /// </summary>
    public string? PreviousSecretHash { get; set; }
    public DateTimeOffset? PreviousSecretExpiresAt { get; set; }
    /// <summary>Contract 1.40 (docs/13 row 3a): where the portal's app launcher opens the application; null = not in the launcher.</summary>
    public string? HomePageUrl { get; set; }
    /// <summary>
    /// Contract 1.41 (docs/00 D108, docs/13 row 9i): extra claims the organisation's own application gets in its id_token, a JSON array of
    /// <c>department</c>, <c>job_title</c>, <c>employee_id</c>, <c>office_location</c> and <c>ext.{name}</c> (extension attributes, D107).
    /// </summary>
    public string OptionalClaims { get; set; } = "[]";
    /// <summary>
    /// Contract 1.26 (BlueChat R2, docs/00 D62): the application exposes an API, <c>api://{ClientId}</c>, for which Blue products obtain a
    /// person's token by Token Exchange (tabs inside a product).
    /// </summary>
    public bool ApiEnabled { get; set; }
    /// <summary>jsonb string[]: ids of the Blue product resources pre-authorized for that API (no consent asked of the person).</summary>
    public string PreAuthorizedResources { get; set; } = "[]";
    /// <summary>
    /// Contract 1.42 (docs/00 D112, docs/13 row 9f): jsonb [{ value, displayName, description }] — application roles the organisation defines
    /// for that API; its own administrators assign them to people and groups (<see cref="ApiRoleAssignment"/>), tab tokens carry them in <c>roles</c>.
    /// </summary>
    public string ApiRoles { get; set; } = "[]";
}

/// <summary>Contract 1.42 (docs/00 D112): a role of an organisation's own API given to a person or a group of the same organisation.</summary>
public sealed class ApiRoleAssignment : Entity
{
    public Guid ApplicationId { get; set; }
    public string Role { get; set; } = "";
    public Guid? UserId { get; set; }
    public Guid? GroupId { get; set; }
}

/// <summary>Consent of a user (or of an administrator for the whole tenant when UserId is null).</summary>
public sealed class Consent : Entity
{
    public Guid ApplicationId { get; set; }
    public Guid? UserId { get; set; }
    /// <summary>jsonb array of granted scopes (OIDC scopes and resource scopes).</summary>
    public string Scopes { get; set; } = "[]";
    public DateTimeOffset GrantedAt { get; set; }
    public DateTimeOffset? RevokedAt { get; set; }
}

public enum ConsentRequestStatus
{
    Pending,
    Approved,
    Denied,
}

/// <summary>
/// Contract 1.33 (BlueAdmin B-28, docs/00 D73): a person asks the organisation's administrators to approve an application they may not
/// consent to themselves (the tenant turned user consent off, or a permission needs an administrator). One pending request per person and
/// application; a decision is taken per application (it settles every pending request for it).
/// </summary>
public sealed class ConsentRequest : Entity
{
    public Guid ApplicationId { get; set; }
    public Guid RequestedBy { get; set; }
    /// <summary>jsonb array of the scopes asked for.</summary>
    public string Scopes { get; set; } = "[]";
    public string Reason { get; set; } = "";
    public ConsentRequestStatus Status { get; set; }
    public DateTimeOffset RequestedAt { get; set; }
    public Guid? DecidedBy { get; set; }
    public DateTimeOffset? DecidedAt { get; set; }
    public string? DecisionReason { get; set; }
}

/// <summary>
/// Contract 1.34 (BlueAdmin B-29, docs/00 D74): an application the organisation blocked. No one of the tenant signs in to it, refreshes a
/// token for it or consents to it while the row is live; consents, assignments and pending consent requests are kept, so unblocking (the row
/// soft-deleted) restores the application as it was. First-party applications of the platform cannot be blocked.
/// </summary>
public sealed class BlockedApplication : Entity
{
    public Guid ApplicationId { get; set; }
    public string? Reason { get; set; }
    public DateTimeOffset BlockedAt { get; set; }
    public Guid? BlockedBy { get; set; }
}

/// <summary>
/// Contract 1.41 (docs/00 D105): a member of the tenant who keeps one of its own registered applications running (secret, redirect URIs, home page,
/// certificates) without an admin role. One row per (application, person).
/// </summary>
public sealed class AppOwner : Entity
{
    public Guid ApplicationId { get; set; }
    public Guid UserId { get; set; }
}

/// <summary>
/// Contract 1.41 (docs/00 D109, docs/13 row 3b): a named group of the tenant's launchable applications (SAML and OIDC with a home page), shown as
/// a tab of the portal's app launcher. It only groups: a person still sees only the applications they may open.
/// </summary>
public sealed class AppCollection : Entity
{
    public string Name { get; set; } = "";
    public string? Description { get; set; }
    public int Position { get; set; }
    /// <summary>JSON array of application ids (SAML or OIDC), in display order.</summary>
    public string ApplicationIds { get; set; } = "[]";
}

public enum CatalogListingStatus
{
    PendingReview,
    Listed,
    Rejected,
}

/// <summary>
/// Contract 1.35 (BlueAdmin B-30, docs/00 D75): a publisher's multi-tenant application in the platform's catalog. TenantId is the publisher's
/// tenant. A platform operator approves each submission before other tenants see it; <see cref="Approved"/> is the snapshot that was approved
/// (what the catalog shows), so a later change waits for review while the approved version stays visible.
/// </summary>
public sealed class CatalogListing : Entity
{
    public Guid ApplicationId { get; set; }
    /// <summary>The publisher wants it in the catalog; false = withdrawn (no status).</summary>
    public bool Listed { get; set; }
    public string? Description { get; set; }
    public string? Category { get; set; }
    public string? HomepageUrl { get; set; }
    public string? PrivacyUrl { get; set; }
    public string? TermsUrl { get; set; }
    public CatalogListingStatus? Status { get; set; }
    public DateTimeOffset? SubmittedAt { get; set; }
    public DateTimeOffset? ReviewedAt { get; set; }
    public Guid? ReviewedBy { get; set; }
    public string? ReviewReason { get; set; }
    /// <summary>
    /// The approved snapshot (application name, publisher, listing fields, scopes, redirect URIs) as canonical JSON text: compared as text with
    /// the current one to find changes made after approval (text, not jsonb, which would rewrite it).
    /// </summary>
    public string? Approved { get; set; }
}

/// <summary>Which applications obtained tokens through a browser session: targets of back-channel logout.</summary>
public sealed class SessionClient
{
    public Guid SessionId { get; set; }
    public string ClientId { get; set; } = "";
    public Guid TenantId { get; set; }
    public Guid UserId { get; set; }
    public DateTimeOffset FirstAt { get; set; }
}

/// <summary>
/// Single-use values (PROMPT 3, lesson 1): a refresh token is exchanged once, a client assertion jti is accepted once.
/// The primary key is the judge, so truly parallel requests have exactly one winner.
/// </summary>
public sealed class UsedToken
{
    public string Kind { get; set; } = "";
    public string Value { get; set; } = "";
    public DateTimeOffset ExpiresAt { get; set; }
}

public enum DeliveryStatus { Pending, Delivered, Failed }

/// <summary>A back-channel logout token to deliver (OIDC Back-Channel Logout 1.0), retried with back-off.</summary>
public sealed class LogoutDelivery
{
    public long Id { get; set; }
    public Guid SessionId { get; set; }
    public Guid UserId { get; set; }
    public Guid TenantId { get; set; }
    public string ClientId { get; set; } = "";
    public string Uri { get; set; } = "";
    public DeliveryStatus Status { get; set; }
    public int Attempts { get; set; }
    public DateTimeOffset NextAttemptAt { get; set; }
    public string? LastError { get; set; }
    public DateTimeOffset CreatedAt { get; set; }
    public DateTimeOffset? DeliveredAt { get; set; }
}

/// <summary>
/// One SET for one resource (PROMPT 2.4, docs/05 7): written in the same transaction as the outbox event. Pushed to the
/// resource's event endpoint in subject order, or fetched by polling (RFC 8936). The jti stays the same on every retry.
/// </summary>
public sealed class EventDelivery
{
    public long Id { get; set; }
    public long OutboxId { get; set; }
    public Guid ResourceId { get; set; }
    public Guid TenantId { get; set; }
    public string SubjectType { get; set; } = "";
    public Guid SubjectId { get; set; }
    public long SubjectSeq { get; set; }
    public Guid Jti { get; set; }
    public DeliveryStatus Status { get; set; } = DeliveryStatus.Pending;
    public int Attempts { get; set; }
    public DateTimeOffset NextAttemptAt { get; set; }
    public string? LastError { get; set; }
    public DateTimeOffset CreatedAt { get; set; }
    public DateTimeOffset? DeliveredAt { get; set; }
}

/// <summary>
/// A password for one product's legacy protocols (IMAP, SMTP, CalDAV…), PROMPT 3. 80 random bits shown once; only an
/// HMAC under a master-key-derived key is stored. Valid only for its resource.
/// </summary>
public sealed class AppPassword : Entity
{
    public Guid UserId { get; set; }
    public Guid ResourceId { get; set; }
    public string Name { get; set; } = "";
    public byte[] Hash { get; set; } = [];
    public DateTimeOffset? LastUsedAt { get; set; }
    public string? LastUsedIp { get; set; }
    public DateTimeOffset? RevokedAt { get; set; }
}

/// <summary>
/// Temporary access pass (docs/00 D91, docs/13 row 5h): a code an administrator gives a person to sign in once (or until it expires)
/// without their password and second factor — to register a passkey or authenticator, or after losing them. Counts as multi-factor.
/// One live pass per person; only its SHA-256 is kept (the code is random, 16 characters, shown once).
/// </summary>
public sealed class TemporaryAccessPass : Entity
{
    public Guid UserId { get; set; }
    public byte[] Hash { get; set; } = [];
    public DateTimeOffset StartsAt { get; set; }
    public DateTimeOffset ExpiresAt { get; set; }
    public bool OneTime { get; set; }
    public DateTimeOffset? UsedAt { get; set; }
}

/// <summary>
/// Token Exchange allow-list (RFC 8693, docs/05 9): the product of <see cref="FromResourceId"/> may exchange a user's
/// token for one of <see cref="ToResourceId"/> with at most these scopes. Configured by platform administrators.
/// </summary>
public sealed class ExchangeRule : Entity
{
    public Guid FromResourceId { get; set; }
    public Guid ToResourceId { get; set; }
    /// <summary>jsonb string[]: the scopes of the target resource that may be requested.</summary>
    public string Scopes { get; set; } = "[]";
}

/// <summary>
/// A certificate a tenant's confidential application authenticates with (private_key_jwt; PROMPT 4 "credentials … chứng chỉ/khoá công khai, hạn
/// dùng", 6.5; docs/00 D81). Only its public part is kept; the client assertion must name it (kid or x5t) and is refused after <see cref="NotAfter"/>.
/// </summary>
public sealed class AppCertificate : Entity
{
    /// <summary>The <see cref="ClientApplication"/> it belongs to.</summary>
    public Guid ApplicationId { get; set; }
    /// <summary>SHA-1 thumbprint, upper-case hex (what reports show and what x5t encodes).</summary>
    public string Thumbprint { get; set; } = "";
    /// <summary>The certificate, base64 DER.</summary>
    public string Certificate { get; set; } = "";
    public DateTimeOffset NotAfter { get; set; }
}
