namespace BlueID.Domain;

/// <summary>
/// Columns every business table has (PROMPT 4): id, tenant_id, created/updated stamps and the soft-delete
/// marker. Unique indexes are partial (<c>WHERE deleted_at IS NULL</c>).
/// </summary>
public abstract class Entity
{
    public Guid Id { get; set; } = Guid.CreateVersion7();
    public Guid TenantId { get; set; }
    public DateTimeOffset CreatedAt { get; set; }
    public Guid? CreatedBy { get; set; }
    public DateTimeOffset UpdatedAt { get; set; }
    public Guid? UpdatedBy { get; set; }
    public DateTimeOffset? DeletedAt { get; set; }
}

public enum TenantStatus { Active, Suspended, Trial, Deleted }

public enum TenantType { Platform, Customer }

/// <summary>A customer organisation, or the single platform tenant. Its own tenant_id is its id.</summary>
public sealed class Tenant : Entity
{
    public string Name { get; set; } = "";
    public string Slug { get; set; } = "";
    public TenantStatus Status { get; set; } = TenantStatus.Active;
    public TenantType Type { get; set; } = TenantType.Customer;
    public string DefaultLocale { get; set; } = "en";
    public string DefaultTimeZone { get; set; } = "UTC";
    public string DataRegion { get; set; } = "default";
    /// <summary>Contract 1.40 (docs/00 D88): sign-in logs older than this many days are removed; null = kept until erasure.</summary>
    public int? SignInLogRetentionDays { get; set; }
    /// <summary>
    /// People may consent themselves to applications that are not first-party (PROMPT 6.5). Off: only an administrator's consent for the
    /// whole tenant lets such an application in.
    /// </summary>
    public bool UsersMayConsent { get; set; } = true;
    /// <summary>Contract 1.47 (docs/00 D125): a platform operator's support session needs a global administrator's approval first.</summary>
    public bool SupportApprovalRequired { get; set; }
    /// <summary>
    /// docs/00 D97 (docs/13 row 11a): with <see cref="UsersMayConsent"/>, people consent only to permissions the tenant classified as low risk
    /// (and the basic OpenID scopes), for applications of verified publishers (first-party, the tenant's own, or approved in the catalog).
    /// </summary>
    public bool ConsentLowRiskOnly { get; set; }
    /// <summary>(1.40, docs/00 D102) Activation of eligible admin roles: longest activation, MFA in the session, a reason.</summary>
    public int RoleActivationMaxHours { get; set; } = 8;
    public bool RoleActivationRequireMfa { get; set; } = true;
    public bool RoleActivationRequireJustification { get; set; } = true;
    /// <summary>The tenant's data is purged at this time (docs/00 D40); until then it is suspended and the deletion can be cancelled.</summary>
    public DateTimeOffset? DeletionScheduledFor { get; set; }
    /// <summary>jsonb: logo, colours, background, sign-in text, terms/privacy links.</summary>
    public string Branding { get; set; } = "{}";
    /// <summary>jsonb: tenant settings (token lifetimes, toggles). Every key has a reader (lesson 4).</summary>
    public string Settings { get; set; } = "{}";
    /// <summary>jsonb (contract 1.23, B-03): the organisation's profile — postal address, phone, technical contact (TenantProfile).</summary>
    public string Profile { get; set; } = "{}";
}

/// <summary>
/// Every short name an organisation has or had (contract 1.80, docs/00 D161), the present one included: one unique rule over all of them, so a name is
/// never handed on, not even after the organisation has been purged.
/// </summary>
public sealed class TenantSlug : Entity
{
    public string Slug { get; set; } = "";
}

/// <summary>A domain of a tenant. Unique across the whole system (one domain, one tenant).</summary>
public sealed class TenantDomain : Entity
{
    /// <summary>A-label (Punycode), lower case.</summary>
    public string Domain { get; set; } = "";
    public string VerificationToken { get; set; } = "";
    public DateTimeOffset? VerifiedAt { get; set; }
    public bool IsDefault { get; set; }
    /// <summary>Contract 1.55 (BlueAdmin B-48, docs/00 D133): a name directly under the platform's own domain, given by BlueID: verified without DNS.</summary>
    public bool IsPlatform { get; set; }
    /// <summary>The one platform domain the organisation always keeps; at most one, always a platform domain.</summary>
    public bool IsFallback { get; set; }
    public Guid? FederationId { get; set; }

    /// <summary>
    /// Contract 1.21 (BlueMail R9, docs/00 D53): which services this domain carries — today only "email" (mail for the domain is
    /// hosted by the Blue products). An empty list: the domain is for identities only (sign-in names, federation), its mail lives elsewhere.
    /// </summary>
    public string[] SupportedServices { get; set; } = [DomainServices.Email];
}

/// <summary>The services a domain can carry (contract 1.21). Products ignore values they do not know.</summary>
public static class DomainServices
{
    public const string Email = "email";

    public static readonly IReadOnlyList<string> All = [Email];
}

/// <summary>Resource (contract 1.19): a shared mailbox, room or piece of equipment: an identity and addresses, never a sign-in.
/// Partner (contract 1.87, docs/00 D170): a person of a partner organisation while it administers this one: admin roles and nothing else.</summary>
public enum AccountType { Member, Guest, Resource, Partner }

/// <summary>What a resource account stands for (contract 1.19). Who may use it (read, send as, book) is the product's business.</summary>
public enum ResourceKind { SharedMailbox, Room, Equipment }

public enum UserSource { Local, Scim, LdapSync, Jit }

public enum UserStatus { Active, Disabled, Deleted }

/// <summary>
/// A person in the directory. <see cref="Entity.Id"/> is the <c>sub</c> claim: stable for ever, never reused.
/// </summary>
public sealed class User : Entity
{
    /// <summary>Sign-in name in e-mail form, NFC, domain part as A-label lower case. Unique system-wide.</summary>
    public string UserPrincipalName { get; set; } = "";
    public string DisplayName { get; set; } = "";
    /// <summary>Look-alike skeletons (Confusables): a new name that only differs by look-alike letters is refused.</summary>
    public string UpnSkeleton { get; set; } = "";
    public string DisplayNameSkeleton { get; set; } = "";
    public string? GivenName { get; set; }
    public string? FamilyName { get; set; }
    public string? Mail { get; set; }
    public string? JobTitle { get; set; }
    public string? Department { get; set; }
    public string? Office { get; set; }
    public string? MobilePhone { get; set; }
    public string? BusinessPhone { get; set; }
    public Guid? ManagerId { get; set; }
    public Guid? OrgUnitId { get; set; }
    public string? EmployeeId { get; set; }
    /// <summary>Contract 1.42 (docs/00 D115): first working day; joiner lifecycle workflows count from it.</summary>
    public DateOnly? EmployeeHireDate { get; set; }
    /// <summary>Contract 1.42 (docs/00 D115): last working day; leaver lifecycle workflows count from it.</summary>
    public DateOnly? EmployeeLeaveDate { get; set; }
    public string? PhotoKey { get; set; }
    public AccountType AccountType { get; set; } = AccountType.Member;
    public Guid? HomeTenantId { get; set; }
    /// <summary>Guests (PROMPT 6.4): the BlueID account in the home tenant this guest signs in with; null = e-mail code guest.</summary>
    public Guid? HomeUserId { get; set; }
    /// <summary>Guests: PENDING_ACCEPTANCE until the invitation is redeemed, then ACCEPTED.</summary>
    public string? InvitationState { get; set; }
    /// <summary>Guests: access ends then unless an administrator reviews and extends it (PROMPT 6.4).</summary>
    public DateTimeOffset? GuestExpiresAt { get; set; }
    public UserSource Source { get; set; } = UserSource.Local;
    public string? ExternalId { get; set; }
    public UserStatus Status { get; set; } = UserStatus.Active;
    public string? Locale { get; set; }
    public string? TimeZone { get; set; }
    /// <summary>h12 or h23; null = from locale.</summary>
    public string? HourCycle { get; set; }
    public string? UsageLocation { get; set; }
    /// <summary>Contract 1.30 (B-24): how the person is addressed; only while the tenant's profile-fields policy has it on.</summary>
    public string? Pronouns { get; set; }
    /// <summary>Contract 1.30 (B-24): how the person's name is said; only while the tenant's profile-fields policy has it on.</summary>
    public string? NamePronunciation { get; set; }
    /// <summary>Contract 1.41 (docs/00 D107): values of the tenant's extension attributes, a JSON object name → value; "{}" = none.</summary>
    public string Extensions { get; set; } = "{}";
    /// <summary>Contract 1.41 (docs/00 D110): values of the tenant's custom security attributes (attribute roles only); "{}" = none.</summary>
    public string SecurityAttributes { get; set; } = "{}";
    public DateTimeOffset? PasswordLastChangedAt { get; set; }
    /// <summary>docs/00 D92: the person put off registering a second factor until then.</summary>
    public DateTimeOffset? MfaNudgeSnoozedUntil { get; set; }
    public DateTimeOffset? LastSignInAt { get; set; }
    /// <summary>Changes on password change / revocation: older sessions and cookies stop working.</summary>
    public string SecurityStamp { get; set; } = Guid.NewGuid().ToString("N");
    public DateTimeOffset? DeletedRestoreUntil { get; set; }
    /// <summary>A product reported a legal hold: a purge keeps a minimal record until then (PROMPT 6.3).</summary>
    public DateTimeOffset? LegalHoldUntil { get; set; }
    /// <summary>Resource accounts only (set exactly when <see cref="AccountType"/> is Resource; a database check says so).</summary>
    public ResourceKind? ResourceKind { get; set; }
    /// <summary>Rooms only: how many people it seats.</summary>
    public int? Capacity { get; set; }
    /// <summary>Resource accounts: where it is (building, floor).</summary>
    public string? Location { get; set; }
}

public enum AddressType { Primary, Alias }

/// <summary>Mail address of a user or a group; unique system-wide, only in verified domains of the tenant.</summary>
public sealed class UserAddress : Entity
{
    public Guid? UserId { get; set; }
    public Guid? GroupId { get; set; }
    public string Address { get; set; } = "";
    public AddressType Type { get; set; }
}

/// <summary>One row per directory change, for delta queries. change_seq grows per tenant.</summary>
public sealed class ChangeLogEntry
{
    public long Id { get; set; }
    public Guid TenantId { get; set; }
    public string ObjectType { get; set; } = "";
    public Guid ObjectId { get; set; }
    public string Change { get; set; } = "";
    /// <summary>jsonb, optional: what changed (membership changes of a group, for groups/delta).</summary>
    public string? Payload { get; set; }
    public long ChangeSeq { get; set; }
    public DateTimeOffset OccurredAt { get; set; }
}

/// <summary>Event written in the same transaction as the change (outbox); delivered by the worker (Phase 5).</summary>
public sealed class OutboxEvent
{
    public long Id { get; set; }
    public Guid TenantId { get; set; }
    public Guid? ResourceId { get; set; }
    public string SubjectType { get; set; } = "";
    public Guid SubjectId { get; set; }
    public string EventType { get; set; } = "";
    public string Payload { get; set; } = "{}";
    public long SubjectSeq { get; set; }
    public Guid Txn { get; set; }
    public DateTimeOffset CreatedAt { get; set; }
}

/// <summary>Per-subject event counter (bid_seq of docs/05 7.1).</summary>
public sealed class SubjectSequence
{
    public string SubjectType { get; set; } = "";
    public Guid SubjectId { get; set; }
    public long LastSeq { get; set; }
}

/// <summary>Per-tenant counter behind change_log.change_seq.</summary>
public sealed class TenantSequence
{
    public Guid TenantId { get; set; }
    public long LastSeq { get; set; }
}

/// <summary>Password hash with algorithm prefix (docs/00 D1). Only the newest non-deleted row is current; older rows are history.</summary>
public sealed class PasswordRecord : Entity
{
    public Guid UserId { get; set; }
    public string Hash { get; set; } = "";
    public bool MustChange { get; set; }
}

/// <summary>Browser session of BlueID.</summary>
public sealed class Session : Entity
{
    public Guid UserId { get; set; }
    public DateTimeOffset LastSeenAt { get; set; }
    public string? Ip { get; set; }
    public string? UserAgent { get; set; }
    public string? DeviceLabel { get; set; }
    /// <summary>jsonb array of RFC 8176 values.</summary>
    public string Amr { get; set; } = "[]";
    public DateTimeOffset ExpiresAt { get; set; }
    public DateTimeOffset? RevokedAt { get; set; }
    public string? RevokeReason { get; set; }
    /// <summary>A guest session opened from the person's home session: it ends with it (docs/00 D21).</summary>
    public Guid? ParentSessionId { get; set; }
    /// <summary>A platform operator's support session (docs/00 D41): fixed end, no sliding, act claim in tokens.</summary>
    public Guid? SupportGrantId { get; set; }
    /// <summary>The browser keeps the cookie after it closes ("stay signed in", docs/00 D84); false = a cookie without an end date.</summary>
    public bool Persistent { get; set; } = true;
    /// <summary>Contract 1.56 (docs/00 D134): whether the browser proved it runs on a device of the organisation; null = not known.</summary>
    public bool? DeviceManaged { get; set; }
    /// <summary>The answer counts until then; null = never asked.</summary>
    public DateTimeOffset? DeviceCheckedUntil { get; set; }
    /// <summary>The root CA the device's certificate led to: removed = not known any more.</summary>
    public Guid? DeviceAuthorityId { get; set; }
}

/// <summary>
/// A platform operator's permission to act as one person of a tenant for a limited time (docs/00 D41). The ticket opens it once, only
/// in the operator's own browser; the reason is mandatory and goes to the tenant's administrators.
/// </summary>
public sealed class SupportGrant : Entity
{
    public Guid UserId { get; set; }
    public Guid OperatorId { get; set; }
    public string OperatorName { get; set; } = "";
    public string Reason { get; set; } = "";
    public DateTimeOffset EndsAt { get; set; }
    public byte[] TicketHash { get; set; } = [];
    public DateTimeOffset TicketExpiresAt { get; set; }
    public DateTimeOffset? UsedAt { get; set; }
    public Guid? SessionId { get; set; }
}

public enum SupportRequestStatus { Pending, Approved, Denied }

/// <summary>
/// Contract 1.47 (BlueAdmin B-39, docs/00 D125): an operator asks the organisation for a support session. Approved, it is started once by the
/// same operator before <see cref="ExpiresAt"/>; that makes a <see cref="SupportGrant"/>.
/// </summary>
public sealed class SupportRequest : Entity
{
    public Guid UserId { get; set; }
    public Guid OperatorId { get; set; }
    public string OperatorName { get; set; } = "";
    public string Reason { get; set; } = "";
    public int Minutes { get; set; }
    public SupportRequestStatus Status { get; set; }
    public DateTimeOffset RequestedAt { get; set; }
    public DateTimeOffset ExpiresAt { get; set; }
    public Guid? DecidedBy { get; set; }
    public DateTimeOffset? DecidedAt { get; set; }
    public DateTimeOffset? StartedAt { get; set; }
}

public enum SignInResult { Success, Failure, Blocked, Interrupted }

/// <summary>
/// Contract 1.40 (docs/00 D90, docs/13 row 13b): a person at a sign-in page (Interactive), a token refreshed for them without them
/// (NonInteractive), or an application acting as itself (Application). Only interactive rows count as "where the person signs in".
/// </summary>
public enum SignInKind { Interactive, NonInteractive, Application }

public sealed class SignInLog
{
    public long Id { get; set; }
    public Guid TenantId { get; set; }
    public Guid? UserId { get; set; }
    /// <summary>SHA-256 of the normalised name typed, so failed attempts can be grouped without storing it.</summary>
    public byte[] UpnAttemptedHash { get; set; } = [];
    public string? ClientId { get; set; }
    public string? Resource { get; set; }
    public string? Ip { get; set; }
    public string? UserAgent { get; set; }
    public string? Country { get; set; }
    public SignInResult Result { get; set; }
    public string? FailureCode { get; set; }
    public bool MfaUsed { get; set; }
    public string ConditionalAccess { get; set; } = "{}";
    public string Risk { get; set; } = "{}";
    public DateTimeOffset OccurredAt { get; set; }
    public SignInKind Kind { get; set; } = SignInKind.Interactive;
}

/// <summary>Soft lockout counter per account (key "u:&lt;id&gt;") or per IP (key "ip:&lt;addr&gt;").</summary>
public sealed class Lockout
{
    public string Key { get; set; } = "";
    public Guid TenantId { get; set; }
    public int Failures { get; set; }
    public DateTimeOffset? Until { get; set; }
    public DateTimeOffset UpdatedAt { get; set; }
}

public enum AdminScope { Tenant, OrgUnit }

/// <summary>Administrative role definition (built-in, or a tenant's custom role: docs/00 D100).</summary>
public sealed class AdminRole
{
    public string Code { get; set; } = "";
    /// <summary>jsonb array of permission codes.</summary>
    public string Permissions { get; set; } = "[]";
    public bool BuiltIn { get; set; }
    /// <summary>(1.40, D100) The tenant of a custom role (code CUSTOM_…); null for built-in roles.</summary>
    public Guid? TenantId { get; set; }
    public string? Name { get; set; }
    public string? Description { get; set; }
}

/// <summary>
/// Who holds an admin role: a person (UserId), a group (GroupId only), or a person through that group (both, contract 1.86, docs/00 D169) — the
/// writer keeps one row per member, so everything that asks "which roles has this person" reads UserId and is right.
/// </summary>
public sealed class AdminRoleAssignment : Entity
{
    public string RoleCode { get; set; } = "";
    public Guid? UserId { get; set; }
    public Guid? GroupId { get; set; }
    public AdminScope Scope { get; set; } = AdminScope.Tenant;
    public Guid? ScopeId { get; set; }
    /// <summary>(1.40, docs/00 D102) An activation of an eligible role ends here; null = a permanent assignment.</summary>
    public DateTimeOffset? ExpiresAt { get; set; }
    /// <summary>(D102) The eligibility this activation came from.</summary>
    public Guid? EligibilityId { get; set; }
    /// <summary>Contract 1.87 (docs/00 D170): held through a partner relationship; only <c>DirectoryWriter.Partners.cs</c> writes these rows.</summary>
    public Guid? PartnershipId { get; set; }
    public string? Justification { get; set; }
}

/// <summary>
/// (1.40, docs/00 D102, docs/13 row 18d) A person may activate the role for a few hours when needed (just-in-time); until then they do not hold it.
/// </summary>
public sealed class AdminRoleEligibility : Entity
{
    public string RoleCode { get; set; } = "";
    public Guid UserId { get; set; }
    public AdminScope Scope { get; set; } = AdminScope.Tenant;
    public Guid? ScopeId { get; set; }
    /// <summary>The eligibility itself ends here (null = no end).</summary>
    public DateTimeOffset? ExpiresAt { get; set; }
    /// <summary>Contract 1.63 (docs/00 D141): activating asks another administrator first.</summary>
    public bool ApprovalRequired { get; set; }
}

public enum RoleActivationRequestStatus { Pending, Approved, Denied }

/// <summary>Contract 1.63 (docs/00 D141): a person asks to activate an eligible role that needs approval; one waiting request per eligibility.</summary>
public sealed class RoleActivationRequest : Entity
{
    public Guid EligibilityId { get; set; }
    public Guid UserId { get; set; }
    public int Hours { get; set; }
    public string Justification { get; set; } = "";
    public RoleActivationRequestStatus Status { get; set; }
    public DateTimeOffset RequestedAt { get; set; }
    public Guid? DecidedBy { get; set; }
    public DateTimeOffset? DecidedAt { get; set; }
    public string? DecisionNote { get; set; }
}

public enum AuditResult { Success, Failure, Denied }

/// <summary>Append-only, hash-chained (prev_hash, hash).</summary>
public sealed class AuditLog
{
    public long Id { get; set; }
    public Guid? TenantId { get; set; }
    public Guid? ActorId { get; set; }
    public string? ActorName { get; set; }
    public string? Ip { get; set; }
    public string? UserAgent { get; set; }
    public string Action { get; set; } = "";
    public string? Entity { get; set; }
    public string? EntityId { get; set; }
    public string? OldValue { get; set; }
    public string? NewValue { get; set; }
    public AuditResult Result { get; set; }
    public DateTimeOffset OccurredAt { get; set; }
    public byte[] PrevHash { get; set; } = [];
    public byte[] Hash { get; set; } = [];
}

/// <summary>Contract 1.77 (docs/00 D159): the last walk over the audit chain. One row, of the platform.</summary>
public sealed class AuditChainCheck
{
    public int Id { get; set; }
    /// <summary>When a worker took the walk; one that died leaves it to the next after an hour.</summary>
    public DateTimeOffset ClaimedAt { get; set; }
    public DateTimeOffset? CheckedAt { get; set; }
    public long Rows { get; set; }
    /// <summary>The end of the chain at that walk: a tail that disappears later leaves a chain that is whole in itself.</summary>
    public long LastId { get; set; }
    public byte[] LastHash { get; set; } = [];
    /// <summary>Rows that do not match and that nobody has acknowledged yet; a row put back in order stays here until then.</summary>
    public long[] Broken { get; set; } = [];
    public long[] Acknowledged { get; set; } = [];
}

/// <summary>
/// Cross-tenant access settings (PROMPT 6.4, policy.cross_tenant): what this tenant allows for people of a partner tenant
/// (<see cref="PartnerTenantId"/> null = the default for every other tenant).
/// </summary>
public sealed class CrossTenantPolicy : Entity
{
    public Guid? PartnerTenantId { get; set; }
    /// <summary>jsonb { "allowed": bool, "trustMfa": bool }: people of the partner coming in as guests.</summary>
    public string Inbound { get; set; } = "{}";
    /// <summary>jsonb { "allowed": bool }: this tenant's people going to the partner as guests.</summary>
    public string Outbound { get; set; } = "{}";
}

public enum PolicyState { Off, On, ReportOnly }

/// <summary>
/// A conditional access policy (PROMPT 6.6, policy.access_policies): when the conditions match a sign-in or a token
/// request, the grant applies (block, MFA, phishing-resistant MFA) and the session controls.
/// </summary>
public sealed class AccessPolicy : Entity
{
    public string Name { get; set; } = "";
    public PolicyState State { get; set; } = PolicyState.ReportOnly;
    /// <summary>jsonb: users, applications, locations, client types, sign-in risk (docs/05 4.2).</summary>
    public string Conditions { get; set; } = "{}";
    /// <summary>jsonb: { block, requireMfa, requirePhishingResistant }.</summary>
    public string Grant { get; set; } = "{}";
    /// <summary>jsonb: { signInFrequencyHours, disableRememberDevice, neverPersistentBrowser }.</summary>
    public string Session { get; set; } = "{}";
}

/// <summary>A named network location (PROMPT 6.6): IP ranges, optionally trusted.</summary>
public sealed class NamedLocation : Entity
{
    public string Name { get; set; } = "";
    /// <summary>jsonb string[] of CIDR ranges (IPv4 and IPv6).</summary>
    public string IpRanges { get; set; } = "[]";
    public bool Trusted { get; set; }
}

/// <summary>
/// Terms of use of a tenant (docs/00 D96, policy.terms_of_use): a conditional access grant can require them. A change of the text is a new
/// <see cref="Version"/>: everyone accepts again.
/// </summary>
public sealed class TermsOfUse : Entity
{
    public string Name { get; set; } = "";
    public string Text { get; set; } = "";
    public int Version { get; set; } = 1;
}

/// <summary>
/// A custom authentication strength (policy.authentication_strengths, docs/00 D98): the method combinations a conditional access grant accepts.
/// </summary>
public sealed class AuthenticationStrength : Entity
{
    public string Name { get; set; } = "";
    /// <summary>jsonb string[] of combination names (<c>AuthStrengths.Combinations</c>).</summary>
    public string Combinations { get; set; } = "[]";
}

/// <summary>A delegated permission (scope value) a tenant classified as low risk (policy.permission_classifications, docs/00 D97).</summary>
public sealed class PermissionClassification : Entity
{
    public string Scope { get; set; } = "";
}

/// <summary>
/// A person's user risk (auth.user_risks, docs/00 D99, docs/13 row 14b): one row per person, kept after remediation for the report.
/// Level: LOW, MEDIUM, HIGH. State: AT_RISK, CONFIRMED_COMPROMISED, DISMISSED, REMEDIATED (only the first two count for conditional access).
/// </summary>
public sealed class UserRisk : Entity
{
    public Guid UserId { get; set; }
    public string Level { get; set; } = "MEDIUM";
    public string State { get; set; } = "AT_RISK";
    /// <summary>Why it was raised: success_after_failures, admin_confirmed.</summary>
    public string Reason { get; set; } = "";
    public DateTimeOffset DetectedAt { get; set; }
    public DateTimeOffset ChangedAt { get; set; }
}

/// <summary>A person's acceptance of one version of terms of use (auth.terms_acceptances, docs/00 D96).</summary>
public sealed class TermsAcceptance : Entity
{
    public Guid TermsId { get; set; }
    public Guid UserId { get; set; }
    public int Version { get; set; }
    public DateTimeOffset AcceptedAt { get; set; }
    public string? Ip { get; set; }
}

/// <summary>Emergency ("break glass") accounts of a tenant: never in scope of any access policy (PROMPT 6.6).</summary>
public sealed class EmergencyAccount : Entity
{
    public Guid UserId { get; set; }
}

/// <summary>
/// One product's legal hold on a person (BUG-099): each product sets and lifts only its own; users.legal_hold_until is the latest live
/// one, so one product never lifts another's.
/// </summary>
public sealed class LegalHold : Entity
{
    public Guid UserId { get; set; }
    public Guid ResourceId { get; set; }
    public DateTimeOffset Until { get; set; }
}

public enum IdentityProviderType { Saml, Oidc }

/// <summary>
/// A customer's identity provider (PROMPT 6.9, federation.identity_providers): people of its domains sign in there
/// instead of with a BlueID password.
/// </summary>
public sealed class IdentityProvider : Entity
{
    public string Name { get; set; } = "";
    public IdentityProviderType Type { get; set; }
    /// <summary>
    /// jsonb. OIDC: { authority, clientId, clientSecret (encrypted, master key purpose "federation"), scopes }. SAML: { entityId,
    /// ssoUrl, signingCertificates: [base64 DER] }.
    /// </summary>
    public string Settings { get; set; } = "{}";
    /// <summary>jsonb { userPrincipalName, displayName, givenName, familyName, email }: claim/attribute names.</summary>
    public string AttributeMapping { get; set; } = "{}";
    /// <summary>Create the account at the first sign-in (JIT); otherwise only existing people of the tenant get in.</summary>
    public bool JitProvisioning { get; set; }
    /// <summary>Count the IdP's own MFA (amr / AuthnContext) as BlueID's second step.</summary>
    public bool TrustMfa { get; set; }
    public bool Enabled { get; set; } = true;
}

/// <summary>Who a person is at an identity provider (its NameID or sub), and which BlueID user that is.</summary>
public sealed class FederatedIdentity : Entity
{
    public Guid ProviderId { get; set; }
    public string Subject { get; set; } = "";
    public Guid UserId { get; set; }
}

public enum ProvisioningKind { Token, Agent }

/// <summary>
/// Who may push users and groups into a tenant over SCIM (PROMPT 6.10, docs/00 D25): a customer IdP with a bearer token
/// (only its SHA-256 is kept), or a BlueID Connect agent that signs every request with its key (public JWK kept).
/// Token clients manage SCIM-sourced objects, agents manage LDAP_SYNC-sourced ones.
/// </summary>
public sealed class ProvisioningClient : Entity
{
    public string Name { get; set; } = "";
    public ProvisioningKind Kind { get; set; }
    public byte[]? TokenHash { get; set; }
    public string? PublicKeyJwk { get; set; }
    /// <summary>Agent only: BlueID asks it to check passwords of LDAP_SYNC people against the customer directory.</summary>
    public bool PassThrough { get; set; }
    public bool Enabled { get; set; } = true;
    public DateTimeOffset? LastUsedAt { get; set; }
    /// <summary>Agent only: what its last sync reported (jsonb: counts, errors, finished at).</summary>
    public string? LastSyncReport { get; set; }
}

public enum PassThroughState { Pending, Claimed, Valid, Invalid, Failed }

/// <summary>
/// One password check asked of an agent (docs/00 D25). The password is encrypted to the agent's key and erased as soon as
/// the agent claims it; the row then only records the outcome.
/// </summary>
public sealed class PassThroughRequest : Entity
{
    public Guid UserId { get; set; }
    public Guid? ClaimedBy { get; set; }
    public byte[]? Ciphertext { get; set; }
    public PassThroughState State { get; set; } = PassThroughState.Pending;
    public DateTimeOffset ExpiresAt { get; set; }
}

public enum SamlNameIdFormat { Email, Persistent }

/// <summary>
/// A third-party application that signs people in with BlueID as its SAML 2.0 IdP (PROMPT 6.11, docs/00 D26).
/// Attributes: jsonb [{ "name": "…", "value": "email|userPrincipalName|givenName|familyName|displayName|department|jobTitle|employeeId|userId|groups" }].
/// </summary>
public sealed class SamlApplication : Entity
{
    public string Name { get; set; } = "";
    public string EntityId { get; set; } = "";
    public string AcsUrl { get; set; } = "";
    public SamlNameIdFormat NameIdFormat { get; set; } = SamlNameIdFormat.Email;
    public string Attributes { get; set; } = "[]";
    public bool AssignmentRequired { get; set; } = true;
    public bool Enabled { get; set; } = true;
    /// <summary>The SP's SingleLogoutService (HTTP-Redirect); null = the application takes no part in single logout (docs/00 D51).</summary>
    public string? SloUrl { get; set; }
    /// <summary>
    /// The SP's signing certificate (base64 DER). When set, its AuthnRequests and LogoutRequests must be signed with it; without it
    /// AuthnRequests are taken unsigned (the answer only goes to the registered ACS) and LogoutRequests are refused.
    /// </summary>
    public string? SigningCertificate { get; set; }
    /// <summary>The SP's encryption certificate (base64 DER): when set, assertions to it are encrypted (docs/00 D51).</summary>
    public string? EncryptionCertificate { get; set; }
    public SamlEncryptionMethod EncryptionMethod { get; set; } = SamlEncryptionMethod.Aes256Gcm;
}

/// <summary>Content encryption of an EncryptedAssertion; CBC only for service providers that cannot read GCM.</summary>
public enum SamlEncryptionMethod { Aes256Gcm, Aes256Cbc }

/// <summary>A SAML application a BlueID session signed in to (for single logout): what was said to it, so a LogoutRequest can name it.</summary>
public sealed class SamlAppSession : Entity
{
    public Guid SessionId { get; set; }
    public Guid AppId { get; set; }
    public string NameId { get; set; } = "";
    public string NameIdFormat { get; set; } = "";
}

/// <summary>
/// A BlueID session that began at a customer's SAML IdP (docs/00 D51): the NameID (with its qualifiers) and SessionIndex the IdP
/// gave, so its LogoutRequest finds the session and BlueID's own LogoutRequest names it the way the IdP expects.
/// </summary>
public sealed class FederatedSession : Entity
{
    public Guid SessionId { get; set; }
    public Guid ProviderId { get; set; }
    public string NameId { get; set; } = "";
    public string? NameIdFormat { get; set; }
    public string? NameQualifier { get; set; }
    public string? SpNameQualifier { get; set; }
    public string? SessionIndex { get; set; }
}

/// <summary>Who may use an application (OIDC or SAML, by its id): a person, or the members of a group (transitively).</summary>
public sealed class AppAssignment : Entity
{
    public Guid AppId { get; set; }
    public Guid? UserId { get; set; }
    public Guid? GroupId { get; set; }
}

/// <summary>The tenant's SAML IdP signing certificate (PKCS#12, encrypted with the master key). One active; old ones stay published a while.</summary>
public sealed class SamlCertificate : Entity
{
    /// <summary>Idp: a tenant's IdP signing certificate. Sp: BlueID's own service-provider key (one, kept in the platform tenant), docs/00 D51.</summary>
    public SamlKeyUse Use { get; set; } = SamlKeyUse.Idp;
    public byte[] Pfx { get; set; } = [];
    public string Thumbprint { get; set; } = "";
    public DateTimeOffset NotAfter { get; set; }
    public bool Active { get; set; }
}

public enum SamlKeyUse { Idp, Sp }

/// <summary>BlueID pushing the people assigned to an application into it over SCIM (PROMPT 6.11).</summary>
public sealed class OutboundProvisioning : Entity
{
    public Guid AppId { get; set; }
    public string TargetUrl { get; set; } = "";
    public byte[] TokenCiphertext { get; set; } = [];
    public bool Enabled { get; set; } = true;
    /// <summary>Extra fields the application gets (contract 1.67, docs/00 D146): JSON array of { source, target }. Empty = the basic profile only.</summary>
    public string Attributes { get; set; } = "[]";
    /// <summary>The assigned groups are pushed too, with the people BlueID pushed as members (contract 1.68, docs/00 D147).</summary>
    public bool PushGroups { get; set; }
    public DateTimeOffset? LastRunAt { get; set; }
    public string? LastReport { get; set; }
}

/// <summary>
/// A log stream (policy.log_streams, docs/00 D101, docs/13 row 13g): the organisation's audit and/or sign-in log rows pushed to its SIEM's
/// HTTPS collector, in order, from where the stream was created.
/// </summary>
public sealed class LogStream : Entity
{
    public string Name { get; set; } = "";
    public string TargetUrl { get; set; } = "";
    /// <summary>JSON_LINES or SPLUNK_HEC.</summary>
    public string Format { get; set; } = "JSON_LINES";
    public bool AuditLogs { get; set; }
    public bool SignInLogs { get; set; }
    public bool Enabled { get; set; } = true;
    /// <summary>Header carrying the collector's credential (e.g. Authorization); its value is encrypted (master key, purpose log-streams).</summary>
    public string? HeaderName { get; set; }
    public byte[]? HeaderValueCiphertext { get; set; }
    /// <summary>Last row sent (auth.audit_logs.id / auth.sign_in_logs.id).</summary>
    public long AuditCursor { get; set; }
    public long SignInCursor { get; set; }
    public DateTimeOffset? LastSentAt { get; set; }
    public string? LastError { get; set; }
    public int FailureCount { get; set; }
    public DateTimeOffset? NextAttemptAt { get; set; }
}

/// <summary>A person BlueID created in an application: the id the application gave them and what was last sent.</summary>
public sealed class ProvisionedObject : Entity
{
    public Guid ProvisioningId { get; set; }
    public Guid UserId { get; set; }
    public string RemoteId { get; set; } = "";
    public string Hash { get; set; } = "";
    public bool Active { get; set; } = true;
}

/// <summary>A group BlueID created at an application (contract 1.68, docs/00 D147). Not active = no longer assigned, emptied there.</summary>
public sealed class ProvisionedGroup : Entity
{
    public Guid ProvisioningId { get; set; }
    public Guid GroupId { get; set; }
    public string RemoteId { get; set; } = "";
    public string DisplayName { get; set; } = "";
    public string Hash { get; set; } = "";
    public bool Active { get; set; } = true;
}

/// <summary>
/// An access review (policy.access_reviews, docs/00 D103, docs/13 row 18e): reviewers confirm or deny, item by item, who keeps the direct membership
/// of one group or a permanent admin role; when it ends BlueID removes what was denied (and, by choice, what nobody reviewed).
/// </summary>
public sealed class AccessReview : Entity
{
    public string Name { get; set; } = "";
    /// <summary>GROUP_MEMBERS or ADMIN_ROLES.</summary>
    public string Kind { get; set; } = "";
    public Guid? GroupId { get; set; }
    /// <summary>OWNERS (group owners), MANAGERS (each person's manager), SELECTED (the listed people) or SELF (each person about themselves).</summary>
    public string Reviewers { get; set; } = "";
    /// <summary>SELECTED reviewers; for MANAGERS also who answers for people without a manager.</summary>
    public List<Guid> ReviewerIds { get; set; } = [];
    /// <summary>KEEP or REMOVE: what happens to items nobody decided.</summary>
    public string DefaultDecision { get; set; } = "KEEP";
    public DateTimeOffset EndsAt { get; set; }
    /// <summary>ACTIVE, COMPLETED or CANCELLED.</summary>
    public string Status { get; set; } = "ACTIVE";
    public DateTimeOffset? CompletedAt { get; set; }
    /// <summary>Set once every decision was carried out.</summary>
    public DateTimeOffset? AppliedAt { get; set; }
    /// <summary>Contract 1.60 (docs/00 D138): a new round every 1, 3, 6 or 12 months; null = once.</summary>
    public int? RepeatMonths { get; set; }
    /// <summary>When the next round starts; only the newest round of a series has it (null = the series was stopped, or a later round has it).</summary>
    public DateTimeOffset? NextStartAt { get; set; }
    /// <summary>The round before this one.</summary>
    public Guid? PreviousReviewId { get; set; }
    /// <summary>Days this round was meant to last, kept when a suspension moved its end (BUG-160); null = the end never moved.</summary>
    public int? PlannedDays { get; set; }
    /// <summary>Error code of the last round that could not start (that round was left out); null after one that did.</summary>
    public string? RepeatProblem { get; set; }
}

/// <summary>One person's access under review (docs/00 D103), taken when the review starts.</summary>
public sealed class AccessReviewItem : Entity
{
    public Guid ReviewId { get; set; }
    public Guid UserId { get; set; }
    /// <summary>ADMIN_ROLES: the assignment under review and its role.</summary>
    public Guid? AssignmentId { get; set; }
    public string? RoleCode { get; set; }
    /// <summary>null (not decided), APPROVE or DENY.</summary>
    public string? Decision { get; set; }
    public Guid? DecidedBy { get; set; }
    public DateTimeOffset? DecidedAt { get; set; }
    public string? Justification { get; set; }
    /// <summary>After completion: KEPT, REMOVED, GONE (no longer there) or KEPT_LAST_ADMIN.</summary>
    public string? Outcome { get; set; }
}

/// <summary>
/// An access package (policy.access_packages, docs/00 D104, docs/13 rows 18f, 3c, 10g): group memberships and application assignments that members
/// request together, approved by a manager or chosen approvers, and that end by themselves.
/// </summary>
public sealed class AccessPackage : Entity
{
    public string Name { get; set; } = "";
    public string? Description { get; set; }
    public List<Guid> GroupIds { get; set; } = [];
    public List<Guid> AppIds { get; set; } = [];
    /// <summary>Members may ask for it on their account page (else administrators assign it).</summary>
    public bool Requestable { get; set; }
    /// <summary>Only direct members of these groups may ask (empty = every member of the organisation).</summary>
    public List<Guid> RequestorGroupIds { get; set; } = [];
    public bool ApprovalRequired { get; set; } = true;
    /// <summary>MANAGER (the requester's manager; ApproverIds answer for people without one) or SELECTED (ApproverIds).</summary>
    public string Approvers { get; set; } = "MANAGER";
    public List<Guid> ApproverIds { get; set; } = [];
    /// <summary>
    /// Contract 1.62 (docs/00 D140): after the first approval one of SecondApproverIds decides too, never the same person. Kept apart from the list: when
    /// its last person is erased nobody can finish, instead of one approval becoming enough.
    /// </summary>
    public bool SecondApprovalRequired { get; set; }
    public List<Guid> SecondApproverIds { get; set; } = [];
    public bool RequireJustification { get; set; } = true;
    public int DurationDays { get; set; } = 90;
}

/// <summary>One person's request for, and then assignment of, an access package (docs/00 D104).</summary>
public sealed class AccessPackageAssignment : Entity
{
    public Guid PackageId { get; set; }
    public Guid UserId { get; set; }
    /// <summary>PENDING, DELIVERED, DENIED, CANCELLED, EXPIRED or REMOVED.</summary>
    public string Status { get; set; } = "PENDING";
    public string? Justification { get; set; }
    /// <summary>Contract 1.62: the first of two approvals; while the request is PENDING it waits for the second one.</summary>
    public Guid? FirstDecidedBy { get; set; }
    public DateTimeOffset? FirstDecidedAt { get; set; }
    public string? FirstDecisionNote { get; set; }
    public Guid? DecidedBy { get; set; }
    public DateTimeOffset? DecidedAt { get; set; }
    public string? DecisionNote { get; set; }
    public DateTimeOffset? DeliveredAt { get; set; }
    public DateTimeOffset? ExpiresAt { get; set; }
    public DateTimeOffset? EndedAt { get; set; }
    /// <summary>What this assignment added (and so takes away at its end): groups and applications the person did not have yet.</summary>
    public List<Guid> AddedGroupIds { get; set; } = [];
    public List<Guid> AddedAppIds { get; set; } = [];
}
