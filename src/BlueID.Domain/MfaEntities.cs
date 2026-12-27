namespace BlueID.Domain;

public enum MfaMethodType { Totp, Webauthn, EmailOtp, RecoveryCodes }

/// <summary>
/// A second factor (or a passkey) of a user (PROMPT 4 auth.mfa_methods). A TOTP row exists from the start of its
/// enrolment but counts only once <see cref="ConfirmedAt"/> is set (the person typed a correct code).
/// </summary>
public sealed class MfaMethod : Entity
{
    public Guid UserId { get; set; }
    public MfaMethodType Type { get; set; }
    public string Name { get; set; } = "";
    /// <summary>TOTP secret, AES-GCM under the master key (purpose "mfa-totp").</summary>
    public byte[]? SecretEncrypted { get; set; }
    /// <summary>TOTP: last step accepted (a code is never accepted twice).</summary>
    public long? LastUsedStep { get; set; }
    /// <summary>Hardware OATH token (docs/00 D94): its serial number, unique in the tenant; null for an authenticator app.</summary>
    public string? HardwareSerial { get; set; }
    /// <summary>TOTP step length in seconds (30 or 60); null = 30.</summary>
    public int? TotpPeriod { get; set; }
    /// <summary>TOTP code length (6 or 8); null = 6.</summary>
    public int? TotpDigits { get; set; }
    /// <summary>EMAIL_OTP: the address codes go to (NFC, domain as A-label).</summary>
    public string? Email { get; set; }
    /// <summary>WebAuthn credential id (unique system-wide).</summary>
    public byte[]? CredentialId { get; set; }
    /// <summary>WebAuthn public key, COSE_Key bytes as the authenticator sent them.</summary>
    public byte[]? PublicKey { get; set; }
    public long SignCount { get; set; }
    public Guid? Aaguid { get; set; }
    /// <summary>jsonb array of transport hints ("internal", "usb", "hybrid"…).</summary>
    public string Transports { get; set; } = "[]";
    /// <summary>WebAuthn: the credential is discoverable and verified the user at registration (usable as a passkey).</summary>
    public bool IsPasskey { get; set; }
    /// <summary>WebAuthn attestation format seen at registration ("none", "packed").</summary>
    public string? AttestationFormat { get; set; }
    public bool IsDefault { get; set; }
    public DateTimeOffset? ConfirmedAt { get; set; }
    public DateTimeOffset? LastUsedAt { get; set; }
}

/// <summary>One recovery code of a user's current set, HMAC'd at rest, usable once.</summary>
public sealed class RecoveryCode : Entity
{
    public Guid UserId { get; set; }
    public Guid MethodId { get; set; }
    public byte[] CodeHash { get; set; } = [];
    public DateTimeOffset? UsedAt { get; set; }
}

/// <summary>AdminSetup (contract 1.25): a new tenant's first administrator chooses a password — not a self-service reset, so the reset policy does not apply.</summary>
public enum EmailTokenPurpose { Verify, Reset, Invite, Otp, AdminSetup }

/// <summary>A token or code sent by mail (PROMPT 4 auth.email_tokens). Only its keyed hash is stored.</summary>
public sealed class EmailToken : Entity
{
    public Guid UserId { get; set; }
    public EmailTokenPurpose Purpose { get; set; }
    public byte[] TokenHash { get; set; } = [];
    /// <summary>Where it was sent (OTP to an enrolled address, reset to the chosen address).</summary>
    public string? SentTo { get; set; }
    /// <summary>OTP: the method it belongs to (enrolment or sign-in); null for links.</summary>
    public Guid? MethodId { get; set; }
    public int Attempts { get; set; }
    public DateTimeOffset ExpiresAt { get; set; }
    public DateTimeOffset? UsedAt { get; set; }
}

/// <summary>
/// A browser a user has signed in from, identified by the hash of a long-lived random cookie. A first sign-in from an
/// unknown device sends a security notice; "remember this device" skips the second factor until the given time.
/// </summary>
public sealed class KnownDevice : Entity
{
    public Guid UserId { get; set; }
    public byte[] DeviceHash { get; set; } = [];
    public DateTimeOffset LastSeenAt { get; set; }
    public string? Ip { get; set; }
    public string? UserAgent { get; set; }
    public DateTimeOffset? MfaRememberedUntil { get; set; }
}

/// <summary>Password rules of a tenant (PROMPT 4 policy.password_policies). Absent row = the defaults below.</summary>
public sealed class PasswordPolicy : Entity
{
    public const int DefaultMinLength = 12;
    public const int FloorMinLength = 8;
    public const int DefaultHistory = 5;

    public int MinLength { get; set; } = DefaultMinLength;
    /// <summary>How many of the four classes (lower, upper, digit, other) a password needs; 0 = no composition rule.</summary>
    public int RequireClasses { get; set; }
    public bool BlocklistEnabled { get; set; } = true;
    /// <summary>Password must be changed after this many days; null = never (NIST SP 800-63B).</summary>
    public int? MaxAgeDays { get; set; }
    /// <summary>The last N passwords may not be reused.</summary>
    public int History { get; set; } = DefaultHistory;
    /// <summary>
    /// Contract 1.40 (docs/00 D87, docs/13 row 4e): the organisation's own banned words (company, product, place names); a password containing
    /// one, after <see cref="PasswordPolicy"/> normalisation (case, common character swaps), is refused. At most 1000 words of 4..64 letters.
    /// </summary>
    public string[] BannedWords { get; set; } = [];
}

public enum PasskeyAttestation { None, Packed }

/// <summary>Second-factor rules of a tenant. Absent row = the defaults below.</summary>
public sealed class MfaPolicy : Entity
{
    /// <summary>Every member must use a second factor; people without one enrol right after their next password sign-in.</summary>
    public bool Required { get; set; }
    public bool EmailOtpAllowed { get; set; }
    /// <summary>"Remember this device" lasts this many days; 0 = the option is not offered.</summary>
    public int RememberDeviceDays { get; set; } = 14;
    /// <summary>NONE accepts any authenticator; PACKED requires a verified packed attestation statement.</summary>
    public PasskeyAttestation PasskeyAttestation { get; set; } = PasskeyAttestation.None;
    /// <summary>People may create app passwords for legacy protocols (PROMPT 3: a tenant policy can turn them off).</summary>
    public bool AppPasswordsAllowed { get; set; } = true;
    /// <summary>
    /// With PACKED attestation only: authenticator models (AAGUID) that may be registered; empty = any model whose attestation
    /// verifies (docs/00 D31). The AAGUID is trusted only because the attestation statement that carries it was verified.
    /// </summary>
    public List<Guid> AllowedAaguids { get; set; } = [];
    /// <summary>
    /// Registration campaign (docs/00 D92, docs/13 row 4c): 0 = off; otherwise people without a second factor are asked to register one after
    /// a password sign-in and may put it off for this many days (1–14).
    /// </summary>
    public int RegistrationNudgeDays { get; set; }
}

public enum ResetAudience { All, Groups }

public enum ResetSecondFactor { IfRegistered, Required }

/// <summary>
/// Self-service password reset of a tenant (contract 1.25, BlueAdmin B-20, docs/00 D60). No row = the behaviour before 1.25: on for
/// everyone, link to the registered alternate e-mail or else the primary address, second factor when the person has one.
/// </summary>
public sealed class SelfServiceResetPolicy : Entity
{
    public bool Enabled { get; set; } = true;
    public ResetAudience Audience { get; set; } = ResetAudience.All;
    /// <summary>Audience GROUPS: members (at any depth) of these groups may reset; 1–20 groups.</summary>
    public List<Guid> GroupIds { get; set; } = [];
    /// <summary>The link may go to the e-mail address the person registered as a sign-in method (an "alternate e-mail").</summary>
    public bool AlternateEmail { get; set; } = true;
    /// <summary>The link may go to the person's own primary address (when no alternate e-mail is registered or allowed).</summary>
    public bool PrimaryEmail { get; set; } = true;
    /// <summary>REQUIRED: only people with an authenticator app or passkey may reset, and they must pass it.</summary>
    public ResetSecondFactor SecondFactor { get; set; } = ResetSecondFactor.IfRegistered;
}

/// <summary>
/// Group naming and expiry of a tenant (contract 1.28, BlueAdmin B-22, docs/00 D67). No row = no naming rules, no expiry (before 1.28).
/// Groups synchronised by SCIM/LDAP are outside both.
/// </summary>
public sealed class GroupPolicy : Entity
{
    /// <summary>Added in front of a group's name when it does not start with it already.</summary>
    public string NamePrefix { get; set; } = "";
    /// <summary>Added at the end of a group's name when it does not end with it already.</summary>
    public string NameSuffix { get; set; } = "";
    /// <summary>Whole words (or runs of words) a group name may not contain, case-insensitively.</summary>
    public List<string> BlockedWords { get; set; } = [];
    public bool ExpirationEnabled { get; set; }
    public int ExpirationDays { get; set; } = 365;
    public ResetAudience ExpirationAudience { get; set; } = ResetAudience.All;
    /// <summary>Audience GROUPS: only these groups expire; 1–500 groups.</summary>
    public List<Guid> ExpirationGroupIds { get; set; } = [];
    /// <summary>When the expiry part last changed: no group expires sooner than 30 days after it.</summary>
    public DateTimeOffset? ExpirationSince { get; set; }
    /// <summary>Contract 1.89 (B-61, docs/00 D171): no collaboration group takes guests, whatever the group itself says; those in one stay members.</summary>
    public bool GuestsBlocked { get; set; }
}

/// <summary>
/// Licence auto-claim of a tenant (contract 1.29, BlueAdmin B-23, docs/00 D68): a member with no licence of a resource gets the listed SKU of that
/// resource when BlueID issues them a token for it (seats permitting, once per person and SKU). No row = off (before 1.29).
/// </summary>
public sealed class LicenseAutoClaimPolicy : Entity
{
    public bool Enabled { get; set; }
    /// <summary>At most one SKU per resource; the resource follows from the SKU.</summary>
    public List<string> Skus { get; set; } = [];
}

/// <summary>
/// Self-service sign-up of a tenant (contract 1.42, docs/00 D113, docs/13 row 15f): a person whose address is in one of the listed verified
/// domains may create their own member account after proving the mailbox. No row = off. New people join the listed static groups.
/// </summary>
public sealed class SelfServiceSignUpPolicy : Entity
{
    public bool Enabled { get; set; }
    /// <summary>Domain names (ASCII form), each a verified, non-federated domain of the tenant.</summary>
    public List<string> Domains { get; set; } = [];
    public List<Guid> GroupIds { get; set; } = [];
}

/// <summary>
/// A certificate authority a tenant trusts for certificate-based sign-in (contract 1.42, docs/00 D117, docs/13 row 5i). Only the public certificate
/// is kept. <see cref="CrlUrl"/>: where BlueID fetches the CA's revocation list (through the outbound guard); the last good list is cached here.
/// </summary>
public sealed class CertificateAuthority : Entity
{
    public string Name { get; set; } = "";
    public byte[] Certificate { get; set; } = [];
    /// <summary>SHA-256 of the DER, lowercase hex.</summary>
    public string Thumbprint { get; set; } = "";
    public string Subject { get; set; } = "";
    public bool IsRoot { get; set; }
    public DateTimeOffset NotAfter { get; set; }
    public string? CrlUrl { get; set; }
    /// <summary>Contract 1.56 (D134): issues certificates to devices, never to people: no one signs in with them, and people's certificates prove no device.</summary>
    public bool ForDevices { get; set; }
    public byte[]? Crl { get; set; }
    public DateTimeOffset? CrlNextUpdate { get; set; }
    public DateTimeOffset? CrlFetchedAt { get; set; }
}

/// <summary>
/// Certificate-based sign-in of a tenant (D117). <see cref="UserBinding"/>: UPN (the certificate's UPN SAN) or EMAIL (its RFC 822 SAN) must equal
/// the person's sign-in name. <see cref="MultiFactor"/>: the certificate alone counts as two factors (smart card with a PIN); else one.
/// </summary>
public sealed class CertificateAuthPolicy : Entity
{
    public bool Enabled { get; set; }
    public string UserBinding { get; set; } = "UPN";
    public bool MultiFactor { get; set; }
    /// <summary>Contract 1.56 (D134): browsers are asked for a device certificate once per session; tokens carry <c>managed_device</c>.</summary>
    public bool CheckDevices { get; set; }
}

/// <summary>
/// A lifecycle workflow of a tenant (contract 1.42, docs/00 D115, docs/13 row 18g): JOINER runs <see cref="OffsetDays"/> days around a person's
/// hire date, LEAVER around their leave date. <see cref="Tasks"/> is a JSON array of <c>{ type, groupIds?, skus? }</c>; the order is kept.
/// </summary>
public sealed class LifecycleWorkflow : Entity
{
    public string Name { get; set; } = "";
    public string? Description { get; set; }
    /// <summary>JOINER or LEAVER.</summary>
    public string Kind { get; set; } = "JOINER";
    public bool Enabled { get; set; }
    /// <summary>-60..60: negative = before the date.</summary>
    public int OffsetDays { get; set; }
    /// <summary>Org units (with the units below them) the workflow covers; empty = every member.</summary>
    public List<Guid> OrgUnitIds { get; set; } = [];
    public string Tasks { get; set; } = "[]";
}

/// <summary>
/// One run of a lifecycle workflow for one person (D115). Scheduled runs are unique per workflow, person and trigger date (the claim against a
/// second node); runs started by hand have no trigger date. <see cref="Results"/>: JSON array of <c>{ type, status, code? }</c>.
/// </summary>
public sealed class LifecycleRun : Entity
{
    public Guid WorkflowId { get; set; }
    public Guid UserId { get; set; }
    public DateOnly? TriggerDate { get; set; }
    public bool OnDemand { get; set; }
    /// <summary>RUNNING, COMPLETED, FAILED (a task failed), SKIPPED (the person is out of reach).</summary>
    public string Status { get; set; } = "RUNNING";
    public string Results { get; set; } = "[]";
    public DateTimeOffset? CompletedAt { get; set; }
}

/// <summary>
/// A pending self-service sign-up (D113): the mailed link proves the address before any account exists. Only the token's SHA-256 is
/// stored; <see cref="UserId"/> is the account it created.
/// </summary>
public sealed class SignUpRequest : Entity
{
    public string Email { get; set; } = "";
    public byte[] TokenHash { get; set; } = [];
    public DateTimeOffset ExpiresAt { get; set; }
    public DateTimeOffset? UsedAt { get; set; }
    public Guid? UserId { get; set; }
}

/// <summary>
/// Optional profile fields of a tenant (contract 1.30, BlueAdmin B-24, docs/00 D69). No row = both off. Turning one off erases its values.
/// </summary>
/// <summary>
/// Contract 1.41 (docs/00 D107, docs/13 row 7l): an attribute the organisation adds to its people. <see cref="Name"/> is the key in
/// <c>users.extensions</c> and in the API (<c>extensions.{name}</c>); <see cref="Type"/> never changes once created.
/// </summary>
public sealed class ExtensionAttribute : Entity
{
    public string Name { get; set; } = "";
    public string DisplayName { get; set; } = "";
    /// <summary>STRING, INTEGER, BOOLEAN or DATE (yyyy-MM-dd).</summary>
    public string Type { get; set; } = "STRING";
    public string? Description { get; set; }
    /// <summary>
    /// Contract 1.41 (docs/00 D110): a custom security attribute — values in <c>users.security_attributes</c>, only for the attribute roles, never in
    /// the directory, events, tokens or exports.
    /// </summary>
    public bool Security { get; set; }
}

public sealed class ProfileFieldPolicy : Entity
{
    public bool Pronouns { get; set; }
    public bool NamePronunciation { get; set; }
    /// <summary>Contract 1.52 (B-44): the fields of the profile card, in order; null = the usual ones.</summary>
    public List<string>? CardFields { get; set; }
}

public enum GuestInviters { Nobody, Admins, Members }

public enum GuestDomainMode { All, Allow, Block }

/// <summary>
/// Who may invite guests and which addresses (contract 1.26, BlueChat R1, docs/00 D61). No row = the behaviour before 1.26: holders of
/// the guest invitation permission invite any address; members cannot.
/// </summary>
public sealed class GuestInvitationPolicy : Entity
{
    public GuestInviters WhoMayInvite { get; set; } = GuestInviters.Admins;
    /// <summary>Contract 1.49 (B-42): owners may invite guests into the groups they own, whoever else may invite (not when nobody may).</summary>
    public bool OwnersMayInvite { get; set; }
    public GuestDomainMode DomainMode { get; set; } = GuestDomainMode.All;
    /// <summary>Lower-case domains (ASCII form) the mode allows or blocks; a domain also covers its subdomains.</summary>
    public List<string> Domains { get; set; } = [];
}

/// <summary>
/// Token lifetimes of a tenant (PROMPT 2.3 "cấu hình theo tenant", docs/05 5.4). Absent row or null = the defaults; a resource may
/// set its own (apps.resources.token_lifetime_overrides) and the shorter of the two wins.
/// </summary>
public sealed class TokenPolicy : Entity
{
    /// <summary>Access token lifetime, 5–60 minutes.</summary>
    public int? AccessTokenMinutes { get; set; }
    /// <summary>Refresh token lifetime without use (sliding), 1–90 days; never beyond 90 days from the sign-in.</summary>
    public int? RefreshTokenDays { get; set; }
}

/// <summary>Returned (contract 1.82): it left, and the mail server of its receiver refused it afterwards.</summary>
public enum MailStatus { Pending, Sent, Failed, Returned }

/// <summary>
/// Contract 1.72 (docs/00 D154): a reminder that was sent for a credential about to end. The unique key makes each reminder go out once; a renewed
/// credential has another end, so it starts anew.
/// </summary>
public sealed class ExpiryNotice
{
    public long Id { get; set; }
    public Guid TenantId { get; set; }
    /// <summary>Kind, id and name of the credential in the report (client id or thumbprint).</summary>
    public string Credential { get; set; } = "";
    public DateTimeOffset ExpiresAt { get; set; }
    /// <summary>Which reminder: 30, 7 or 1 days before.</summary>
    public int Days { get; set; }
    public DateTimeOffset CreatedAt { get; set; }
}

/// <summary>
/// Contract 1.73 (docs/00 D155): a connection of the tenant that does not work now (Kind and Problem: ConnectionHealth). Administrators see it and get
/// one mail from <see cref="AlertAt"/> on; the row goes when the connection works again.
/// </summary>
public sealed class ConnectionProblem
{
    public long Id { get; set; }
    public Guid TenantId { get; set; }
    public Guid ConnectionId { get; set; }
    public string Kind { get; set; } = "";
    public string Problem { get; set; } = "";
    public DateTimeOffset Since { get; set; }
    public DateTimeOffset AlertAt { get; set; }
    public DateTimeOffset? NotifiedAt { get; set; }
}

/// <summary>Contract 1.74 (docs/00 D156): when a background loop last worked and last failed (names: JobHealth). Of the platform, no tenant's.</summary>
public sealed class BackgroundJob
{
    public string Name { get; set; } = "";
    /// <summary>When the newest process that runs it started.</summary>
    public DateTimeOffset StartedAt { get; set; }
    public DateTimeOffset? LastOkAt { get; set; }
    public DateTimeOffset? LastErrorAt { get; set; }
    /// <summary>The kind of error only; the log has the rest.</summary>
    public string? LastError { get; set; }
}

/// <summary>
/// A message waiting for the SMTP sender. Subject and body are encrypted (purpose "mail-outbox"): reset links and codes
/// must not sit in the database in clear. The body is wiped once the message is sent.
/// </summary>
public sealed class MailMessage
{
    public long Id { get; set; }
    public Guid TenantId { get; set; }
    public Guid? UserId { get; set; }
    public string Template { get; set; } = "";
    public string ToAddress { get; set; } = "";
    public byte[]? Content { get; set; }
    public MailStatus Status { get; set; } = MailStatus.Pending;
    public int Attempts { get; set; }
    public DateTimeOffset NextAttemptAt { get; set; }
    public string? LastError { get; set; }
    public DateTimeOffset CreatedAt { get; set; }
    public DateTimeOffset? SentAt { get; set; }
    /// <summary>The left part of the Message-ID: the same for every attempt, and what a returned mail is recognised by.</summary>
    public string? MessageId { get; set; }
    /// <summary>When its receiver refused it (contract 1.82).</summary>
    public DateTimeOffset? ReturnedAt { get; set; }
}
