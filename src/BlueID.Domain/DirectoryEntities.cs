namespace BlueID.Domain;

/// <summary>Collaboration (contract 1.84, BlueAdmin B-59, docs/00 D167): people who work together; the products open a shared mailbox, chat and folder for it.</summary>
public enum GroupType { Security, Distribution, MailSecurity, Collaboration }

public enum GroupMembership { Assigned, Dynamic }

public enum GroupVisibility { Public, Private }

/// <summary>
/// A group of the directory (PROMPT 4 directory.groups). Its mail address, when it has one, lives in
/// directory.user_addresses like every address (unique system-wide, verified domain of the tenant).
/// </summary>
public sealed class Group : Entity
{
    public string DisplayName { get; set; } = "";
    public string? Description { get; set; }
    public string? Mail { get; set; }
    public GroupType Type { get; set; } = GroupType.Security;
    public GroupMembership Membership { get; set; } = GroupMembership.Assigned;
    /// <summary>Filter expression (docs/05 8.2 syntax) over user attributes; only for DYNAMIC groups.</summary>
    public string? DynamicRule { get; set; }
    public GroupVisibility Visibility { get; set; } = GroupVisibility.Private;
    public UserSource Source { get; set; } = UserSource.Local;
    public string? ExternalId { get; set; }
    /// <summary>Contract 1.48 (B-40, docs/00 D126): the org unit whose administrators (GROUPS_ADMIN of the unit) manage this group; null = none.</summary>
    public Guid? OrgUnitId { get; set; }
    /// <summary>Contract 1.61 (docs/00 D139): members of the organisation find this private group and may ask its owners to let them in.</summary>
    public bool AcceptsJoinRequests { get; set; }
    /// <summary>Contract 1.84: whether guests may be members of a collaboration group; says nothing about the other types, which take anybody.</summary>
    public bool AllowGuests { get; set; }
    /// <summary>Contract 1.86 (B-57, docs/00 D169): the group may hold admin roles. Said at creation only; from then on only a global administrator changes the group.</summary>
    public bool AssignableToRoles { get; init; }
    /// <summary><see cref="AllowGuests"/> as products and administrators see it: null where the setting does not exist.</summary>
    public bool? GuestSetting => Type == GroupType.Collaboration ? AllowGuests : null;
    /// <summary>Contract 1.25 (B-19): a deleted group can be restored until then; null on a deleted group = deleted for good.</summary>
    public DateTimeOffset? RestoreUntil { get; set; }
    /// <summary>Contract 1.28 (B-22): last renewal under the tenant's group expiry policy; null = counts from creation.</summary>
    public DateTimeOffset? RenewedAt { get; set; }
    /// <summary>Contract 1.28: the expiry date the reminders in <see cref="ExpiryNotices"/> were sent for (another date = none sent yet).</summary>
    public DateTimeOffset? ExpiryNoticeFor { get; set; }
    /// <summary>Contract 1.28: reminders sent for <see cref="ExpiryNoticeFor"/> (1 = 30 days, 2 = 15 days, 3 = 1 day before).</summary>
    public int ExpiryNotices { get; set; }
}

/// <summary>A direct member of a group: a user or a group (nesting is limited and acyclic, docs/00 D18).</summary>
public sealed class GroupMember : Entity
{
    public Guid GroupId { get; set; }
    public Guid? MemberUserId { get; set; }
    public Guid? MemberGroupId { get; set; }
}

public sealed class GroupOwner : Entity
{
    public Guid GroupId { get; set; }
    public Guid UserId { get; set; }
}

/// <summary>Organisational unit: a tree for scoping administration and policies.</summary>
public sealed class OrgUnit : Entity
{
    public Guid? ParentId { get; set; }
    public string Name { get; set; } = "";
}

public enum SubscriptionStatus { Active, Suspended, Expired }

/// <summary>Seats of a product SKU bought by a tenant (PROMPT 4 tenant.subscriptions).</summary>
public sealed class Subscription : Entity
{
    public string ProductSku { get; set; } = "";
    public int Seats { get; set; }
    public DateTimeOffset ValidFrom { get; set; }
    public DateTimeOffset? ValidTo { get; set; }
    public SubscriptionStatus Status { get; set; } = SubscriptionStatus.Active;
    /// <summary>A trial: ValidTo is required (it ends by itself).</summary>
    public bool IsTrial { get; set; }
    /// <summary>When the "expires soon" mail went out for the current ValidTo (cleared when ValidTo changes).</summary>
    public DateTimeOffset? ExpiryWarnedAt { get; set; }
    /// <summary>Contract 1.20: jsonb { "name": n } overriding the SKU's default limits for this tenant; null = the defaults.</summary>
    public string? Limits { get; set; }
}

public enum SubscriptionChangeStatus { Pending, Applied, Failed, Cancelled }

/// <summary>
/// Contract 1.50 (BlueAdmin B-41, docs/00 D128): a change of a subscription that takes effect later — another number of seats, or another SKU
/// of the same product (with its assignments). The end of a subscription is its <see cref="Subscription.ValidTo"/>, never a row here.
/// </summary>
public sealed class SubscriptionChange : Entity
{
    public string ProductSku { get; set; } = "";
    public DateTimeOffset EffectiveAt { get; set; }
    /// <summary>The seats from then on; null = unchanged (only with <see cref="ToSku"/>).</summary>
    public int? Seats { get; set; }
    public string? ToSku { get; set; }
    public SubscriptionChangeStatus Status { get; set; }
    /// <summary>Why it could not take effect (an error code); the subscription stayed as it was.</summary>
    public string? FailureCode { get; set; }
    public DateTimeOffset? SettledAt { get; set; }
}

/// <summary>A licence given to a user directly or to a group (its direct user members), docs/00 D18.</summary>
public sealed class LicenseAssignment : Entity
{
    public Guid? UserId { get; set; }
    public Guid? GroupId { get; set; }
    public string ProductSku { get; set; } = "";
    /// <summary>Contract 1.54 (BlueAdmin B-46, docs/00 D132): service plans of the SKU this assignment does not give; null = gives them all.</summary>
    public List<string>? DisabledPlans { get; set; }
}

public enum GroupJoinRequestStatus { Pending, Approved, Denied }

/// <summary>Contract 1.61 (docs/00 D139): a member asks to join a private group; one waiting request per person and group.</summary>
public sealed class GroupJoinRequest : Entity
{
    public Guid GroupId { get; set; }
    public Guid UserId { get; set; }
    public string? Reason { get; set; }
    public GroupJoinRequestStatus Status { get; set; }
    public DateTimeOffset RequestedAt { get; set; }
    public Guid? DecidedBy { get; set; }
    public DateTimeOffset? DecidedAt { get; set; }
    /// <summary>What the owner tells the person (optional).</summary>
    public string? DecisionMessage { get; set; }
}

public enum LicenseRequestStatus { Pending, Approved, Denied }

/// <summary>Contract 1.46 (BlueAdmin B-38, docs/00 D124): a member asks for a licence; one waiting request per person and SKU.</summary>
public sealed class LicenseRequest : Entity
{
    public Guid UserId { get; set; }
    public string ProductSku { get; set; } = "";
    public string Reason { get; set; } = "";
    public LicenseRequestStatus Status { get; set; }
    public DateTimeOffset RequestedAt { get; set; }
    public Guid? DecidedBy { get; set; }
    public DateTimeOffset? DecidedAt { get; set; }
    /// <summary>What the administrator tells the person (optional).</summary>
    public string? DecisionMessage { get; set; }
}

/// <summary>
/// Contract 1.57 (BlueAdmin B-49, docs/00 D135): the organisation takes licence requests somewhere else. While <see cref="OwnProcess"/> is on people
/// read the message (and follow the link) instead of asking in BlueID. No row = asking in BlueID.
/// </summary>
public sealed class LicenseRequestPolicy : Entity
{
    public bool OwnProcess { get; set; }
    public string? Message { get; set; }
    public string? Url { get; set; }
}

public enum ReleaseTrack { Standard, TargetedAll, TargetedSelected }

/// <summary>
/// Contract 1.83 (BlueAdmin B-60, docs/00 D166): who in the organisation gets new features of the products early. No row = nobody.
/// <see cref="GroupIds"/> only with <see cref="ReleaseTrack.TargetedSelected"/>.
/// </summary>
public sealed class ReleaseTrackPolicy : Entity
{
    public ReleaseTrack Track { get; set; } = ReleaseTrack.Standard;
    public List<Guid> GroupIds { get; set; } = [];
}

/// <summary>An app role of a resource given to a user, a group or an application (PROMPT 4 apps.app_role_assignments).</summary>
public sealed class AppRoleAssignment : Entity
{
    public Guid ResourceId { get; set; }
    public string Role { get; set; } = "";
    public Guid? UserId { get; set; }
    public Guid? GroupId { get; set; }
    /// <summary>A client application acting as itself (client credentials).</summary>
    public Guid? ApplicationId { get; set; }
}

/// <summary>A person's photo in one of the served sizes (48, 96, 240 px square), PNG or JPEG.</summary>
public sealed class UserPhoto : Entity
{
    public Guid UserId { get; set; }
    public int Size { get; set; }
    public string ContentType { get; set; } = "";
    public byte[] Content { get; set; } = [];
}

/// <summary>
/// Contract 1.53 (BlueAdmin B-45, docs/00 D131): a single-use link that lets one member take over a group without an owner. One waiting link per
/// group and person: a new one replaces it. Only the hash is kept.
/// </summary>
public sealed class GroupOwnerClaim : Entity
{
    public Guid GroupId { get; set; }
    public Guid UserId { get; set; }
    public byte[] TokenHash { get; set; } = [];
    public DateTimeOffset ExpiresAt { get; set; }
    public DateTimeOffset? DecidedAt { get; set; }
    /// <summary>Once decided: became an owner, or said no.</summary>
    public bool Accepted { get; set; }
}

/// <summary>
/// Contract 1.51 (BlueAdmin B-43, docs/00 D129): the look of the products for the people of some groups, instead of the organisation's
/// branding. At most <c>MaxThemes</c> per tenant; a person in groups of several themes gets the first by <see cref="Position"/>.
/// </summary>
public sealed class TenantTheme : Entity
{
    public string Name { get; set; } = "";
    public string AccentColor { get; set; } = "";
    public List<Guid> GroupIds { get; set; } = [];
    public int Position { get; set; }
    public bool HasLogo { get; set; }
    public bool HasDarkLogo { get; set; }
    /// <summary>Changes with every new or removed logo (cache-busting).</summary>
    public int LogoVersion { get; set; }
}

/// <summary>The tenant's logo for its sign-in pages and portal (PROMPT 6.8 branding): PNG, checked by size, at most 256 KB.</summary>
public sealed class TenantLogo : Entity
{
    /// <summary>
    /// "logo", "background" (the sign-in pages' background picture, PROMPT 6.1), "logo_dark" (contract 1.51), or a theme's "theme_logo" and
    /// "theme_logo_dark" (with <see cref="ThemeId"/>).
    /// </summary>
    public string Purpose { get; set; } = "logo";
    public Guid? ThemeId { get; set; }
    public string ContentType { get; set; } = "image/png";
    public byte[] Content { get; set; } = [];
}
