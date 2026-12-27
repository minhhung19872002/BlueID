namespace BlueID.Domain;

public enum PartnerRelationshipStatus { Invited, Active, Ended, Expired, Declined, Withdrawn }

public enum PartnerEndedBy { Customer, Partner, Expiry }

/// <summary>
/// Contract 1.87 (BlueAdmin B-58, docs/00 D170): a partner organisation (<see cref="Entity.TenantId"/>) administers a customer for a limited time with
/// the roles the customer accepted. The row starts as an invitation without a customer; whoever holds the code may accept it once.
/// </summary>
public sealed class PartnerRelationship : Entity
{
    public string Name { get; set; } = "";
    public PartnerRelationshipStatus Status { get; set; }
    /// <summary>Invited roles; after acceptance the ones the customer gave and has not taken back.</summary>
    public string[] Roles { get; set; } = [];
    public int Days { get; set; }
    /// <summary>SHA-256 of the 256-bit code; the code itself is shown once.</summary>
    public byte[] CodeHash { get; set; } = [];
    public DateTimeOffset CodeExpiresAt { get; set; }
    public Guid? CustomerTenantId { get; set; }
    public DateTimeOffset? AcceptedAt { get; set; }
    public DateTimeOffset? EndsAt { get; set; }
    public DateTimeOffset? EndedAt { get; set; }
    public PartnerEndedBy? EndedBy { get; set; }
}

/// <summary>
/// A person of the partner who may enter the customer, with some of the accepted roles. The row stays when they are taken out
/// (<see cref="Entity.DeletedAt"/>), so the same person keeps the same account id for the whole relationship.
/// </summary>
public sealed class PartnerPerson : Entity
{
    public Guid RelationshipId { get; set; }
    public Guid UserId { get; set; }
    public string[] Roles { get; set; } = [];
    /// <summary>Their <see cref="AccountType.Partner"/> account in the customer, made when they first enter.</summary>
    public Guid? AccountId { get; set; }
}
