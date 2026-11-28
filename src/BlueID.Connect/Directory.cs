namespace BlueID.Connect;

/// <summary>A person as the customer's directory knows them; ExternalId is its stable id (entryUUID, objectGUID).</summary>
public sealed record DirectoryUser(string ExternalId, string Dn, string UserName, string DisplayName, string? GivenName, string? FamilyName, string? Title,
    string? Department, string? EmployeeNumber, bool Enabled);

public sealed record DirectoryGroup(string ExternalId, string Dn, string Name, IReadOnlyList<string> MemberDns);

public enum PasswordCheck { Valid, Invalid, Error }

/// <summary>Where Connect reads people and groups from (LDAP / Active Directory in production; a fake in tests).</summary>
public interface IDirectorySource
{
    /// <summary>All people, or those changed since a moment (delta runs).</summary>
    Task<IReadOnlyList<DirectoryUser>> UsersAsync(DateTimeOffset? changedSince, CancellationToken ct);

    Task<IReadOnlyList<DirectoryGroup>> GroupsAsync(DateTimeOffset? changedSince, CancellationToken ct);

    /// <summary>Checks a password by binding as the person found by sign-in name, whose external id must match.</summary>
    Task<PasswordCheck> CheckPasswordAsync(string userName, string? externalId, string password, CancellationToken ct);
}
