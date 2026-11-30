using System.DirectoryServices.Protocols;
using System.Globalization;
using System.Net;
using System.Text;
using Microsoft.Extensions.Logging;

namespace BlueID.Connect;

/// <summary>Connection and mapping of the customer's directory (defaults: OpenLDAP inetOrgPerson; set the AD names for Active Directory).</summary>
public sealed class LdapOptions
{
    public string Host { get; set; } = "localhost";
    public int Port { get; set; } = 636;
    /// <summary>"ldaps" (default), "starttls", or "none" — the last only when AllowPlaintext is true (test directories).</summary>
    public string Security { get; set; } = "ldaps";
    public bool AllowPlaintext { get; set; }
    public string BindDn { get; set; } = "";
    public string BindPassword { get; set; } = "";
    public string UserBase { get; set; } = "";
    public string UserFilter { get; set; } = "(objectClass=inetOrgPerson)";
    public string GroupBase { get; set; } = "";
    public string GroupFilter { get; set; } = "(objectClass=groupOfNames)";
    public string IdAttribute { get; set; } = "entryUUID";
    public string UserNameAttribute { get; set; } = "mail";
    public string DisplayNameAttribute { get; set; } = "displayName";
    public string GivenNameAttribute { get; set; } = "givenName";
    public string FamilyNameAttribute { get; set; } = "sn";
    public string TitleAttribute { get; set; } = "title";
    public string DepartmentAttribute { get; set; } = "departmentNumber";
    public string EmployeeNumberAttribute { get; set; } = "employeeNumber";
    public string GroupNameAttribute { get; set; } = "cn";
    public string MemberAttribute { get; set; } = "member";
    /// <summary>"modifyTimestamp" (OpenLDAP) or "whenChanged" (AD).</summary>
    public string ChangedAttribute { get; set; } = "modifyTimestamp";
    /// <summary>AD: userAccountControl, disabled when bit 2 is set. Empty: everyone found is enabled.</summary>
    public string AccountControlAttribute { get; set; } = "";
    public int PageSize { get; set; } = 500;
}

/// <summary>Reads people and groups over LDAP (System.DirectoryServices.Protocols, paged results RFC 2696) and checks passwords by bind.</summary>
public sealed class LdapDirectory(LdapOptions o, ILogger<LdapDirectory> log) : IDirectorySource
{
    private LdapConnection Connect(NetworkCredential credential)
    {
        var connection = new LdapConnection(new LdapDirectoryIdentifier(o.Host, o.Port)) { AuthType = AuthType.Basic, Timeout = TimeSpan.FromSeconds(30) };
        connection.SessionOptions.ProtocolVersion = 3;
        connection.SessionOptions.ReferralChasing = ReferralChasingOptions.None;
        switch (o.Security)
        {
            case "ldaps":
                connection.SessionOptions.SecureSocketLayer = true;
                break;
            case "starttls":
                connection.SessionOptions.StartTransportLayerSecurity(null);
                break;
            case "none" when o.AllowPlaintext:
                break;
            default:
                connection.Dispose();
                throw new ConnectException("Ldap:Security must be ldaps or starttls (none only with Ldap:AllowPlaintext for test directories).");
        }

        connection.Bind(credential);
        return connection;
    }

    private string[] UserAttributes() =>
        new[] { o.IdAttribute, o.UserNameAttribute, o.DisplayNameAttribute, o.GivenNameAttribute, o.FamilyNameAttribute, o.TitleAttribute, o.DepartmentAttribute,
                o.EmployeeNumberAttribute, o.AccountControlAttribute, "cn" }
            .Where(a => !string.IsNullOrEmpty(a)).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();

    public Task<IReadOnlyList<DirectoryUser>> UsersAsync(DateTimeOffset? changedSince, CancellationToken ct) => Task.Run<IReadOnlyList<DirectoryUser>>(() =>
    {
        using var connection = Connect(new NetworkCredential(o.BindDn, o.BindPassword));
        var users = new List<DirectoryUser>();
        foreach (var e in Search(connection, o.UserBase, Changed(o.UserFilter, changedSince), UserAttributes(), ct))
        {
            var id = Id(e);
            var userName = Text(e, o.UserNameAttribute);
            if (id is null || userName is null)
            {
                log.LogWarning("Skipped {Dn}: no {Id} or {UserName}", e.DistinguishedName, o.IdAttribute, o.UserNameAttribute);
                continue;
            }

            var enabled = string.IsNullOrEmpty(o.AccountControlAttribute) ||
                          !(int.TryParse(Text(e, o.AccountControlAttribute), NumberStyles.Integer, CultureInfo.InvariantCulture, out var uac) && (uac & 2) != 0);
            users.Add(new DirectoryUser(id, e.DistinguishedName, userName, Text(e, o.DisplayNameAttribute) ?? Text(e, "cn") ?? userName,
                Text(e, o.GivenNameAttribute), Text(e, o.FamilyNameAttribute), Text(e, o.TitleAttribute), Text(e, o.DepartmentAttribute),
                Text(e, o.EmployeeNumberAttribute), enabled));
        }

        return users;
    }, ct);

    public Task<IReadOnlyList<DirectoryGroup>> GroupsAsync(DateTimeOffset? changedSince, CancellationToken ct) => Task.Run<IReadOnlyList<DirectoryGroup>>(() =>
    {
        using var connection = Connect(new NetworkCredential(o.BindDn, o.BindPassword));
        var groups = new List<DirectoryGroup>();
        foreach (var e in Search(connection, o.GroupBase, Changed(o.GroupFilter, changedSince), [o.IdAttribute, o.GroupNameAttribute, o.MemberAttribute], ct))
        {
            var id = Id(e);
            var name = Text(e, o.GroupNameAttribute);
            if (id is null || name is null)
            {
                continue;
            }

            var members = e.Attributes[o.MemberAttribute] is { } m ? m.GetValues(typeof(string)).Cast<string>().ToList() : [];
            groups.Add(new DirectoryGroup(id, e.DistinguishedName, name, members));
        }

        return groups;
    }, ct);

    public Task<PasswordCheck> CheckPasswordAsync(string userName, string? externalId, string password, CancellationToken ct) => Task.Run(() =>
    {
        // An empty password is an unauthenticated bind in LDAP (RFC 4513 5.1.2), which "succeeds": never accept it.
        if (string.IsNullOrEmpty(password) || password.Length > 1024)
        {
            return PasswordCheck.Invalid;
        }

        string dn;
        try
        {
            using var service = Connect(new NetworkCredential(o.BindDn, o.BindPassword));
            var found = Search(service, o.UserBase, $"(&{o.UserFilter}({o.UserNameAttribute}={Escape(userName)}))", new[] { o.IdAttribute, o.AccountControlAttribute }.Where(x => x.Length > 0).ToArray(), ct)
                .Take(2).ToList();
            if (found.Count != 1 || (externalId is not null && Id(found[0]) != externalId))
            {
                return PasswordCheck.Invalid;
            }

            dn = found[0].DistinguishedName;
        }
        catch (Exception e) when (e is LdapException or DirectoryOperationException)
        {
            log.LogWarning("Directory unavailable for a password check: {Error}", e.Message);
            return PasswordCheck.Error;
        }

        try
        {
            using var asUser = Connect(new NetworkCredential(dn, password));
            return PasswordCheck.Valid;
        }
        catch (LdapException e) when (e.ErrorCode == 49)
        {
            return PasswordCheck.Invalid;
        }
        catch (Exception e) when (e is LdapException or DirectoryOperationException)
        {
            log.LogWarning("Directory unavailable for a password check: {Error}", e.Message);
            return PasswordCheck.Error;
        }
    }, ct);

    private string Changed(string filter, DateTimeOffset? since) =>
        since is { } s ? $"(&{filter}({o.ChangedAttribute}>={s.UtcDateTime.ToString(o.ChangedAttribute == "whenChanged" ? "yyyyMMddHHmmss.0Z" : "yyyyMMddHHmmssZ", CultureInfo.InvariantCulture)}))" : filter;

    private IEnumerable<SearchResultEntry> Search(LdapConnection connection, string baseDn, string filter, string[] attributes, CancellationToken ct)
    {
        var paging = new PageResultRequestControl(o.PageSize);
        var request = new SearchRequest(baseDn, filter, SearchScope.Subtree, attributes);
        request.Controls.Add(paging);
        while (true)
        {
            ct.ThrowIfCancellationRequested();
            var response = (SearchResponse)connection.SendRequest(request);
            // BUG-110: a referral or any other non-success ends the read as a failure — a short read must never look like people leaving.
            if (response.ResultCode != ResultCode.Success)
            {
                throw new ConnectException($"LDAP search under {baseDn} ended with {response.ResultCode}");
            }

            foreach (SearchResultEntry e in response.Entries)
            {
                yield return e;
            }

            var cookie = response.Controls.OfType<PageResultResponseControl>().FirstOrDefault()?.Cookie;
            if (cookie is null || cookie.Length == 0)
            {
                yield break;
            }

            paging.Cookie = cookie;
        }
    }

    private string? Id(SearchResultEntry e)
    {
        if (e.Attributes[o.IdAttribute] is not { Count: > 0 } a)
        {
            return null;
        }

        // objectGUID is binary; entryUUID is text.
        return a[0] is byte[] { Length: 16 } bytes && !o.IdAttribute.Equals("entryUUID", StringComparison.OrdinalIgnoreCase)
            ? new Guid(bytes).ToString()
            : a.GetValues(typeof(string))[0] as string;
    }

    private static string? Text(SearchResultEntry e, string attribute) =>
        string.IsNullOrEmpty(attribute) || e.Attributes[attribute] is not { Count: > 0 } a ? null : (a.GetValues(typeof(string))[0] as string)?.Trim() is { Length: > 0 } s ? s : null;

    /// <summary>RFC 4515 escaping of a value inside a filter.</summary>
    public static string Escape(string value)
    {
        var sb = new StringBuilder();
        foreach (var b in Encoding.UTF8.GetBytes(value))
        {
            var c = (char)b;
            if (b < 0x20 || b > 0x7e || c is '*' or '(' or ')' or '\\')
            {
                sb.Append('\\').Append(b.ToString("x2", CultureInfo.InvariantCulture));
            }
            else
            {
                sb.Append(c);
            }
        }

        return sb.ToString();
    }
}
