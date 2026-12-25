using BlueID.Application.Common;
using BlueID.Application.Directory;
using BlueID.Application.Security;
using BlueID.Domain;
using BlueID.Infrastructure.Localization;
using BlueID.Infrastructure.Persistence;
using BlueID.Infrastructure.Text;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace BlueID.Application.Seeding;

/// <summary>
/// <c>blueid add-operator &lt;sign-in name&gt; [display name]</c> (docs/00 D160, docs/04 section 7): one more platform operator, from the
/// server only. PLATFORM_ADMIN is never assignable through the API or the portal (D77); whoever can run a command inside the container already
/// holds the database and the master key, so this gives nobody more than they have.
/// </summary>
public static class OperatorCommand
{
    public const string Name = "add-operator";

    /// <summary>The name in the audit log.</summary>
    public static readonly Actor Actor = new(null, "server command " + Name, null, null, "system");

    /// <summary>Returns the exit code: 0 done (or already so), 1 refused, 2 wrong usage.</summary>
    public static async Task<int> RunAsync(IServiceProvider services, string[] args, TextWriter output, TextWriter error, CancellationToken ct = default)
    {
        if (args.Length is < 2 or > 3 || args[0] != Name || args[1].StartsWith('-'))
        {
            await error.WriteLineAsync($"usage: blueid {Name} <sign-in name> [\"display name\"]");
            return 2;
        }

        if (!Identifiers.TryNormalizeAddress(args[1], out var upn))
        {
            await error.WriteLineAsync($"Not a sign-in name: {args[1]}");
            return 1;
        }

        await using var scope = services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
        var writer = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
        var platform = await db.Tenants.IgnoreQueryFilters().AsNoTracking().FirstOrDefaultAsync(t => t.Type == TenantType.Platform && t.DeletedAt == null, ct);
        if (platform is null)
        {
            await error.WriteLineAsync("There is no platform tenant yet: start BlueID with BID_PLATFORM_ADMIN_UPN and BID_PLATFORM_ADMIN_PASSWORD first.");
            return 1;
        }

        var person = await db.Users.IgnoreQueryFilters().AsNoTracking().FirstOrDefaultAsync(u => u.UserPrincipalName == upn && u.DeletedAt == null, ct);
        try
        {
            if (person is null)
            {
                return await CreateAsync(db, writer, platform, upn, args, output, error, ct);
            }

            if (person.TenantId != platform.Id || person.AccountType != AccountType.Member || person.Status != UserStatus.Active)
            {
                await error.WriteLineAsync($"{upn} is not an active person of the platform organisation ({platform.Name}). Nothing was changed.");
                return 1;
            }

            if (await db.AdminRoleAssignments.IgnoreQueryFilters().AnyAsync(a => a.UserId == person.Id && a.RoleCode == AdminRoles.PlatformAdmin && a.DeletedAt == null, ct))
            {
                await output.WriteLineAsync($"{upn} is a platform operator already. Nothing was changed.");
                return 0;
            }

            await writer.AssignAdminRoleAsync(platform.Id, person.Id, AdminRoles.PlatformAdmin, Actor, ct);
            await output.WriteLineAsync($"{upn} is a platform operator now. The password stays as it was.");
            return 0;
        }
        catch (AppException e)
        {
            var codes = e is ValidationFailedException v ? v.Errors.Select(x => x.Code) : [e.Code];
            await error.WriteLineAsync("Refused, nothing was changed: " + string.Join(" ",
                codes.Select(c => JsonStringLocalizerFactory.Get("error." + c, System.Globalization.CultureInfo.GetCultureInfo("en")))));
            return 1;
        }
    }

    private static async Task<int> CreateAsync(BlueIdDbContext db, IDirectoryWriter writer, Tenant platform, string upn, string[] args, TextWriter output,
        TextWriter error, CancellationToken ct)
    {
        if (args.Length < 3 || string.IsNullOrWhiteSpace(args[2]))
        {
            await error.WriteLineAsync($"{upn} does not exist. To create the person, give a display name too: blueid {Name} {upn} \"Full Name\"");
            return 1;
        }

        var minLength = await db.PasswordPolicies.IgnoreQueryFilters().Where(p => p.TenantId == platform.Id).Select(p => (int?)p.MinLength).FirstOrDefaultAsync(ct);
        var password = GeneratedPasswords.New(minLength ?? GeneratedPasswords.Length);
        await using (var tx = await db.Database.BeginTransactionAsync(ct))
        {
            var created = await writer.CreateUserAsync(platform.Id, new NewUser(upn, args[2].Trim(), Password: password, MustChangePassword: true), Actor, ct);
            await writer.AssignAdminRoleAsync(platform.Id, created.Id, AdminRoles.PlatformAdmin, Actor, ct);
            await tx.CommitAsync(ct);
        }

        // Only to the terminal of whoever ran the command, never through the logger; it works once, then a new one must be chosen.
        await output.WriteLineAsync($"{upn} was created and is a platform operator.");
        await output.WriteLineAsync($"Temporary password (shown only here, must be changed at the first sign-in): {password}");
        return 0;
    }
}
