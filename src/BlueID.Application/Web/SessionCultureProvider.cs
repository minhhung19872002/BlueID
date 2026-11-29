using System.Security.Claims;
using BlueID.Infrastructure.Persistence;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Localization;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace BlueID.Application.Web;

/// <summary>
/// Language of a signed-in person (PROMPT 0.2: ui_locales → the person's setting → the tenant default → Accept-Language): their own
/// setting, else their tenant's default; nothing for an anonymous request (the next providers decide). Shared by the API and the pages.
/// </summary>
public class SessionCultureProvider : RequestCultureProvider
{
    public override async Task<ProviderCultureResult?> DetermineProviderCultureResult(HttpContext httpContext)
    {
        // Localisation runs before authentication: read the cookie ticket directly (validated again later in the pipeline).
        var auth = await httpContext.AuthenticateAsync(SessionCookie.Scheme);
        if (!auth.Succeeded || !Guid.TryParse(auth.Principal.FindFirstValue(BidClaims.Subject), out var uid))
        {
            return null;
        }

        var db = httpContext.RequestServices.GetRequiredService<BlueIdDbContext>();
        var row = await (from u in db.Users.IgnoreQueryFilters()
                         join t in db.Tenants.IgnoreQueryFilters() on u.TenantId equals t.Id
                         where u.Id == uid
                         select new { u.Locale, t.DefaultLocale }).AsNoTracking().FirstOrDefaultAsync(httpContext.RequestAborted);
        var pick = row?.Locale ?? row?.DefaultLocale;
        return pick is null ? null : new ProviderCultureResult(pick);
    }
}
