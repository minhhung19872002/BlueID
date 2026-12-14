using System.Security.Claims;
using BlueID.Infrastructure.Persistence;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Localization;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace BlueID.Application.Web;

/// <summary>
/// Language of a signed-in person: their own setting only (docs/00 D80: no tenant default, no browser guess — English unless the person
/// chose); nothing for an anonymous request or a person without a setting. Shared by the API and the pages.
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
        var pick = await db.Users.IgnoreQueryFilters().AsNoTracking().Where(u => u.Id == uid).Select(u => u.Locale)
            .FirstOrDefaultAsync(httpContext.RequestAborted);
        return pick is null ? null : new ProviderCultureResult(pick);
    }
}
