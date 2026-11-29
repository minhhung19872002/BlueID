using BlueID.Application.Web;

namespace BlueID.Api;

/// <summary>Language of API messages: the person's setting, then the tenant default (<see cref="SessionCultureProvider"/>).</summary>
public sealed class UserCultureProvider : SessionCultureProvider
{
}
