using BlueID.Web;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.FileProviders;

namespace BlueID.IntegrationTests;

/// <summary>BUG-115 / BUG-119 g: the password-change ticket cookie in production — set and deleted as a __Host- cookie (Secure both times).</summary>
public sealed class PendingPasswordChangeCookieTests
{
    private sealed class Production : IWebHostEnvironment
    {
        public string EnvironmentName { get; set; } = "Production";
        public string ApplicationName { get; set; } = "BlueID.Web";
        public string WebRootPath { get; set; } = "";
        public IFileProvider WebRootFileProvider { get; set; } = new NullFileProvider();
        public string ContentRootPath { get; set; } = "";
        public IFileProvider ContentRootFileProvider { get; set; } = new NullFileProvider();
    }

    private static DefaultHttpContext Context() => new()
    {
        RequestServices = new ServiceCollection().AddSingleton<IWebHostEnvironment>(new Production()).BuildServiceProvider(),
    };

    [Fact]
    public void In_production_the_ticket_cookie_is_a_host_cookie_set_and_deleted_with_secure()
    {
        var set = Context();
        PendingPasswordChange.Hand(set, "ticket");
        var header = set.Response.Headers.SetCookie.ToString();
        header.Should().StartWith("__Host-bid_pwchange=").And.Contain("secure").And.Contain("httponly").And.Contain("samesite=strict").And.Contain("path=/");

        var forget = Context();
        PendingPasswordChange.Forget(forget);
        // Browsers ignore a __Host- Set-Cookie without Secure: the deletion would never happen.
        forget.Response.Headers.SetCookie.ToString().Should().StartWith("__Host-bid_pwchange=").And.Contain("secure").And.Contain("expires=");
    }
}
