using System.Security.Claims;
using System.Text.Json;
using BlueID.AspNetCore;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;

namespace BlueID.UnitTests;

/// <summary>The revocation rules of docs/05 7.5 and the challenge of 7.6, as BlueID.AspNetCore applies them.</summary>
public sealed class RevocationTests
{
    private static readonly DateTimeOffset Toe = new(2026, 11, 28, 10, 0, 0, TimeSpan.Zero);

    private static InMemoryRevocations New() => new(Options.Create(new BlueIdOptions()), new FixedClock(Toe));

    private static ClaimsPrincipal Token(DateTimeOffset iat, string sid = "s1", string tid = "t1", string sub = "u1") =>
        new(new ClaimsIdentity([new("sub", sub), new("sid", sid), new("tid", tid), new("iat", iat.ToUnixTimeSeconds().ToString())], "test"));

    [Fact]
    public async Task A_user_revocation_refuses_tokens_issued_at_or_before_the_event_only()
    {
        var r = New();
        await r.RevokeUserAsync("t1", "u1", Toe, "user_disabled", default);
        (await r.CheckAsync(Token(Toe.AddMinutes(-5)), default))!.Reason.Should().Be("user_disabled");
        (await r.CheckAsync(Token(Toe), default)).Should().NotBeNull("same second counts as before");
        (await r.CheckAsync(Token(Toe.AddSeconds(1)), default)).Should().BeNull("a sign-in after the event is a new token");
        (await r.CheckAsync(Token(Toe.AddMinutes(-5), sub: "u2"), default)).Should().BeNull();
    }

    [Fact]
    public async Task An_older_event_does_not_weaken_a_newer_revocation()
    {
        var r = New();
        await r.RevokeUserAsync("t1", "u1", Toe, "password_changed", default);
        await r.RevokeUserAsync("t1", "u1", Toe.AddMinutes(-30), "user_disabled", default);
        (await r.CheckAsync(Token(Toe.AddMinutes(-10)), default))!.Reason.Should().Be("password_changed");
    }

    [Fact]
    public async Task Sessions_and_tenants_are_revoked_as_a_whole_and_tenants_resume()
    {
        var r = New();
        await r.RevokeSessionsAsync(["s9"], Toe, "sessions_revoked", default);
        (await r.CheckAsync(Token(Toe.AddHours(1), sid: "s9"), default)).Should().NotBeNull("a revoked session never comes back");
        await r.SuspendTenantAsync("t7", Toe, default);
        (await r.CheckAsync(Token(Toe.AddHours(1), tid: "t7"), default))!.Reason.Should().Be("tenant_suspended");
        await r.ResumeTenantAsync("t7", default);
        (await r.CheckAsync(Token(Toe.AddHours(1), tid: "t7"), default)).Should().BeNull();
    }

    [Fact]
    public async Task A_revocation_outlives_a_fortnights_cookie()
    {
        // BUG-177: products check 14-day cookies against this store; other revocations meanwhile must not push it out.
        var clock = new FixedClock(Toe);
        var r = new InMemoryRevocations(Options.Create(new BlueIdOptions()), clock);
        await r.RevokeUserAsync("t1", "u1", Toe, "user_disabled", default);
        await r.RevokeSessionsAsync(["s9"], Toe, "sessions_revoked", default);
        clock.Now = Toe.AddDays(15);
        await r.RevokeUserAsync("t1", "u2", clock.Now, "user_disabled", default);
        (await r.CheckAsync(Token(Toe.AddMinutes(-5)), default)).Should().NotBeNull();
        (await r.CheckAsync(Token(Toe.AddMinutes(-5), sid: "s9", sub: "u3"), default)).Should().NotBeNull();
        clock.Now = Toe.AddDays(40);
        await r.RevokeUserAsync("t1", "u2", clock.Now, "user_disabled", default);
        (await r.CheckAsync(Token(Toe.AddMinutes(-5)), default)).Should().BeNull("it does not grow for ever");
    }

    [Fact]
    public void The_challenge_names_the_time_of_the_event()
    {
        var header = BlueIdServiceCollectionExtensions.Challenge(new Revocation("user_disabled", Toe));
        header.Should().StartWith("Bearer error=\"insufficient_claims\"").And.Contain("error_description=\"token revoked: user_disabled\"");
        var claims = Base64UrlEncoder.Decode(header.Split("claims=\"")[1].TrimEnd('"'));
        using var doc = JsonDocument.Parse(claims);
        var nbf = doc.RootElement.GetProperty("access_token").GetProperty("nbf");
        nbf.GetProperty("essential").GetBoolean().Should().BeTrue();
        nbf.GetProperty("value").GetString().Should().Be(Toe.ToUnixTimeSeconds().ToString());
    }

    private sealed class FixedClock(DateTimeOffset now) : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = now;

        public override DateTimeOffset GetUtcNow() => Now;
    }
}
