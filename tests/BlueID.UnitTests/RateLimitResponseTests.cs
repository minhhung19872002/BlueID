using System.Threading.RateLimiting;
using BlueID.Application.Web;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.RateLimiting;

namespace BlueID.UnitTests;

/// <summary>docs/05 12: rate_limited is 429 with Retry-After, in the API envelope.</summary>
public sealed class RateLimitResponseTests
{
    [Fact]
    public async Task A_refused_request_gets_429_rate_limited_with_retry_after()
    {
        using var limiter = new FixedWindowRateLimiter(new FixedWindowRateLimiterOptions { PermitLimit = 1, Window = TimeSpan.FromSeconds(30), QueueLimit = 0 });
        using var first = limiter.AttemptAcquire();
        using var refused = limiter.AttemptAcquire();
        refused.IsAcquired.Should().BeFalse();

        var http = new DefaultHttpContext();
        http.Response.Body = new MemoryStream();
        await ApiResponses.WriteRateLimitedAsync(new OnRejectedContext { HttpContext = http, Lease = refused });

        http.Response.StatusCode.Should().Be(StatusCodes.Status429TooManyRequests);
        int.Parse(http.Response.Headers.RetryAfter.ToString(), System.Globalization.CultureInfo.InvariantCulture).Should().BeInRange(1, 30);
        http.Response.Body.Position = 0;
        (await new StreamReader(http.Response.Body).ReadToEndAsync()).Should().Contain("\"rate_limited\"");
    }

    [Fact]
    public async Task Without_a_known_wait_the_client_is_told_one_window()
    {
        var http = new DefaultHttpContext();
        http.Response.Body = new MemoryStream();
        await ApiResponses.WriteRateLimitedAsync(new OnRejectedContext { HttpContext = http, Lease = new NoMetadata() });
        http.Response.Headers.RetryAfter.ToString().Should().Be("60");
    }

    private sealed class NoMetadata : RateLimitLease
    {
        public override bool IsAcquired => false;

        public override IEnumerable<string> MetadataNames => [];

        public override bool TryGetMetadata(string metadataName, out object? metadata)
        {
            metadata = null;
            return false;
        }
    }
}
