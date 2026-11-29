using System.Net;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

namespace BlueID.IntegrationTests;

/// <summary>docs/00 D30: BID_ROLE splits a BlueID.Web process into web copies (HTTP only) and the worker (background work only).</summary>
[Collection(StackCollection.Name)]
public sealed class Phase12RoleTests(StackFixture stack)
{
    private static readonly Type[] BackgroundSenders =
    [
        typeof(BlueID.Application.Events.EventPusher), typeof(BlueID.Application.OAuth.BackchannelLogoutSender),
        typeof(BlueID.Application.Apps.OutboundScim), typeof(BlueID.Application.Mail.MailSender),
        typeof(BlueID.Application.Features.Directory.DeletedUserPurger), typeof(BlueID.Application.Directory.SubscriptionMonitor),
        typeof(BlueID.Application.Directory.TenantPurger),
    ];

    private static WebApplicationFactory<BlueID.Web.PendingPasswordChange> Process(string role, Action<IServiceCollection>? services = null) =>
        new WebApplicationFactory<BlueID.Web.PendingPasswordChange>().WithWebHostBuilder(b => b.UseEnvironment("Testing").UseSetting("BID_ROLE", role)
            .ConfigureServices(s => services?.Invoke(s)));

    [Fact]
    public async Task A_web_copy_serves_pages_and_runs_no_background_work()
    {
        _ = stack;
        await using var web = Process("web");
        using var client = web.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
        (await client.GetAsync("/login")).StatusCode.Should().Be(HttpStatusCode.OK);
        var hosted = web.Services.GetServices<IHostedService>().Select(h => h.GetType()).ToList();
        hosted.Should().NotContain(BackgroundSenders, "event, logout, mail, SCIM and erasure work belongs to the worker");
        hosted.Should().Contain(typeof(BlueID.Application.OAuth.KeyRingRefresher), "every copy reloads the signing keys");
    }

    [Fact]
    public async Task The_worker_answers_only_its_health_endpoints()
    {
        _ = stack;
        // Its senders are left out here: this test process shares the stack's queues with the other tests.
        await using var worker = Process("worker", s =>
        {
            foreach (var d in s.Where(d => d.ServiceType == typeof(IHostedService) && d.ImplementationType != typeof(BlueID.Application.OAuth.KeyRingRefresher)).ToList())
            {
                s.Remove(d);
            }
        });
        using var client = worker.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
        (await client.GetAsync("/health")).StatusCode.Should().Be(HttpStatusCode.OK);
        (await client.GetAsync("/health/ready")).StatusCode.Should().Be(HttpStatusCode.OK);
        (await client.GetAsync("/login")).StatusCode.Should().Be(HttpStatusCode.NotFound);
        (await client.GetAsync("/.well-known/openid-configuration")).StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    [Fact]
    public void Unknown_role_stops_the_start()
    {
        var config = new Microsoft.Extensions.Configuration.ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["BID_DB_CONNECTION"] = "Host=x", ["BID_ISSUER"] = "https://id.test", ["BID_ROLE"] = "everything",
        }).Build();
        var start = () => BlueID.Infrastructure.Configuration.BidSettings.Load(config);
        start.Should().Throw<InvalidOperationException>().WithMessage("*BID_ROLE*");
        config["BID_ROLE"] = "WORKER";
        BlueID.Infrastructure.Configuration.BidSettings.Load(config).RunsBackgroundWork.Should().BeTrue();
    }
}
