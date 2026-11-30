using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;

namespace BlueID.IntegrationTests;

/// <summary>
/// P12-08 (refresh ≥ 500/s) is bound by database round trips; the throughput itself needs a dedicated machine (docs/06), but the
/// number of SQL commands one refresh costs is measured here and kept from growing (every feature added to the refresh path so far
/// added a round trip: lifetimes, assignment, support session).
/// </summary>
[Collection(StackCollection.Name)]
public sealed class Phase12RefreshCostTests(StackFixture stack)
{
    /// <summary>Counts EF Core commands of this process while active; background services are told apart by their SQL.</summary>
    private sealed class CommandCounter : IObserver<DiagnosticListener>, IObserver<KeyValuePair<string, object?>>, IDisposable
    {
        private readonly IDisposable _all;
        private readonly List<IDisposable> _subs = [];
        public readonly ConcurrentQueue<string> Commands = new();
        public volatile bool On;

        public CommandCounter() => _all = DiagnosticListener.AllListeners.Subscribe(this);

        public void OnNext(DiagnosticListener l)
        {
            if (l.Name == DbLoggerCategory.Name)
            {
                lock (_subs)
                {
                    _subs.Add(l.Subscribe(this));
                }
            }
        }

        public void OnNext(KeyValuePair<string, object?> e)
        {
            if (On && e.Key == RelationalEventId.CommandExecuted.Name && e.Value is CommandExecutedEventData d)
            {
                Commands.Enqueue(d.Command.CommandText);
            }
        }

        public void OnCompleted() { }
        public void OnError(Exception error) { }

        public void Dispose()
        {
            _all.Dispose();
            lock (_subs)
            {
                _subs.ForEach(s => s.Dispose());
            }
        }
    }

    [Fact]
    public async Task A_refresh_costs_a_bounded_number_of_sql_commands()
    {
        var oauth = new OAuthHelper(stack);
        await oauth.EnsureClientsAsync();
        var user = await Phase3Tenant.NewUserAsync(stack, "refresh.cost");
        var tokens = await oauth.SignInAndGetTokensAsync(await stack.CookieOfAsync(user.UserPrincipalName));
        tokens.Status.Should().Be(HttpStatusCode.OK, tokens.Body.ToString());
        // Warm up (model, plans, key ring) with one refresh, then measure the next.
        var warm = await oauth.RefreshAsync(tokens.RefreshToken!);
        warm.Status.Should().Be(HttpStatusCode.OK, warm.Body.ToString());

        using var counter = new CommandCounter();
        counter.On = true;
        var next = await oauth.RefreshAsync(warm.RefreshToken!);
        counter.On = false;
        next.Status.Should().Be(HttpStatusCode.OK, next.Body.ToString());

        // Background senders (outbox, deliveries, mail) may run meanwhile: they are not part of the refresh.
        var own = counter.Commands.Where(c => !c.Contains("events.", StringComparison.Ordinal) && !c.Contains("mail_messages", StringComparison.Ordinal) &&
                                          !c.Contains("logout_deliveries", StringComparison.Ordinal)).ToList();
        File.WriteAllLines(Path.Combine(Path.GetTempPath(), "blueid-refresh-commands.sql"), own.Select((c, i) => $"-- {i + 1}\n{c}\n"));
        own.Count.Should().BeLessThanOrEqualTo(Budget, string.Join("\n---\n", own));
    }

    /// <summary>
    /// Measured 2026-11-30 (resource without SKUs): 18 before; 15 after loading session + person + tenant in one query and licences in
    /// one UNION; 13 after groups + roles in one query and no licence read for a resource without SKUs (14 for one with SKUs); 12 with
    /// the token lifetimes computed from the session and resource reads. Raising it needs a reason in docs/06 P12-08.
    /// </summary>
    private const int Budget = 12;
}
