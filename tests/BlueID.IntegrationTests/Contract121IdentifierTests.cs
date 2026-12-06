using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.IdentityModel.Tokens;

namespace BlueID.IntegrationTests;

/// <summary>
/// docs/05 section 1 rule 4 (BlueDrive R14): `sub`, `tid` and other ids are opaque strings, today lowercase UUIDs, and one
/// subject has the same string everywhere a product meets it (tokens, userinfo, directory API, events).
/// </summary>
[Collection(StackCollection.Name)]
public sealed partial class Contract121IdentifierTests(StackFixture stack)
{
    private readonly DirectoryWorld world = new(stack);

    [GeneratedRegex("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")]
    private static partial Regex LowercaseUuid();

    private static JsonElement PayloadOf(string jwt) => JsonDocument.Parse(Base64UrlEncoder.Decode(jwt.Split('.')[1])).RootElement;

    [Fact]
    public async Task Sub_and_tid_are_the_same_lowercase_uuid_string_in_tokens_userinfo_directory_and_events()
    {
        var tenant = (await world.TenantAsync()).ToString("D");
        var admin = await stack.CookieOfAsync(DirectoryWorld.Admin);

        // Tokens: access token and ID token of a person, access token of an application.
        var t = await world.UserTokenAsync(admin, "openid profile email directory.read", DirectoryWorld.DirectoryResource);
        t.Status.Should().Be(HttpStatusCode.OK, t.Body.ToString());
        var at = PayloadOf(t.AccessToken!);
        var id = PayloadOf(t.IdToken!);
        var sub = at.GetProperty("sub").GetString()!;
        sub.Should().MatchRegex(LowercaseUuid().ToString());
        at.GetProperty("tid").GetString().Should().Be(tenant).And.MatchRegex(LowercaseUuid().ToString());
        id.GetProperty("sub").GetString().Should().Be(sub);
        id.GetProperty("tid").GetString().Should().Be(tenant);
        var app = PayloadOf(await world.AppTokenAsync());
        app.GetProperty("tid").GetString().Should().Be(tenant);
        app.GetProperty("sub").GetString().Should().MatchRegex(LowercaseUuid().ToString());

        // userinfo gives the same string.
        using (var c = stack.Web.CreateClient())
        {
            c.DefaultRequestHeaders.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", t.AccessToken);
            var ui = JsonDocument.Parse(await c.GetStringAsync("/connect/userinfo")).RootElement;
            ui.GetProperty("sub").GetString().Should().Be(sub);
        }

        // The directory API names the person by the same string.
        var (status, me, _) = await world.CallAsync(t.AccessToken!, HttpMethod.Get, $"/directory/v1/users/{sub}");
        status.Should().Be(HttpStatusCode.OK, me.ToString());
        me.GetProperty("data").GetProperty("id").GetString().Should().Be(sub);

        // Events: sub_id.id and tid of a pushed SET (the receiver keeps working as usual).
        var sample = stack.Sample.Server.CreateHandler();
        var sets = new List<JsonElement>();
        stack.EventTarget = new Forwarding(async (req, ct) =>
        {
            var set = await req.Content!.ReadAsStringAsync(ct);
            lock (sets)
            {
                sets.Add(PayloadOf(set));
            }

            var copy = new HttpRequestMessage(req.Method, req.RequestUri) { Content = new StringContent(set) };
            copy.Content.Headers.ContentType = req.Content.Headers.ContentType;
            copy.Headers.Authorization = req.Headers.Authorization;
            return await new HttpMessageInvoker(sample, false).SendAsync(copy, ct);
        });
        try
        {
            var user = await world.UserAsync("ids.opaque");
            var expected = user.Id.ToString("D");
            JsonElement? found = null;
            for (var i = 0; i < 200 && found is null; i++)
            {
                lock (sets)
                {
                    found = sets.FirstOrDefault(s => s.GetProperty("sub_id").GetProperty("id").GetString() == expected) is { ValueKind: JsonValueKind.Object } s1 ? s1 : null;
                }

                if (found is null)
                {
                    await Task.Delay(50);
                }
            }

            found.Should().NotBeNull("the user.created SET of the new person is pushed");
            var subId = found!.Value.GetProperty("sub_id");
            subId.GetProperty("format").GetString().Should().Be("opaque");
            subId.GetProperty("id").GetString().Should().MatchRegex(LowercaseUuid().ToString());
            found.Value.GetProperty("tid").GetString().Should().Be(tenant);

            // The same person is the same string in the directory API.
            var (st, person, _) = await world.CallAsync(await world.AppTokenAsync(), HttpMethod.Get, $"/directory/v1/users/{expected}");
            st.Should().Be(HttpStatusCode.OK, person.ToString());
            person.GetProperty("data").GetProperty("id").GetString().Should().Be(expected);
        }
        finally
        {
            stack.EventTarget = null;
        }
    }

    private sealed class Forwarding(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> send) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) => send(request, cancellationToken);
    }
}
