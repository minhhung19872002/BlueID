using BlueID.Application.Seeding;

namespace BlueID.UnitTests;

/// <summary>BID_SEED_DEV_EXCHANGE_RULES (docs/00 D71): a wrong value stops the start with the expected form instead of seeding half of it.</summary>
public sealed class DevExchangeRulesTests
{
    [Fact]
    public void Rules_are_read_with_urls_and_several_scopes()
    {
        var rules = SampleDataSeeder.ParseDevExchangeRules(
            " https://api.mail.blue.test>https://api.drive.blue.test=drive.write ; https://api.chat.blue.test>https://api.drive.blue.test=drive.read drive.write;");
        rules.Should().HaveCount(2);
        rules[0].From.Should().Be("https://api.mail.blue.test");
        rules[0].To.Should().Be("https://api.drive.blue.test");
        rules[0].Scopes.Should().Equal("drive.write");
        rules[1].Scopes.Should().Equal("drive.read", "drive.write");
    }

    [Theory]
    [InlineData("https://api.mail.blue.test=drive.write")]
    [InlineData("https://api.mail.blue.test>https://api.drive.blue.test")]
    [InlineData("https://api.mail.blue.test>https://api.drive.blue.test=  ")]
    [InlineData(">https://api.drive.blue.test=drive.write")]
    [InlineData("https://api.mail.blue.test>=drive.write")]
    public void A_wrong_rule_is_refused(string spec)
    {
        var act = () => SampleDataSeeder.ParseDevExchangeRules(spec);
        act.Should().Throw<InvalidOperationException>().WithMessage("*from>to=scope scope*");
    }
}
