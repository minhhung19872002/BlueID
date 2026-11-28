using BlueID.Application.Common;
using BlueID.Application.Directory;
using BlueID.Domain;
using BlueID.Infrastructure.Text;

namespace BlueID.UnitTests;

public sealed class FilterTests
{
    private static readonly User Lan = new()
    {
        Id = Guid.Parse("6f1c2a7e-6c0e-4b0e-9a55-0c1c8f3d2b11"), UserPrincipalName = "lan@acme.vn", DisplayName = "Nguyễn Thị Lan", Department = "Kế toán",
        JobTitle = "Kế toán trưởng", Status = UserStatus.Active, AccountType = AccountType.Member, CreatedAt = new DateTimeOffset(2026, 1, 2, 0, 0, 0, TimeSpan.Zero),
    };

    private static bool Eval(string filter) => Filter.Parse(filter, FilterAttributes.Users).Compile()(Lan);

    [Theory]
    [InlineData("department eq \"Kế toán\"", true)]
    [InlineData("department eq \"KẾ TOÁN\"", true)]
    [InlineData("department ne \"Kế toán\"", false)]
    [InlineData("displayName sw \"nguyễn\"", true)]
    [InlineData("jobTitle co \"trưởng\"", true)]
    [InlineData("office eq null", true)]
    [InlineData("office ne null", false)]
    [InlineData("office ne \"HN-3\"", true)]
    [InlineData("accountEnabled eq true and accountType eq \"MEMBER\"", true)]
    [InlineData("status eq \"disabled\" or (department eq \"Kế toán\" and not (jobTitle eq \"x\"))", true)]
    [InlineData("department in (\"Kỹ thuật\", \"Kế toán\")", true)]
    [InlineData("createdAt ge \"2026-01-01T00:00:00Z\" and createdAt lt \"2026-02-01\"", true)]
    [InlineData("id eq \"6f1c2a7e-6c0e-4b0e-9a55-0c1c8f3d2b11\"", true)]
    [InlineData("displayName eq \"say \\\"hi\\\"\"", false)]
    public void Expressions_mean_what_the_contract_says(string filter, bool expected) => Eval(filter).Should().Be(expected);

    [Theory]
    [InlineData("passwordHash eq \"x\"")]
    [InlineData("department eq")]
    [InlineData("department like \"x\"")]
    [InlineData("department eq \"unterminated")]
    [InlineData("(department eq \"x\"")]
    [InlineData("department eq \"x\" extra")]
    [InlineData("accountEnabled eq maybe")]
    [InlineData("status eq \"SLEEPING\"")]
    [InlineData("id eq \"not-a-guid\"")]
    [InlineData("accountEnabled sw \"t\"")]
    [InlineData("")]
    public void Anything_else_is_refused_with_filter_invalid(string filter) =>
        FluentActions.Invoking(() => Filter.Parse(filter, FilterAttributes.Users)).Should().Throw<AppException>().Which.Code.Should().Be("filter_invalid");

    [Fact]
    public void Deep_or_long_expressions_are_refused()
    {
        FluentActions.Invoking(() => Filter.Parse(new string('(', 40) + "office eq null" + new string(')', 40), FilterAttributes.Users))
            .Should().Throw<AppException>();
        FluentActions.Invoking(() => Filter.Parse(string.Join(" or ", Enumerable.Repeat("office eq null", 100)), FilterAttributes.Users))
            .Should().Throw<AppException>();
    }

    [Fact]
    public void Dynamic_rules_cannot_name_a_person() =>
        FluentActions.Invoking(() => Filter.Parse("id eq \"6f1c2a7e-6c0e-4b0e-9a55-0c1c8f3d2b11\"", FilterAttributes.DynamicRule)).Should().Throw<AppException>();
}

public sealed class CsvTests
{
    [Fact]
    public void Quotes_line_breaks_and_semicolons_are_read_as_rfc4180_says()
    {
        var rows = Csv.Parse("﻿a,b,c\r\n\"x, y\",\"say \"\"hi\"\"\",\"two\nlines\"\n\n1,,3", 10);
        rows.Should().HaveCount(3);
        rows[1].Should().Equal("x, y", "say \"hi\"", "two\nlines");
        rows[2].Should().Equal("1", "", "3");
        Csv.Parse("a;b\n1;2", 10)[1].Should().Equal("1", "2");
        FluentActions.Invoking(() => Csv.Parse("a\n\"open", 10)).Should().Throw<AppException>().Which.Code.Should().Be("csv_invalid");
        FluentActions.Invoking(() => Csv.Parse("a\n1\n2\n3", 2)).Should().Throw<AppException>().Which.Code.Should().Be("csv_too_many_rows");
    }

    [Fact]
    public void Export_defuses_formulas_and_round_trips()
    {
        var text = Csv.Write([["name", "note"], ["=HYPERLINK(\"x\")", "a,b"], ["@SUM(A1)", "-1"]]);
        text.Should().StartWith("﻿");
        var back = Csv.Parse(text, 10);
        back[1].Should().Equal("'=HYPERLINK(\"x\")", "a,b");
        back[2].Should().Equal("'@SUM(A1)", "'-1");
    }
}

public sealed class ImageProbeTests
{
    [Fact]
    public void Png_and_jpeg_sizes_are_read_from_headers_only()
    {
        var png = new byte[33];
        new byte[] { 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 13, (byte)'I', (byte)'H', (byte)'D', (byte)'R', 0, 0, 0, 96, 0, 0, 0, 48 }.CopyTo(png, 0);
        ImageProbe.Probe(png).Should().Be(("image/png", 96, 48));
        // SOI, APP0 (length 16), SOF0 with height 240, width 240.
        var jpeg = new List<byte> { 0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10 };
        jpeg.AddRange(new byte[14]);
        jpeg.AddRange([0xFF, 0xC0, 0x00, 0x11, 0x08, 0x00, 0xF0, 0x00, 0xF0, 0x03, 1, 0x22, 0, 2, 0x11, 1, 3, 0x11, 1]);
        ImageProbe.Probe(jpeg.ToArray()).Should().Be(("image/jpeg", 240, 240));
        ImageProbe.Probe("GIF89a....."u8.ToArray()).Should().BeNull();
        ImageProbe.Probe([0xFF, 0xD8, 0xFF, 0xE0, 0xFF, 0xFF]).Should().BeNull("a segment longer than the file");
    }
}

public sealed class ConfusableTests
{
    [Fact]
    public void Cross_script_look_alikes_share_a_skeleton_but_real_names_do_not()
    {
        Confusables.Skeleton("\u0430dmin@acme.test").Should().Be(Confusables.Skeleton("admin@acme.test"), "Cyrillic a");
        Confusables.Skeleton("Ρ\u03bfnam").Should().Be(Confusables.Skeleton("ponam"), "Greek rho and omicron");
        Confusables.Skeleton("ＡＤＭＩＮ").Should().Be("admin", "full-width letters fold (NFKC)");
        Confusables.Skeleton("Lê Văn An").Should().NotBe(Confusables.Skeleton("Le Van An"), "Vietnamese diacritics are part of the name");
        Confusables.Skeleton("lan").Should().NotBe(Confusables.Skeleton("ian"));
    }

    [Fact]
    public void Mixed_scripts_in_one_label_are_noticed()
    {
        Confusables.MixesScripts("p\u0430ypal").Should().BeTrue();
        Confusables.MixesScripts("paypal").Should().BeFalse();
        Confusables.MixesScripts("công-ty-việt").Should().BeFalse("Vietnamese is Latin");
        Confusables.MixesScripts("пример").Should().BeFalse("all Cyrillic is fine");
        Confusables.MixesScripts("東京tokyo").Should().BeFalse("Han with Latin is ordinary");
    }
}
