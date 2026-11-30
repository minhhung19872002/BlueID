using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace BlueID.Infrastructure.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class SkuLimits : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(
                name: "limits",
                schema: "tenant",
                table: "subscriptions",
                type: "jsonb",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "sku_limits",
                schema: "apps",
                table: "resources",
                type: "jsonb",
                nullable: false,
                // An empty JSON object, not the empty string EF proposes (not valid jsonb for the existing rows).
                defaultValueSql: "'{}'::jsonb");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "limits",
                schema: "tenant",
                table: "subscriptions");

            migrationBuilder.DropColumn(
                name: "sku_limits",
                schema: "apps",
                table: "resources");
        }
    }
}
