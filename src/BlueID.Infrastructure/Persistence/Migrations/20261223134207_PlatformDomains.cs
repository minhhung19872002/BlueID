using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace BlueID.Infrastructure.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class PlatformDomains : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<bool>(
                name: "is_fallback",
                schema: "tenant",
                table: "domains",
                type: "boolean",
                nullable: false,
                defaultValue: false);

            migrationBuilder.AddColumn<bool>(
                name: "is_platform",
                schema: "tenant",
                table: "domains",
                type: "boolean",
                nullable: false,
                defaultValue: false);

            migrationBuilder.CreateIndex(
                name: "ux_domains_one_fallback",
                schema: "tenant",
                table: "domains",
                column: "tenant_id",
                unique: true,
                filter: "is_fallback AND deleted_at IS NULL");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropIndex(
                name: "ux_domains_one_fallback",
                schema: "tenant",
                table: "domains");

            migrationBuilder.DropColumn(
                name: "is_fallback",
                schema: "tenant",
                table: "domains");

            migrationBuilder.DropColumn(
                name: "is_platform",
                schema: "tenant",
                table: "domains");
        }
    }
}
