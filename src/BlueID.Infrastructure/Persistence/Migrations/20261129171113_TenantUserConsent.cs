using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace BlueID.Infrastructure.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class TenantUserConsent : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<bool>(
                name: "users_may_consent",
                schema: "tenant",
                table: "tenants",
                type: "boolean",
                nullable: false,
                // Existing tenants keep what they had: people may consent (PROMPT 6.5 default).
                defaultValue: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "users_may_consent",
                schema: "tenant",
                table: "tenants");
        }
    }
}
