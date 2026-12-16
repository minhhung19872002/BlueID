using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace BlueID.Infrastructure.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class HardwareOathTokens : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(
                name: "hardware_serial",
                schema: "auth",
                table: "mfa_methods",
                type: "character varying(64)",
                maxLength: 64,
                nullable: true);

            migrationBuilder.AddColumn<int>(
                name: "totp_digits",
                schema: "auth",
                table: "mfa_methods",
                type: "integer",
                nullable: true);

            migrationBuilder.AddColumn<int>(
                name: "totp_period",
                schema: "auth",
                table: "mfa_methods",
                type: "integer",
                nullable: true);

            migrationBuilder.CreateIndex(
                name: "ux_mfa_methods_hardware_serial",
                schema: "auth",
                table: "mfa_methods",
                columns: new[] { "tenant_id", "hardware_serial" },
                unique: true,
                filter: "hardware_serial IS NOT NULL AND deleted_at IS NULL");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropIndex(
                name: "ux_mfa_methods_hardware_serial",
                schema: "auth",
                table: "mfa_methods");

            migrationBuilder.DropColumn(
                name: "hardware_serial",
                schema: "auth",
                table: "mfa_methods");

            migrationBuilder.DropColumn(
                name: "totp_digits",
                schema: "auth",
                table: "mfa_methods");

            migrationBuilder.DropColumn(
                name: "totp_period",
                schema: "auth",
                table: "mfa_methods");
        }
    }
}
