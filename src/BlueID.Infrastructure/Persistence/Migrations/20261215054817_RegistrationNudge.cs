using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace BlueID.Infrastructure.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class RegistrationNudge : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<DateTimeOffset>(
                name: "mfa_nudge_snoozed_until",
                schema: "directory",
                table: "users",
                type: "timestamp with time zone",
                nullable: true);

            migrationBuilder.AddColumn<int>(
                name: "registration_nudge_days",
                schema: "policy",
                table: "mfa_policies",
                type: "integer",
                nullable: false,
                defaultValue: 0);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "mfa_nudge_snoozed_until",
                schema: "directory",
                table: "users");

            migrationBuilder.DropColumn(
                name: "registration_nudge_days",
                schema: "policy",
                table: "mfa_policies");
        }
    }
}
