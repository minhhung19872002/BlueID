using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace BlueID.Infrastructure.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class ManagedDevices : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<Guid>(
                name: "device_authority_id",
                schema: "auth",
                table: "sessions",
                type: "uuid",
                nullable: true);

            migrationBuilder.AddColumn<DateTimeOffset>(
                name: "device_checked_until",
                schema: "auth",
                table: "sessions",
                type: "timestamp with time zone",
                nullable: true);

            migrationBuilder.AddColumn<bool>(
                name: "device_managed",
                schema: "auth",
                table: "sessions",
                type: "boolean",
                nullable: true);

            migrationBuilder.AddColumn<bool>(
                name: "for_devices",
                schema: "directory",
                table: "certificate_authorities",
                type: "boolean",
                nullable: false,
                defaultValue: false);

            migrationBuilder.AddColumn<bool>(
                name: "check_devices",
                schema: "policy",
                table: "certificate_auth_policies",
                type: "boolean",
                nullable: false,
                defaultValue: false);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "device_authority_id",
                schema: "auth",
                table: "sessions");

            migrationBuilder.DropColumn(
                name: "device_checked_until",
                schema: "auth",
                table: "sessions");

            migrationBuilder.DropColumn(
                name: "device_managed",
                schema: "auth",
                table: "sessions");

            migrationBuilder.DropColumn(
                name: "for_devices",
                schema: "directory",
                table: "certificate_authorities");

            migrationBuilder.DropColumn(
                name: "check_devices",
                schema: "policy",
                table: "certificate_auth_policies");
        }
    }
}
