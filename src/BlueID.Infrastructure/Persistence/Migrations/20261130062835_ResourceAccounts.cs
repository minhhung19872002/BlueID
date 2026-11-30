using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace BlueID.Infrastructure.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class ResourceAccounts : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<int>(
                name: "capacity",
                schema: "directory",
                table: "users",
                type: "integer",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "location",
                schema: "directory",
                table: "users",
                type: "character varying(256)",
                maxLength: 256,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "resource_kind",
                schema: "directory",
                table: "users",
                type: "character varying(16)",
                maxLength: 16,
                nullable: true);

            migrationBuilder.AddCheckConstraint(
                name: "ck_users_capacity",
                schema: "directory",
                table: "users",
                sql: "capacity IS NULL OR (resource_kind = 'ROOM' AND capacity BETWEEN 1 AND 100000)");

            migrationBuilder.AddCheckConstraint(
                name: "ck_users_location",
                schema: "directory",
                table: "users",
                sql: "location IS NULL OR account_type = 'RESOURCE'");

            migrationBuilder.AddCheckConstraint(
                name: "ck_users_resource_kind",
                schema: "directory",
                table: "users",
                sql: "(account_type = 'RESOURCE') = (resource_kind IS NOT NULL)");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropCheckConstraint(
                name: "ck_users_capacity",
                schema: "directory",
                table: "users");

            migrationBuilder.DropCheckConstraint(
                name: "ck_users_location",
                schema: "directory",
                table: "users");

            migrationBuilder.DropCheckConstraint(
                name: "ck_users_resource_kind",
                schema: "directory",
                table: "users");

            migrationBuilder.DropColumn(
                name: "capacity",
                schema: "directory",
                table: "users");

            migrationBuilder.DropColumn(
                name: "location",
                schema: "directory",
                table: "users");

            migrationBuilder.DropColumn(
                name: "resource_kind",
                schema: "directory",
                table: "users");
        }
    }
}
