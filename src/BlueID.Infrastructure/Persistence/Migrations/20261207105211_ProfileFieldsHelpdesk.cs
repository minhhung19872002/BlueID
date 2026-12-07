using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace BlueID.Infrastructure.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class ProfileFieldsHelpdesk : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(
                name: "name_pronunciation",
                schema: "directory",
                table: "users",
                type: "character varying(100)",
                maxLength: 100,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "pronouns",
                schema: "directory",
                table: "users",
                type: "character varying(40)",
                maxLength: 40,
                nullable: true);

            migrationBuilder.CreateTable(
                name: "profile_field_policies",
                schema: "policy",
                columns: table => new
                {
                    id = table.Column<Guid>(type: "uuid", nullable: false),
                    pronouns = table.Column<bool>(type: "boolean", nullable: false),
                    name_pronunciation = table.Column<bool>(type: "boolean", nullable: false),
                    tenant_id = table.Column<Guid>(type: "uuid", nullable: false),
                    created_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    created_by = table.Column<Guid>(type: "uuid", nullable: true),
                    updated_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    updated_by = table.Column<Guid>(type: "uuid", nullable: true),
                    deleted_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("pk_profile_field_policies", x => x.id);
                });

            migrationBuilder.CreateIndex(
                name: "ix_profile_field_policies_tenant_id",
                schema: "policy",
                table: "profile_field_policies",
                column: "tenant_id");

            migrationBuilder.CreateIndex(
                name: "ux_profile_field_policies_tenant",
                schema: "policy",
                table: "profile_field_policies",
                column: "tenant_id",
                unique: true,
                filter: "deleted_at IS NULL");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "profile_field_policies",
                schema: "policy");

            migrationBuilder.DropColumn(
                name: "name_pronunciation",
                schema: "directory",
                table: "users");

            migrationBuilder.DropColumn(
                name: "pronouns",
                schema: "directory",
                table: "users");
        }
    }
}
