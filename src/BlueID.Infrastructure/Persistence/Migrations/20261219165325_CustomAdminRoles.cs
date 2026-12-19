using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace BlueID.Infrastructure.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class CustomAdminRoles : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(
                name: "description",
                schema: "policy",
                table: "admin_roles",
                type: "character varying(1000)",
                maxLength: 1000,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "name",
                schema: "policy",
                table: "admin_roles",
                type: "character varying(200)",
                maxLength: 200,
                nullable: true);

            migrationBuilder.AddColumn<Guid>(
                name: "tenant_id",
                schema: "policy",
                table: "admin_roles",
                type: "uuid",
                nullable: true);

            migrationBuilder.CreateIndex(
                name: "ux_admin_roles_custom_name",
                schema: "policy",
                table: "admin_roles",
                columns: new[] { "tenant_id", "name" },
                unique: true,
                filter: "tenant_id IS NOT NULL");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropIndex(
                name: "ux_admin_roles_custom_name",
                schema: "policy",
                table: "admin_roles");

            migrationBuilder.DropColumn(
                name: "description",
                schema: "policy",
                table: "admin_roles");

            migrationBuilder.DropColumn(
                name: "name",
                schema: "policy",
                table: "admin_roles");

            migrationBuilder.DropColumn(
                name: "tenant_id",
                schema: "policy",
                table: "admin_roles");
        }
    }
}
