using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace BlueID.Infrastructure.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class ApiRoles : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(
                name: "api_roles",
                schema: "apps",
                table: "applications",
                type: "jsonb",
                nullable: false,
                defaultValueSql: "'[]'::jsonb");

            migrationBuilder.CreateTable(
                name: "api_role_assignments",
                schema: "apps",
                columns: table => new
                {
                    id = table.Column<Guid>(type: "uuid", nullable: false),
                    application_id = table.Column<Guid>(type: "uuid", nullable: false),
                    role = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: false),
                    user_id = table.Column<Guid>(type: "uuid", nullable: true),
                    group_id = table.Column<Guid>(type: "uuid", nullable: true),
                    tenant_id = table.Column<Guid>(type: "uuid", nullable: false),
                    created_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    created_by = table.Column<Guid>(type: "uuid", nullable: true),
                    updated_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    updated_by = table.Column<Guid>(type: "uuid", nullable: true),
                    deleted_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("pk_api_role_assignments", x => x.id);
                });

            migrationBuilder.CreateIndex(
                name: "ix_api_role_assignments_tenant_id",
                schema: "apps",
                table: "api_role_assignments",
                column: "tenant_id");

            migrationBuilder.CreateIndex(
                name: "ix_api_role_assignments_tenant_id_user_id",
                schema: "apps",
                table: "api_role_assignments",
                columns: new[] { "tenant_id", "user_id" });

            migrationBuilder.CreateIndex(
                name: "ux_api_role_assignments_group",
                schema: "apps",
                table: "api_role_assignments",
                columns: new[] { "application_id", "role", "group_id" },
                unique: true,
                filter: "group_id IS NOT NULL AND deleted_at IS NULL");

            migrationBuilder.CreateIndex(
                name: "ux_api_role_assignments_user",
                schema: "apps",
                table: "api_role_assignments",
                columns: new[] { "application_id", "role", "user_id" },
                unique: true,
                filter: "user_id IS NOT NULL AND deleted_at IS NULL");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "api_role_assignments",
                schema: "apps");

            migrationBuilder.DropColumn(
                name: "api_roles",
                schema: "apps",
                table: "applications");
        }
    }
}
