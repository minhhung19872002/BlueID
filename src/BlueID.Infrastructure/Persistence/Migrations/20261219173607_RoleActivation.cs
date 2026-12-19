using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace BlueID.Infrastructure.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class RoleActivation : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<int>(
                name: "role_activation_max_hours",
                schema: "tenant",
                table: "tenants",
                type: "integer",
                nullable: false,
                defaultValue: 8);

            migrationBuilder.AddColumn<bool>(
                name: "role_activation_require_justification",
                schema: "tenant",
                table: "tenants",
                type: "boolean",
                nullable: false,
                defaultValue: true);

            migrationBuilder.AddColumn<bool>(
                name: "role_activation_require_mfa",
                schema: "tenant",
                table: "tenants",
                type: "boolean",
                nullable: false,
                defaultValue: true);

            migrationBuilder.AddColumn<Guid>(
                name: "eligibility_id",
                schema: "policy",
                table: "admin_role_assignments",
                type: "uuid",
                nullable: true);

            migrationBuilder.AddColumn<DateTimeOffset>(
                name: "expires_at",
                schema: "policy",
                table: "admin_role_assignments",
                type: "timestamp with time zone",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "justification",
                schema: "policy",
                table: "admin_role_assignments",
                type: "character varying(500)",
                maxLength: 500,
                nullable: true);

            migrationBuilder.CreateTable(
                name: "admin_role_eligibilities",
                schema: "policy",
                columns: table => new
                {
                    id = table.Column<Guid>(type: "uuid", nullable: false),
                    role_code = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: false),
                    user_id = table.Column<Guid>(type: "uuid", nullable: false),
                    scope = table.Column<string>(type: "character varying(16)", maxLength: 16, nullable: false),
                    scope_id = table.Column<Guid>(type: "uuid", nullable: true),
                    expires_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    tenant_id = table.Column<Guid>(type: "uuid", nullable: false),
                    created_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    created_by = table.Column<Guid>(type: "uuid", nullable: true),
                    updated_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    updated_by = table.Column<Guid>(type: "uuid", nullable: true),
                    deleted_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("pk_admin_role_eligibilities", x => x.id);
                    table.ForeignKey(
                        name: "fk_admin_role_eligibilities_admin_roles_role_code",
                        column: x => x.role_code,
                        principalSchema: "policy",
                        principalTable: "admin_roles",
                        principalColumn: "code",
                        onDelete: ReferentialAction.Restrict);
                });

            migrationBuilder.CreateIndex(
                name: "ix_admin_role_eligibilities_tenant_id",
                schema: "policy",
                table: "admin_role_eligibilities",
                column: "tenant_id");

            migrationBuilder.CreateIndex(
                name: "ix_admin_role_eligibilities_user_id",
                schema: "policy",
                table: "admin_role_eligibilities",
                column: "user_id");

            migrationBuilder.CreateIndex(
                name: "ux_admin_role_eligibilities",
                schema: "policy",
                table: "admin_role_eligibilities",
                columns: new[] { "role_code", "user_id", "scope", "scope_id" },
                unique: true,
                filter: "deleted_at IS NULL")
                .Annotation("Npgsql:NullsDistinct", false);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "admin_role_eligibilities",
                schema: "policy");

            migrationBuilder.DropColumn(
                name: "role_activation_max_hours",
                schema: "tenant",
                table: "tenants");

            migrationBuilder.DropColumn(
                name: "role_activation_require_justification",
                schema: "tenant",
                table: "tenants");

            migrationBuilder.DropColumn(
                name: "role_activation_require_mfa",
                schema: "tenant",
                table: "tenants");

            migrationBuilder.DropColumn(
                name: "eligibility_id",
                schema: "policy",
                table: "admin_role_assignments");

            migrationBuilder.DropColumn(
                name: "expires_at",
                schema: "policy",
                table: "admin_role_assignments");

            migrationBuilder.DropColumn(
                name: "justification",
                schema: "policy",
                table: "admin_role_assignments");
        }
    }
}
