using System;
using System.Collections.Generic;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace BlueID.Infrastructure.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class ProductCollaboration : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<bool>(
                name: "api_enabled",
                schema: "apps",
                table: "applications",
                type: "boolean",
                nullable: false,
                defaultValue: false);

            migrationBuilder.AddColumn<string>(
                name: "pre_authorized_resources",
                schema: "apps",
                table: "applications",
                type: "jsonb",
                nullable: false,
                defaultValueSql: "'[]'::jsonb");

            migrationBuilder.CreateTable(
                name: "guest_invitation_policies",
                schema: "policy",
                columns: table => new
                {
                    id = table.Column<Guid>(type: "uuid", nullable: false),
                    who_may_invite = table.Column<string>(type: "character varying(16)", maxLength: 16, nullable: false),
                    domain_mode = table.Column<string>(type: "character varying(16)", maxLength: 16, nullable: false),
                    domains = table.Column<List<string>>(type: "text[]", nullable: false, defaultValueSql: "'{}'::text[]"),
                    tenant_id = table.Column<Guid>(type: "uuid", nullable: false),
                    created_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    created_by = table.Column<Guid>(type: "uuid", nullable: true),
                    updated_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    updated_by = table.Column<Guid>(type: "uuid", nullable: true),
                    deleted_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("pk_guest_invitation_policies", x => x.id);
                });

            migrationBuilder.CreateIndex(
                name: "ix_guest_invitation_policies_tenant_id",
                schema: "policy",
                table: "guest_invitation_policies",
                column: "tenant_id");

            migrationBuilder.CreateIndex(
                name: "ux_guest_invitation_policies_tenant",
                schema: "policy",
                table: "guest_invitation_policies",
                column: "tenant_id",
                unique: true,
                filter: "deleted_at IS NULL");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "guest_invitation_policies",
                schema: "policy");

            migrationBuilder.DropColumn(
                name: "api_enabled",
                schema: "apps",
                table: "applications");

            migrationBuilder.DropColumn(
                name: "pre_authorized_resources",
                schema: "apps",
                table: "applications");
        }
    }
}
