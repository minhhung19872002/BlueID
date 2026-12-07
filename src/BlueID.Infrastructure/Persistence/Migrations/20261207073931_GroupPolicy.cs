using System;
using System.Collections.Generic;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace BlueID.Infrastructure.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class GroupPolicy : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<DateTimeOffset>(
                name: "expiry_notice_for",
                schema: "directory",
                table: "groups",
                type: "timestamp with time zone",
                nullable: true);

            migrationBuilder.AddColumn<int>(
                name: "expiry_notices",
                schema: "directory",
                table: "groups",
                type: "integer",
                nullable: false,
                defaultValue: 0);

            migrationBuilder.AddColumn<DateTimeOffset>(
                name: "renewed_at",
                schema: "directory",
                table: "groups",
                type: "timestamp with time zone",
                nullable: true);

            migrationBuilder.CreateTable(
                name: "group_policies",
                schema: "policy",
                columns: table => new
                {
                    id = table.Column<Guid>(type: "uuid", nullable: false),
                    name_prefix = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: false),
                    name_suffix = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: false),
                    blocked_words = table.Column<List<string>>(type: "text[]", nullable: false, defaultValueSql: "'{}'::text[]"),
                    expiration_enabled = table.Column<bool>(type: "boolean", nullable: false),
                    expiration_days = table.Column<int>(type: "integer", nullable: false),
                    expiration_audience = table.Column<string>(type: "character varying(16)", maxLength: 16, nullable: false),
                    expiration_group_ids = table.Column<List<Guid>>(type: "uuid[]", nullable: false, defaultValueSql: "'{}'::uuid[]"),
                    expiration_since = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    tenant_id = table.Column<Guid>(type: "uuid", nullable: false),
                    created_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    created_by = table.Column<Guid>(type: "uuid", nullable: true),
                    updated_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    updated_by = table.Column<Guid>(type: "uuid", nullable: true),
                    deleted_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("pk_group_policies", x => x.id);
                });

            migrationBuilder.CreateIndex(
                name: "ix_group_policies_tenant_id",
                schema: "policy",
                table: "group_policies",
                column: "tenant_id");

            migrationBuilder.CreateIndex(
                name: "ux_group_policies_tenant",
                schema: "policy",
                table: "group_policies",
                column: "tenant_id",
                unique: true,
                filter: "deleted_at IS NULL");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "group_policies",
                schema: "policy");

            migrationBuilder.DropColumn(
                name: "expiry_notice_for",
                schema: "directory",
                table: "groups");

            migrationBuilder.DropColumn(
                name: "expiry_notices",
                schema: "directory",
                table: "groups");

            migrationBuilder.DropColumn(
                name: "renewed_at",
                schema: "directory",
                table: "groups");
        }
    }
}
