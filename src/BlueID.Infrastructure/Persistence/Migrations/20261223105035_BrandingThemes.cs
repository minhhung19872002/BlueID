using System;
using System.Collections.Generic;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace BlueID.Infrastructure.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class BrandingThemes : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropIndex(
                name: "ux_logos_tenant_purpose",
                schema: "tenant",
                table: "logos");

            migrationBuilder.AddColumn<Guid>(
                name: "theme_id",
                schema: "tenant",
                table: "logos",
                type: "uuid",
                nullable: true);

            migrationBuilder.CreateTable(
                name: "themes",
                schema: "tenant",
                columns: table => new
                {
                    id = table.Column<Guid>(type: "uuid", nullable: false),
                    name = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: false),
                    accent_color = table.Column<string>(type: "character varying(7)", maxLength: 7, nullable: false),
                    group_ids = table.Column<List<Guid>>(type: "uuid[]", nullable: false, defaultValueSql: "'{}'::uuid[]"),
                    position = table.Column<int>(type: "integer", nullable: false),
                    has_logo = table.Column<bool>(type: "boolean", nullable: false),
                    has_dark_logo = table.Column<bool>(type: "boolean", nullable: false),
                    logo_version = table.Column<int>(type: "integer", nullable: false),
                    tenant_id = table.Column<Guid>(type: "uuid", nullable: false),
                    created_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    created_by = table.Column<Guid>(type: "uuid", nullable: true),
                    updated_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    updated_by = table.Column<Guid>(type: "uuid", nullable: true),
                    deleted_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("pk_themes", x => x.id);
                });

            migrationBuilder.CreateIndex(
                name: "ux_logos_tenant_purpose_theme",
                schema: "tenant",
                table: "logos",
                columns: new[] { "tenant_id", "purpose", "theme_id" },
                unique: true,
                filter: "deleted_at IS NULL")
                .Annotation("Npgsql:NullsDistinct", false);

            migrationBuilder.CreateIndex(
                name: "ix_themes_tenant_id",
                schema: "tenant",
                table: "themes",
                column: "tenant_id");

            migrationBuilder.CreateIndex(
                name: "ux_themes_name",
                schema: "tenant",
                table: "themes",
                columns: new[] { "tenant_id", "name" },
                unique: true,
                filter: "deleted_at IS NULL");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "themes",
                schema: "tenant");

            migrationBuilder.DropIndex(
                name: "ux_logos_tenant_purpose_theme",
                schema: "tenant",
                table: "logos");

            migrationBuilder.DropColumn(
                name: "theme_id",
                schema: "tenant",
                table: "logos");

            migrationBuilder.CreateIndex(
                name: "ux_logos_tenant_purpose",
                schema: "tenant",
                table: "logos",
                columns: new[] { "tenant_id", "purpose" },
                unique: true,
                filter: "deleted_at IS NULL");
        }
    }
}
