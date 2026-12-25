using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace BlueID.Infrastructure.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class TenantSlugs : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(
                name: "launch_tiles",
                schema: "apps",
                table: "resources",
                type: "jsonb",
                nullable: false,
                defaultValueSql: "'[]'::jsonb");

            migrationBuilder.CreateTable(
                name: "tenant_slugs",
                schema: "tenant",
                columns: table => new
                {
                    id = table.Column<Guid>(type: "uuid", nullable: false),
                    slug = table.Column<string>(type: "character varying(63)", maxLength: 63, nullable: false),
                    tenant_id = table.Column<Guid>(type: "uuid", nullable: false),
                    created_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    created_by = table.Column<Guid>(type: "uuid", nullable: true),
                    updated_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    updated_by = table.Column<Guid>(type: "uuid", nullable: true),
                    deleted_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("pk_tenant_slugs", x => x.id);
                });

            migrationBuilder.CreateIndex(
                name: "ix_tenant_slugs_tenant_id",
                schema: "tenant",
                table: "tenant_slugs",
                column: "tenant_id");

            migrationBuilder.CreateIndex(
                name: "ux_tenant_slugs_slug",
                schema: "tenant",
                table: "tenant_slugs",
                column: "slug",
                unique: true);

            // Names in use now, and those of purged organisations (docs/00 D161). A name used twice before this rule stays with the living one.
            migrationBuilder.Sql("""
                INSERT INTO tenant.tenant_slugs (id, slug, tenant_id, created_at, updated_at)
                SELECT DISTINCT ON (slug) gen_random_uuid(), slug, id, created_at, now() FROM tenant.tenants
                ORDER BY slug, (deleted_at IS NOT NULL), created_at
                """);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "tenant_slugs",
                schema: "tenant");

            migrationBuilder.DropColumn(
                name: "launch_tiles",
                schema: "apps",
                table: "resources");
        }
    }
}
