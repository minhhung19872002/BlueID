using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace BlueID.Infrastructure.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class LegalHoldsPerProduct : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "legal_holds",
                schema: "directory",
                columns: table => new
                {
                    id = table.Column<Guid>(type: "uuid", nullable: false),
                    user_id = table.Column<Guid>(type: "uuid", nullable: false),
                    resource_id = table.Column<Guid>(type: "uuid", nullable: false),
                    until = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    tenant_id = table.Column<Guid>(type: "uuid", nullable: false),
                    created_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    created_by = table.Column<Guid>(type: "uuid", nullable: true),
                    updated_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    updated_by = table.Column<Guid>(type: "uuid", nullable: true),
                    deleted_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("pk_legal_holds", x => x.id);
                });

            migrationBuilder.CreateIndex(
                name: "ix_legal_holds_tenant_id",
                schema: "directory",
                table: "legal_holds",
                column: "tenant_id");

            migrationBuilder.CreateIndex(
                name: "ux_legal_holds_user_resource",
                schema: "directory",
                table: "legal_holds",
                columns: new[] { "user_id", "resource_id" },
                unique: true,
                filter: "deleted_at IS NULL");

            // Holds set before holds were kept per product (BUG-099) name no product: they stay as the "unknown product" (all zeros),
            // which no product can lift; they end on their own date.
            migrationBuilder.Sql("""
                INSERT INTO directory.legal_holds (id, tenant_id, user_id, resource_id, until, created_at, updated_at)
                SELECT gen_random_uuid(), u.tenant_id, u.id, '00000000-0000-0000-0000-000000000000', u.legal_hold_until, now(), now()
                FROM directory.users u WHERE u.legal_hold_until IS NOT NULL
                """);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "legal_holds",
                schema: "directory");
        }
    }
}
