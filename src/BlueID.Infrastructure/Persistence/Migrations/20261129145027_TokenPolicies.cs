using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace BlueID.Infrastructure.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class TokenPolicies : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "token_policies",
                schema: "policy",
                columns: table => new
                {
                    id = table.Column<Guid>(type: "uuid", nullable: false),
                    access_token_minutes = table.Column<int>(type: "integer", nullable: true),
                    refresh_token_days = table.Column<int>(type: "integer", nullable: true),
                    tenant_id = table.Column<Guid>(type: "uuid", nullable: false),
                    created_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    created_by = table.Column<Guid>(type: "uuid", nullable: true),
                    updated_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    updated_by = table.Column<Guid>(type: "uuid", nullable: true),
                    deleted_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("pk_token_policies", x => x.id);
                    table.CheckConstraint("ck_token_policies_access", "access_token_minutes IS NULL OR access_token_minutes BETWEEN 5 AND 60");
                    table.CheckConstraint("ck_token_policies_refresh", "refresh_token_days IS NULL OR refresh_token_days BETWEEN 1 AND 90");
                });

            migrationBuilder.CreateIndex(
                name: "ix_token_policies_tenant_id",
                schema: "policy",
                table: "token_policies",
                column: "tenant_id");

            migrationBuilder.CreateIndex(
                name: "ux_token_policies_tenant",
                schema: "policy",
                table: "token_policies",
                column: "tenant_id",
                unique: true,
                filter: "deleted_at IS NULL");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "token_policies",
                schema: "policy");
        }
    }
}
