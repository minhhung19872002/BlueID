using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace BlueID.Infrastructure.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class GroupOwnerClaims : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "group_owner_claims",
                schema: "directory",
                columns: table => new
                {
                    id = table.Column<Guid>(type: "uuid", nullable: false),
                    group_id = table.Column<Guid>(type: "uuid", nullable: false),
                    user_id = table.Column<Guid>(type: "uuid", nullable: false),
                    token_hash = table.Column<byte[]>(type: "bytea", nullable: false),
                    expires_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    decided_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    accepted = table.Column<bool>(type: "boolean", nullable: false),
                    tenant_id = table.Column<Guid>(type: "uuid", nullable: false),
                    created_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    created_by = table.Column<Guid>(type: "uuid", nullable: true),
                    updated_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    updated_by = table.Column<Guid>(type: "uuid", nullable: true),
                    deleted_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("pk_group_owner_claims", x => x.id);
                });

            migrationBuilder.CreateIndex(
                name: "ix_group_owner_claims_tenant_id",
                schema: "directory",
                table: "group_owner_claims",
                column: "tenant_id");

            migrationBuilder.CreateIndex(
                name: "ix_group_owner_claims_user_id",
                schema: "directory",
                table: "group_owner_claims",
                column: "user_id");

            migrationBuilder.CreateIndex(
                name: "ux_group_owner_claims_token",
                schema: "directory",
                table: "group_owner_claims",
                column: "token_hash",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "ux_group_owner_claims_waiting",
                schema: "directory",
                table: "group_owner_claims",
                columns: new[] { "group_id", "user_id" },
                unique: true,
                filter: "decided_at IS NULL AND deleted_at IS NULL");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "group_owner_claims",
                schema: "directory");
        }
    }
}
