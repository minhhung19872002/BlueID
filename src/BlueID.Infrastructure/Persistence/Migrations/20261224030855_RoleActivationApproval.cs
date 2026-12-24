using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace BlueID.Infrastructure.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class RoleActivationApproval : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<bool>(
                name: "approval_required",
                schema: "policy",
                table: "admin_role_eligibilities",
                type: "boolean",
                nullable: false,
                defaultValue: false);

            migrationBuilder.CreateTable(
                name: "role_activation_requests",
                schema: "policy",
                columns: table => new
                {
                    id = table.Column<Guid>(type: "uuid", nullable: false),
                    eligibility_id = table.Column<Guid>(type: "uuid", nullable: false),
                    user_id = table.Column<Guid>(type: "uuid", nullable: false),
                    hours = table.Column<int>(type: "integer", nullable: false),
                    justification = table.Column<string>(type: "character varying(500)", maxLength: 500, nullable: false),
                    status = table.Column<string>(type: "character varying(16)", maxLength: 16, nullable: false),
                    requested_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    decided_by = table.Column<Guid>(type: "uuid", nullable: true),
                    decided_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    decision_note = table.Column<string>(type: "character varying(500)", maxLength: 500, nullable: true),
                    tenant_id = table.Column<Guid>(type: "uuid", nullable: false),
                    created_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    created_by = table.Column<Guid>(type: "uuid", nullable: true),
                    updated_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    updated_by = table.Column<Guid>(type: "uuid", nullable: true),
                    deleted_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("pk_role_activation_requests", x => x.id);
                    table.ForeignKey(
                        name: "fk_role_activation_requests_admin_role_eligibilities_eligibili",
                        column: x => x.eligibility_id,
                        principalSchema: "policy",
                        principalTable: "admin_role_eligibilities",
                        principalColumn: "id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateIndex(
                name: "ix_role_activation_requests_tenant_id",
                schema: "policy",
                table: "role_activation_requests",
                column: "tenant_id");

            migrationBuilder.CreateIndex(
                name: "ix_role_activation_requests_user_id",
                schema: "policy",
                table: "role_activation_requests",
                column: "user_id");

            migrationBuilder.CreateIndex(
                name: "ux_role_activation_requests_pending",
                schema: "policy",
                table: "role_activation_requests",
                column: "eligibility_id",
                unique: true,
                filter: "status = 'PENDING' AND deleted_at IS NULL");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "role_activation_requests",
                schema: "policy");

            migrationBuilder.DropColumn(
                name: "approval_required",
                schema: "policy",
                table: "admin_role_eligibilities");
        }
    }
}
