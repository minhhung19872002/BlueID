using System;
using System.Collections.Generic;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace BlueID.Infrastructure.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class LifecycleWorkflows : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<DateOnly>(
                name: "employee_hire_date",
                schema: "directory",
                table: "users",
                type: "date",
                nullable: true);

            migrationBuilder.AddColumn<DateOnly>(
                name: "employee_leave_date",
                schema: "directory",
                table: "users",
                type: "date",
                nullable: true);

            migrationBuilder.CreateTable(
                name: "lifecycle_runs",
                schema: "directory",
                columns: table => new
                {
                    id = table.Column<Guid>(type: "uuid", nullable: false),
                    workflow_id = table.Column<Guid>(type: "uuid", nullable: false),
                    user_id = table.Column<Guid>(type: "uuid", nullable: false),
                    trigger_date = table.Column<DateOnly>(type: "date", nullable: true),
                    on_demand = table.Column<bool>(type: "boolean", nullable: false),
                    status = table.Column<string>(type: "character varying(16)", maxLength: 16, nullable: false),
                    results = table.Column<string>(type: "jsonb", nullable: false, defaultValueSql: "'[]'::jsonb"),
                    completed_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    tenant_id = table.Column<Guid>(type: "uuid", nullable: false),
                    created_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    created_by = table.Column<Guid>(type: "uuid", nullable: true),
                    updated_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    updated_by = table.Column<Guid>(type: "uuid", nullable: true),
                    deleted_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("pk_lifecycle_runs", x => x.id);
                });

            migrationBuilder.CreateTable(
                name: "lifecycle_workflows",
                schema: "directory",
                columns: table => new
                {
                    id = table.Column<Guid>(type: "uuid", nullable: false),
                    name = table.Column<string>(type: "character varying(100)", maxLength: 100, nullable: false),
                    description = table.Column<string>(type: "character varying(500)", maxLength: 500, nullable: true),
                    kind = table.Column<string>(type: "character varying(16)", maxLength: 16, nullable: false),
                    enabled = table.Column<bool>(type: "boolean", nullable: false),
                    offset_days = table.Column<int>(type: "integer", nullable: false),
                    org_unit_ids = table.Column<List<Guid>>(type: "uuid[]", nullable: false, defaultValueSql: "'{}'::uuid[]"),
                    tasks = table.Column<string>(type: "jsonb", nullable: false, defaultValueSql: "'[]'::jsonb"),
                    tenant_id = table.Column<Guid>(type: "uuid", nullable: false),
                    created_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    created_by = table.Column<Guid>(type: "uuid", nullable: true),
                    updated_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    updated_by = table.Column<Guid>(type: "uuid", nullable: true),
                    deleted_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("pk_lifecycle_workflows", x => x.id);
                });

            migrationBuilder.CreateIndex(
                name: "ix_lifecycle_runs_tenant_id",
                schema: "directory",
                table: "lifecycle_runs",
                column: "tenant_id");

            migrationBuilder.CreateIndex(
                name: "ix_lifecycle_runs_user_id",
                schema: "directory",
                table: "lifecycle_runs",
                column: "user_id");

            migrationBuilder.CreateIndex(
                name: "ix_lifecycle_runs_workflow_id_created_at",
                schema: "directory",
                table: "lifecycle_runs",
                columns: new[] { "workflow_id", "created_at" });

            migrationBuilder.CreateIndex(
                name: "ux_lifecycle_runs_scheduled",
                schema: "directory",
                table: "lifecycle_runs",
                columns: new[] { "workflow_id", "user_id", "trigger_date" },
                unique: true,
                filter: "on_demand = false");

            migrationBuilder.CreateIndex(
                name: "ix_lifecycle_workflows_tenant_id",
                schema: "directory",
                table: "lifecycle_workflows",
                column: "tenant_id");

            migrationBuilder.CreateIndex(
                name: "ux_lifecycle_workflows_name",
                schema: "directory",
                table: "lifecycle_workflows",
                columns: new[] { "tenant_id", "name" },
                unique: true,
                filter: "deleted_at IS NULL");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "lifecycle_runs",
                schema: "directory");

            migrationBuilder.DropTable(
                name: "lifecycle_workflows",
                schema: "directory");

            migrationBuilder.DropColumn(
                name: "employee_hire_date",
                schema: "directory",
                table: "users");

            migrationBuilder.DropColumn(
                name: "employee_leave_date",
                schema: "directory",
                table: "users");
        }
    }
}
