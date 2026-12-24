using System;
using System.Collections.Generic;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace BlueID.Infrastructure.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class AccessPackageSecondApproval : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<bool>(
                name: "second_approval_required",
                schema: "policy",
                table: "access_packages",
                type: "boolean",
                nullable: false,
                defaultValue: false);

            migrationBuilder.AddColumn<List<Guid>>(
                name: "second_approver_ids",
                schema: "policy",
                table: "access_packages",
                type: "uuid[]",
                nullable: false,
                defaultValueSql: "'{}'::uuid[]");

            migrationBuilder.AddColumn<DateTimeOffset>(
                name: "first_decided_at",
                schema: "policy",
                table: "access_package_assignments",
                type: "timestamp with time zone",
                nullable: true);

            migrationBuilder.AddColumn<Guid>(
                name: "first_decided_by",
                schema: "policy",
                table: "access_package_assignments",
                type: "uuid",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "first_decision_note",
                schema: "policy",
                table: "access_package_assignments",
                type: "character varying(500)",
                maxLength: 500,
                nullable: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "second_approval_required",
                schema: "policy",
                table: "access_packages");

            migrationBuilder.DropColumn(
                name: "second_approver_ids",
                schema: "policy",
                table: "access_packages");

            migrationBuilder.DropColumn(
                name: "first_decided_at",
                schema: "policy",
                table: "access_package_assignments");

            migrationBuilder.DropColumn(
                name: "first_decided_by",
                schema: "policy",
                table: "access_package_assignments");

            migrationBuilder.DropColumn(
                name: "first_decision_note",
                schema: "policy",
                table: "access_package_assignments");
        }
    }
}
