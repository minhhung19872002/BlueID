using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace BlueID.Infrastructure.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class RepeatingAccessReviews : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<DateTimeOffset>(
                name: "next_start_at",
                schema: "policy",
                table: "access_reviews",
                type: "timestamp with time zone",
                nullable: true);

            migrationBuilder.AddColumn<Guid>(
                name: "previous_review_id",
                schema: "policy",
                table: "access_reviews",
                type: "uuid",
                nullable: true);

            migrationBuilder.AddColumn<int>(
                name: "repeat_months",
                schema: "policy",
                table: "access_reviews",
                type: "integer",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "repeat_problem",
                schema: "policy",
                table: "access_reviews",
                type: "character varying(64)",
                maxLength: 64,
                nullable: true);

            migrationBuilder.CreateIndex(
                name: "ux_access_reviews_previous",
                schema: "policy",
                table: "access_reviews",
                column: "previous_review_id",
                unique: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropIndex(
                name: "ux_access_reviews_previous",
                schema: "policy",
                table: "access_reviews");

            migrationBuilder.DropColumn(
                name: "next_start_at",
                schema: "policy",
                table: "access_reviews");

            migrationBuilder.DropColumn(
                name: "previous_review_id",
                schema: "policy",
                table: "access_reviews");

            migrationBuilder.DropColumn(
                name: "repeat_months",
                schema: "policy",
                table: "access_reviews");

            migrationBuilder.DropColumn(
                name: "repeat_problem",
                schema: "policy",
                table: "access_reviews");
        }
    }
}
