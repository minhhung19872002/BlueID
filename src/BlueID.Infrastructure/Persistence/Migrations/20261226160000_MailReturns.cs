using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace BlueID.Infrastructure.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class MailReturns : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(
                name: "message_id",
                schema: "auth",
                table: "mail_messages",
                type: "character varying(64)",
                maxLength: 64,
                nullable: true);

            migrationBuilder.AddColumn<DateTimeOffset>(
                name: "returned_at",
                schema: "auth",
                table: "mail_messages",
                type: "timestamp with time zone",
                nullable: true);

            migrationBuilder.CreateIndex(
                name: "ux_mail_messages_message_id",
                schema: "auth",
                table: "mail_messages",
                column: "message_id",
                unique: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropIndex(
                name: "ux_mail_messages_message_id",
                schema: "auth",
                table: "mail_messages");

            migrationBuilder.DropColumn(
                name: "message_id",
                schema: "auth",
                table: "mail_messages");

            migrationBuilder.DropColumn(
                name: "returned_at",
                schema: "auth",
                table: "mail_messages");
        }
    }
}
