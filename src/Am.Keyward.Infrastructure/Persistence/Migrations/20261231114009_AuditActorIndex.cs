using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Am.Keyward.Infrastructure.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class AuditActorIndex : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateIndex(
                name: "IX_AuditEntries_TenantId_ActorPseudonymId_Sequence",
                schema: "amkeyward",
                table: "AuditEntries",
                columns: new[] { "TenantId", "ActorPseudonymId", "Sequence" });
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropIndex(
                name: "IX_AuditEntries_TenantId_ActorPseudonymId_Sequence",
                schema: "amkeyward",
                table: "AuditEntries");
        }
    }
}
