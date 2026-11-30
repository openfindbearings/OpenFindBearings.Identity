using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace OpenFindBearings.Identity.Migrations
{
    /// <summary>
    /// 后台账号标记（2026-11-30 方案 A）：新增 Users.IsBackendUser 布尔列，默认 false。
    /// 管理端建号入口置 true，移动端 mobile-client 登录时据此拒绝；
    /// 与 API 库的业务 RBAC 无关，只表达「这个账号属于后台体系」。
    /// </summary>
    [DbContext(typeof(Data.ApplicationDbContext))]
    [Migration("20261130100000_AddBackendUserFlag")]
    public partial class AddBackendUserFlag : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<bool>(
                name: "IsBackendUser",
                table: "Users",
                type: "boolean",
                nullable: false,
                defaultValue: false);

            // 存量回填：认证层已是 Admin/SuperAdmin 的账号一律视为后台账号
            migrationBuilder.Sql("""
                UPDATE "Users"
                SET "IsBackendUser" = TRUE
                WHERE "Id" IN (
                    SELECT ur."UserId"
                    FROM "UserRoles" ur
                    JOIN "Roles" r ON r."Id" = ur."RoleId"
                    WHERE r."Name" IN ('Admin', 'SuperAdmin')
                );
                """);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(name: "IsBackendUser", table: "Users");
        }
    }
}