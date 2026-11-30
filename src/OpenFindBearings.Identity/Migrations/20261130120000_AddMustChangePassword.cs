using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace OpenFindBearings.Identity.Migrations
{
    /// <summary>
    /// 后台账号"必须改密"标记（2026-11-30）：认证服务只记录事实，密码生成规则在业务侧。
    /// 存量后台账号默认 false（不再强制改密），发版后由管理员对未改密账号重置一次即可置位。
    /// </summary>
    // 说明：Designer.cs 同 partial 已带 [DbContext] 与 [Migration] 特性，此处不重复标注
    public partial class AddMustChangePassword : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<bool>(
                name: "MustChangePassword",
                table: "Users",
                type: "boolean",
                nullable: false,
                defaultValue: false);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "MustChangePassword",
                table: "Users");
        }
    }
}