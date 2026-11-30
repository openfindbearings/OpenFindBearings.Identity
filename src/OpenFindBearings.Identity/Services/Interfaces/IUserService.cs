using OpenFindBearings.Identity.Models.DTOs;
using OpenFindBearings.Identity.Models.DTOs.User;
using OpenFindBearings.Identity.Models.Enums;

namespace OpenFindBearings.Identity.Services.Interfaces
{
    /// <summary>
    /// 用户服务接口 - 管理用户 CRUD 及用户状态
    /// </summary>
    public interface IUserService
    {
        // ========== 查询 ==========

        /// <summary>
        /// 分页获取用户列表
        /// </summary>
        Task<PaginatedResult<UserDto>> GetPagedAsync(int page, int size, string? search = null, UserStatusFilter? status = null, string? role = null, Guid? tenantId = null, DateTimeOffset? dateFrom = null, DateTimeOffset? dateTo = null, DateTimeOffset? lastLoginFrom = null, DateTimeOffset? lastLoginTo = null, bool includeDeleted = false, CancellationToken ct = default);

        /// <summary>
        /// 根据 ID 获取用户
        /// </summary>
        Task<UserDto?> GetByIdAsync(Guid id, CancellationToken ct = default);

        /// <summary>
        /// 根据用户名获取用户
        /// </summary>
        Task<UserDto?> GetByUsernameAsync(string username, CancellationToken ct = default);

        /// <summary>
        /// 根据用户名和租户获取用户（限定租户范围）
        /// </summary>
        Task<UserDto?> GetByUsernameAsync(string username, Guid tenantId, CancellationToken ct = default);

        /// <summary>
        /// 根据邮箱获取用户
        /// </summary>
        Task<UserDto?> GetByEmailAsync(string email, CancellationToken ct = default);

        /// <summary>
        /// 根据邮箱和租户获取用户（限定租户范围）
        /// </summary>
        Task<UserDto?> GetByEmailAsync(string email, Guid tenantId, CancellationToken ct = default);

        /// <summary>
        /// 根据手机号获取用户
        /// </summary>
        Task<UserDto?> GetByPhoneNumberAsync(string phoneNumber, CancellationToken ct = default);

        /// <summary>
        /// 根据手机号和租户获取用户（限定租户范围）
        /// </summary>
        Task<UserDto?> GetByPhoneNumberAsync(string phoneNumber, Guid tenantId, CancellationToken ct = default);

        /// <summary>
        /// 获取用户总数
        /// </summary>
        Task<int> GetCountAsync(CancellationToken ct = default);

        // ========== 创建/更新/删除 ==========

        /// <summary>
        /// 创建新用户
        /// </summary>
        Task<ServiceResult<UserDto>> CreateAsync(CreateUserDto request, CancellationToken ct = default);

        /// <summary>
        /// 更新用户信息
        /// </summary>
        Task<ServiceResult> UpdateAsync(Guid id, UpdateUserDto request, CancellationToken ct = default);

        /// <summary>
        /// 软删除用户
        /// </summary>
        Task<ServiceResult> DeleteAsync(Guid id, CancellationToken ct = default);

        /// <summary>
        /// 恢复软删除的用户
        /// </summary>
        Task<ServiceResult> RestoreAsync(Guid id, CancellationToken ct = default);

        /// <summary>
        /// 标记为后台账号（2026-11-30）：管理端建号后调用，移动端将拒绝该账号登录。
        /// 与业务 RBAC 无关，仅表达「这个账号属于后台体系」。
        /// </summary>
        Task<ServiceResult> MarkBackendUserAsync(Guid id, CancellationToken ct = default);

        /// <summary>
        /// 设置/清除"下次登录必须改密"标记（管理员代设密码后置位）
        /// </summary>
        Task<ServiceResult> SetMustChangePasswordAsync(Guid id, bool mustChange, CancellationToken ct = default);

        /// <summary>
        /// 查询用户是否必须先改密
        /// </summary>
        Task<bool> MustChangePasswordAsync(Guid id, CancellationToken ct = default);

        /// <summary>
        /// 彻底删除用户（物理删除，不可恢复，仅限已软删除用户）
        /// </summary>
        Task<ServiceResult> HardDeleteAsync(Guid id, CancellationToken ct = default);

        /// <summary>
        /// 启用用户
        /// </summary>
        Task<ServiceResult> EnableAsync(Guid id, CancellationToken ct = default);

        /// <summary>
        /// 禁用用户
        /// </summary>
        Task<ServiceResult> DisableAsync(Guid id, CancellationToken ct = default);

        /// <summary>
        /// 解锁用户
        /// </summary>
        Task<ServiceResult> UnlockAsync(Guid id, CancellationToken ct = default);

        /// <summary>
        /// 重置密码（管理员操作）
        /// </summary>
        Task<ServiceResult<string>> ResetPasswordAsync(Guid id, string newPassword, CancellationToken ct = default);

        // ========== 角色管理 ==========

        /// <summary>
        /// 获取用户的角色列表
        /// </summary>
        Task<IReadOnlyList<string>> GetRolesAsync(Guid userId, CancellationToken ct = default);

        /// <summary>
        /// 添加用户到角色
        /// </summary>
        Task<ServiceResult> AddToRoleAsync(Guid userId, string role, CancellationToken ct = default);

        /// <summary>
        /// 从角色移除用户
        /// </summary>
        Task<ServiceResult> RemoveFromRoleAsync(Guid userId, string role, CancellationToken ct = default);

        /// <summary>
        /// 设置用户的角色列表（替换现有角色）
        /// </summary>
        Task<ServiceResult> SetRolesAsync(Guid userId, string[] roles, CancellationToken ct = default);

        // ========== 声明管理 ==========

        /// <summary>
        /// 获取用户的声明列表
        /// </summary>
        Task<IReadOnlyList<(string Type, string Value)>> GetClaimsAsync(Guid userId, CancellationToken ct = default);

        /// <summary>
        /// 添加用户声明
        /// </summary>
        Task<ServiceResult> AddClaimAsync(Guid userId, string claimType, string claimValue, CancellationToken ct = default);

        /// <summary>
        /// 移除用户声明
        /// </summary>
        Task<ServiceResult> RemoveClaimAsync(Guid userId, string claimType, string claimValue, CancellationToken ct = default);

        /// <summary>
        /// 检查用户是否可以登录
        /// </summary>
        Task<bool> CheckCanLoginAsync(Guid userId, CancellationToken ct = default);

        /// <summary>
        /// 检查用户密码是否正确
        /// </summary>
        Task<bool> CheckPasswordAsync(Guid userId, string password, CancellationToken ct = default);

        /// <summary>
        /// 用户是否已设置密码。
        /// 改动说明（短信登录上线）：验证码登录自动注册的用户没有密码，
        /// 首次设置密码时不能要求"当前密码"，需据此分支判定。
        /// </summary>
        Task<bool> HasPasswordAsync(Guid userId, CancellationToken ct = default);

        /// <summary>
        /// 记录登录成功
        /// </summary>
        Task RecordLoginSuccessAsync(Guid userId, string? ip = null, CancellationToken ct = default);

        /// <summary>
        /// 记录登录失败
        /// </summary>
        Task RecordLoginFailureAsync(Guid userId, CancellationToken ct = default);

        /// <summary>
        /// 匿名化用户（v2.16.0）：清除手机号/邮箱/用户名等 PII，冷静期满数据删除义务用
        /// </summary>
        Task<ServiceResult> AnonymizeAsync(Guid id, CancellationToken ct = default);
    }
}
