using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using OpenFindBearings.Identity.Data.Repositories.Interfaces;
using OpenFindBearings.Identity.Extensions;
using OpenFindBearings.Identity.Models.DTOs;
using OpenFindBearings.Identity.Models.DTOs.User;
using OpenFindBearings.Identity.Models.Entities;
using OpenFindBearings.Identity.Models.Enums;
using OpenFindBearings.Identity.Services.Interfaces;

namespace OpenFindBearings.Identity.Services
{
    /// <summary>
    /// 用户服务实现
    /// </summary>
    public class UserService : IUserService
    {
        private readonly UserManager<OidcUser> _userManager;
        private readonly RoleManager<IdentityRole<Guid>> _roleManager;
        private readonly IAuditLogRepository _auditLogRepo;
        private readonly IPasswordHasher<OidcUser> _passwordHasher;
        private readonly ITokenRevocationService _tokenRevocation;

        public UserService(
            UserManager<OidcUser> userManager,
            RoleManager<IdentityRole<Guid>> roleManager,
            IAuditLogRepository auditLogRepo,
            IPasswordHasher<OidcUser> passwordHasher,
            ITokenRevocationService tokenRevocation)
        {
            _userManager = userManager;
            _roleManager = roleManager;
            _auditLogRepo = auditLogRepo;
            _passwordHasher = passwordHasher;
            _tokenRevocation = tokenRevocation;
        }

        #region 查询

        /// <inheritdoc/>
        public async Task<PaginatedResult<UserDto>> GetPagedAsync(
     int page,
     int size,
     string? search = null,
     UserStatusFilter? status = null,
     string? role = null,
     Guid? tenantId = null,
     DateTimeOffset? dateFrom = null,
     DateTimeOffset? dateTo = null,
     DateTimeOffset? lastLoginFrom = null,
     DateTimeOffset? lastLoginTo = null,
     bool includeDeleted = false,
     CancellationToken ct = default)
        {
            var query = _userManager.Users.AsQueryable();
            if (!includeDeleted)
            {
                query = query.Where(u => u.IsActive);
            }

            // 租户过滤
            if (tenantId.HasValue)
            {
                query = query.Where(u => u.TenantId == tenantId.Value);
            }

            // 搜索过滤（用户名/邮箱/姓名/手机号）
            if (!string.IsNullOrEmpty(search))
            {
                query = query.Where(u => u.UserName!.Contains(search) ||
                                         (u.Email != null && u.Email.Contains(search)) ||
                                         (u.Name != null && u.Name.Contains(search)) ||
                                         (u.PhoneNumber != null && u.PhoneNumber.Contains(search)));
            }

            // 状态过滤
            if (status.HasValue)
            {
                query = status.Value switch
                {
                    UserStatusFilter.Enabled => query.Where(u => u.IsEnabled && (!u.LockoutEnabled || !u.LockoutEnd.HasValue || u.LockoutEnd < DateTimeOffset.UtcNow)),
                    UserStatusFilter.Disabled => query.Where(u => !u.IsEnabled),
                    // 改动说明（v2.19.1）：排除已禁用用户——禁用流程写 LockoutEnd=MaxValue（OidcUser.Disable），
                    // 原条件把"已禁用"全捞进"已锁定"视图（两筛选语义重叠）；锁定应仅指启用中因输错密码被临时锁
                    UserStatusFilter.Locked => query.Where(u => u.IsEnabled && u.LockoutEnabled && u.LockoutEnd.HasValue && u.LockoutEnd > DateTimeOffset.UtcNow),
                    // 改动说明（v2.19.0）：已删除态单列筛选——黑名单（禁用）与已删是两种处置阶段，
                    // Admin 用户页状态下拉需要分别枚举（deleted 恒含软删行，不受 includeDeleted 影响）
                    UserStatusFilter.Deleted => query.Where(u => !u.IsActive),
                    _ => query
                };
            }

            // 角色过滤（需要先查出用户，再过滤角色，因为角色不在 Users 表中）
            var users = await query.ToListAsync(ct);

            if (!string.IsNullOrEmpty(role))
            {
                var filteredUsers = new List<OidcUser>();
                foreach (var user in users)
                {
                    var roles = await _userManager.GetRolesAsync(user);
                    if (roles.Contains(role))
                    {
                        filteredUsers.Add(user);
                    }
                }
                users = filteredUsers;
            }
            else
            {
                users = users.ToList();
            }

            // 注册时间范围过滤
            if (dateFrom.HasValue)
            {
                users = users.Where(u => u.CreatedAt >= dateFrom.Value).ToList();
            }
            if (dateTo.HasValue)
            {
                users = users.Where(u => u.CreatedAt <= dateTo.Value).ToList();
            }

            // 最后登录时间范围过滤
            if (lastLoginFrom.HasValue)
            {
                users = users.Where(u => u.LastLoginAt.HasValue && u.LastLoginAt >= lastLoginFrom.Value).ToList();
            }
            if (lastLoginTo.HasValue)
            {
                users = users.Where(u => u.LastLoginAt.HasValue && u.LastLoginAt <= lastLoginTo.Value).ToList();
            }

            var total = users.Count;
            var pagedUsers = users
                .OrderBy(u => u.TenantId)
                .ThenBy(u => u.UserName)
                .Skip((page - 1) * size)
                .Take(size)
                .ToList();

            var dtos = pagedUsers.Select(u => u.ToDto()).ToList();
            return new PaginatedResult<UserDto>(dtos, total, page, size);
        }

        /// <inheritdoc/>
        public async Task<UserDto?> GetByIdAsync(Guid id, CancellationToken ct = default)
        {
            var user = await _userManager.FindByIdAsync(id.ToString());
            return user != null ? user.ToDto() : null;
        }

        /// <inheritdoc/>
        public async Task<UserDto?> GetByUsernameAsync(string username, CancellationToken ct = default)
        {
            var normalizedUsername = username.ToUpperInvariant();
            var user = await _userManager.Users
                .FirstOrDefaultAsync(u => u.NormalizedUserName == normalizedUsername, ct);
            return user != null ? user.ToDto() : null;
        }

        public async Task<UserDto?> GetByUsernameAsync(string username, Guid tenantId, CancellationToken ct = default)
        {
            var normalizedUsername = username.ToUpperInvariant();
            var user = await _userManager.Users
                .FirstOrDefaultAsync(u => u.NormalizedUserName == normalizedUsername && u.TenantId == tenantId, ct);
            return user != null ? user.ToDto() : null;
        }

        /// <inheritdoc/>
        public async Task<UserDto?> GetByEmailAsync(string email, CancellationToken ct = default)
        {
            var normalizedEmail = _userManager.NormalizeEmail(email);
            var user = await _userManager.Users
                .FirstOrDefaultAsync(u => u.NormalizedEmail == normalizedEmail, ct);
            return user != null ? user.ToDto() : null;
        }

        public async Task<UserDto?> GetByEmailAsync(string email, Guid tenantId, CancellationToken ct = default)
        {
            var normalizedEmail = _userManager.NormalizeEmail(email);
            var user = await _userManager.Users
                .FirstOrDefaultAsync(u => u.NormalizedEmail == normalizedEmail && u.TenantId == tenantId, ct);
            return user != null ? user.ToDto() : null;
        }

        /// <inheritdoc/>
        public async Task<UserDto?> GetByPhoneNumberAsync(string phoneNumber, CancellationToken ct = default)
        {
            if (string.IsNullOrWhiteSpace(phoneNumber))
                return null;

            // 2026-11-30 手机号治理：查询前归一为 E.164，避免 138... 与 +86138... 被当成两个号
            var normalized = Helpers.PhoneNumberHelper.TryNormalize(phoneNumber, out var e164) ? e164 : phoneNumber;

            var user = await _userManager.Users
                .FirstOrDefaultAsync(u => u.PhoneNumber == normalized && u.IsActive, ct);

            return user != null ? user.ToDto() : null;
        }

        public async Task<UserDto?> GetByPhoneNumberAsync(string phoneNumber, Guid tenantId, CancellationToken ct = default)
        {
            if (string.IsNullOrWhiteSpace(phoneNumber))
                return null;

            var normalized = Helpers.PhoneNumberHelper.TryNormalize(phoneNumber, out var e164) ? e164 : phoneNumber;

            var user = await _userManager.Users
                .FirstOrDefaultAsync(u => u.PhoneNumber == normalized && u.IsActive && u.TenantId == tenantId, ct);

            return user != null ? user.ToDto() : null;
        }

        /// <inheritdoc/>
        public async Task<int> GetCountAsync(CancellationToken ct = default)
        {
            return await _userManager.Users.CountAsync(u => u.IsActive, ct);
        }

        #endregion

        #region 创建/更新/删除

        /// <inheritdoc/>
        public async Task<ServiceResult<UserDto>> CreateAsync(CreateUserDto request, CancellationToken ct = default)
        {
            if (request.TenantId == null)
            {
                return ServiceResult<UserDto>.Failure(new ServiceError
                {
                    Code = "TenantRequired",
                    Description = "创建用户时必须指定租户"
                });
            }

            // 2026-11-30 手机号治理：建号时统一存 E.164，非法号直接拒绝
            if (!string.IsNullOrWhiteSpace(request.PhoneNumber))
            {
                if (!Helpers.PhoneNumberHelper.TryNormalize(request.PhoneNumber, out var normalizedPhone))
                {
                    return ServiceResult<UserDto>.Failure(new ServiceError
                    {
                        Code = "PhoneNumberInvalid",
                        Description = "手机号格式不正确"
                    });
                }
                request.PhoneNumber = normalizedPhone;
            }

            var user = OidcUser.Create(
                userName: request.UserName,
                email: request.Email,
                tenantId: request.TenantId,
                phoneNumber: request.PhoneNumber,
                name: request.Name,
                givenName: request.GivenName,
                familyName: request.FamilyName);

            // 然后再用业务方法设置其他属性
            if (!string.IsNullOrEmpty(request.Nickname))
            {
                user.UpdateProfile(nickname: request.Nickname);
            }

            var result = await _userManager.CreateAsync(user, request.Password);
            if (!result.Succeeded)
            {
                var errors = result.Errors.Select(e => new ServiceError
                {
                    Code = e.Code,
                    Description = e.Description
                }).ToArray();

                return ServiceResult<UserDto>.Failure(errors);
            }

            // 修复：正确的参数顺序
            await _auditLogRepo.LogUserActionAsync(user.Id, user.UserName, "CreateUser", user.Id.ToString(), null, true, null, ct);

            return ServiceResult<UserDto>.Success(user.ToDto());
        }

        /// <inheritdoc/>
        public async Task<ServiceResult> UpdateAsync(Guid id, UpdateUserDto request, CancellationToken ct = default)
        {
            var user = await _userManager.FindByIdAsync(id.ToString());
            if (user == null)
            {
                return ServiceResult.Failure(new ServiceError { Code = "UserNotFound", Description = "用户不存在" });
            }

            user.UpdateProfile(request.Name, request.GivenName, request.FamilyName, request.Nickname, request.PictureUrl, request.WebsiteUrl);

            // 改动说明：补充邮箱/手机号编辑（Keycloak 式）。邮箱走 UserManager.SetEmailAsync 以复用唯一性
            // 校验；手机号直接赋值（UserManager 对 PhoneNumber 无唯一约束，业务上允许）。
            if (!string.IsNullOrEmpty(request.Email) && !string.Equals(request.Email, user.Email, StringComparison.Ordinal))
            {
                var setEmail = await _userManager.SetEmailAsync(user, request.Email);
                if (!setEmail.Succeeded)
                {
                    return ServiceResult.Failure(setEmail.Errors.Select(e => new ServiceError
                    {
                        Code = e.Code,
                        Description = e.Description
                    }).ToArray());
                }
            }
            if (request.PhoneNumber != null)
            {
                // 2026-11-30：改号同样归一；空串表示清除
                if (request.PhoneNumber.Length == 0)
                {
                    user.PhoneNumber = null;
                }
                else if (Helpers.PhoneNumberHelper.TryNormalize(request.PhoneNumber, out var normalizedPhone))
                {
                    user.PhoneNumber = normalizedPhone;
                }
                else
                {
                    return ServiceResult.Failure(new ServiceError { Code = "PhoneNumberInvalid", Description = "手机号格式不正确" });
                }
            }

            var result = await _userManager.UpdateAsync(user);

            if (!result.Succeeded)
            {
                var errors = result.Errors.Select(e => new ServiceError
                {
                    Code = e.Code,
                    Description = e.Description
                }).ToArray();

                return ServiceResult<UserDto>.Failure(errors);
            }

            await _auditLogRepo.LogUserActionAsync(user.Id, user.UserName, "UpdateUser", user.Id.ToString(), null, true, null, ct);
            return ServiceResult.Success();
        }

        /// <summary>
        /// 匿名化用户（v2.16.0）：冷静期满后清除个人身份信息——
        /// 手机号/邮箱置空、用户名改匿名占位、刷新 SecurityStamp 使残留会话失效。
        /// 保留软删除状态与外键关联行（订单类数据由业务库侧另行处理）。
        /// </summary>
        public async Task<ServiceResult> AnonymizeAsync(Guid id, CancellationToken ct = default)
        {
            var user = await _userManager.FindByIdAsync(id.ToString());
            if (user == null)
            {
                return ServiceResult.Failure(new ServiceError { Code = "UserNotFound", Description = "用户不存在" });
            }

            user.PhoneNumber = null;
            user.PhoneNumberConfirmed = false;
            user.Email = null;
            user.EmailConfirmed = false;
            // 用户名改匿名占位（SetUserNameAsync 同步维护 NormalizedUserName）
            var nameResult = await _userManager.SetUserNameAsync(user, $"deleted-{id:N}"[..24]);
            if (!nameResult.Succeeded)
            {
                return ServiceResult.Failure(new ServiceError { Code = "AnonymizeFailed", Description = "匿名化用户名失败" });
            }
            await _userManager.UpdateSecurityStampAsync(user);
            return ServiceResult.Success();
        }

        /// <inheritdoc/>
        public async Task<ServiceResult> DeleteAsync(Guid id, CancellationToken ct = default)
        {
            var user = await _userManager.FindByIdAsync(id.ToString());
            if (user == null)
            {
                return ServiceResult.Failure(new ServiceError { Code = "UserNotFound", Description = "用户不存在" });
            }

            user.SoftDelete();
            var result = await _userManager.UpdateAsync(user);

            if (!result.Succeeded)
            {
                var errors = result.Errors.Select(e => new ServiceError
                {
                    Code = e.Code,
                    Description = e.Description
                }).ToArray();

                return ServiceResult<UserDto>.Failure(errors);
            }

            await _auditLogRepo.LogUserActionAsync(user.Id, user.UserName, "DeleteUser", user.Id.ToString(), null, true, null, ct);
            // 改动说明：注销（软删）即吊销该主体全部刷新令牌，使其各端会话即时失效（access 短时效自然过期）
            await _tokenRevocation.RevokeAllRefreshTokensAsync(user.Sub, ct);
            return ServiceResult.Success();
        }

        /// <inheritdoc/>
        public async Task<ServiceResult> MarkBackendUserAsync(Guid id, CancellationToken ct = default)
        {
            var user = await _userManager.FindByIdAsync(id.ToString());
            if (user == null)
            {
                return ServiceResult.Failure(new ServiceError { Code = "UserNotFound", Description = "用户不存在" });
            }

            if (!user.IsBackendUser)
            {
                user.MarkBackendUser();
                var update = await _userManager.UpdateAsync(user);
                if (!update.Succeeded)
                {
                    var errors = update.Errors.Select(e => new ServiceError { Code = e.Code, Description = e.Description }).ToArray();
                    return ServiceResult.Failure(errors);
                }
            }

            return ServiceResult.Success();
        }

        /// <inheritdoc/>
        public async Task<ServiceResult> SetMustChangePasswordAsync(Guid id, bool mustChange, CancellationToken ct = default)
        {
            // 改动说明（2026-11-30）：建号/管理员重置后按调用方意图置位，
            // 认证服务只负责"是否必须改密"这一事实，不参与密码生成
            var user = await _userManager.FindByIdAsync(id.ToString());
            if (user == null)
            {
                return ServiceResult.Failure(new ServiceError { Code = "UserNotFound", Description = "用户不存在" });
            }

            if (mustChange) user.MarkMustChangePassword();
            else user.ClearMustChangePassword();

            var update = await _userManager.UpdateAsync(user);
            if (!update.Succeeded)
            {
                var errors = update.Errors.Select(e => new ServiceError { Code = e.Code, Description = e.Description }).ToArray();
                return ServiceResult.Failure(errors);
            }

            return ServiceResult.Success();
        }

        /// <inheritdoc/>
        public async Task<bool> MustChangePasswordAsync(Guid id, CancellationToken ct = default)
        {
            var user = await _userManager.FindByIdAsync(id.ToString());
            return user?.MustChangePassword == true;
        }

        public async Task<ServiceResult> RestoreAsync(Guid id, CancellationToken ct = default)
        {
            var user = await _userManager.FindByIdAsync(id.ToString());
            if (user == null)
            {
                return ServiceResult.Failure(new ServiceError { Code = "UserNotFound", Description = "用户不存在" });
            }

            user.Restore();
            var result = await _userManager.UpdateAsync(user);

            if (!result.Succeeded)
            {
                var errors = result.Errors.Select(e => new ServiceError
                {
                    Code = e.Code,
                    Description = e.Description
                }).ToArray();

                return ServiceResult<UserDto>.Failure(errors);
            }

            await _auditLogRepo.LogUserActionAsync(user.Id, user.UserName, "RestoreUser", user.Id.ToString(), null, true, null, ct);
            return ServiceResult.Success();
        }

        /// <inheritdoc/>
        public async Task<ServiceResult> HardDeleteAsync(Guid id, CancellationToken ct = default)
        {
            var user = await _userManager.FindByIdAsync(id.ToString());
            if (user == null)
            {
                return ServiceResult.Failure(new ServiceError { Code = "UserNotFound", Description = "用户不存在" });
            }

            if (user.IsActive)
            {
                return ServiceResult.Failure(new ServiceError { Code = "UserNotSoftDeleted", Description = "仅已软删除的用户可彻底删除" });
            }

            var result = await _userManager.DeleteAsync(user);
            if (!result.Succeeded)
            {
                var errors = result.Errors.Select(e => new ServiceError
                {
                    Code = e.Code,
                    Description = e.Description
                }).ToArray();

                return ServiceResult.Failure(errors);
            }

            await _auditLogRepo.LogUserActionAsync(id, user.UserName, "HardDeleteUser", id.ToString(), null, true, null, ct);
            return ServiceResult.Success();
        }

        /// <inheritdoc/>
        public async Task<ServiceResult> EnableAsync(Guid id, CancellationToken ct = default)
        {
            var user = await _userManager.FindByIdAsync(id.ToString());
            if (user == null)
            {
                return ServiceResult.Failure(new ServiceError { Code = "UserNotFound", Description = "用户不存在" });
            }

            user.Enable();
            var result = await _userManager.UpdateAsync(user);

            if (!result.Succeeded)
            {
                var errors = result.Errors.Select(e => new ServiceError
                {
                    Code = e.Code,
                    Description = e.Description
                }).ToArray();

                return ServiceResult<UserDto>.Failure(errors);
            }

            await _auditLogRepo.LogUserActionAsync(user.Id, user.UserName, "EnableUser", user.Id.ToString(), null, true, null, ct);
            return ServiceResult.Success();
        }

        /// <inheritdoc/>
        public async Task<ServiceResult> DisableAsync(Guid id, CancellationToken ct = default)
        {
            var user = await _userManager.FindByIdAsync(id.ToString());
            if (user == null)
            {
                return ServiceResult.Failure(new ServiceError { Code = "UserNotFound", Description = "用户不存在" });
            }

            user.Disable();
            var result = await _userManager.UpdateAsync(user);

            if (!result.Succeeded)
            {
                var errors = result.Errors.Select(e => new ServiceError
                {
                    Code = e.Code,
                    Description = e.Description
                }).ToArray();

                return ServiceResult<UserDto>.Failure(errors);
            }

            await _auditLogRepo.LogUserActionAsync(user.Id, user.UserName, "DisableUser", user.Id.ToString(), null, true, null, ct);
            // 改动说明：禁用即吊销全部刷新令牌；配合刷新链路的 CheckCanLoginAsync，双保险使被禁用户即时掉线
            await _tokenRevocation.RevokeAllRefreshTokensAsync(user.Sub, ct);
            return ServiceResult.Success();
        }

        /// <inheritdoc/>
        public async Task<ServiceResult> UnlockAsync(Guid id, CancellationToken ct = default)
        {
            var user = await _userManager.FindByIdAsync(id.ToString());
            if (user == null)
            {
                return ServiceResult.Failure(new ServiceError { Code = "UserNotFound", Description = "用户不存在" });
            }

            user.Unlock();
            var result = await _userManager.UpdateAsync(user);

            if (!result.Succeeded)
            {
                var errors = result.Errors.Select(e => new ServiceError
                {
                    Code = e.Code,
                    Description = e.Description
                }).ToArray();

                return ServiceResult<UserDto>.Failure(errors);
            }

            await _auditLogRepo.LogUserActionAsync(user.Id, user.UserName, "UnlockUser", user.Id.ToString(), null, true, null, ct);
            return ServiceResult.Success();
        }

        /// <inheritdoc/>
        public async Task<ServiceResult<string>> ResetPasswordAsync(Guid id, string newPassword, CancellationToken ct = default)
        {
            var user = await _userManager.FindByIdAsync(id.ToString());
            if (user == null)
            {
                return (ServiceResult<string>)ServiceResult.Failure(new ServiceError { Code = "UserNotFound", Description = "用户不存在" });
            }

            var resetToken = await _userManager.GeneratePasswordResetTokenAsync(user);
            var result = await _userManager.ResetPasswordAsync(user, resetToken, newPassword);

            if (!result.Succeeded)
            {
                return ServiceResult<string>.Failure(result.Errors.Select(e => new ServiceError
                {
                    Code = e.Code,
                    Description = e.Description
                }).ToArray());
            }

            await _auditLogRepo.LogUserActionAsync(user.Id, user.UserName, "ResetPassword", user.Id.ToString(), null, true, null, ct);
            // 改动说明：改密/重置密码后吊销全部刷新令牌，旧会话需凭新密码重新登录
            await _tokenRevocation.RevokeAllRefreshTokensAsync(user.Sub, ct);
            return ServiceResult<string>.Success("密码重置成功");
        }

        #endregion

        #region 角色管理

        /// <inheritdoc/>
        public async Task<IReadOnlyList<string>> GetRolesAsync(Guid userId, CancellationToken ct = default)
        {
            var user = await _userManager.FindByIdAsync(userId.ToString());
            if (user == null)
            {
                return Array.Empty<string>();
            }
            var roles = await _userManager.GetRolesAsync(user);
            return roles.ToList().AsReadOnly();
        }

        /// <inheritdoc/>
        public async Task<ServiceResult> AddToRoleAsync(Guid userId, string role, CancellationToken ct = default)
        {
            var user = await _userManager.FindByIdAsync(userId.ToString());
            if (user == null)
                return ServiceResult.Failure(new ServiceError { Code = "UserNotFound", Description = "用户不存在" });

            if (!await _roleManager.RoleExistsAsync(role))
                return ServiceResult.Failure(new ServiceError { Code = "RoleNotFound", Description = $"角色 '{role}' 不存在" });

            var result = await _userManager.AddToRoleAsync(user, role);
            if (!result.Succeeded)
            {
                return ServiceResult.Failure(result.Errors.Select(e => new ServiceError
                {
                    Code = e.Code,
                    Description = e.Description
                }).ToArray());
            }

            await _auditLogRepo.LogUserActionAsync(user.Id, user.UserName, "AddToRole", role, null, true, null, ct);
            return ServiceResult.Success();
        }

        /// <inheritdoc/>
        public async Task<ServiceResult> RemoveFromRoleAsync(Guid userId, string role, CancellationToken ct = default)
        {
            var user = await _userManager.FindByIdAsync(userId.ToString());
            if (user == null)
                return ServiceResult.Failure(new ServiceError { Code = "UserNotFound", Description = "用户不存在" });

            var result = await _userManager.RemoveFromRoleAsync(user, role);
            if (!result.Succeeded)
            {
                return ServiceResult.Failure(result.Errors.Select(e => new ServiceError
                {
                    Code = e.Code,
                    Description = e.Description
                }).ToArray());
            }

            await _auditLogRepo.LogUserActionAsync(user.Id, user.UserName, "RemoveFromRole", role, null, true, null, ct);
            return ServiceResult.Success();
        }

        /// <inheritdoc/>
        public async Task<ServiceResult> SetRolesAsync(Guid userId, string[] roles, CancellationToken ct = default)
        {
            var user = await _userManager.FindByIdAsync(userId.ToString());
            if (user == null)
                return ServiceResult.Failure(new ServiceError { Code = "UserNotFound", Description = "用户不存在" });

            var currentRoles = await _userManager.GetRolesAsync(user);
            var removeResult = await _userManager.RemoveFromRolesAsync(user, currentRoles);
            if (!removeResult.Succeeded)
            {
                return ServiceResult.Failure(removeResult.Errors.Select(e => new ServiceError
                {
                    Code = e.Code,
                    Description = e.Description
                }).ToArray());
            }

            var addResult = await _userManager.AddToRolesAsync(user, roles);
            if (!addResult.Succeeded)
            {
                return ServiceResult.Failure(addResult.Errors.Select(e => new ServiceError
                {
                    Code = e.Code,
                    Description = e.Description
                }).ToArray());
            }

            await _auditLogRepo.LogUserActionAsync(user.Id, user.UserName, "SetRoles", string.Join(",", roles), null, true, null, ct);
            return ServiceResult.Success();
        }

        #endregion

        #region 声明管理

        /// <inheritdoc/>
        public async Task<IReadOnlyList<(string Type, string Value)>> GetClaimsAsync(Guid userId, CancellationToken ct = default)
        {
            var user = await _userManager.FindByIdAsync(userId.ToString());
            if (user == null)
            {
                return Array.Empty<(string, string)>();
            }

            var claims = await _userManager.GetClaimsAsync(user);
            return claims.Select(c => (c.Type, c.Value)).ToList();
        }

        /// <inheritdoc/>
        public async Task<ServiceResult> AddClaimAsync(Guid userId, string claimType, string claimValue, CancellationToken ct = default)
        {
            var user = await _userManager.FindByIdAsync(userId.ToString());
            if (user == null)
                return ServiceResult.Failure(new ServiceError { Code = "UserNotFound", Description = "用户不存在" });

            var result = await _userManager.AddClaimAsync(user, new System.Security.Claims.Claim(claimType, claimValue));
            if (!result.Succeeded)
            {
                return ServiceResult.Failure(result.Errors.Select(e => new ServiceError
                {
                    Code = e.Code,
                    Description = e.Description
                }).ToArray());
            }

            await _auditLogRepo.LogUserActionAsync(user.Id, user.UserName, "AddClaim", $"{claimType}:{claimValue}", null, true, null, ct);
            return ServiceResult.Success();
        }

        /// <inheritdoc/>
        public async Task<ServiceResult> RemoveClaimAsync(Guid userId, string claimType, string claimValue, CancellationToken ct = default)
        {
            var user = await _userManager.FindByIdAsync(userId.ToString());
            if (user == null)
                return ServiceResult.Failure(new ServiceError { Code = "UserNotFound", Description = "用户不存在" });

            var claim = new System.Security.Claims.Claim(claimType, claimValue);
            var result = await _userManager.RemoveClaimAsync(user, claim);
            if (!result.Succeeded)
            {
                return ServiceResult.Failure(result.Errors.Select(e => new ServiceError
                {
                    Code = e.Code,
                    Description = e.Description
                }).ToArray());
            }

            await _auditLogRepo.LogUserActionAsync(user.Id, user.UserName, "RemoveClaim", $"{claimType}:{claimValue}", null, true, null, ct);
            return ServiceResult.Success();
        }

        #endregion

        #region 登录辅助

        /// <inheritdoc/>
        public async Task<bool> CheckCanLoginAsync(Guid userId, CancellationToken ct = default)
        {
            var user = await _userManager.FindByIdAsync(userId.ToString());
            if (user == null) return false;
            return user.IsAvailable();
        }

        /// <inheritdoc/>
        public async Task<bool> CheckPasswordAsync(Guid userId, string password, CancellationToken ct = default)
        {
            var user = await _userManager.FindByIdAsync(userId.ToString());
            if (user == null) return false;
            return await _userManager.CheckPasswordAsync(user, password);
        }

        /// <inheritdoc/>
        public async Task<bool> HasPasswordAsync(Guid userId, CancellationToken ct = default)
        {
            // 改动说明（短信登录上线）：区分"已设密码的老账号"与"验证码登录自动注册的无密码账号"，
            // 后者首次设置密码时跳过当前密码校验（改动说明见 ChangeMyPassword）
            var user = await _userManager.FindByIdAsync(userId.ToString());
            if (user == null) return false;
            return await _userManager.HasPasswordAsync(user);
        }

        /// <inheritdoc/>
        public async Task RecordLoginSuccessAsync(Guid userId, string? ip = null, CancellationToken ct = default)
        {
            var user = await _userManager.FindByIdAsync(userId.ToString());
            if (user != null)
            {
                user.RecordSuccessfulLogin(ip);
                await _userManager.UpdateAsync(user);
            }
        }

        /// <inheritdoc/>
        public async Task RecordLoginFailureAsync(Guid userId, CancellationToken ct = default)
        {
            var user = await _userManager.FindByIdAsync(userId.ToString());
            if (user != null)
            {
                user.RecordFailedLogin();
                await _userManager.UpdateAsync(user);
            }
        }

        #endregion
    }
}
