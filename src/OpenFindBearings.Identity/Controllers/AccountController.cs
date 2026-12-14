using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using OpenFindBearings.Identity.Constants;
using OpenFindBearings.Identity.Data;
using OpenFindBearings.Identity.Extensions;
using OpenFindBearings.Identity.Helpers;
using OpenFindBearings.Identity.Models.DTOs;
using OpenFindBearings.Identity.Models.DTOs.User;
using OpenFindBearings.Identity.Models.Entities;
using OpenFindBearings.Identity.Models.Requests;
using OpenFindBearings.Identity.Models.Responses;
using OpenFindBearings.Identity.Services.ExternalAuth;
using OpenFindBearings.Identity.Services.Interfaces;
using OpenIddict.Validation.AspNetCore;
using System.Security.Claims;

namespace OpenFindBearings.Identity.Controllers
{
    /// <summary>
    /// 账户控制器 - 处理用户注册、登录、资料管理
    /// </summary>
    [Route("api/[controller]")]
    [ApiController]
    [Authorize(AuthenticationSchemes = OpenIddictValidationAspNetCoreDefaults.AuthenticationScheme)]
    public class AccountController : ControllerBase
    {
        private readonly IUserService _userService;
        private readonly ApplicationDbContext _context;
        private readonly ILogger<AccountController> _logger;

        // 改动说明（验证码改密）：短信验证码校验服务，移动端改密验证身份用（type=reset_password）
        private readonly ISmsCodeService _smsCodeService;

        // 改动说明（第三方登录）：绑定第三方账号需要 UserManager 写 UserLogins，用工厂按 provider 选实现
        private readonly UserManager<OidcUser> _userManager;
        private readonly ExternalAuthProviderFactory _externalAuthProviderFactory;

        // 改动说明（2026-12-12 换绑手机号）：换绑后需吊销该账号刷新令牌，
        // 避免旧 token 的 phone_number claim 继续被业务侧回填成旧号
        private readonly ITokenRevocationService _tokenRevocation;

        /// <summary>
        /// 绑定手机号发现号码已被其他账号占用、且当前账号是第三方空号可吸收时返回的错误码。
        /// 客户端收到后弹确认框，用同一条验证码登录占用账号并补绑第三方身份完成合并。
        /// </summary>
        private const string PhoneOccupiedCanMergeCode = "PHONE_OCCUPIED_CAN_MERGE";

        public AccountController(
            IUserService userService,
            ApplicationDbContext context,
            ILogger<AccountController> logger,
            ISmsCodeService smsCodeService,
            UserManager<OidcUser> userManager,
            ExternalAuthProviderFactory externalAuthProviderFactory,
            ITokenRevocationService tokenRevocation)
        {
            _userService = userService;
            _context = context;
            _logger = logger;
            _smsCodeService = smsCodeService;
            _userManager = userManager;
            _externalAuthProviderFactory = externalAuthProviderFactory;
            _tokenRevocation = tokenRevocation;
        }

        #region ========== 公开接口（无需认证）==========

        /// <summary>
        /// 用户注册
        /// </summary>
        [HttpPost("signup")]
        [AllowAnonymous]
        public async Task<ActionResult<ApiResponse<UserResponse>>> SignUp([FromBody] SignUpRequest request)
        {
            if (!ModelState.IsValid)
            {
                var errors = ModelState
                    .Where(x => x.Value?.Errors.Any() == true)
                    .ToDictionary(
                        x => x.Key,
                        x => x.Value!.Errors.Select(e => e.ErrorMessage).ToArray()
                    );
                return ApiResponseHelper.BadRequest<UserResponse>(this, "Invalid request data", errors);
            }

            if (!request.AgreeTerms)
            {
                return ApiResponseHelper.BadRequest<UserResponse>(this, "You must agree to the terms");
            }

            // 解析 realm 为租户 ID
            Guid? tenantId = null;
            if (!string.IsNullOrEmpty(request.Realm))
            {
                var tenant = await _context.Tenants.AsNoTracking()
                    .FirstOrDefaultAsync(t => t.Name == request.Realm);
                if (tenant != null) tenantId = tenant.Id;
            }

            if (tenantId == null)
            {
                return ApiResponseHelper.BadRequest<UserResponse>(this, "Invalid realm");
            }

            var dto = new CreateUserDto
            {
                Password = request.Password,
                UserName = request.Account,
                TenantId = tenantId
            };

            UserDto? user;
            if (PhoneNumberHelper.IsValid(dto.UserName))
            {
                dto.PhoneNumber = dto.UserName;
                user = await _userService.GetByPhoneNumberAsync(dto.UserName, tenantId.Value);
            }
            else if (EmailHelper.IsValid(dto.UserName))
            {
                dto.Email = dto.UserName;
                user = await _userService.GetByEmailAsync(dto.UserName, tenantId.Value);
            }
            else
            {
                user = await _userService.GetByUsernameAsync(dto.UserName, tenantId.Value);
            }

            if (user != null)
            {
                _logger.LogWarning("用户注册失败: 账号已存在 {Account}", request.Account);
                return ApiResponseHelper.Conflict<UserResponse>(this, "User already exists");
            }

            var result = await _userService.CreateAsync(dto);

            if (!result.IsSuccess)
            {
                _logger.LogWarning("用户注册失败: {Errors}", string.Join(", ", result.Errors.Select(e => e.Description)));
                return ApiResponseHelper.BadRequest<UserResponse>(
                    this,
                    "Registration failed",
                    result.GetErrorDictionary());
            }

            var response = new UserResponse
            {
                Id = result.Data!.Id,
                UserName = result.Data.UserName,
                Email = result.Data.Email,
                PhoneNumber = result.Data.PhoneNumber
            };

            _logger.LogInformation("用户注册成功: UserId={UserId}, Account={Account}", result.Data.Id, request.Account);

            // 员工邀请码暂存为用户声明，后续 JIT 创建业务用户时读取
            if (!string.IsNullOrEmpty(request.InviteCode))
            {
                var claimResult = await _userService.AddClaimAsync(result.Data.Id, "invite_code", request.InviteCode);
                if (claimResult.IsSuccess)
                {
                    _logger.LogInformation("邀请码已存入用户声明: UserId={UserId}, InviteCode={InviteCode}",
                        result.Data.Id, request.InviteCode);
                }
            }

            return ApiResponseHelper.Created(
                this,
                nameof(AdminGetUserById),
                new { id = result.Data.Id },
                response,
                "Registration successful"
            );
        }

        #endregion

        #region ========== 当前用户自己的业务（需要认证）==========

        /// <summary>
        /// 获取当前用户信息（自身）
        /// </summary>
        [HttpGet("me")]
        public async Task<ActionResult<ApiResponse<UserResponse>>> GetMyProfile()
        {
            var userId = GetCurrentUserId();
            if (userId == null)
            {
                return ApiResponseHelper.Unauthorized<UserResponse>(this, "User not authenticated");
            }

            var user = await _userService.GetByIdAsync(userId.Value);
            if (user == null)
            {
                return ApiResponseHelper.NotFound<UserResponse>(this, "User not found");
            }

            var response = user.ToResponse();
            return ApiResponseHelper.Success(this, response);
        }

        /// <summary>
        /// 更新当前用户资料
        /// </summary>
        [HttpPut("me/profile")]
        public async Task<ActionResult<ApiResponse<object>>> UpdateMyProfile([FromBody] UpdateProfileRequest request)
        {
            var userId = GetCurrentUserId();
            if (userId == null)
            {
                return ApiResponseHelper.Unauthorized<object>(this, "User not authenticated");
            }

            var dto = request.ToDto();
            var result = await _userService.UpdateAsync(userId.Value, dto);

            if (!result.IsSuccess)
            {
                _logger.LogWarning("更新用户资料失败: UserId={UserId}, Errors={Errors}",
                    userId, string.Join(", ", result.Errors.Select(e => e.Description)));
                return ApiResponseHelper.BadRequest<object>(
                    this,
                    "Update failed",
                    result.GetErrorDictionary());
            }

            _logger.LogInformation("更新用户资料成功: UserId={UserId}", userId);
            return ApiResponseHelper.Success<object>(this, null!, "Profile updated successfully");
        }

        /// <summary>
        /// 修改当前用户密码
        /// 改动说明（验证码改密）：验证方式为短信验证码（VerifyCode，type=reset_password），不再验旧密码
        /// </summary>
        [HttpPost("me/change-password")]
        public async Task<ActionResult<ApiResponse<object>>> ChangeMyPassword([FromBody] ChangePasswordRequest request)
        {
            if (!ModelState.IsValid)
            {
                return ApiResponseHelper.BadRequest<object>(this, "Invalid request data");
            }

            var userId = GetCurrentUserId();
            if (userId == null)
            {
                return ApiResponseHelper.Unauthorized<object>(this, "User not authenticated");
            }

            // 改动说明（验证码改密）：移动端改密验证由"验旧密码"改为手机验证码——
            // 验证码登录注册的用户多数没有密码，且已有密码的用户一旦忘记旧密码将无路可走
            // （能验证码登录却改不了密）。type=reset_password 与登录码（login）隔离，
            // ValidateAndConsume 一次性消费防重放，5 次尝试上限由 SmsCode 仓储兜底。
            // 网页端 ProfileController 维持验旧密码不变（后台账号两轨并行）。
            if (string.IsNullOrWhiteSpace(request.VerifyCode))
            {
                return ApiResponseHelper.BadRequest<object>(this, "验证码不能为空");
            }

            var me = await _userService.GetByIdAsync(userId.Value);
            if (me == null || string.IsNullOrEmpty(me.PhoneNumber))
            {
                _logger.LogWarning("改密失败：账号未绑定手机号 UserId={UserId}", userId);
                return ApiResponseHelper.BadRequest<object>(this, "账号未绑定手机号，无法验证码验证");
            }

            var codeOk = await _smsCodeService.ValidateAsync(me.PhoneNumber, request.VerifyCode, SmsCodeTypeConstants.ResetPassword);
            if (!codeOk)
            {
                _logger.LogWarning("改密失败：验证码校验未通过 UserId={UserId}", userId);
                return ApiResponseHelper.BadRequest<object>(this, "验证码错误或已过期");
            }

            var result = await _userService.ResetPasswordAsync(userId.Value, request.NewPassword);

            if (!result.IsSuccess)
            {
                return ApiResponseHelper.BadRequest<object>(
                    this,
                    "Password change failed",
                    result.GetErrorDictionary());
            }

            // 改动说明（2026-11-30）：App 侧改密成功后同步清除"必须改密"标记
            await _userService.SetMustChangePasswordAsync(userId.Value, false);

            _logger.LogInformation("修改密码成功: UserId={UserId}", userId);
            return ApiResponseHelper.Success<object>(this, null!, "Password changed successfully");
        }

        /// <summary>
        /// 绑定第三方账号（微信/抖音小程序）。
        /// 外部平台只负责身份认证：用当前登录用户 + 平台 code 换 openid 写入 UserLogins 后，该平台即可静默登录。
        /// 个人主体小程序不支持手机号快速验证，故绑定发生在短信登录成功之后，由前端静默调用。
        /// </summary>
        [HttpPost("me/bind-social")]
        public async Task<ActionResult<ApiResponse<object>>> BindSocial([FromBody] BindSocialRequest request)
        {
            var bindUserId = GetCurrentUserId();
            if (bindUserId == null)
            {
                return ApiResponseHelper.Unauthorized<object>(this, "User not authenticated");
            }

            var bindUser = await _userManager.FindByIdAsync(bindUserId.Value.ToString());
            if (bindUser == null)
            {
                return ApiResponseHelper.NotFound<object>(this, "User not found");
            }

            IExternalAuthProvider provider;
            try
            {
                provider = _externalAuthProviderFactory.Resolve(request.Provider);
            }
            catch (ExternalAuthException ex)
            {
                _logger.LogWarning("绑定第三方账号: {Message}", ex.Message);
                return ApiResponseHelper.BadRequest<object>(this, "不支持的登录方式");
            }

            if (!provider.IsConfigured)
            {
                _logger.LogWarning("绑定第三方账号: 平台 {Provider} 未配置凭证", request.Provider);
                return ApiResponseHelper.BadRequest<object>(this, "该登录方式暂未开通");
            }

            ExternalIdentity bindIdentity;
            try
            {
                bindIdentity = await provider.ExchangeCodeAsync(request.Code, HttpContext.RequestAborted);
            }
            catch (ExternalAuthException ex)
            {
                _logger.LogWarning("绑定第三方账号: 换取 openid 失败 Error={Error} Message={Message}", ex.Error, ex.Message);
                return ApiResponseHelper.BadRequest<object>(this, ex.Message);
            }

            var bindProvider = provider.ProviderType.ToLowerString();

            var occupied = await _userManager.FindByLoginAsync(bindProvider, bindIdentity.OpenId);
            string? mergedAuthUserId = null;

            if (occupied != null && occupied.Id != bindUser.Id)
            {
                // 改动说明（2026-12-12 账号合并）：第三方首次登录会静默建空号，用户随后
                // 用手机号登录原账号时会把同一个 openid 再绑一次。这里把「无手机号 +
                // 非后台 + 系统自动建号」的空号吸收进当前账号：转移 openid/unionid、
                // 软删空号，并返回其 sub 供 BFF 迁移业务数据。
                if (!await CanAbsorbSocialAccountAsync(occupied))
                {
                    _logger.LogWarning("绑定第三方账号: openid 已被其他账号占用 TargetUserId={UserId}", bindUser.Id);
                    return ApiResponseHelper.Conflict<object>(this, "该账号已绑定其他用户");
                }

                await _userManager.RemoveLoginAsync(occupied, bindProvider, bindIdentity.OpenId);

                var moveLoginResult = await _userManager.AddLoginAsync(
                    bindUser, new UserLoginInfo(bindProvider, bindIdentity.OpenId, bindProvider));
                if (!moveLoginResult.Succeeded)
                {
                    var moveErrors = string.Join(", ", moveLoginResult.Errors.Select(e => e.Description));
                    _logger.LogError("绑定第三方账号: 转移 openid 失败 From={FromUserId} To={ToUserId}, Errors={Errors}",
                        occupied.Id, bindUser.Id, moveErrors);
                    return ApiResponseHelper.InternalError<object>(this, "绑定失败，请稍后重试");
                }

                // unionid 与 openid 同源，一并转移，否则下次按联合身份查找仍会命中空号
                if (!string.IsNullOrEmpty(bindIdentity.UnionId))
                {
                    var unionProviderKey = bindProvider + ExternalAuthDefaults.UnionIdSuffix;
                    var unionOwner = await _userManager.FindByLoginAsync(unionProviderKey, bindIdentity.UnionId);
                    if (unionOwner != null && unionOwner.Id == occupied.Id)
                    {
                        await _userManager.RemoveLoginAsync(occupied, unionProviderKey, bindIdentity.UnionId);
                        await _userManager.AddLoginAsync(
                            bindUser, new UserLoginInfo(unionProviderKey, bindIdentity.UnionId, unionProviderKey));
                    }
                }

                occupied.SoftDelete();
                await _userManager.UpdateAsync(occupied);

                // 改动说明（2026-12-14 账号合并）：空号被吸收后必须立即吊销它的刷新令牌。
                // 原实现只软删账号，空号客户端手里的 refresh token 仍可续命 30 天，
                // 续命后能在已合并账号上继续签到/收藏，产生永远迁不走的新数据（僵尸可写账号）。
                // 访问令牌为自包含 JWT 不可吊销，由业务侧 UserContextMiddleware 拦 IsMerged 兜住。
                await _tokenRevocation.RevokeAllRefreshTokensAsync(occupied.Sub, HttpContext.RequestAborted);

                mergedAuthUserId = occupied.Sub;
                _logger.LogInformation("绑定第三方账号: 已吸收空号 From={FromUserId} To={ToUserId}",
                    occupied.Id, bindUser.Id);
            }
            else if (occupied == null)
            {
                var addLoginResult = await _userManager.AddLoginAsync(
                    bindUser, new UserLoginInfo(bindProvider, bindIdentity.OpenId, bindProvider));
                if (!addLoginResult.Succeeded)
                {
                    var errors = string.Join(", ", addLoginResult.Errors.Select(e => e.Description));
                    _logger.LogError("绑定第三方账号失败: UserId={UserId}, Errors={Errors}", bindUser.Id, errors);
                    return ApiResponseHelper.InternalError<object>(this, "绑定失败，请稍后重试");
                }

                // unionid 一并记录，供同主体其他应用（其他小程序/公众号）复用同一账号
                if (!string.IsNullOrEmpty(bindIdentity.UnionId))
                {
                    var unionProviderKey = bindProvider + ExternalAuthDefaults.UnionIdSuffix;
                    var unionOccupied = await _userManager.FindByLoginAsync(unionProviderKey, bindIdentity.UnionId);
                    if (unionOccupied == null)
                    {
                        await _userManager.AddLoginAsync(
                            bindUser, new UserLoginInfo(unionProviderKey, bindIdentity.UnionId, unionProviderKey));
                    }
                }
            }

            _logger.LogInformation("绑定第三方账号成功: UserId={UserId}, Provider={Provider}", bindUser.Id, bindProvider);
            return ApiResponseHelper.Success<object>(this, new { mergedAuthUserId }, "绑定成功");
        }

        /// <summary>
        /// 绑定或更换当前账号的手机号。
        /// mode=bind：当前无手机号，验证新号后直接绑定；
        /// mode=change：当前已有手机号，需旧号 + 新号双验证；
        /// 旧号丢失时可用已绑定的第三方身份（VerifyProvider + VerifyCode）替代旧号验证。
        /// </summary>
        /// <param name="request">绑定或更换请求</param>
        [HttpPost("me/phone")]
        public async Task<ActionResult<ApiResponse<object>>> BindPhone([FromBody] BindPhoneRequest request)
        {
            var userId = GetCurrentUserId();
            if (userId == null)
            {
                return ApiResponseHelper.Unauthorized<object>(this, "User not authenticated");
            }

            var user = await _userManager.FindByIdAsync(userId.Value.ToString());
            if (user == null)
            {
                return ApiResponseHelper.NotFound<object>(this, "User not found");
            }

            var mode = (request.Mode ?? "bind").Trim().ToLowerInvariant();
            if (mode != "bind" && mode != "change")
            {
                return ApiResponseHelper.BadRequest<object>(this, "不支持的操作模式");
            }

            if (mode == "bind" && !string.IsNullOrWhiteSpace(user.PhoneNumber))
            {
                return ApiResponseHelper.BadRequest<object>(this, "当前账号已绑定手机号，请使用更换手机号");
            }
            if (mode == "change" && string.IsNullOrWhiteSpace(user.PhoneNumber))
            {
                return ApiResponseHelper.BadRequest<object>(this, "当前账号尚未绑定手机号，请先绑定");
            }

            // 目标号码统一归一为 E.164，避免 +86 与裸号分裂成两个账号
            var targetRaw = mode == "bind" ? request.Phone : request.NewPhone;
            var targetCode = mode == "bind" ? request.Code : request.NewCode;
            if (!PhoneNumberHelper.TryNormalize(targetRaw, out var targetPhone))
            {
                return ApiResponseHelper.BadRequest<object>(this, "手机号格式不正确");
            }
            if (string.IsNullOrWhiteSpace(targetCode))
            {
                return ApiResponseHelper.BadRequest<object>(this, "请输入验证码");
            }

            // 更换模式：先证明操作者是原主（旧号验证码或已绑定的第三方身份）
            if (mode == "change")
            {
                var ownerVerified = false;

                if (!string.IsNullOrWhiteSpace(request.VerifyProvider) && !string.IsNullOrWhiteSpace(request.VerifyCode))
                {
                    IExternalAuthProvider verifyProvider;
                    try
                    {
                        verifyProvider = _externalAuthProviderFactory.Resolve(request.VerifyProvider);
                    }
                    catch (ExternalAuthException)
                    {
                        return ApiResponseHelper.BadRequest<object>(this, "不支持的验证方式");
                    }

                    if (!verifyProvider.IsConfigured)
                    {
                        return ApiResponseHelper.BadRequest<object>(this, "该验证方式暂未开通");
                    }

                    try
                    {
                        var identity = await verifyProvider.ExchangeCodeAsync(request.VerifyCode, HttpContext.RequestAborted);
                        var boundAccount = await _userManager.FindByLoginAsync(
                            verifyProvider.ProviderType.ToLowerString(), identity.OpenId);
                        ownerVerified = boundAccount != null && boundAccount.Id == user.Id;
                    }
                    catch (ExternalAuthException ex)
                    {
                        _logger.LogWarning("更换手机号: 第三方验证失败 Error={Error} Message={Message}", ex.Error, ex.Message);
                        return ApiResponseHelper.BadRequest<object>(this, "第三方验证失败，请重新授权");
                    }
                }
                else
                {
                    if (!PhoneNumberHelper.TryNormalize(request.OldPhone, out var oldPhone))
                    {
                        return ApiResponseHelper.BadRequest<object>(this, "原手机号格式不正确");
                    }
                    if (!string.Equals(oldPhone, user.PhoneNumber, StringComparison.Ordinal))
                    {
                        return ApiResponseHelper.BadRequest<object>(this, "原手机号与当前绑定号码不一致");
                    }
                    ownerVerified = await _smsCodeService.ValidateAsync(
                        oldPhone, request.OldCode ?? string.Empty, SmsCodeTypeConstants.Bind);
                }

                if (!ownerVerified)
                {
                    return ApiResponseHelper.BadRequest<object>(this, "原手机号验证未通过");
                }
            }

            // 新号验证码校验（证明新号在手）。
            // 改动说明（2026-12-14 账号合并）：改用不消费的预校验，因为号码可能已被其他账号占用，
            // 该场景下客户端要用同一条验证码切换到占用账号并合并数据，此处若直接作废就断链。
            var newCodeValid = await _smsCodeService.PeekValidateAsync(
                targetPhone, targetCode, SmsCodeTypeConstants.Bind);
            if (!newCodeValid)
            {
                return ApiResponseHelper.BadRequest<object>(this, "验证码无效或已过期");
            }

            // 占用检查：号码属于其他账号时拒绝，提示走验证码登录（登录后自动吸收微信空号）
            var occupied = user.TenantId.HasValue
                ? await _userService.GetByPhoneNumberAsync(targetPhone, user.TenantId.Value)
                : await _userService.GetByPhoneNumberAsync(targetPhone);
            if (occupied != null && occupied.Id != user.Id)
            {
                // 改动说明（2026-12-14 账号合并）：当前账号是第三方静默空号时返回专用 code，
                // 客户端据此弹确认框、用同一条验证码登录占用账号并补绑第三方身份完成合并；
                // 验证码在本分支保持未消费。非空号（有手机号或后台账号）仍按原冲突处理，绝不自动吞并。
                if (await CanAbsorbSocialAccountAsync(user))
                {
                    // 改动说明（2026-12-14 账号合并）：登录与绑定使用不同 type 的验证码，
                    // 这里把同一串码克隆成登录类型，客户端切号登录时不必再收一条短信；
                    // 原 bind 码保留，用户取消合并后仍可继续绑定
                    await _smsCodeService.CloneAsTypeAsync(
                        targetPhone, targetCode, SmsCodeTypeConstants.Bind, SmsCodeTypeConstants.Login);

                    _logger.LogInformation("绑定手机号: 号码已被占用，当前账号可合并 UserId={UserId}", user.Id);
                    return StatusCode(StatusCodes.Status409Conflict, new
                    {
                        success = false,
                        code = PhoneOccupiedCanMergeCode,
                        message = "该手机号已有账号，绑定后将合并为同一账号"
                    });
                }

                _logger.LogWarning("绑定手机号: 号码已被其他账号占用 UserId={UserId}", user.Id);
                return ApiResponseHelper.Conflict<object>(this, "该手机号已被其他账号使用，请退出后用手机号验证码登录");
            }

            // 改动说明（2026-12-14）：号码可用，正式消费验证码。预校验与实际消费之间若有并发请求，
            // 以消费结果为准，失败按验证码无效处理
            var newCodeConsumed = await _smsCodeService.ValidateAsync(
                targetPhone, targetCode, SmsCodeTypeConstants.Bind);
            if (!newCodeConsumed)
            {
                return ApiResponseHelper.BadRequest<object>(this, "验证码无效或已过期");
            }

            var setResult = await _userManager.SetPhoneNumberAsync(user, targetPhone);
            if (!setResult.Succeeded)
            {
                return ApiResponseHelper.InternalError<object>(this, "手机号保存失败，请稍后重试");
            }

            user.ConfirmPhoneNumber();
            var updateResult = await _userManager.UpdateAsync(user);
            if (!updateResult.Succeeded)
            {
                return ApiResponseHelper.InternalError<object>(this, "手机号保存失败，请稍后重试");
            }

            _logger.LogInformation("绑定手机号成功: UserId={UserId}, Mode={Mode}", user.Id, mode);

            // 改动说明（2026-12-12）：换绑后旧 access token 的 phone_number claim 仍是旧号，
            // 业务中间件每次请求会按 claim 回填 User.Mobile，导致号码回退。
            // 吊销该账号全部刷新令牌，前端据此清本地凭证并重新登录拿新 claim。
            await _tokenRevocation.RevokeAllRefreshTokensAsync(user.Sub, HttpContext.RequestAborted);

            return ApiResponseHelper.Success<object>(this, new { phone = MaskPhone(targetPhone) }, "手机号已更新");
        }

        /// <summary>
        /// 判断第三方空号能否被当前账号吸收。
        /// 三条同时满足才允许：无手机号、非后台账号、用户名为系统自动生成前缀。
        /// 有手机号的账号之间绝不互相吞并，避免一个微信号夺走他人账号。
        /// </summary>
        /// <param name="account">被占用的第三方账号</param>
        /// <returns>可吸收返回 true</returns>
        private async Task<bool> CanAbsorbSocialAccountAsync(OidcUser account)
        {
            if (!string.IsNullOrWhiteSpace(account.PhoneNumber)) return false;
            if (account.IsBackendUser) return false;

            var userName = account.UserName ?? string.Empty;
            var isAutoGeneratedName = userName.StartsWith("wx_", StringComparison.OrdinalIgnoreCase)
                                   || userName.StartsWith("dy_", StringComparison.OrdinalIgnoreCase)
                                   || userName.StartsWith("al_", StringComparison.OrdinalIgnoreCase);
            if (!isAutoGeneratedName) return false;

            if (!account.IsAvailable()) return false;

            var roles = await _userService.GetRolesAsync(account.Id);
            return !roles.Any(r => string.Equals(r, "Admin", StringComparison.OrdinalIgnoreCase)
                                || string.Equals(r, "SuperAdmin", StringComparison.OrdinalIgnoreCase));
        }

        /// <summary>
        /// 手机号脱敏：只保留末 4 位用于回显。
        /// </summary>
        /// <param name="phone">E.164 手机号</param>
        /// <returns>形如 ****8000</returns>
        private static string MaskPhone(string phone)
        {
            if (string.IsNullOrWhiteSpace(phone)) return string.Empty;
            return phone.Length <= 4 ? phone : "****" + phone[^4..];
        }

        /// <summary>
        /// 查询当前账号已绑定的第三方身份，供「账号与安全」展示绑定状态。
        /// 只返回可登录的 openid 记录，unionid 辅助记录不展示。
        /// </summary>
        [HttpGet("me/logins")]
        public async Task<ActionResult<ApiResponse<object>>> GetMyLogins()
        {
            var userId = GetCurrentUserId();
            if (userId == null)
            {
                return ApiResponseHelper.Unauthorized<object>(this, "User not authenticated");
            }

            var user = await _userManager.FindByIdAsync(userId.Value.ToString());
            if (user == null)
            {
                return ApiResponseHelper.NotFound<object>(this, "User not found");
            }

            var logins = await _userManager.GetLoginsAsync(user);
            var items = logins
                .Where(l => !l.LoginProvider.EndsWith(ExternalAuthDefaults.UnionIdSuffix, StringComparison.OrdinalIgnoreCase))
                .Select(l => new
                {
                    provider = l.LoginProvider,
                    displayName = GetLoginDisplayName(l.LoginProvider),
                    boundAt = (DateTime?)null
                })
                .ToList();

            return ApiResponseHelper.Success<object>(this, items);
        }

        /// <summary>
        /// 第三方登录提供者键转展示名，未识别的按原始键返回。
        /// </summary>
        /// <param name="providerKey">UserLogins.LoginProvider 中的键</param>
        private static string GetLoginDisplayName(string providerKey)
        {
            return providerKey.ToLowerInvariant() switch
            {
                "wechatminiprogram" => "微信",
                "douyinminiprogram" => "抖音",
                "alipay" => "支付宝",
                "qq" => "QQ",
                _ => providerKey
            };
        }

        /// <summary>
        /// 删除当前用户账户（软删除）
        /// </summary>
        [HttpDelete("me/account")]
        public async Task<ActionResult<ApiResponse<object>>> DeleteMyAccount()
        {
            var userId = GetCurrentUserId();
            if (userId == null)
            {
                return ApiResponseHelper.Unauthorized<object>(this, "User not authenticated");
            }

            var result = await _userService.DeleteAsync(userId.Value);

            if (!result.IsSuccess)
            {
                _logger.LogWarning("删除账户失败: UserId={UserId}, Errors={Errors}",
                    userId, string.Join(", ", result.Errors.Select(e => e.Description)));
                return ApiResponseHelper.BadRequest<object>(
                    this,
                    "Account deletion failed",
                    result.GetErrorDictionary());
            }

            _logger.LogInformation("删除账户成功: UserId={UserId}", userId);
            return ApiResponseHelper.Success<object>(this, null!, "Account deleted successfully");
        }

        #endregion

        #region ========== 管理员 CRUD 操作（需要 Admin/SuperAdmin 角色）==========

        /// <summary>
        /// 分页获取用户列表（管理员）
        /// </summary>
        [HttpGet("admin/users")]
        [Authorize(Roles = "SuperAdmin,Admin")]
        public async Task<ActionResult<ApiResponse<PaginatedResult<UserResponse>>>> AdminGetUsers([FromQuery] UserQueryRequest request)
        {
            if (request.Page < 1) request.Page = 1;
            if (request.PageSize < 1) request.PageSize = 20;
            if (request.PageSize > 100) request.PageSize = 100;

            // 改动说明（v2.17.0 租户作用域收紧）：原实现允许调用者用 request.TenantId 越权列举
            //   任意租户用户（ofb 管理员传 system 租户 ID 即可跨租户窥探）。现规则：
            //   system 租户管理员可传 tenantId 过滤或留空看全部；非 system 调用者强制锁定本租户，
            //   请求参数一律忽略
            var callerTenantClaim = User.FindFirst("tenant_id")?.Value;
            Guid? callerTenantId = null;
            if (!string.IsNullOrEmpty(callerTenantClaim) && Guid.TryParse(callerTenantClaim, out var ctid))
                callerTenantId = ctid;
            var isSystemAdmin = callerTenantId == TenantConstants.SystemTenantId;
            var effectiveTenantId = isSystemAdmin ? request.TenantId : callerTenantId;

            var result = await _userService.GetPagedAsync(
                request.Page,
                request.PageSize,
                request.Search,
                request.Status,
                request.Role,
                effectiveTenantId,
                request.DateFrom,
                request.DateTo,
                request.LastLoginFrom,
                request.LastLoginTo,
                request.IncludeDeleted);

            var response = new PaginatedResult<UserResponse>(
                result.Items.Select(u=>u.ToResponse()).ToList(),
                result.TotalCount,
                result.PageIndex,
                result.PageSize);

            return ApiResponseHelper.Success(this, response);
        }

        /// <summary>
        /// 根据ID获取用户（管理员）
        /// </summary>
        [HttpGet("admin/users/{id}")]
        [Authorize(Roles = "SuperAdmin,Admin")]
        public async Task<ActionResult<ApiResponse<UserResponse>>> AdminGetUserById(Guid id)
        {
            var user = await GetTenantUserAsync(id);

            if (user == null)
            {
                return ApiResponseHelper.NotFound<UserResponse>(this, "User not found");
            }

            var response = user.ToResponse();
            return ApiResponseHelper.Success(this, response);
        }

        /// <summary>
        /// 创建用户（管理员）
        /// </summary>
        [HttpPost("admin/users")]
        [Authorize(Roles = "SuperAdmin,Admin")]
        public async Task<ActionResult<ApiResponse<UserResponse>>> AdminCreateUser([FromBody] AdminCreateUserRequest request)
        {
            if (!ModelState.IsValid)
            {
                return ApiResponseHelper.BadRequest<UserResponse>(this, "Invalid request data");
            }

            var adminTenantIdClaim = User.FindFirst("tenant_id")?.Value;
            Guid? adminTenantId = null;
            if (!string.IsNullOrEmpty(adminTenantIdClaim) && Guid.TryParse(adminTenantIdClaim, out var atid))
                adminTenantId = atid;

            // 改动说明（2026-11-30）：密码由调用方（业务侧 Admin）按运营配置生成后传入，
        // Identity 不再内置"初始密码"规则；提供密码时要求至少 6 位
        if (!string.IsNullOrWhiteSpace(request.Password) && request.Password.Length < 6)
        {
            return ApiResponseHelper.BadRequest<UserResponse>(this, "密码长度至少6位");
        }

        if (string.IsNullOrWhiteSpace(request.Password))
        {
            return ApiResponseHelper.BadRequest<UserResponse>(this, "缺少密码：建号密码由调用方生成后传入");
        }

        var effectivePassword = request.Password;

            var dto = new CreateUserDto
            {
                UserName = request.UserName,
                Email = request.Email,
                PhoneNumber = request.PhoneNumber,
                Password = effectivePassword,
                Name = request.Name,
                GivenName = request.GivenName,
                FamilyName = request.FamilyName,
                Nickname = request.Nickname,
                TenantId = adminTenantId
            };

            var result = await _userService.CreateAsync(dto);

            if (!result.IsSuccess)
            {
                return ApiResponseHelper.BadRequest<UserResponse>(
                    this,
                    "Create user failed",
                    result.GetErrorDictionary());
            }

            // 分配角色
            if (request.Roles != null && request.Roles.Any())
            {
                foreach (var role in request.Roles)
                {
                    await _userService.AddToRoleAsync(result.Data!.Id, role);
                }
            }

            // 改动说明（2026-11-30）：管理端建号即后台账号，打标后移动端拒绝登录（渠道隔离）；
            // 密码由业务侧生成传入，按其意图决定是否强制首登改密
            await _userService.MarkBackendUserAsync(result.Data!.Id);
            if (request.MustChangePassword)
            {
                await _userService.SetMustChangePasswordAsync(result.Data!.Id, true);
            }

            var response = result.Data!.ToResponse();
            return ApiResponseHelper.Created(
                this,
                nameof(AdminGetUserById),
                new { id = result.Data!.Id },
                response,
                "User created successfully");
        }

        /// <summary>
        /// 更新用户（管理员）
        /// </summary>
        [HttpPut("admin/users/{id}")]
        [Authorize(Roles = "SuperAdmin,Admin")]
        public async Task<ActionResult<ApiResponse<object>>> AdminUpdateUser(Guid id, [FromBody] AdminUpdateUserRequest request)
        {
            var tenantUser = await GetTenantUserAsync(id);
            if (tenantUser == null)
            {
                return ApiResponseHelper.NotFound<object>(this, "User not found");
            }

            var dto = new UpdateUserDto
            {
                Name = request.Name,
                GivenName = request.GivenName,
                FamilyName = request.FamilyName,
                Nickname = request.Nickname,
                PictureUrl = request.PictureUrl,
                WebsiteUrl = request.WebsiteUrl,
                Gender = request.Gender,
                Birthdate = request.Birthdate,
                Locale = request.Locale,
                ZoneInfo = request.ZoneInfo
            };

            if (request.Address != null)
            {
                dto.Address = new Models.ValueObjects.Address
                {
                    Country = request.Address.Country,
                    Region = request.Address.Region,
                    Locality = request.Address.Locality,
                    StreetAddress = request.Address.StreetAddress,
                    PostalCode = request.Address.PostalCode
                };
            }

            var result = await _userService.UpdateAsync(id, dto);

            if (!result.IsSuccess)
            {
                return ApiResponseHelper.BadRequest<object>(
                    this,
                    "Update failed",
                    result.GetErrorDictionary());
            }

            // 更新角色
            if (request.Roles != null)
            {
                var currentRoles = await _userService.GetRolesAsync(id);
                var rolesToRemove = currentRoles.Except(request.Roles).ToList();
                var rolesToAdd = request.Roles.Except(currentRoles).ToList();

                foreach (var role in rolesToRemove)
                {
                    await _userService.RemoveFromRoleAsync(id, role);
                }
                foreach (var role in rolesToAdd)
                {
                    await _userService.AddToRoleAsync(id, role);
                }
            }

            _logger.LogInformation("管理员更新用户成功: UserId={UserId}, Operator={Operator}", id, GetCurrentUserName());
            return ApiResponseHelper.Success<object>(this, null!, "User updated successfully");
        }

        /// <summary>
        /// 删除用户（管理员 - 软删除）
        /// </summary>
        [HttpDelete("admin/users/{id}")]
        [Authorize(Roles = "SuperAdmin,Admin")]
        public async Task<ActionResult<ApiResponse<object>>> AdminDeleteUser(Guid id)
        {
            var tenantUser = await GetTenantUserAsync(id);
            if (tenantUser == null)
            {
                return ApiResponseHelper.NotFound<object>(this, "User not found");
            }

            var result = await _userService.DeleteAsync(id);

            if (!result.IsSuccess)
            {
                return ApiResponseHelper.BadRequest<object>(
                    this,
                    "Delete failed",
                    result.GetErrorDictionary());
            }

            _logger.LogInformation("管理员删除用户: UserId={UserId}, Operator={Operator}", id, GetCurrentUserName());
            return ApiResponseHelper.Success<object>(this, null!, "User deleted successfully");
        }

        /// <summary>
        /// 彻底删除用户（管理员 - 物理删除，不可恢复，仅限已软删除用户）
        /// </summary>
        [HttpDelete("admin/users/{id}/permanent")]
        [Authorize(Roles = "SuperAdmin,Admin")]
        public async Task<ActionResult<ApiResponse<object>>> AdminHardDeleteUser(Guid id)
        {
            var tenantUser = await GetTenantUserAsync(id);
            if (tenantUser == null)
            {
                return ApiResponseHelper.NotFound<object>(this, "User not found");
            }

            // 禁止彻底删除当前登录管理员本人
            if (GetCurrentUserId() == id)
            {
                return ApiResponseHelper.BadRequest<object>(this, "Cannot permanently delete the current administrator");
            }

            var result = await _userService.HardDeleteAsync(id);

            if (!result.IsSuccess)
            {
                return ApiResponseHelper.BadRequest<object>(
                    this,
                    "Permanent delete failed",
                    result.GetErrorDictionary());
            }

            _logger.LogInformation("管理员彻底删除用户: UserId={UserId}, Operator={Operator}", id, GetCurrentUserName());
            return ApiResponseHelper.Success<object>(this, null!, "User permanently deleted");
        }

        /// <summary>
        /// 启用/禁用用户（管理员）
        /// </summary>
        [HttpPatch("admin/users/{id}/status")]
        [Authorize(Roles = "SuperAdmin,Admin")]
        public async Task<ActionResult<ApiResponse<object>>> AdminToggleUserStatus(Guid id, [FromBody] ToggleUserStatusRequest request)
        {
            var tenantUser = await GetTenantUserAsync(id);
            if (tenantUser == null)
            {
                return ApiResponseHelper.NotFound<object>(this, "User not found");
            }

            ServiceResult result;
            if (request.Enable)
            {
                result = await _userService.EnableAsync(id);
            }
            else
            {
                result = await _userService.DisableAsync(id);
            }

            if (!result.IsSuccess)
            {
                return ApiResponseHelper.BadRequest<object>(
                    this,
                    "Status change failed",
                    result.GetErrorDictionary());
            }

            var action = request.Enable ? "enabled" : "disabled";
            _logger.LogInformation("管理员{Action}用户: UserId={UserId}, Operator={Operator}", action, id, GetCurrentUserName());
            return ApiResponseHelper.Success<object>(this, null!, $"User {action} successfully");
        }

        /// <summary>
        /// 解锁用户（管理员）
        /// </summary>
        [HttpPost("admin/users/{id}/unlock")]
        [Authorize(Roles = "SuperAdmin,Admin")]
        public async Task<ActionResult<ApiResponse<object>>> AdminUnlockUser(Guid id)
        {
            var tenantUser = await GetTenantUserAsync(id);
            if (tenantUser == null)
            {
                return ApiResponseHelper.NotFound<object>(this, "User not found");
            }

            var result = await _userService.UnlockAsync(id);

            if (!result.IsSuccess)
            {
                return ApiResponseHelper.BadRequest<object>(
                    this,
                    "Unlock failed",
                    result.GetErrorDictionary());
            }

            _logger.LogInformation("管理员解锁用户: UserId={UserId}, Operator={Operator}", id, GetCurrentUserName());
            return ApiResponseHelper.Success<object>(this, null!, "User unlocked successfully");
        }

        /// <summary>
        /// 重置用户密码（管理员）
        /// </summary>
        [HttpPost("admin/users/{id}/reset-password")]
        [Authorize(Roles = "SuperAdmin,Admin")]
        public async Task<ActionResult<ApiResponse<string>>> AdminResetPassword(Guid id, [FromBody] AdminResetPasswordRequest request)
        {
            var tenantUser = await GetTenantUserAsync(id);
            if (tenantUser == null)
            {
                return ApiResponseHelper.NotFound<string>(this, "User not found");
            }

            var result = await _userService.ResetPasswordAsync(id, request.NewPassword);

            if (!result.IsSuccess)
            {
                return ApiResponseHelper.BadRequest<string>(
                    this,
                    "Reset password failed",
                    result.GetErrorDictionary());
            }

            // 改动说明（2026-11-30）：重置后按调用方意图置位"必须改密"；
            // 令牌吊销已由 ResetPasswordAsync 内部完成（RevokeAllRefreshTokensAsync）
            if (request.MustChangePassword)
            {
                await _userService.SetMustChangePasswordAsync(id, true);
            }

            _logger.LogInformation("管理员重置用户密码: UserId={UserId}, Operator={Operator}", id, GetCurrentUserName());
            return ApiResponseHelper.Success(this, result.Data!, "Password reset successfully");
        }


        /// <summary>
        /// 恢复已删除用户（管理员）
        /// </summary>
        [HttpPost("admin/users/{id}/restore")]
        [Authorize(Roles = "SuperAdmin,Admin")]
        public async Task<ActionResult<ApiResponse<object>>> AdminRestoreUser(Guid id)
        {
            var tenantUser = await GetTenantUserAsync(id);
            if (tenantUser == null)
            {
                return ApiResponseHelper.NotFound<object>(this, "User not found");
            }

            var result = await _userService.RestoreAsync(id);

            if (!result.IsSuccess)
            {
                return ApiResponseHelper.BadRequest<object>(
                    this,
                    "Restore failed",
                    result.GetErrorDictionary());
            }

            _logger.LogInformation("管理员恢复已删除用户: UserId={UserId}, Operator={Operator}", id, GetCurrentUserName());
            return ApiResponseHelper.Success<object>(this, null!, "User restored successfully");
        }

        #endregion

        #region ========== 辅助方法 ==========

        private Guid? GetCurrentUserId()
        {
            // OpenIddict Validation 将 JWT sub 存为 "sub" 而非 ClaimTypes.NameIdentifier
            var userIdStr = User.FindFirstValue(OpenIddict.Abstractions.OpenIddictConstants.Claims.Subject)
                         ?? User.FindFirstValue(ClaimTypes.NameIdentifier);
            if (string.IsNullOrEmpty(userIdStr)) return null;
            return Guid.Parse(userIdStr);
        }

        private string? GetCurrentUserName()
        {
            // OpenIddict Validation 使用 "name"/"email" 而非 ClaimTypes.Name/ClaimTypes.Email
            return User.FindFirstValue(OpenIddict.Abstractions.OpenIddictConstants.Claims.Name)
                ?? User.FindFirstValue(OpenIddict.Abstractions.OpenIddictConstants.Claims.Email)
                ?? User.FindFirstValue(ClaimTypes.Name)
                ?? User.FindFirstValue(ClaimTypes.Email);
        }

        /// <summary>
        /// 验证指定用户是否属于本租户，返回 UserDto 或 null
        /// </summary>
        private async Task<UserDto?> GetTenantUserAsync(Guid id)
        {
            var user = await _userService.GetByIdAsync(id);
            if (user == null) return null;

            // 验证管理员的 JWT tenant_id 与目标用户的 TenantId 匹配
            var adminTenantIdClaim = User.FindFirst("tenant_id")?.Value;
            if (string.IsNullOrEmpty(adminTenantIdClaim) || !Guid.TryParse(adminTenantIdClaim, out var adminTid))
            {
                _logger.LogWarning("GetTenantUserAsync: JWT 缺少 tenant_id 声明, 拒绝访问, UserId={Id}", id);
                return null;
            }

            if (user.TenantId != adminTid) return null;

            return user;
        }

        #endregion
    }
}
