using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using OpenFindBearings.Identity.Constants;
using OpenFindBearings.Identity.Data;
using OpenFindBearings.Identity.Models.DTOs;
using OpenFindBearings.Identity.Models.Entities;
using OpenFindBearings.Identity.Services.Interfaces;

namespace OpenFindBearings.Identity.Controllers
{
    public class LoginController : Controller
    {
        private readonly UserManager<OidcUser> _userManager;
        private readonly SignInManager<OidcUser> _signInManager;
        private readonly ITenantResolver _tenantResolver;
        private readonly ILogger<LoginController> _logger;
        private readonly ApplicationDbContext _dbContext;
        private readonly IConfiguration _config;

        public LoginController(
            UserManager<OidcUser> userManager,
            SignInManager<OidcUser> signInManager,
            ITenantResolver tenantResolver,
            ILogger<LoginController> logger,
            ApplicationDbContext dbContext,
            IConfiguration config)
        {
            _userManager = userManager;
            _signInManager = signInManager;
            _tenantResolver = tenantResolver;
            _logger = logger;
            _dbContext = dbContext;
            _config = config;
        }

        [HttpGet("~/Account/Login")]
        public async Task<IActionResult> Login(string returnUrl = "/")
        {
            if (Request.Query.TryGetValue("password_changed", out _))
                TempData["PasswordChangedSuccess"] = "密码更改成功，请使用新密码重新登录";

            var tenantInfo = await _tenantResolver.ResolveAsync();
            var tenantId = tenantInfo.TenantId ?? TenantConstants.SystemTenantId;

            ViewBag.TenantId = tenantId;
            ViewBag.Realm = tenantInfo.Realm ?? (tenantId == TenantConstants.SystemTenantId ? TenantConstants.SystemRealm : TenantConstants.OpenFindBearingsRealm);
            ViewBag.RealmDisplayName = tenantInfo.TenantDescription ?? (tenantId == TenantConstants.SystemTenantId ? TenantConstants.SystemDisplayName : TenantConstants.OpenFindBearingsDisplayName);
            ViewBag.Success = TempData["PasswordChangedSuccess"] as string;
            ViewBag.ReturnUrl = returnUrl;
            return View();
        }

        private void SetViewBagForLogin(Guid? tenantId, string realm, string? description, string? error, string returnUrl)
        {
            var tid = tenantId ?? TenantConstants.SystemTenantId;
            ViewBag.Error = error;
            ViewBag.Success = TempData["PasswordChangedSuccess"] as string;
            ViewBag.ReturnUrl = returnUrl;
            ViewBag.TenantId = tid;
            ViewBag.Realm = realm;
            ViewBag.RealmDisplayName = description;
        }

        [HttpPost("~/Account/Login")]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> LoginSubmit(string username, string password, string returnUrl = "/")
        {
            var tenantInfo = await _tenantResolver.ResolveAsync();
            var tenantId = tenantInfo.TenantId;

            // 防御性回退：当中间件未解析到租户时，直接从 form 的 realm 字段查库
            if (tenantId == null)
            {
                var formRealm = Request.Form["realm"].FirstOrDefault();
                if (!string.IsNullOrEmpty(formRealm))
                {
                    var tenant = await _dbContext.Tenants.AsNoTracking()
                        .FirstOrDefaultAsync(t => t.Name == formRealm);
                    if (tenant != null)
                    {
                        tenantId = tenant.Id;
                        tenantInfo = new TenantInfo
                        {
                            TenantId = tenant.Id,
                            Realm = formRealm,
                            TenantName = tenant.Name,
                            TenantDescription = tenant.Description
                        };
                        _logger.LogInformation("LoginSubmit: 从表单 realm={Realm} 回退解析到租户 {TenantId}", formRealm, tenant.Id);
                    }
                }
            }

            if (tenantId == null)
            {
                SetViewBagForLogin(TenantConstants.SystemTenantId, "", "", "请求无效：缺少租户信息", returnUrl);
                return View("Login");
            }

            var normalizedUsername = username.ToUpperInvariant();
            var user = await _userManager.Users
                .FirstOrDefaultAsync(u => u.NormalizedUserName == normalizedUsername && u.TenantId == tenantId.Value);
            if (user == null)
            {
                SetViewBagForLogin(tenantId, tenantInfo.Realm ?? "", tenantInfo.TenantDescription ?? "", "用户名或密码错误", returnUrl);
                return View("Login");
            }

            if (!user.IsAvailable())
            {
                // 改动说明：区分"已删除 / 已禁用 / 临时锁定"三态并给出剩余锁定分钟数。
                //   原实现统一回"账户不可用"，用户无法判断该等待还是找管理员，只会反复重试。
                var lockMinutes = Math.Max(1, (int)Math.Ceiling(user.GetRemainingLockoutTime()?.TotalMinutes ?? 1));
                var reason = !user.IsActive
                    ? "账户已删除，请联系管理员恢复"
                    : !user.IsEnabled
                        ? "账户已被管理员禁用，请联系管理员"
                        : $"密码错误次数过多，账户已锁定，请 {lockMinutes} 分钟后重试";
                SetViewBagForLogin(tenantId, tenantInfo.Realm ?? "", tenantInfo.TenantDescription ?? "", reason, returnUrl);
                return View("Login");
            }

            var isValidPassword = await _userManager.CheckPasswordAsync(user, password);
            if (!isValidPassword)
            {
                user.RecordFailedLogin();
                await _userManager.UpdateAsync(user);
                SetViewBagForLogin(tenantId, tenantInfo.Realm ?? "", tenantInfo.TenantDescription ?? "", "用户名或密码错误", returnUrl);
                return View("Login");
            }

            user.RecordSuccessfulLogin(HttpContext.Connection.RemoteIpAddress?.ToString());
            await _userManager.UpdateAsync(user);

            await _signInManager.SignInAsync(user, isPersistent: true);

            _logger.LogInformation("LoginSubmit: 登录成功, UserId={UserId}, Username={Username}, TenantId={TenantId}",
                user.Id, user.UserName, tenantId);

            // 改动说明（2026-11-30）：改为读取账号上的"必须改密"标记（管理员代设密码时置位），
            // 认证服务不再比对任何全局初始密码；用户完成改密后标记由改密流程清除。
            // App 自助注册用户标记恒 false，天然不受影响。
            if (user.MustChangePassword)
            {
                _logger.LogInformation("初始密码用户登录，强制改密: UserId={UserId}", user.Id);
                var backUrl = Uri.EscapeDataString(string.IsNullOrEmpty(returnUrl) ? "/" : returnUrl);
                return Redirect($"/profile/change-password?mustChange=1&returnUrl={backUrl}");
            }

            if (!Url.IsLocalUrl(returnUrl))
                returnUrl = "~/";
            return Redirect(returnUrl);
        }

        [HttpPost("~/Account/Logout")]
        [IgnoreAntiforgeryToken]
        public async Task<IActionResult> Logout()
        {
            await _signInManager.SignOutAsync();
            return Redirect("~/Account/Login");
        }
    }
}
