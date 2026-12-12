using OpenFindBearings.Identity.Data;
using OpenFindBearings.Identity.Extensions;
using Microsoft.EntityFrameworkCore;
using OpenFindBearings.Identity.Helpers;
using OpenFindBearings.Identity.Middleware;
using OpenFindBearings.Identity.Services;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.RateLimiting;
using System.Reflection;
using System.Threading.RateLimiting;

var builder = WebApplication.CreateBuilder(args);

// 改动说明（v2.18.0 时间治理）：业务日界偏移（今日短信配额/今日审计计数切日），
//   与 API 项目 SystemConfig Business.TimeZoneOffsetHours 同口径，默认 +8 北京；两侧配置需人工保持一致
BusinessClock.Configure(builder.Configuration.GetValue<int>("Business:TimeZoneOffsetHours", 8));

// 1. Forwarded Headers
builder.Services.ConfigureForwardedHeaders(builder.Environment.IsDevelopment());

// 2. MVC
builder.Services.AddControllersWithViews();

// 改动说明：DateTime 统一输出为 UTC ISO 8601 带 Z 后缀，确保前端时区转换正确
builder.Services.Configure<Microsoft.AspNetCore.Mvc.JsonOptions>(options =>
{
    options.JsonSerializerOptions.Converters.Add(new UtcDateTimeConverter());
    options.JsonSerializerOptions.Converters.Add(new NullableUtcDateTimeConverter());
});

// 3. Identity + 其内置 Cookie 方案（与 Velusia 一致：不额外配置 cookie）
builder.Services.AddIdentityService();

// 4. OpenIddict
builder.Services.AddOpenIddictService(builder.Configuration, builder.Environment.IsDevelopment());

// 5. 应用服务
builder.Services.AddApplicationServices(builder.Configuration);
builder.Services.AddCorsService(builder.Configuration);
builder.Services.AddHealthChecksService();

// 5.1 Data Protection 密钥持久化：未配置路径时沿用默认（临时目录，进程重启即失效）。
// 改动说明：K3s 下 Pod 重启会使 OIDC 关联/防伪 state 与认证 cookie 解密失败，用户被无端要求重新登录。
// 配置 DataProtection:KeysPath（挂载 hostPath/PVC）后密钥跨重启保留。
var dpKeysPath = builder.Configuration["DataProtection:KeysPath"];
if (!string.IsNullOrEmpty(dpKeysPath))
{
    Directory.CreateDirectory(dpKeysPath);
    builder.Services.AddDataProtection()
        .PersistKeysToFileSystem(new DirectoryInfo(dpKeysPath))
        .SetApplicationName("OpenFindBearings.Identity");
}

// 5.2 认证端点限流：对 /connect/*、signup、send-code 按客户端 IP 固定窗口限流，抵御令牌端点暴力/洪水。
// 其余路径返回 null（不加限流器）。配合已启用的账号锁定(Lockout)构成"每账号 + 每 IP"两层防护。
builder.Services.AddRateLimiter(options =>
{
    options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
    options.GlobalLimiter = PartitionedRateLimiter.Create<HttpContext, string>(ctx =>
    {
        var path = ctx.Request.Path.Value ?? string.Empty;
        var isAuthPath = path.StartsWith("/connect/", StringComparison.OrdinalIgnoreCase)
            || path.Equals("/api/account/signup", StringComparison.OrdinalIgnoreCase)
            || path.Equals("/api/sms/send-code", StringComparison.OrdinalIgnoreCase);
        if (!isAuthPath)
        {
            return RateLimitPartition.GetNoLimiter("none"); // 非认证路径不加限流器
        }
        var ip = ctx.Connection.RemoteIpAddress?.ToString() ?? "unknown";
        return RateLimitPartition.GetFixedWindowLimiter(ip, _ => new FixedWindowRateLimiterOptions
        {
            PermitLimit = 30,
            Window = TimeSpan.FromMinutes(1),
            QueueLimit = 0
        });
    });
});

var app = builder.Build();

app.Logger.LogInformation("启动 OpenFindBearings Identity");

// ============ 启动自检：手写迁移必须标 [DbContext] ============
// 改动说明（2026-11-19）：与 API 同款兜底。EF Core 的 MigrationsAssembly 只收集继承链上
//   带 DbContextAttribute 且 ContextType 等于当前 DbContext 的迁移类型，手写迁移漏标
//   [DbContext] 会被静默忽略（文件在、库里永远没记录）。这里启动时反射扫一遍并告警，
//   自检失败只告警不阻断启动（迁移正确性由 EF 自身保证）。
try
{
    var migrationSubclasses = typeof(ApplicationDbContext).Assembly
        .GetTypes()
        .Where(t => !t.IsAbstract && t.IsSubclassOf(typeof(Microsoft.EntityFrameworkCore.Migrations.Migration)));

    var missingDbContextAttribute = migrationSubclasses
        .Where(t => FindDbContextAttribute(t) == null)
        .Select(t => t.Name)
        .ToList();

    if (missingDbContextAttribute.Count > 0)
    {
        app.Logger.LogWarning(
            "检测到 {Count} 个迁移类型缺少 [DbContext] 特性，EF 将忽略它们（迁移不会执行）：{Types}",
            missingDbContextAttribute.Count,
            string.Join(", ", missingDbContextAttribute));
    }
}
catch (Exception reflectionEx)
{
    app.Logger.LogWarning(reflectionEx, "迁移特性自检失败（不影响启动）");
}

// 沿继承链查找 DbContextAttribute，与 EF Core MigrationsAssembly.GetDbContextType 的判定口径一致
static Microsoft.EntityFrameworkCore.Infrastructure.DbContextAttribute? FindDbContextAttribute(Type type)
{
    for (var current = type; current != null && current != typeof(object); current = current.BaseType)
    {
        var attribute = current.GetCustomAttribute<Microsoft.EntityFrameworkCore.Infrastructure.DbContextAttribute>(inherit: false);
        if (attribute != null)
        {
            return attribute;
        }
    }

    return null;
}

// 6. 配置错误页面及其他开发环境专有设置
if (app.Environment.IsDevelopment())
{
    app.UseDeveloperExceptionPage();
}
else
{
    app.UseExceptionHandler("/Home/Error");
}

// 7. 转发头（K3s 反向代理需要）
app.UseForwardedHeaders();

// 7.1 认证端点限流（须在转发头之后，取真实客户端 IP）
app.UseRateLimiter();

// 8. HTTPS 重定向
app.UseHttpsRedirection();

// 9. 安全头
app.Use(async (ctx, next) =>
{
    ctx.Response.Headers["X-Frame-Options"] = "DENY";
    ctx.Response.Headers["X-Content-Type-Options"] = "nosniff";
    await next();
});

// 10. 路由
app.UseRouting();

// 11. CORS
app.UseCors("AllowSpecificOrigins");

// 12. 静态文件（在认证前，避免 CSS/JS 走认证检查）
app.MapStaticAssets();

// 13. 租户上下文（必须在认证前执行）
app.UseTenantContext();

// 14. 认证
app.UseAuthentication();

// 15. 授权
app.UseAuthorization();

// 15.1 审计日志（认证之后，读取操作人身份）
app.UseMiddleware<AuditLogMiddleware>();

// 16. 端点映射
app.MapControllers();
app.MapDefaultControllerRoute().WithStaticAssets();

// 17. 健康检查
app.MapAllHealthChecks();

// 18. 数据库迁移与种子数据
// 改动说明（v2.24.0 种子加固）：迁移从 SeedData 内部上移到启动块并直接 await，
//   失败即让进程启动失败（K8s 下 CrashLoopBackOff 并告警），不再被种子阶段的
//   try/catch 吞成一条日志后带着残缺 schema 继续对外服务。
using var scope = app.Services.CreateScope();
var dbContext = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();
await dbContext.Database.MigrateAsync();
await SeedData.SeedAsync(scope.ServiceProvider, app.Logger, app.Environment.IsDevelopment());

// 19. 启动
app.Run();
