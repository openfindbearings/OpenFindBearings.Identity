using System.Diagnostics;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.DependencyInjection;
using OpenFindBearings.Identity.Data;
using OpenFindBearings.Identity.Data.Repositories.Interfaces;
using OpenFindBearings.Identity.Models.Entities;

namespace OpenFindBearings.Identity.Middleware
{
    /// <summary>
    /// 审计日志中间件 - 统一记录所有写操作（POST/PUT/PATCH/DELETE）
    /// 跳过健康检查与 OAuth 协议端点（/connect/*），避免噪声日志
    /// </summary>
    public class AuditLogMiddleware
    {
        private readonly RequestDelegate _next;
        private readonly ILogger<AuditLogMiddleware> _logger;
        private readonly IServiceScopeFactory _scopeFactory;

        public AuditLogMiddleware(RequestDelegate next, ILogger<AuditLogMiddleware> logger, IServiceScopeFactory scopeFactory)
        {
            _next = next;
            _logger = logger;
            _scopeFactory = scopeFactory;
        }

        /// <summary>
        /// 请求审计（2026-11-29 I-3）：请求体先做敏感字段脱敏，写库改用独立 scope 的 DbContext。
        /// 原实现把 JSON 原文（含 password/newPassword/verifyCode）直接入库，并复用请求作用域上下文，
        /// 可能与控制器未提交的实体一起 SaveChanges。
        /// </summary>
        public async Task InvokeAsync(HttpContext context)
        {
            var method = context.Request.Method;
            var path = context.Request.Path.Value ?? "";

            if (ShouldSkip(method, path))
            {
                await _next(context);
                return;
            }

            string? requestBody = null;
            if (context.Request.ContentType != null &&
                context.Request.ContentType.Contains("application/json"))
            {
                context.Request.EnableBuffering();
                using var reader = new StreamReader(context.Request.Body, Encoding.UTF8, leaveOpen: true);
                requestBody = await reader.ReadToEndAsync();
                context.Request.Body.Position = 0;
                if (!string.IsNullOrEmpty(requestBody) && requestBody.Length > 2000)
                    requestBody = requestBody[..2000] + "...(截断)";
            }

            var sw = Stopwatch.StartNew();
            try
            {
                await _next(context);
            }
            finally
            {
                sw.Stop();
                try
                {
                    var success = context.Response.StatusCode < 400;
                    var statusCode = context.Response.StatusCode;

                    var log = AuditLog.CreateFull(
                        userId: Guid.TryParse(context.User.FindFirst("sub")?.Value, out var uid) ? uid : null,
                        username: context.User.FindFirst("name")?.Value
                                   ?? context.User.FindFirst("preferred_username")?.Value,
                        action: MapAction(method, path, statusCode),
                        resourceType: ExtractEntityType(path),
                        resourceId: ExtractEntityId(path),
                        details: MaskSensitiveFields(requestBody),
                        success: success,
                        failureReason: success ? null : $"HTTP {statusCode}",
                        clientId: context.User.FindFirst("client_id")?.Value,
                        ipAddress: context.Connection.RemoteIpAddress?.ToString(),
                        userAgent: context.Request.Headers.UserAgent.ToString(),
                        httpMethod: method,
                        requestPath: path,
                        statusCode: statusCode,
                        durationMs: sw.ElapsedMilliseconds);

                    using var scope = _scopeFactory.CreateScope();
                    var repository = scope.ServiceProvider.GetRequiredService<IAuditLogRepository>();
                    var dbContext = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();
                    await repository.AddAsync(log, CancellationToken.None);
                    await dbContext.SaveChangesAsync(CancellationToken.None);
                }
                catch (Exception ex)
                {
                    _logger.LogWarning(ex, "写入审计日志失败: {Method} {Path}", method, path);
                }
            }
        }

        /// <summary>需要脱敏的 JSON 字段（大小写不敏感）</summary>
        private static readonly HashSet<string> SensitiveFields = new(StringComparer.OrdinalIgnoreCase)
        {
            "password", "newPassword", "confirmPassword", "currentPassword",
            "oldPassword", "verifyCode", "code", "clientSecret", "client_secret", "secret"
        };

        /// <summary>
        /// 对 JSON 请求体做字段级脱敏（2026-11-29 I-3）：命中敏感键的值替换为 ***。
        /// 非 JSON 或解析失败时原样返回（审计仍可用，只是不脱敏）。
        /// </summary>
        private static string? MaskSensitiveFields(string? body)
        {
            if (string.IsNullOrWhiteSpace(body))
                return body;

            try
            {
                var node = JsonNode.Parse(body);
                MaskNode(node);
                return node?.ToJsonString();
            }
            catch (JsonException)
            {
                return body;
            }
        }

        /// <summary>递归遍历 JSON 节点，敏感键值替换</summary>
        private static void MaskNode(JsonNode? node)
        {
            switch (node)
            {
                case JsonObject obj:
                    foreach (var key in obj.Select(kv => kv.Key).ToList())
                    {
                        if (SensitiveFields.Contains(key))
                        {
                            obj[key] = "***";
                        }
                        else
                        {
                            MaskNode(obj[key]);
                        }
                    }
                    break;
                case JsonArray array:
                    foreach (var item in array)
                    {
                        MaskNode(item);
                    }
                    break;
            }
        }
        private static bool ShouldSkip(string method, string path)
        {
            if (method == "GET" || method == "HEAD" || method == "OPTIONS")
                return true;
            if (path.Contains("/health", StringComparison.OrdinalIgnoreCase))
                return true;
            if (path.StartsWith("/connect/", StringComparison.OrdinalIgnoreCase))
                return true;
            return false;
        }

        private static string? ExtractEntityType(string path)
        {
            var segments = path.Split('/', StringSplitOptions.RemoveEmptyEntries);
            for (int i = 0; i < segments.Length; i++)
                if (segments[i].Equals("api", StringComparison.OrdinalIgnoreCase) && i + 1 < segments.Length)
                    return segments[i + 1];
            if (segments.Length > 0 && segments[0].Equals("Account", StringComparison.OrdinalIgnoreCase))
                return "Account";
            return null;
        }

        private static string? ExtractEntityId(string path)
        {
            var segments = path.Split('/', StringSplitOptions.RemoveEmptyEntries);
            foreach (var s in segments)
                if (Guid.TryParse(s, out _))
                    return s;
            return null;
        }

        private static string MapAction(string method, string path, int statusCode)
        {
            if (path.Equals("/Account/Login", StringComparison.OrdinalIgnoreCase))
                return statusCode == 302 ? "Login" : "LoginFailed";
            if (path.Equals("/Account/Logout", StringComparison.OrdinalIgnoreCase))
                return "Logout";
            return method switch
            {
                "POST" => "Create",
                "PUT" or "PATCH" => "Update",
                "DELETE" => "Delete",
                _ => method
            };
        }
    }
}