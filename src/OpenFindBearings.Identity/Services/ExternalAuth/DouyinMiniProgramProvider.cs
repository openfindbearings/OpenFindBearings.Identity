using System.Text.Json;
using Microsoft.Extensions.Options;
using OpenFindBearings.Identity.Configuration;
using OpenFindBearings.Identity.Models.Enums;

namespace OpenFindBearings.Identity.Services.ExternalAuth;

/// <summary>
/// 抖音小程序身份提供者。
/// 用 tt.login 的 code 调 v2/jscode2session 换 openid；响应体为 {err_no, err_tips, data:{openid, unionid}}。
/// 抖音无微信同款的手机号快速验证组件，手机号授权恒返回不支持。
/// </summary>
public class DouyinMiniProgramProvider : IExternalAuthProvider
{
    /// <summary>抖音小程序 code 换取会话信息的接口地址（v2 版本）</summary>
    private const string Code2SessionUrl = "https://developer.toutiao.com/api/apps/v2/jscode2session";

    private readonly IHttpClientFactory _httpClientFactory;
    private readonly ExternalAuthOptions _options;
    private readonly ILogger<DouyinMiniProgramProvider> _logger;

    /// <summary>注入 HTTP 客户端工厂、外部登录配置与日志</summary>
    public DouyinMiniProgramProvider(
        IHttpClientFactory httpClientFactory,
        IOptions<ExternalAuthOptions> options,
        ILogger<DouyinMiniProgramProvider> logger)
    {
        _httpClientFactory = httpClientFactory;
        _options = options.Value;
        _logger = logger;
    }

    /// <summary>平台键</summary>
    public string Key => "douyin-mini";

    /// <summary>登录提供者枚举</summary>
    public LoginProviders ProviderType => LoginProviders.DouyinMiniProgram;

    /// <summary>凭证是否齐备</summary>
    public bool IsConfigured => _options.Douyin.IsConfigured;

    /// <summary>
    /// 用 code 换 openid 与 unionid。
    /// 抖音 v2 接口为 POST，凭证放在请求体，避免 secret 出现在 URL 查询串被网关日志记录。
    /// </summary>
    public async Task<ExternalIdentity> ExchangeCodeAsync(string code, CancellationToken cancellationToken)
    {
        var config = _options.Douyin;
        if (!config.IsConfigured)
            throw new ExternalAuthException(ExternalAuthError.NotConfigured, "抖音小程序登录未配置");

        var client = _httpClientFactory.CreateClient(ExternalAuthDefaults.HttpClientName);
        using var response = await client.PostAsJsonAsync(Code2SessionUrl, new
        {
            appid = config.AppId,
            secret = config.AppSecret,
            code
        }, cancellationToken);

        if (!response.IsSuccessStatusCode)
        {
            _logger.LogWarning("抖音 jscode2session 请求失败: Status={Status}", (int)response.StatusCode);
            throw new ExternalAuthException(ExternalAuthError.UpstreamError, "抖音登录服务暂时不可用");
        }

        using var document = JsonDocument.Parse(await response.Content.ReadAsStringAsync(cancellationToken));
        var root = document.RootElement;
        var errorNumber = root.TryGetProperty("err_no", out var en) && en.ValueKind == JsonValueKind.Number
            ? en.GetInt32()
            : -1;

        if (errorNumber != 0)
        {
            var errorTips = root.TryGetProperty("err_tips", out var et) ? et.GetString() : null;
            _logger.LogWarning("抖音 jscode2session 返回错误: ErrNo={ErrNo}, ErrTips={ErrTips}", errorNumber, errorTips);
            throw new ExternalAuthException(ExternalAuthError.InvalidCode, "抖音登录凭证无效或已过期");
        }

        if (!root.TryGetProperty("data", out var data) ||
            !data.TryGetProperty("openid", out var oi) ||
            string.IsNullOrEmpty(oi.GetString()))
        {
            _logger.LogWarning("抖音 jscode2session 响应缺少 openid");
            throw new ExternalAuthException(ExternalAuthError.UpstreamError, "抖音登录响应格式异常");
        }

        var unionId = data.TryGetProperty("unionid", out var ui) ? ui.GetString() : null;
        return new ExternalIdentity(oi.GetString()!, unionId);
    }

    /// <summary>抖音无手机号快速验证组件，恒不支持</summary>
    public Task<string?> ExchangePhoneCodeAsync(string phoneCode, CancellationToken cancellationToken)
    {
        throw new ExternalAuthException(ExternalAuthError.PhoneNotSupported, "抖音小程序不支持手机号快速验证");
    }
}
