namespace OpenFindBearings.Identity.Services.ExternalAuth;

/// <summary>
/// 外部身份提供者工厂：按授权请求中的 provider 键选择具体实现。
/// 新增平台只需在依赖注入里再注册一个 IExternalAuthProvider，无需改动本类。
/// </summary>
public class ExternalAuthProviderFactory
{
    private readonly IReadOnlyDictionary<string, IExternalAuthProvider> _providers;

    /// <summary>从依赖注入收集全部提供者并按平台键建索引</summary>
    public ExternalAuthProviderFactory(IEnumerable<IExternalAuthProvider> providers)
    {
        _providers = providers.ToDictionary(p => p.Key, StringComparer.OrdinalIgnoreCase);
    }

    /// <summary>按平台键解析提供者，键不存在时抛出 UnsupportedProvider</summary>
    public IExternalAuthProvider Resolve(string key)
    {
        if (_providers.TryGetValue(key, out var provider))
            return provider;

        throw new ExternalAuthException(ExternalAuthError.UnsupportedProvider, $"不支持的登录方式: {key}");
    }
}
