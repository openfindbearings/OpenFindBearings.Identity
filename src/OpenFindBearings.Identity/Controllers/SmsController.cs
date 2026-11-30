using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using OpenFindBearings.Identity.Constants;
using OpenFindBearings.Identity.Extensions;
using OpenFindBearings.Identity.Helpers;
using OpenFindBearings.Identity.Models.Requests;
using OpenFindBearings.Identity.Models.Responses;
using OpenFindBearings.Identity.Services.Interfaces;

namespace OpenFindBearings.Identity.Controllers
{
    [Route("api/[controller]")]
    [ApiController]
    public class SmsController : ControllerBase
    {
        private readonly ISmsCodeService _smsCodeService;
        private readonly ILogger<SmsController> _logger;

        public SmsController(
            ISmsCodeService smsCodeService,
            ILogger<SmsController> logger)
        {
            _smsCodeService = smsCodeService;
            _logger = logger;
        }

        [HttpPost("send-code")]
        [AllowAnonymous]
        // 改动说明（2026-11-30）：返回类型改为 ActionResult<ApiResponse<object>>——原 ActionResult<object>
        // 会把 helper 返回的 ActionResult 当成普通对象装箱，MVC 直接序列化 {result,value}、
        // 状态码恒 200，导致"每日上限/发送过频"的 400 与提示文案全部丢失（客户端误以为已发送）
        public async Task<ActionResult<ApiResponse<object>>> SendCode([FromBody] SendSmsCodeRequest request)
        {
            if (!ModelState.IsValid)
            {
                return ApiResponseHelper.BadRequest<object>(this, "参数错误");
            }

            // 2026-11-30 手机号治理：发码前归一为 E.164，与登录/建号使用同一口径
            if (!PhoneNumberHelper.TryNormalize(request.Phone, out var normalizedPhone))
            {
                return ApiResponseHelper.BadRequest<object>(this, "手机号格式不正确");
            }

            // 改动说明（2026-11-29 I-6）：type 原样透传且无白名单，攻击者换 type 即绕过"同号同类型 60 秒"限制；
            // 限定为实体定义的四类用途
            var allowedTypes = new[]
            {
                SmsCodeTypeConstants.Login,
                SmsCodeTypeConstants.Register,
                SmsCodeTypeConstants.Bind,
                SmsCodeTypeConstants.ResetPassword
            };
            if (!allowedTypes.Contains(request.Type))
            {
                return ApiResponseHelper.BadRequest<object>(this, "验证码类型无效");
            }

            var success = await _smsCodeService.SendAsync(normalizedPhone, request.Type);
            if (!success)
            {
                return ApiResponseHelper.BadRequest<object>(this, "发送过于频繁或今日次数已达上限，请稍后再试");
            }

            _logger.LogInformation("验证码已发送: Phone={Phone}, Type={Type}", normalizedPhone, request.Type);

            return ApiResponseHelper.Success<object>(this, null!, "验证码已发送");
        }
    }
}
