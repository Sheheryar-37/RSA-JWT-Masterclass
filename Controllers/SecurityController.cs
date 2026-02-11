using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Logging;
using SecurityMasterProject.Models;
using SecurityMasterProject.Services;

namespace SecurityMasterProject.Controllers
{
    [ApiController]
    [Route("api/[controller]")]
    public class SecurityController : ControllerBase
    {
        private readonly IRsaService _rsaService;
        private readonly ILogger<SecurityController> _logger;

        public SecurityController(IRsaService rsaService, ILogger<SecurityController> logger)
        {
            _rsaService = rsaService;
            _logger = logger;
            _logger.LogDebug("[{ClassName}] Initialized.", nameof(SecurityController));
        }

        // --- 1. JWT TOKEN OPERATIONS ---

        [HttpGet("generate")]
        public IActionResult GenerateToken(string username = "ProUser")
        {
            string methodName = nameof(GenerateToken);
            _logger.LogInformation("[{ClassName}.{MethodName}] HTTP GET called for: {Username}", nameof(SecurityController), methodName, username);
            var token = _rsaService.GenerateToken(username);
            return Ok(new TokenResponse { Token = token, ValidationMethod = "RSA-Signed" });
        }

        [HttpPost("validate/jwks")]
        public IActionResult ValidateJwks([FromBody] TokenRequest request)
        {
            string methodName = nameof(ValidateJwks);
            _logger.LogInformation("[{ClassName}.{MethodName}] HTTP POST called.", nameof(SecurityController), methodName);
            
            var isValid = _rsaService.ValidateWithJwks(request.Token, request.Modulus, request.Exponent);
            if (isValid) return Ok("Token is Mathematically Valid!");
            
            _logger.LogWarning("[{ClassName}.{MethodName}] Validation failed.", nameof(SecurityController), methodName);
            return Unauthorized("Invalid Signature or Exists!");
        }

        [HttpGet("jwks")]
        public IActionResult GetJwks()
        {
            string methodName = nameof(GetJwks);
            _logger.LogInformation("[{ClassName}.{MethodName}] HTTP GET called.", nameof(SecurityController), methodName);
            var jwks = _rsaService.GetPublicKeyAsJwks();
            return Content(jwks, "application/json");
        }

        // --- 2. ASYMMETRIC ENCRYPTION ---

        [HttpPost("encrypt")]
        public IActionResult Encrypt([FromBody] DataRequest request)
        {
            string methodName = nameof(Encrypt);
            _logger.LogInformation("[{ClassName}.{MethodName}] HTTP POST called for encryption.", nameof(SecurityController), methodName);
            var cipher = _rsaService.Encrypt(request.Data);
            return Ok(new { CipherText = cipher, Algorithm = "RSA-OAEP-256" });
        }

        [HttpPost("decrypt")]
        public IActionResult Decrypt([FromBody] DataRequest request)
        {
            string methodName = nameof(Decrypt);
            _logger.LogInformation("[{ClassName}.{MethodName}] HTTP POST called for decryption.", nameof(SecurityController), methodName);
            var plainText = _rsaService.Decrypt(request.Data);
            return Ok(new { PlainText = plainText });
        }

        // --- 3. DATA SIGNING ---

        [HttpPost("sign")]
        public IActionResult Sign([FromBody] DataRequest request)
        {
            string methodName = nameof(Sign);
            _logger.LogInformation("[{ClassName}.{MethodName}] HTTP POST called for signing.", nameof(SecurityController), methodName);
            var signature = _rsaService.SignData(request.Data);
            return Ok(new { Signature = signature, Data = request.Data });
        }

        [HttpPost("verify")]
        public IActionResult Verify([FromBody] VerificationRequest request)
        {
            string methodName = nameof(Verify);
            _logger.LogInformation("[{ClassName}.{MethodName}] HTTP POST called for verification.", nameof(SecurityController), methodName);
            var isValid = _rsaService.VerifyData(request.Data, request.Signature);
            return Ok(new { IsValid = isValid });
        }

        // --- 4. METADATA ---

        [HttpGet("key-info")]
        public IActionResult GetKeyInfo()
        {
            string methodName = nameof(GetKeyInfo);
            _logger.LogInformation("[{ClassName}.{MethodName}] HTTP GET called for key metadata.", nameof(SecurityController), methodName);
            var info = _rsaService.GetKeyDetails();
            return Ok(info);
        }
    }

    // --- MODELS ---

    public class TokenRequest
    {
        public string Token { get; set; } = string.Empty;
        public string Modulus { get; set; } = string.Empty;
        public string Exponent { get; set; } = string.Empty;
    }

    public class DataRequest
    {
        public string Data { get; set; } = string.Empty;
    }

    public class VerificationRequest
    {
        public string Data { get; set; } = string.Empty;
        public string Signature { get; set; } = string.Empty;
    }
}
