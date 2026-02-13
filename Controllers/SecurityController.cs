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

        [HttpGet("generate-self-contained")]
        public IActionResult GenerateSelfContainedToken(string username = "ProUser")
        {
            string methodName = nameof(GenerateSelfContainedToken);
            _logger.LogInformation("[{ClassName}.{MethodName}] HTTP GET called for self-contained token: {Username}", nameof(SecurityController), methodName, username);
            var token = _rsaService.GenerateSelfContainedToken(username);
            return Ok(new TokenResponse { Token = token, ValidationMethod = "RSA-Signed-SelfContained (JWK Header)" });
        }

        [HttpPost("validate")]
        public IActionResult ValidateToken([FromBody] SimpleTokenRequest request)
        {
            string methodName = nameof(ValidateToken);
            _logger.LogInformation("[{ClassName}.{MethodName}] HTTP POST called for simple validation.", nameof(SecurityController), methodName);
            
            var isValid = _rsaService.ValidateToken(request.Token);
            if (isValid) 
                return Ok(new { IsValid = true, Message = "Token is valid and issued by this server." });
            
            return Unauthorized(new { IsValid = false, Message = "Token is invalid or expired." });
        }

        [HttpPost("validate/jwks")]
        public IActionResult ValidateJwks([FromBody] TokenRequest request)
        {
            string methodName = nameof(ValidateJwks);
            _logger.LogInformation("[{ClassName}.{MethodName}] HTTP POST called for JWKS validation.", nameof(SecurityController), methodName);
            
            var isValid = _rsaService.ValidateWithJwks(request.Token, request.Modulus, request.Exponent);
            if (isValid) 
                return Ok(new { IsValid = true, Message = "Token is mathematically valid!" });
            
            _logger.LogWarning("[{ClassName}.{MethodName}] JWKS Validation failed.", nameof(SecurityController), methodName);
            return Unauthorized(new { IsValid = false, Message = "Signature verification failed." });
        }

        [HttpPost("validate/certificate")]
        public IActionResult ValidateCertificate([FromBody] CertificateTokenRequest request)
        {
            string methodName = nameof(ValidateCertificate);
            _logger.LogInformation("[{ClassName}.{MethodName}] HTTP POST called for Certificate validation.", nameof(SecurityController), methodName);
            
            var isValid = _rsaService.ValidateWithCertificate(request.Token, request.CertificateBase64);
            if (isValid) 
                return Ok(new { IsValid = true, Message = "Token is valid according to the provided Certificate!" });
            
            return Unauthorized(new { IsValid = false, Message = "Certificate signature verification failed." });
        }

        [HttpPost("validate/pem")]
        public IActionResult ValidatePem([FromBody] PemTokenRequest request)
        {
            string methodName = nameof(ValidatePem);
            _logger.LogInformation("[{ClassName}.{MethodName}] HTTP POST called for PEM validation.", nameof(SecurityController), methodName);
            
            var isValid = _rsaService.ValidateWithPemContent(request.Token, request.PemContent);
            if (isValid) 
                return Ok(new { IsValid = true, Message = "Token is valid according to the provided PEM key!" });
            
            return Unauthorized(new { IsValid = false, Message = "PEM signature verification failed." });
        }

        [HttpGet("jwks")]
        public IActionResult GetJwks()
        {
            string methodName = nameof(GetJwks);
            _logger.LogInformation("[{ClassName}.{MethodName}] HTTP GET called for JWKS.", nameof(SecurityController), methodName);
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
            try
            {
                var plainText = _rsaService.Decrypt(request.Data);
                return Ok(new { PlainText = plainText });
            }
            catch (Exception ex)
            {
                _logger.LogError("[{ClassName}.{MethodName}] Decryption failed.", nameof(SecurityController), methodName);
                return BadRequest(new { Error = "Decryption failed", Message = ex.Message });
            }
        }

        [HttpPost("decrypt-external")]
        public IActionResult DecryptExternal([FromBody] ExternalDecryptRequest request)
        {
            string methodName = nameof(DecryptExternal);
            _logger.LogInformation("[{ClassName}.{MethodName}] HTTP POST for external decryption using PEM private key.", nameof(SecurityController), methodName);
            try
            {
                var plainText = _rsaService.DecryptWithExternalKey(request.CipherText, request.PemPrivateKey);
                return Ok(new { PlainText = plainText, KeySource = "External PEM Private Key" });
            }
            catch (Exception ex)
            {
                _logger.LogError("[{ClassName}.{MethodName}] External decryption failed.", nameof(SecurityController), methodName);
                return BadRequest(new { Error = "External decryption failed", Message = ex.Message });
            }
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

        [HttpPost("encrypt-external")]
        public IActionResult EncryptExternal([FromBody] ExternalEncryptRequest request)
        {
            string methodName = nameof(EncryptExternal);
            _logger.LogInformation("[{ClassName}.{MethodName}] HTTP POST for external encryption simulation.", nameof(SecurityController), methodName);
            var cipher = _rsaService.EncryptWithExternalKey(request.Data, request.Modulus, request.Exponent);
            return Ok(new { CipherText = cipher, TargetKeyId = "JWK-Manual-Input" });
        }

        [HttpPost("secure-consume")]
        public IActionResult SecureConsume([FromBody] SecureConsumeRequest request)
        {
            string methodName = nameof(SecureConsume);
            _logger.LogInformation("[{ClassName}.{MethodName}] HTTP POST for integrated Security Flow.", nameof(SecurityController), methodName);
            
            var (isValid, decryptedData, subject) = _rsaService.ValidateAndDecrypt(request.Token, request.CipherText);
            
            if (isValid)
            {
                return Ok(new 
                { 
                    Status = "Success",
                    Identity = subject,
                    SecretData = decryptedData 
                });
            }

            return Unauthorized(new { Status = "Access Denied", Message = "Identity verification failed or decryption failed." });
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

        [HttpGet("public-key")]
        public IActionResult GetPublicKey()
        {
            string methodName = nameof(GetPublicKey);
            _logger.LogInformation("[{ClassName}.{MethodName}] HTTP GET called for PEM public key export.", nameof(SecurityController), methodName);
            var pem = _rsaService.GetPublicCertificate();
            return Ok(new { PublicKeyPem = pem, Format = "PEM (SubjectPublicKeyInfo)", Usage = "Paste into jwt.io or any RSA verifier" });
        }

        // --- 6. FLEXIBLE / CUSTOM APIs (Multi-Algorithm) ---

        [HttpPost("generate-custom")]
        public IActionResult GenerateCustomToken([FromBody] CustomTokenRequest request)
        {
            string methodName = nameof(GenerateCustomToken);
            _logger.LogInformation("[{ClassName}.{MethodName}] HTTP POST for custom token generation. Algorithm: {Algorithm}", nameof(SecurityController), methodName, request.Algorithm);
            try
            {
                var token = _rsaService.GenerateCustomToken(request.Algorithm, request.Claims, request.Headers);
                return Ok(new { Token = token, Algorithm = request.Algorithm, ClaimsCount = request.Claims.Count, HeadersCount = request.Headers.Count });
            }
            catch (Exception ex)
            {
                _logger.LogError("[{ClassName}.{MethodName}] Custom token generation failed.", nameof(SecurityController), methodName);
                return BadRequest(new { Error = "Token generation failed", Message = ex.Message });
            }
        }

        [HttpPost("validate-custom")]
        public IActionResult ValidateCustomToken([FromBody] CustomValidateRequest request)
        {
            string methodName = nameof(ValidateCustomToken);
            _logger.LogInformation("[{ClassName}.{MethodName}] HTTP POST for custom token validation.", nameof(SecurityController), methodName);
            try
            {
                var (isValid, message, subject) = _rsaService.ValidateCustomToken(
                    request.Token, request.Algorithm, request.PublicKeyPem,
                    request.Modulus, request.Exponent, request.HmacSecret);
                return Ok(new { IsValid = isValid, Message = message, Subject = subject });
            }
            catch (Exception ex)
            {
                _logger.LogError("[{ClassName}.{MethodName}] Custom validation failed.", nameof(SecurityController), methodName);
                return BadRequest(new { Error = "Validation failed", Message = ex.Message });
            }
        }

        [HttpPost("encrypt-custom")]
        public IActionResult EncryptCustom([FromBody] CustomEncryptRequest request)
        {
            string methodName = nameof(EncryptCustom);
            _logger.LogInformation("[{ClassName}.{MethodName}] HTTP POST for custom encryption. Padding: {Algorithm}", nameof(SecurityController), methodName, request.Algorithm);
            try
            {
                var cipherText = _rsaService.EncryptCustom(request.Data, request.Algorithm);
                return Ok(new { CipherText = cipherText, Padding = request.Algorithm });
            }
            catch (Exception ex)
            {
                _logger.LogError("[{ClassName}.{MethodName}] Custom encryption failed.", nameof(SecurityController), methodName);
                return BadRequest(new { Error = "Encryption failed", Message = ex.Message });
            }
        }

        [HttpPost("decrypt-custom")]
        public IActionResult DecryptCustom([FromBody] CustomDecryptRequest request)
        {
            string methodName = nameof(DecryptCustom);
            _logger.LogInformation("[{ClassName}.{MethodName}] HTTP POST for custom decryption. Padding: {Algorithm}", nameof(SecurityController), methodName, request.Algorithm);
            try
            {
                var plainText = _rsaService.DecryptCustom(request.Data, request.Algorithm);
                return Ok(new { PlainText = plainText, Padding = request.Algorithm });
            }
            catch (Exception ex)
            {
                _logger.LogError("[{ClassName}.{MethodName}] Custom decryption failed.", nameof(SecurityController), methodName);
                return BadRequest(new { Error = "Decryption failed", Message = ex.Message });
            }
        }
    }
}
