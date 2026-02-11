using Microsoft.AspNetCore.Mvc;
using SecurityMasterProject.Models;
using SecurityMasterProject.Services;

namespace SecurityMasterProject.Controllers
{
    [ApiController]
    [Route("api/[controller]")]
    public class SecurityController : ControllerBase
    {
        private readonly IRsaService _rsaService;

        public SecurityController(IRsaService rsaService)
        {
            _rsaService = rsaService;
        }

        // 1. Generate a JWT Token
        [HttpGet("generate")]
        public IActionResult GenerateToken(string username = "ProUser")
        {
            var token = _rsaService.GenerateToken(username);
            return Ok(new TokenResponse { Token = token, ValidationMethod = "RSA-Signed" });
        }

        // 2. Validate using JWKS (The E and N way)
        [HttpPost("validate/jwks")]
        public IActionResult ValidateJwks([FromBody] TokenRequest request)
        {
            // In a real JWKS flow, you would fetch these from the /.well-known/jwks.json endpoint
            // For the demo, we pass them manually so you can see the "math" working.
            var isValid = _rsaService.ValidateWithJwks(request.Token, request.Modulus, request.Exponent);
            return isValid ? Ok("Token is Mathematically Valid!") : Unauthorized("Invalid Signature or Exists!");
        }

        // 3. Get the Public Key (JWKS format)
        [HttpGet("jwks")]
        public IActionResult GetJwks()
        {
            var jwks = _rsaService.GetPublicKeyAsJwks();
            return Content(jwks, "application/json");
        }
    }

    public class TokenRequest
    {
        public string Token { get; set; }
        public string Modulus { get; set; }
        public string Exponent { get; set; }
    }
}
