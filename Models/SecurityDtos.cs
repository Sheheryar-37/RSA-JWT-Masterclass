namespace SecurityMasterProject.Models
{
    public class SimpleTokenRequest
    {
        public string Token { get; set; } = string.Empty;
    }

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

    public class CertificateTokenRequest
    {
        public string Token { get; set; } = string.Empty;
        public string CertificateBase64 { get; set; } = string.Empty;
    }

    public class PemTokenRequest
    {
        public string Token { get; set; } = string.Empty;
        public string PemContent { get; set; } = string.Empty;
    }

    public class ExternalEncryptRequest
    {
        public string Data { get; set; } = string.Empty;
        public string Modulus { get; set; } = string.Empty;
        public string Exponent { get; set; } = string.Empty;
    }

    public class ExternalDecryptRequest
    {
        public string CipherText { get; set; } = string.Empty;
        public string PemPrivateKey { get; set; } = string.Empty;
    }

    public class SecureConsumeRequest
    {
        public string Token { get; set; } = string.Empty;
        public string CipherText { get; set; } = string.Empty;
    }

    // --- FLEXIBLE / CUSTOM API DTOs ---

    public class CustomTokenRequest
    {
        public string Algorithm { get; set; } = "RS256";                    // HS256, RS256, ES256
        public Dictionary<string, string> Claims { get; set; } = new();     // Custom claims (key-value)
        public Dictionary<string, string> Headers { get; set; } = new();    // Custom header values
    }

    public class CustomValidateRequest
    {
        public string Token { get; set; } = string.Empty;
        public string? Algorithm { get; set; }          // null = auto-detect from token header
        public string? PublicKeyPem { get; set; }       // PEM public key (for RS256/ES256)
        public string? Modulus { get; set; }            // JWKS 'n' (RSA only)
        public string? Exponent { get; set; }           // JWKS 'e' (RSA only)
        public string? HmacSecret { get; set; }        // Base64 HMAC secret (HS256 only)
    }

    public class CustomEncryptRequest
    {
        public string Data { get; set; } = string.Empty;
        public string Algorithm { get; set; } = "RSA-OAEP-256";  // RSA-OAEP-256, RSA-OAEP, RSA-PKCS1
    }

    public class CustomDecryptRequest
    {
        public string Data { get; set; } = string.Empty;
        public string Algorithm { get; set; } = "RSA-OAEP-256";  // RSA-OAEP-256, RSA-OAEP, RSA-PKCS1
    }
}
