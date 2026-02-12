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
}
