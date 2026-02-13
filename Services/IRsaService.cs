using System.Security.Cryptography.X509Certificates;
using Microsoft.IdentityModel.Tokens;

namespace SecurityMasterProject.Services
{
    public interface IRsaService
    {
        // 1. Generation & Parameters
        string GenerateToken(string username);
        string GenerateSelfContainedToken(string username);
        string GetPublicKeyAsJwks();
        string GetPublicCertificate();
        object GetKeyDetails();
        
        // 2. Token Validation
        bool ValidateToken(string token);
        bool ValidateWithJwks(string token, string modulus, string exponent);
        bool ValidateWithCertificate(string token, string base64Cert);
        bool ValidateWithPemFile(string token, string pemPath);
        bool ValidateWithPemContent(string token, string pemContent);

        // 3. Data Protection (Asymmetric)
        string Encrypt(string plainText);
        string EncryptWithExternalKey(string plainText, string modulus, string exponent);
        string Decrypt(string cipherText);
        string DecryptWithExternalKey(string cipherText, string pemPrivateKey);

        // 4. Combined Flow
        (bool isValid, string decryptedData, string subject) ValidateAndDecrypt(string token, string cipherText);

        // 5. Raw Data Signing
        string SignData(string data);
        bool VerifyData(string data, string signature);

        // 6. Flexible / Custom APIs (Multi-Algorithm)
        string GenerateCustomToken(string algorithm, Dictionary<string, string> claims, Dictionary<string, string> headers);
        (bool isValid, string message, string? subject) ValidateCustomToken(string token, string? algorithm, string? publicKeyPem, string? modulus, string? exponent, string? hmacSecret);
        string EncryptCustom(string plainText, string algorithm);
        string DecryptCustom(string cipherText, string algorithm);
    }
}
