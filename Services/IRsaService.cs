using System.Security.Cryptography.X509Certificates;
using Microsoft.IdentityModel.Tokens;

namespace SecurityMasterProject.Services
{
    public interface IRsaService
    {
        // 1. Generation & Parameters
        string GenerateToken(string username);
        string GetPublicKeyAsJwks();
        string GetPublicCertificate();
        object GetKeyDetails();
        
        // 2. Token Validation
        bool ValidateWithJwks(string token, string modulus, string exponent);
        bool ValidateWithCertificate(string token, string base64Cert);
        bool ValidateWithPemFile(string token, string pemPath);

        // 3. Data Protection (Asymmetric)
        string Encrypt(string plainText);
        string Decrypt(string cipherText);

        // 4. Raw Data Signing
        string SignData(string data);
        bool VerifyData(string data, string signature);
    }
}
