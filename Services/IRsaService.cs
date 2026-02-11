using System.Security.Cryptography.X509Certificates;
using Microsoft.IdentityModel.Tokens;

namespace SecurityMasterProject.Services
{
    public interface IRsaService
    {
        // 1. Generation
        string GenerateToken(string username);
        
        // 2. Validation Methods
        bool ValidateWithJwks(string token, string modulus, string exponent);
        bool ValidateWithCertificate(string token, string base64Cert);
        bool ValidateWithPemFile(string token, string pemPath);
        
        // 3. Helpers
        string GetPublicKeyAsJwks();
        string GetPublicCertificate();
    }
}
