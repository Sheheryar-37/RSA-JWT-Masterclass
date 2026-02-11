using System;
using System.Collections.Generic;
using System.IdentityModel.Tokens.Jwt;
using System.IO;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.IdentityModel.Tokens;
using Newtonsoft.Json;
using SecurityMasterProject.Models;

namespace SecurityMasterProject.Services
{
    public class RsaService : IRsaService
    {
        // We generate a single RSA key pair for this demo
        // In reality, you'd store the Private Key in a Secure Vault (KeyVault/HSM)
        private readonly RSA _privateRsa;
        private readonly string _keyId = "masterclass-key-2026";

        public RsaService()
        {
            // Create a 2048-bit RSA key pair
            _privateRsa = RSA.Create(2048);
        }

        // --- SECTION 1: SIGNING (Tokenization) ---
        public string GenerateToken(string username)
        {
            var handler = new JwtSecurityTokenHandler();
            
            // SigningCredentials tells the library: "Use this Private Key to seal the token"
            var credentials = new SigningCredentials(
                new RsaSecurityKey(_privateRsa) { KeyId = _keyId }, 
                SecurityAlgorithms.RsaSha256
            );

            var descriptor = new SecurityTokenDescriptor
            {
                Subject = new ClaimsIdentity(new[] { new Claim(ClaimTypes.Name, username) }),
                Expires = DateTime.UtcNow.AddHours(1),
                Issuer = "SecurityMasterclass",
                Audience = "ProDevelopers",
                SigningCredentials = credentials
            };

            var token = handler.CreateToken(descriptor);
            return handler.WriteToken(token);
        }

        // --- SECTION 2: VALIDATION (Mode 1 - JWKS) ---
        public bool ValidateWithJwks(string token, string modulus, string exponent)
        {
            try
            {
                var handler = new JwtSecurityTokenHandler();
                
                // We manually recreate the Public Key from the raw math parameters (n and e)
                var rsaParams = new RSAParameters
                {
                    Modulus = Base64UrlEncoder.DecodeBytes(modulus),
                    Exponent = Base64UrlEncoder.DecodeBytes(exponent)
                };

                var validationParameters = new TokenValidationParameters
                {
                    ValidateIssuer = true,
                    ValidIssuer = "SecurityMasterclass",
                    ValidateAudience = true,
                    ValidAudience = "ProDevelopers",
                    ValidateLifetime = true,
                    // The "Secret" is the Public Key we just built
                    IssuerSigningKey = new RsaSecurityKey(rsaParams)
                };

                handler.ValidateToken(token, validationParameters, out _);
                return true;
            }
            catch { return false; }
        }

        // --- SECTION 3: VALIDATION (Mode 2 - Certificate) ---
        public bool ValidateWithCertificate(string token, string base64Cert)
        {
            try
            {
                var handler = new JwtSecurityTokenHandler();
                
                // Load the certificate from Base64 (x5c format)
                var cert = new X509Certificate2(Convert.FromBase64String(base64Cert));
                
                var validationParameters = new TokenValidationParameters
                {
                    ValidateIssuer = true,
                    ValidIssuer = "SecurityMasterclass",
                    // We extract the public key directly from the certificate's badge
                    IssuerSigningKey = new X509SecurityKey(cert)
                };

                handler.ValidateToken(token, validationParameters, out _);
                return true;
            }
            catch { return false; }
        }

        // --- SECTION 4: VALIDATION (Mode 3 - PEM File) ---
        public bool ValidateWithPemFile(string token, string pemPath)
        {
            try
            {
                var handler = new JwtSecurityTokenHandler();
                
                // Read the public key from a physical .pem file
                string pemContent = File.ReadAllText(pemPath);
                var rsa = RSA.Create();
                rsa.ImportFromPem(pemContent); // .NET 5+ feature

                var validationParameters = new TokenValidationParameters
                {
                    ValidateIssuer = true,
                    ValidIssuer = "SecurityMasterclass",
                    IssuerSigningKey = new RsaSecurityKey(rsa)
                };

                handler.ValidateToken(token, validationParameters, out _);
                return true;
            }
            catch { return false; }
        }

        // --- HELPERS ---
        public string GetPublicKeyAsJwks()
        {
            var parameters = _privateRsa.ExportParameters(false); // false = Public info only!
            
            var jwk = new JwkModel
            {
                Kid = _keyId,
                Kty = "RSA",
                Alg = "RS256",
                Use = "sig",
                N = Base64UrlEncoder.Encode(parameters.Modulus),
                E = Base64UrlEncoder.Encode(parameters.Exponent)
            };

            return JsonConvert.SerializeObject(new JsonWebKeySetModel { Keys = new List<JwkModel> { jwk } });
        }

        public string GetPublicCertificate()
        {
            // For a real app, you'd use a real Cert. For this demo, we can't easily self-sign 
            // a full X509 chain without external tools, so we return a placeholder instruction.
            return "BASE64_CERT_STRING_HERE";
        }
    }
}
