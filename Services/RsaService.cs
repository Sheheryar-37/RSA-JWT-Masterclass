using System;
using System.Collections.Generic;
using System.IdentityModel.Tokens.Jwt;
using System.IO;
using System.Net.Http.Headers;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Microsoft.Extensions.Logging;
using Microsoft.IdentityModel.Tokens;
using Newtonsoft.Json;
using SecurityMasterProject.Models;

namespace SecurityMasterProject.Services
{
    public class RsaService : IRsaService
    {
        private readonly ILogger<RsaService> _logger;
        // We generate a single RSA key pair for this demo
        private readonly RSA _privateRsa;
        private readonly string _keyId = "masterclass-key-2026";
        private readonly string _issuer = "http://localhost:5031";

        public RsaService(ILogger<RsaService> logger)
        {
            _logger = logger;
            _logger.LogInformation("[{ClassName}.{MethodName}] Initializing: Generating 2048-bit RSA key pair.", nameof(RsaService), "Constructor");
            _privateRsa = RSA.Create(2048);
        }

        // --- SECTION 1: SIGNING (Tokenization) ---
        public string GenerateToken(string username)
        {
            string methodName = nameof(GenerateToken);
            _logger.LogInformation("[{ClassName}.{MethodName}] Generating JWT token for user: {Username}", nameof(RsaService), methodName, username);
            
            var handler = new JwtSecurityTokenHandler();
            var credentials = new SigningCredentials(
                new RsaSecurityKey(_privateRsa) { KeyId = _keyId }, 
                SecurityAlgorithms.RsaSha256
            );

            var descriptor = new SecurityTokenDescriptor
            {
                Subject = new ClaimsIdentity(new[] { new Claim(ClaimTypes.Name, username) }),
                Expires = DateTime.UtcNow.AddHours(1),
                Issuer = _issuer,
                Audience = "ProDevelopers",
                SigningCredentials = credentials
            };

            var token = handler.CreateToken(descriptor);
            var tokenString = handler.WriteToken(token);
            
            _logger.LogInformation("[{ClassName}.{MethodName}] Token successfully generated for user: {Username}", nameof(RsaService), methodName, username);
            return tokenString;
        }

        public string GenerateSelfContainedToken(string username)
        {
            string methodName = nameof(GenerateSelfContainedToken);
            _logger.LogInformation("[{ClassName}.{MethodName}] Generating Self-Contained JWT (with JWK header) for user: {Username}", nameof(RsaService), methodName, username);

            var handler = new JwtSecurityTokenHandler();
            var securityKey = new RsaSecurityKey(_privateRsa) { KeyId = _keyId };
            var credentials = new SigningCredentials(securityKey, SecurityAlgorithms.RsaSha256);

            // Create the JWK for the header
            var parameters = _privateRsa.ExportParameters(false);
            var jwkHeader = new Dictionary<string, object>
            {
                { "kty", "RSA" },
                { "use", "sig" },
                { "kid", _keyId },
                { "alg", "RS256" },
                { "n", Base64UrlEncoder.Encode(parameters.Modulus) },
                { "e", Base64UrlEncoder.Encode(parameters.Exponent) }
            };

            var header = new JwtHeader(credentials);
            header["jwk"] = jwkHeader;

            var payload = new JwtPayload(
                issuer: _issuer,
                audience: "ProDevelopers",
                claims: new[] { new Claim(ClaimTypes.Name, username) },
                notBefore: null,
                expires: DateTime.UtcNow.AddHours(1)
            );

            var token = new JwtSecurityToken(header, payload);
            var tokenString = handler.WriteToken(token);

            _logger.LogInformation("[{ClassName}.{MethodName}] Self-Contained Token generated successfully.", nameof(RsaService), methodName);
            return tokenString;
        }

        // --- SECTION 2: VALIDATION (Simple Mode - Internal Key) ---
        public bool ValidateToken(string token)
        {
            string methodName = nameof(ValidateToken);
            _logger.LogInformation("[{ClassName}.{MethodName}] Internal key validation requested.", nameof(RsaService), methodName);
            
            try
            {
                var handler = new JwtSecurityTokenHandler();
                var validationParameters = new TokenValidationParameters
                {
                    ValidateIssuer = true,
                    ValidIssuer = _issuer,
                    ValidateAudience = true,
                    ValidAudience = "ProDevelopers",
                    ValidateLifetime = true,
                    IssuerSigningKey = new RsaSecurityKey(_privateRsa)
                };

                var principal = handler.ValidateToken(token, validationParameters, out _);
                _logger.LogInformation("[{ClassName}.{MethodName}] Internal validation SUCCESS for Subject: {Subject}", nameof(RsaService), methodName, principal.Identity?.Name);
                return true;
            }
            catch (Exception ex)
            {
                _logger.LogWarning("[{ClassName}.{MethodName}] Internal validation FAILURE: {Message}", nameof(RsaService), methodName, ex.Message);
                return false;
            }
        }

        // --- SECTION 3: VALIDATION (Educational Mode - External JWKS) ---
        public bool ValidateWithJwks(string token, string modulus, string exponent)
        {
            string methodName = nameof(ValidateWithJwks);
            _logger.LogInformation("[{ClassName}.{MethodName}] Starting JWKS validation.", nameof(RsaService), methodName);
            
            try
            {
                var handler = new JwtSecurityTokenHandler();
                var rsaParams = new RSAParameters
                {
                    Modulus = Base64UrlEncoder.DecodeBytes(modulus),
                    Exponent = Base64UrlEncoder.DecodeBytes(exponent)
                };

                var validationParameters = new TokenValidationParameters
                {
                    ValidateIssuer = true,
                    ValidIssuer = _issuer,
                    ValidateAudience = true,
                    ValidAudience = "ProDevelopers",
                    ValidateLifetime = true,
                    IssuerSigningKey = new RsaSecurityKey(rsaParams)
                };

                var principal = handler.ValidateToken(token, validationParameters, out _);
                _logger.LogInformation("[{ClassName}.{MethodName}] JWKS validation SUCCESS for Subject: {Subject}", nameof(RsaService), methodName, principal.Identity?.Name);
                return true;
            }
            catch (Exception ex)
            {
                _logger.LogWarning("[{ClassName}.{MethodName}] JWKS validation FAILURE: {Message}", nameof(RsaService), methodName, ex.Message);
                return false;
            }
        }

        // --- SECTION 3: VALIDATION (Mode 2 - Certificate) ---
        public bool ValidateWithCertificate(string token, string base64Cert)
        {
            string methodName = nameof(ValidateWithCertificate);
            _logger.LogInformation("[{ClassName}.{MethodName}] Starting Certificate validation.", nameof(RsaService), methodName);
            
            try
            {
                var handler = new JwtSecurityTokenHandler();
                var cert = new X509Certificate2(Convert.FromBase64String(base64Cert));
                
                var validationParameters = new TokenValidationParameters
                {
                    ValidateIssuer = true,
                    ValidIssuer = _issuer,
                    IssuerSigningKey = new X509SecurityKey(cert)
                };

                var principal = handler.ValidateToken(token, validationParameters, out _);
                _logger.LogInformation("[{ClassName}.{MethodName}] Certificate validation SUCCESS for Subject: {Subject}", nameof(RsaService), methodName, principal.Identity?.Name);
                return true;
            }
            catch (Exception ex)
            {
                _logger.LogWarning("[{ClassName}.{MethodName}] Certificate validation FAILURE: {Message}", nameof(RsaService), methodName, ex.Message);
                return false;
            }
        }

        // --- SECTION 4: VALIDATION (Mode 3 - PEM File) ---
        public bool ValidateWithPemFile(string token, string pemPath)
        {
            string methodName = nameof(ValidateWithPemFile);
            _logger.LogInformation("[{ClassName}.{MethodName}] Starting PEM File validation.", nameof(RsaService), methodName);
            
            try
            {
                var handler = new JwtSecurityTokenHandler();
                string pemContent = File.ReadAllText(pemPath);
                var rsa = RSA.Create();
                rsa.ImportFromPem(pemContent);

                var validationParameters = new TokenValidationParameters
                {
                    ValidateIssuer = true,
                    ValidIssuer = _issuer,
                    IssuerSigningKey = new RsaSecurityKey(rsa)
                };

                var principal = handler.ValidateToken(token, validationParameters, out _);
                _logger.LogInformation("[{ClassName}.{MethodName}] PEM validation SUCCESS for Subject: {Subject}", nameof(RsaService), methodName, principal.Identity?.Name);
                return true;
            }
            catch (Exception ex)
            {
                _logger.LogWarning("[{ClassName}.{MethodName}] PEM validation FAILURE: {Message}", nameof(RsaService), methodName, ex.Message);
                return false;
            }
        }

        public bool ValidateWithPemContent(string token, string pemContent)
        {
            string methodName = nameof(ValidateWithPemContent);
            _logger.LogInformation("[{ClassName}.{MethodName}] Starting PEM Content validation.", nameof(RsaService), methodName);
            
            try
            {
                var handler = new JwtSecurityTokenHandler();
                var rsa = RSA.Create();
                rsa.ImportFromPem(pemContent);

                var validationParameters = new TokenValidationParameters
                {
                    ValidateIssuer = true,
                    ValidIssuer = _issuer,
                    IssuerSigningKey = new RsaSecurityKey(rsa)
                };

                var principal = handler.ValidateToken(token, validationParameters, out _);
                _logger.LogInformation("[{ClassName}.{MethodName}] PEM validation SUCCESS for Subject: {Subject}", nameof(RsaService), methodName, principal.Identity?.Name);
                return true;
            }
            catch (Exception ex)
            {
                _logger.LogWarning("[{ClassName}.{MethodName}] PEM validation FAILURE: {Message}", nameof(RsaService), methodName, ex.Message);
                return false;
            }
        }

        // --- SECTION 5: DATA PROTECTION (Asymmetric Encryption) ---
        public string Encrypt(string plainText)
        {
            string methodName = nameof(Encrypt);
            _logger.LogInformation("[{ClassName}.{MethodName}] Encrypting data using Public Key.", nameof(RsaService), methodName);
            try 
            {
                byte[] data = Encoding.UTF8.GetBytes(plainText);
                byte[] encryptedData = _privateRsa.Encrypt(data, RSAEncryptionPadding.OaepSHA256);
                return Convert.ToBase64String(encryptedData);
            }
            catch (Exception ex)
            {
                _logger.LogError("[{ClassName}.{MethodName}] Encryption failed: {Message}", nameof(RsaService), methodName, ex.Message);
                throw;
            }
        }

        public string EncryptWithExternalKey(string plainText, string modulus, string exponent)
        {
            string methodName = nameof(EncryptWithExternalKey);
            _logger.LogInformation("[{ClassName}.{MethodName}] Encrypting data using External Public Key.", nameof(RsaService), methodName);
            try 
            {
                using var rsa = RSA.Create();
                rsa.ImportParameters(new RSAParameters
                {
                    Modulus = Base64UrlEncoder.DecodeBytes(modulus),
                    Exponent = Base64UrlEncoder.DecodeBytes(exponent)
                });

                byte[] data = Encoding.UTF8.GetBytes(plainText);
                byte[] encryptedData = rsa.Encrypt(data, RSAEncryptionPadding.OaepSHA256);
                return Convert.ToBase64String(encryptedData);
            }
            catch (Exception ex)
            {
                _logger.LogError("[{ClassName}.{MethodName}] External Encryption failed: {Message}", nameof(RsaService), methodName, ex.Message);
                throw;
            }
        }

        public string Decrypt(string cipherText)
        {
            string methodName = nameof(Decrypt);
            _logger.LogInformation("[{ClassName}.{MethodName}] Decrypting data using Private Key.", nameof(RsaService), methodName);
            try 
            {
                byte[] data = Convert.FromBase64String(cipherText);
                byte[] decryptedData = _privateRsa.Decrypt(data, RSAEncryptionPadding.OaepSHA256);
                return Encoding.UTF8.GetString(decryptedData);
            }
            catch (Exception ex)
            {
                _logger.LogError("[{ClassName}.{MethodName}] Decryption failed: {Message}", nameof(RsaService), methodName, ex.Message);
                throw;
            }
        }

        // Educational: Decrypt data using an external PEM private key.
        // This is the counterpart to EncryptWithExternalKey.
        // Scenario: Bob encrypted data with Alice's public key. Alice uses her private key (PEM) to decrypt it.
        public string DecryptWithExternalKey(string cipherText, string pemPrivateKey)
        {
            string methodName = nameof(DecryptWithExternalKey);
            _logger.LogInformation("[{ClassName}.{MethodName}] Decrypting data using External PEM Private Key.", nameof(RsaService), methodName);
            try
            {
                using var rsa = RSA.Create();
                rsa.ImportFromPem(pemPrivateKey);

                byte[] data = Convert.FromBase64String(cipherText);
                byte[] decryptedData = rsa.Decrypt(data, RSAEncryptionPadding.OaepSHA256);
                return Encoding.UTF8.GetString(decryptedData);
            }
            catch (Exception ex)
            {
                _logger.LogError("[{ClassName}.{MethodName}] External Decryption failed: {Message}", nameof(RsaService), methodName, ex.Message);
                throw;
            }
        }

        // --- SECTION 6: COMBINED FLOW ---
        public (bool isValid, string decryptedData, string subject) ValidateAndDecrypt(string token, string cipherText)
        {
            string methodName = nameof(ValidateAndDecrypt);
            _logger.LogInformation("[{ClassName}.{MethodName}] Starting integrated Validation & Decryption.", nameof(RsaService), methodName);
            
            try
            {
                // 1. Validate Identity (Token)
                var handler = new JwtSecurityTokenHandler();
                var validationParameters = new TokenValidationParameters
                {
                    ValidateIssuer = true,
                    ValidIssuer = _issuer,
                    ValidateAudience = true,
                    ValidAudience = "ProDevelopers",
                    ValidateLifetime = true,
                    IssuerSigningKey = new RsaSecurityKey(_privateRsa) // Server validates its own token
                };

                var principal = handler.ValidateToken(token, validationParameters, out _);
                string subject = principal.Identity?.Name ?? "Unknown";
                _logger.LogInformation("[{ClassName}.{MethodName}] Identity Verified: {Subject}", nameof(RsaService), methodName, subject);

                // 2. Decrypt Content
                string decryptedData = Decrypt(cipherText);
                _logger.LogInformation("[{ClassName}.{MethodName}] Data Decrypted successfully.", nameof(RsaService), methodName);

                return (true, decryptedData, subject);
            }
            catch (Exception ex)
            {
                _logger.LogWarning("[{ClassName}.{MethodName}] Flow failed: {Message}", nameof(RsaService), methodName, ex.Message);
                return (false, string.Empty, string.Empty);
            }
        }

        // --- SECTION 7: RAW DATA SIGNING ---
        public string SignData(string data)
        {
            string methodName = nameof(SignData);
            _logger.LogInformation("[{ClassName}.{MethodName}] Signing raw data.", nameof(RsaService), methodName);
            try 
            {
                byte[] dataBytes = Encoding.UTF8.GetBytes(data);
                byte[] signature = _privateRsa.SignData(dataBytes, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                return Convert.ToBase64String(signature);
            }
            catch (Exception ex)
            {
                _logger.LogError("[{ClassName}.{MethodName}] Signing failed: {Message}", nameof(RsaService), methodName, ex.Message);
                throw;
            }
        }

        public bool VerifyData(string data, string signature)
        {
            string methodName = nameof(VerifyData);
            _logger.LogInformation("[{ClassName}.{MethodName}] Verifying signature.", nameof(RsaService), methodName);
            try 
            {
                byte[] dataBytes = Encoding.UTF8.GetBytes(data);
                byte[] signatureBytes = Convert.FromBase64String(signature);
                bool isValid = _privateRsa.VerifyData(dataBytes, signatureBytes, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                _logger.LogInformation("[{ClassName}.{MethodName}] Signature verification result: {IsValid}", nameof(RsaService), methodName, isValid);
                return isValid;
            }
            catch (Exception ex)
            {
                _logger.LogWarning("[{ClassName}.{MethodName}] Verification errored: {Message}", nameof(RsaService), methodName, ex.Message);
                return false;
            }
        }

        // --- HELPERS ---
        public string GetPublicKeyAsJwks()
        {
            string methodName = nameof(GetPublicKeyAsJwks);
            _logger.LogInformation("[{ClassName}.{MethodName}] Exporting Key as JWKS.", nameof(RsaService), methodName);
            
            var parameters = _privateRsa.ExportParameters(false);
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

        public object GetKeyDetails()
        {
            string methodName = nameof(GetKeyDetails);
            _logger.LogInformation("[{ClassName}.{MethodName}] Fetching technical key details.", nameof(RsaService), methodName);
            
            return new 
            {
                Algorithm = _privateRsa.SignatureAlgorithm,
                KeySize = _privateRsa.KeySize,
                KeyId = _keyId,
                HasPrivateKey = true, // We have it in memory
                LegalKeySizes = _privateRsa.LegalKeySizes
            };
        }

        public string GetPublicCertificate()
        {
            string methodName = nameof(GetPublicCertificate);
            _logger.LogInformation("[{ClassName}.{MethodName}] Exporting RSA public key in PEM format.", nameof(RsaService), methodName);

            // Export the public key parameters and create a new RSA instance with only the public key
            var publicParameters = _privateRsa.ExportParameters(false);
            using var publicRsa = RSA.Create();
            publicRsa.ImportParameters(publicParameters);

            // Export as SubjectPublicKeyInfo PEM (standard format for jwt.io, OpenSSL, etc.)
            var publicKeyBytes = publicRsa.ExportSubjectPublicKeyInfo();
            var pemString = "-----BEGIN PUBLIC KEY-----\n" +
                            Convert.ToBase64String(publicKeyBytes, Base64FormattingOptions.InsertLineBreaks) +
                            "\n-----END PUBLIC KEY-----";

            return pemString;
        }
    }
}
