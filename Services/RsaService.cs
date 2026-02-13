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

        // --- RSA Key Pair (Asymmetric: Sign + Encrypt) ---
        private readonly RSA _privateRsa;
        private readonly string _keyId = "masterclass-key-2026";
        private readonly string _issuer = "http://localhost:5031";

        // --- ECDSA Key Pair (Asymmetric: Sign only, NO encryption) ---
        private readonly ECDsa _ecDsa;
        private readonly string _ecKeyId = "masterclass-ec-key-2026";

        // --- HMAC Shared Secret (Symmetric: Same key for Sign + Verify) ---
        private readonly byte[] _hmacSecret;
        private readonly string _hmacKeyId = "masterclass-hmac-key-2026";

        public RsaService(ILogger<RsaService> logger)
        {
            _logger = logger;
            _logger.LogInformation("[{ClassName}.{MethodName}] Initializing: Generating keys for HS256, RS256, and ES256.", nameof(RsaService), "Constructor");

            // ============================================================
            // 1. RSA 2048-bit Key Pair (for RS256 signing + encryption)
            // ============================================================
            _privateRsa = RSA.Create(2048);
            LogRsaKeys();

            // ============================================================
            // 2. ECDSA P-256 Key Pair (for ES256 signing only)
            // ============================================================
            _ecDsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            LogEcdsaKeys();

            // ============================================================
            // 3. HMAC 256-bit Shared Secret (for HS256 signing)
            // ============================================================
            _hmacSecret = new byte[32]; // 256 bits
            RandomNumberGenerator.Fill(_hmacSecret);
            LogHmacKey();

            _logger.LogInformation("[{ClassName}.{MethodName}] All three key types generated successfully.", nameof(RsaService), "Constructor");
        }

        // --- KEY LOGGING HELPERS (Educational: logs all key material) ---

        private void LogRsaKeys()
        {
            var rsaParams = _privateRsa.ExportParameters(false); // public only
            var n = Base64UrlEncoder.Encode(rsaParams.Modulus);
            var e = Base64UrlEncoder.Encode(rsaParams.Exponent);

            // Private Key PEM (PKCS#8 - universal format)
            var privateKeyPem = ExportRsaPrivateKeyPem();
            // Public Key PEM (SubjectPublicKeyInfo - universal format)
            var publicKeyPem = GetPublicCertificate();
            // Public Key Base64 only (no PEM headers - like your other project stores it)
            var publicKeyBase64 = Convert.ToBase64String(_privateRsa.ExportSubjectPublicKeyInfo());

            _logger.LogInformation("[{ClassName}] === RSA KEY DETAILS (RS256) ===", nameof(RsaService));
            _logger.LogInformation("[{ClassName}] RSA Private Key (PEM - PKCS#8 format):\n{PrivateKey}", nameof(RsaService), privateKeyPem);
            _logger.LogInformation("[{ClassName}] RSA Public Key (PEM - SubjectPublicKeyInfo):\n{PublicKey}", nameof(RsaService), publicKeyPem);
            _logger.LogInformation("[{ClassName}] RSA Public Key (Base64 only, no headers): {Base64}", nameof(RsaService), publicKeyBase64);
            _logger.LogInformation("[{ClassName}] RSA JWKS: kid={Kid}, n={N}, e={E}", nameof(RsaService), _keyId, n, e);
        }

        private void LogEcdsaKeys()
        {
            var ecParams = _ecDsa.ExportParameters(false); // public only
            var x = Base64UrlEncoder.Encode(ecParams.Q.X!);
            var y = Base64UrlEncoder.Encode(ecParams.Q.Y!);

            // Private Key PEM (PKCS#8)
            var ecPrivatePem = "-----BEGIN PRIVATE KEY-----\n" +
                Convert.ToBase64String(_ecDsa.ExportPkcs8PrivateKey(), Base64FormattingOptions.InsertLineBreaks) +
                "\n-----END PRIVATE KEY-----";
            // Private Key Base64 only (PKCS#8, like your other project)
            var ecPrivateBase64 = Convert.ToBase64String(_ecDsa.ExportPkcs8PrivateKey());
            // Public Key PEM (SubjectPublicKeyInfo)
            var ecPublicPem = "-----BEGIN PUBLIC KEY-----\n" +
                Convert.ToBase64String(_ecDsa.ExportSubjectPublicKeyInfo(), Base64FormattingOptions.InsertLineBreaks) +
                "\n-----END PUBLIC KEY-----";
            // Public Key Base64 only (like your other project)
            var ecPublicBase64 = Convert.ToBase64String(_ecDsa.ExportSubjectPublicKeyInfo());

            _logger.LogInformation("[{ClassName}] === ECDSA KEY DETAILS (ES256 / P-256) ===", nameof(RsaService));
            _logger.LogInformation("[{ClassName}] ECDSA Private Key (PEM - PKCS#8):\n{PrivateKey}", nameof(RsaService), ecPrivatePem);
            _logger.LogInformation("[{ClassName}] ECDSA Private Key (Base64 only - PKCS#8): {Base64}", nameof(RsaService), ecPrivateBase64);
            _logger.LogInformation("[{ClassName}] ECDSA Public Key (PEM - SubjectPublicKeyInfo):\n{PublicKey}", nameof(RsaService), ecPublicPem);
            _logger.LogInformation("[{ClassName}] ECDSA Public Key (Base64 only): {Base64}", nameof(RsaService), ecPublicBase64);
            _logger.LogInformation("[{ClassName}] ECDSA JWKS: kid={Kid}, crv=P-256, x={X}, y={Y}", nameof(RsaService), _ecKeyId, x, y);
        }

        private void LogHmacKey()
        {
            var hmacBase64 = Convert.ToBase64String(_hmacSecret);
            _logger.LogInformation("[{ClassName}] === HMAC KEY DETAILS (HS256) ===", nameof(RsaService));
            _logger.LogInformation("[{ClassName}] HMAC Shared Secret (Base64): {Secret}", nameof(RsaService), hmacBase64);
            _logger.LogWarning("[{ClassName}] ⚠️ HMAC is symmetric: the SAME secret is used for signing AND verifying. NEVER share this in production.", nameof(RsaService));
        }

        private string ExportRsaPrivateKeyPem()
        {
            var privateKeyBytes = _privateRsa.ExportPkcs8PrivateKey();
            return "-----BEGIN PRIVATE KEY-----\n" +
                Convert.ToBase64String(privateKeyBytes, Base64FormattingOptions.InsertLineBreaks) +
                "\n-----END PRIVATE KEY-----";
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

        // --- SECTION 8: FLEXIBLE / CUSTOM APIs (Multi-Algorithm) ---

        /// <summary>
        /// Generate a JWT signed with the specified algorithm (HS256, RS256, ES256).
        /// Allows custom claims and header values.
        /// </summary>
        public string GenerateCustomToken(string algorithm, Dictionary<string, string> claims, Dictionary<string, string> headers)
        {
            string methodName = nameof(GenerateCustomToken);
            _logger.LogInformation("[{ClassName}.{MethodName}] Generating custom token with algorithm: {Algorithm}", nameof(RsaService), methodName, algorithm);

            var handler = new JwtSecurityTokenHandler();
            SigningCredentials credentials;

            switch (algorithm.ToUpperInvariant())
            {
                case "HS256":
                    var hmacKey = new SymmetricSecurityKey(_hmacSecret) { KeyId = _hmacKeyId };
                    credentials = new SigningCredentials(hmacKey, SecurityAlgorithms.HmacSha256);
                    break;

                case "RS256":
                    credentials = new SigningCredentials(
                        new RsaSecurityKey(_privateRsa) { KeyId = _keyId },
                        SecurityAlgorithms.RsaSha256
                    );
                    break;

                case "ES256":
                    credentials = new SigningCredentials(
                        new ECDsaSecurityKey(_ecDsa) { KeyId = _ecKeyId },
                        SecurityAlgorithms.EcdsaSha256
                    );
                    break;

                default:
                    throw new ArgumentException($"Unsupported algorithm: {algorithm}. Supported: HS256, RS256, ES256");
            }

            // Build claims
            var claimsList = new List<Claim>();
            foreach (var kvp in claims)
            {
                claimsList.Add(new Claim(kvp.Key, kvp.Value));
            }

            var descriptor = new SecurityTokenDescriptor
            {
                Subject = new ClaimsIdentity(claimsList),
                Expires = DateTime.UtcNow.AddHours(1),
                Issuer = _issuer,
                Audience = "ProDevelopers",
                SigningCredentials = credentials
            };

            var token = handler.CreateToken(descriptor);
            var jwtToken = token as JwtSecurityToken;

            // Add custom headers if provided
            if (jwtToken != null && headers.Count > 0)
            {
                foreach (var kvp in headers)
                {
                    jwtToken.Header[kvp.Key] = kvp.Value;
                }
            }

            var tokenString = handler.WriteToken(token);
            _logger.LogInformation("[{ClassName}.{MethodName}] Custom {Algorithm} token generated. Claims count: {ClaimsCount}", nameof(RsaService), methodName, algorithm, claims.Count);
            return tokenString;
        }

        /// <summary>
        /// Validate a JWT with flexible key options.
        /// - If algorithm is null, auto-detects from token header.
        /// - If no key is provided, uses internal key matching the algorithm.
        /// - Supports PEM public key, JWKS (n+e for RSA), and HMAC secret.
        /// </summary>
        public (bool isValid, string message, string? subject) ValidateCustomToken(
            string token, string? algorithm, string? publicKeyPem, string? modulus, string? exponent, string? hmacSecret)
        {
            string methodName = nameof(ValidateCustomToken);

            try
            {
                var handler = new JwtSecurityTokenHandler();
                var jwtToken = handler.ReadJwtToken(token);

                // Auto-detect algorithm from token if not provided
                string algo = algorithm ?? jwtToken.Header.Alg;
                _logger.LogInformation("[{ClassName}.{MethodName}] Validating token with algorithm: {Algorithm} (auto-detected: {AutoDetected})", 
                    nameof(RsaService), methodName, algo, algorithm == null);

                SecurityKey signingKey;

                switch (algo.ToUpperInvariant())
                {
                    case "HS256":
                        if (!string.IsNullOrEmpty(hmacSecret))
                        {
                            // User provided their own HMAC secret
                            signingKey = new SymmetricSecurityKey(Convert.FromBase64String(hmacSecret));
                            _logger.LogInformation("[{ClassName}.{MethodName}] Using user-provided HMAC secret.", nameof(RsaService), methodName);
                        }
                        else
                        {
                            // Use internal HMAC secret
                            signingKey = new SymmetricSecurityKey(_hmacSecret);
                            _logger.LogInformation("[{ClassName}.{MethodName}] Using internal HMAC secret.", nameof(RsaService), methodName);
                        }
                        break;

                    case "RS256":
                        if (!string.IsNullOrEmpty(publicKeyPem))
                        {
                            // User provided PEM public key
                            var rsa = RSA.Create();
                            rsa.ImportFromPem(publicKeyPem);
                            signingKey = new RsaSecurityKey(rsa);
                            _logger.LogInformation("[{ClassName}.{MethodName}] Using user-provided RSA PEM public key.", nameof(RsaService), methodName);
                        }
                        else if (!string.IsNullOrEmpty(modulus) && !string.IsNullOrEmpty(exponent))
                        {
                            // User provided JWKS (n + e)
                            var rsaParams = new RSAParameters
                            {
                                Modulus = Base64UrlEncoder.DecodeBytes(modulus),
                                Exponent = Base64UrlEncoder.DecodeBytes(exponent)
                            };
                            signingKey = new RsaSecurityKey(rsaParams);
                            _logger.LogInformation("[{ClassName}.{MethodName}] Using user-provided JWKS (n, e) values.", nameof(RsaService), methodName);
                        }
                        else
                        {
                            // Use internal RSA key
                            signingKey = new RsaSecurityKey(_privateRsa);
                            _logger.LogInformation("[{ClassName}.{MethodName}] Using internal RSA key.", nameof(RsaService), methodName);
                        }
                        break;

                    case "ES256":
                        if (!string.IsNullOrEmpty(publicKeyPem))
                        {
                            // User provided PEM public key for ECDSA
                            var ec = ECDsa.Create();
                            ec.ImportFromPem(publicKeyPem);
                            signingKey = new ECDsaSecurityKey(ec);
                            _logger.LogInformation("[{ClassName}.{MethodName}] Using user-provided ECDSA PEM public key.", nameof(RsaService), methodName);
                        }
                        else
                        {
                            // Use internal ECDSA key
                            signingKey = new ECDsaSecurityKey(_ecDsa);
                            _logger.LogInformation("[{ClassName}.{MethodName}] Using internal ECDSA key.", nameof(RsaService), methodName);
                        }
                        break;

                    default:
                        return (false, $"Unsupported algorithm: {algo}. Supported: HS256, RS256, ES256", null);
                }

                var validationParameters = new TokenValidationParameters
                {
                    ValidateIssuer = true,
                    ValidIssuer = _issuer,
                    ValidateAudience = true,
                    ValidAudience = "ProDevelopers",
                    ValidateLifetime = true,
                    IssuerSigningKey = signingKey
                };

                var principal = handler.ValidateToken(token, validationParameters, out _);
                var subject = principal.Identity?.Name ?? principal.FindFirst("sub")?.Value;
                _logger.LogInformation("[{ClassName}.{MethodName}] Custom validation SUCCESS. Algorithm: {Algorithm}, Subject: {Subject}", nameof(RsaService), methodName, algo, subject);
                return (true, $"Token is valid. Algorithm: {algo}", subject);
            }
            catch (Exception ex)
            {
                _logger.LogWarning("[{ClassName}.{MethodName}] Custom validation FAILED: {Message}", nameof(RsaService), methodName, ex.Message);
                return (false, $"Validation failed: {ex.Message}", null);
            }
        }

        /// <summary>
        /// Encrypt data with a selectable RSA padding mode.
        /// RSA-OAEP-256 (SHA-256, most secure), RSA-OAEP (SHA-1), RSA-PKCS1 (legacy, vulnerable).
        /// Note: Only RSA can encrypt. ECDSA and HMAC cannot.
        /// </summary>
        public string EncryptCustom(string plainText, string algorithm)
        {
            string methodName = nameof(EncryptCustom);
            _logger.LogInformation("[{ClassName}.{MethodName}] Encrypting with padding: {Algorithm}", nameof(RsaService), methodName, algorithm);

            var padding = GetRsaPadding(algorithm);
            byte[] data = Encoding.UTF8.GetBytes(plainText);
            byte[] encrypted = _privateRsa.Encrypt(data, padding);

            _logger.LogInformation("[{ClassName}.{MethodName}] Encryption successful. Padding: {Padding}", nameof(RsaService), methodName, algorithm);
            return Convert.ToBase64String(encrypted);
        }

        /// <summary>
        /// Decrypt data with a selectable RSA padding mode. Must match the padding used for encryption.
        /// </summary>
        public string DecryptCustom(string cipherText, string algorithm)
        {
            string methodName = nameof(DecryptCustom);
            _logger.LogInformation("[{ClassName}.{MethodName}] Decrypting with padding: {Algorithm}", nameof(RsaService), methodName, algorithm);

            var padding = GetRsaPadding(algorithm);
            byte[] data = Convert.FromBase64String(cipherText);
            byte[] decrypted = _privateRsa.Decrypt(data, padding);

            _logger.LogInformation("[{ClassName}.{MethodName}] Decryption successful. Padding: {Padding}", nameof(RsaService), methodName, algorithm);
            return Encoding.UTF8.GetString(decrypted);
        }

        /// <summary>
        /// Maps algorithm string to .NET RSAEncryptionPadding enum.
        /// </summary>
        private RSAEncryptionPadding GetRsaPadding(string algorithm)
        {
            return algorithm.ToUpperInvariant() switch
            {
                "RSA-OAEP-256" => RSAEncryptionPadding.OaepSHA256,
                "RSA-OAEP" => RSAEncryptionPadding.OaepSHA1,
                "RSA-PKCS1" => RSAEncryptionPadding.Pkcs1,
                _ => throw new ArgumentException($"Unsupported encryption padding: {algorithm}. Supported: RSA-OAEP-256, RSA-OAEP, RSA-PKCS1")
            };
        }
    }
}
