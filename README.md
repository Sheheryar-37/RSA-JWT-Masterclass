# 🎓 RSA-JWT-Masterclass

Welcome to the **RSA-JWT-Masterclass** demonstration project. This API teaches JWT validation, multi-algorithm signing (HS256, RS256, ES256), RSA encryption, and flexible key management — from simple analogies to the deep mathematical "Padlock" system.

---

## 🚀 Getting Started
1. Open this project in Visual Studio or VS Code.
2. Run `dotnet run` or press F5.
3. Open the **Swagger UI** at `http://localhost:5031/swagger`.
4. The JWT Issuer is `http://localhost:5031` — tokens generated here will use this as the `iss` claim.

---

## 🧠 The "Simple to Pro" Learning Path

### 1. What is RSA? (The Magic Padlock)
- **Modulus (n)**: Think of this as the **size of the keyhole**. It's a huge number that determines the key's strength.
- **Exponent (e)**: This is the **closing mechanism**. Anyone can use it to "snap the lock shut" (verify a signature).
- **Private Key**: This is the **actual metal key** kept in your pocket. Only it can "open" or "sign" the data.

### 2. What is JWKS?
Standard way to share public keys. Instead of sending a file, you expose a JSON endpoint (`/api/Security/jwks`). It looks like this:
```json
{
  "keys": [{
    "kid": "...",
    "n": "Huge modulus string",
    "e": "AQAB"
  }]
}
```

### 3. Validation Methods in this Project
Check `RsaService.cs` to see four different ways we validate:
1. **Simple Mode**: Server validates the token using its own internal private key.
2. **JWKS Mode**: We manually take `n` and `e` and build the key.
3. **Certificate Mode**: We take a Base64 certificate and let .NET extract the key.
4. **PEM Mode**: We accept a raw PEM-formatted public key string for validation.

---

## 🛠 Project Structure
- **/Controllers/SecurityController.cs**: The entry points — 20 endpoints for generating, validating, encrypting, and signing.
- **/Services/RsaService.cs**: **READ THIS FILE FIRST**. Every line is commented with deep technical explanations.
- **/Models/SecurityModels.cs**: The data structures for standard JSON Web Keys.
- **/CRYPTO_GUIDE.md**: 📖 Deep dive into PEM format, X.509 certificates, ECDSA vs RSA, encryption padding modes, and key import walkthroughs.

---

## 🔑 Multi-Algorithm Support
This project generates **3 key types** at startup:

| Algorithm | Type | Can Sign? | Can Encrypt? | Key |
|-----------|------|-----------|-------------|-----|
| **HS256** | Symmetric (HMAC) | ✅ | ❌ | Same secret for sign & verify |
| **RS256** | Asymmetric (RSA) | ✅ | ✅ | Private signs, Public verifies |
| **ES256** | Asymmetric (ECDSA) | ✅ | ❌ | Smaller keys, faster than RSA |

All key material is logged at startup for educational purposes. Use the **Flexible APIs** (Section 6 in Postman) to generate and validate tokens with any algorithm.

---

## 📜 How to get a Certificate?
To generate a certificate for testing on your local machine:
1. **Open PowerShell/Terminal**.
2. Run this command (requires OpenSSL or Git Bash):
   ```bash
   openssl req -x509 -newkey rsa:2048 -keyout key.pem -out cert.pem -days 365 -nodes
   ```
3. `cert.pem` is your "Badge" (Public). `key.pem` is your "Secret" (Private).

## 🧪 Postman & GitHub Integration
Keep your API tests in sync and version-controlled. 
- [Postman-GitHub Setup Guide](file:///d:/.SheheryarAli/SecurityMasterProject/POSTMAN_INTEGRATION.md)
> [!TIP]
> The Postman collection uses a `{{base_url}}` variable (default: `http://localhost:5031`). If your app runs on a different port, just update it in the collection variables!

---

## 🔒 Security Pro Tips
- **Never log the raw Token**: If a validation fails, log "Token Expired" or "Invalid Signature," but NEVER log the token itself in `_logger.Error`.
- **Rotation**: Keys should be rotated every 90 days.
- **Audience Check**: Always validate the `aud` (Audience) claim to ensure the token was meant for *your* API, not someone else's.

*Created for educational purposes by Antigravity AI.*
