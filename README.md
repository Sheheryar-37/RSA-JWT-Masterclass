# 🎓 RSA-JWT-Masterclass

Welcome to the **RSA-JWT-Masterclass** demonstration project. This API is designed to teach you exactly how JWT validation works, from simple analogies to the deep mathematical "Padlock" system.

---

## 🚀 Getting Started
1. Open this project in Visual Studio or VS Code.
2. Run `dotnet run` or press F5.
3. Open the **Swagger UI** (usually at `http://localhost:5000/swagger`).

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
Check `RsaService.cs` to see three different ways we validate:
1. **JWKS Mode**: We manually take `n` and `e` and build the key.
2. **Certificate Mode**: We take a Base64 certificate and let .NET extract the key.
3. **PEM Mode**: we read a physical `.pem` file from the disk.

---

## 🛠 Project Structure
- **/Controllers/SecurityController.cs**: The entry points for generating and testing tokens.
- **/Services/RsaService.cs**: **READ THIS FILE FIRST**. Every line is commented with deep technical explanations.
- **/Models/SecurityModels.cs**: The data structures for standard JSON Web Keys.

---

## 📜 How to get a Certificate?
To generate a certificate for testing on your local machine:
1. **Open PowerShell/Terminal**.
2. Run this command (requires OpenSSL or Git Bash):
   ```bash
   openssl req -x509 -newkey rsa:2048 -keyout key.pem -out cert.pem -days 365 -nodes
   ```
3. `cert.pem` is your "Badge" (Public). `key.pem` is your "Secret" (Private).

---

## 🔒 Security Pro Tips
- **Never log the raw Token**: If a validation fails, log "Token Expired" or "Invalid Signature," but NEVER log the token itself in `_logger.Error`.
- **Rotation**: Keys should be rotated every 90 days.
- **Audience Check**: Always validate the `aud` (Audience) claim to ensure the token was meant for *your* API, not someone else's.

*Created for educational purposes by Antigravity AI.*
