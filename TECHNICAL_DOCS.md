# 📘 Technical Documentation: RSA-JWT-Masterclass

This document provides a deep dive into the architecture, security flows, and implementation details of the **RSA-JWT-Masterclass** project.

---

## 🏗 Project Architecture

The project follows a standard **Service-Controller pattern** in ASP.NET Core:

### 1. The Controller Layer (`SecurityController.cs`)
- **Purpose**: Exposes RESTful endpoints for the outside world.
- **Responsibility**: Handles HTTP requests, validates input models, and returns JSON responses.
- **Logging**: Uses `ILogger<SecurityController>` with `nameof()` to trace every incoming request and its outcome.

### 2. The Service Layer (`IRsaService.cs` & `RsaService.cs`)
- **Purpose**: The "Brain" of the project.
- **Responsibility**: Contains all mathematical logic for RSA key handling, JWT signing, data encryption, and signature verification.
- **State**: Registered as a **Singleton**. This ensures that the generated RSA Key Pair remains consistent throughout the application's lifecycle, allowing a token generated now to be validated later.

---

## 🔒 Security Concepts Explained

### 🔑 Asymmetric Security (RSA)
Unlike symmetric security (where one key is shared), RSA uses two keys:
1.  **Private Key**: Held by the server. Used to **Sign** tokens and **Decrypt** data.
2.  **Public Key**: Shared with the world. Used to **Verify** signatures (tokens) and **Encrypt** data sent to the server.

### 📜 JWT & JWKS
- **JWT (JSON Web Token)**: A signed claim. It consists of a Header, Payload, and Signature.
- **JWKS (JSON Web Key Set)**: A standard format for sharing public keys. Our `/api/Security/jwks` endpoint exposes the **Modulus (n)** and **Exponent (e)** so that any client can mathematically verify our tokens without needing a shared secret.

---

## 🚀 API Endpoints Deep Dive

### 1. Token Operations
- `GET /api/Security/generate`: Creates a JWT signed with our RSA Private Key.
- `GET /api/Security/jwks`: Returns our Public Key parameters.
- `POST /api/Security/validate/jwks`: Takes a token + keys and proves the signature is valid using RSA math.

### 2. Data Protection
- `POST /api/Security/encrypt`: Uses our Public Key to turn text into a "Secret Code" (Base64 Cipher).
- `POST /api/Security/decrypt`: Uses our Private Key to turn that Cipher back into original text.

### 3. Raw Data Signing
- `POST /api/Security/sign`: Creates a digital fingerprint of any text string.
- `POST /api/Security/verify`: Proves that the text hasn't been tampered with by checking the signature.

---

## 📝 Logging with Serilog
We use **Serilog** for structured logging. Every log entry includes:
- **Timestamp** and **Level**.
- **Context**: `[ClassName.MethodName]` (using C# `nameof` operator) so you always know exactly where a log came from, even if code is refactored.

---

## 🎓 Learning Path
1.  **Start with Tokens**: See how `Generate` and `JWKS` work together.
2.  **Try Encryption**: Send a secret message via `Encrypt` and decode it with `Decrypt`.
3.  **Verify Integrity**: Use `Sign` to get a signature for a text, then try `Verify`. If you change even one character in the text, `Verify` will return `false`.

*This project is built to turn security theory into functional practice.*
