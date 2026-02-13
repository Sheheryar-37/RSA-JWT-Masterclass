# 📘 Technical Documentation: RSA-JWT-Masterclass

This document provides a deep dive into the architecture, security flows, and implementation details of the **RSA-JWT-Masterclass** project.

---

## 🏗 Project Architecture

The project follows a standard **Service-Controller pattern** in ASP.NET Core:

---

## 🏛 Design Patterns & Professional Architecture

This project is built using industry-standard patterns to ensure security, scalability, and testability.

### 1. Controller-Service Pattern
- **Logic Separation**: The `SecurityController` handles HTTP-specific tasks (routing, response codes) while `RsaService` handles the complex math.
- **Why?**: This allows the security logic to be tested independently of the web server.

### 2. Singleton Service Pattern
- **Consistency**: In `Program.cs`, the `RsaService` is registered as `builder.Services.AddSingleton<IRsaService, RsaService>()`.
- **Purpose**: We generate one master RSA Key Pair when the app starts. If it weren't a singleton, a new key would be made for every request, and Alice's token wouldn't work two seconds later!

### 3. DTO (Data Transfer Object) Pattern
- **Centralized Models**: All request/response structures are located in the `Models/` folder (e.g., `SecurityDtos.cs`).
- **Decoupling**: The Controller never exposes internal logic directly. It uses these strict "Contracts" to talk to the client.

### 4. Dependency Injection (DI)
- **Flexibility**: We inject `IRsaService` into the controller's constructor. This makes it easy to swap the implementation (e.g., for an Azure Key Vault version) without changing the controller.

---

## 🔒 Security Concepts Explained

### 🔑 Asymmetric Security (RSA)
Unlike symmetric security (where one key is shared), RSA uses two keys:
1.  **Private Key**: Held by the server. Used to **Sign** tokens and **Decrypt** data.
2.  **Public Key**: Shared with the world. Used to **Verify** signatures (tokens) and **Encrypt** data sent to the server.

#### 📝 Example 1: Token Signing (Before vs. After)
When the server "signs" a token for a user (e.g., "ProUser"):

- **Before Signing (Claims)**:
  ```json
  { "sub": "ProUser", "iat": 1707648000, "exp": 1707651600 }
  ```
- **After Signing (JWT Structure)**:
  The resulting string is always three parts separated by dots (`.`):

  | Part | Content (Base64) | Purpose | Reference Color (jwt.io) |
  | :--- | :--- | :--- | :--- |
  | **Header** | `eyJhbGci...` | Algorithm & Token Type | **Red** |
  | **Payload** | `eyJzdWIi...` | User Data & Expiry (Claims) | **Blue** |
  | **Signature**| `SflKxwRJ...` | Cryptographic Proof | **Green** |

  > [!TIP]
  > While Markdown doesn't show colors, you can paste any token into [jwt.io](https://jwt.io) to see the interactive colored breakdown.

#### 🔐 Example 2: Encryption (Public Key)
When a client wants to send a secret message "MyPassword123" to the server:

- **Data Before (Plaintext)**: `MyPassword123`
- **Data After (Public Key Encrypted)**: `V6B...xyz...` (A 256-byte long Base64 string that looks like garbage to everyone except the server's Private Key).
- **Decryption**: The server receives the garbage, uses its **Private Key**, and mathematically restores it back to `MyPassword123`.

> [!IMPORTANT]
> **Can someone with the Public Key decrypt the data?**
> **NO.** This is the core of Asymmetric Security. The Public Key acts like a "Slot" in a mailbox. Anyone can put a letter (encrypted data) into the slot, but **only the person with the key (the Private Key)** can open the mailbox to read the content. 
> 
> Even if a hacker has the Public Key, they can only use it to **encrypt more garbage**—they can *never* use it to reverse what was already encrypted.

#### 🧮 How it works (The Intuition)
RSA is based on the math of prime numbers:
1.  It is very easy to multiply two massive prime numbers together (to get the Public Key).
2.  It is **astronomically hard** for a computer to take that result and find which two primes were used (to find the Private Key).
3.  Encryption uses the "Hard" direction of the math, and only the Private Key knows the "Trapdoor" shortcut to reverse it.

---

## 🔄 The Full Data Sharing Flow
Here is how a complete professional cycle works in this project:

1.  **Identity Creation**: 
    - Server uses **Private Key** -> Signs a JWT for Alice.
    - Alice now holds a "Passport" (the token).
2.  **Key Retrieval**:
    - Bob (another service) calls `/api/Security/jwks` and gets the **Public Key**.
3.  **Asymmetric Encryption**:
    - Bob has a secret message for the Server. He uses the **Public Key** -> Encrypts "ProjectX-Launch".
4.  **Secure Transmission**:
    - Bob sends the Encrypted Message + Alice's Token to the server.
5.  **Validation & Consuming**:
    - **Step A**: Server uses **Public Key** logic to verify Alice's Token (is she who she says she is?).
    - **Step B**: Server uses **Private Key** to decrypt the message "ProjectX-Launch".

*Result: Confidentiality (Encryption) and Authenticity (Tokens) are achieved simultaneously.*

---

### 📜 JWT & JWKS
- **JWT (JSON Web Token)**: A signed claim. It consists of a Header, Payload, and Signature.
- **JWKS (JSON Web Key Set)**: A standard format for sharing public keys. Our `/api/Security/jwks` endpoint exposes the **Modulus (n)** and **Exponent (e)** so that any client can mathematically verify our tokens without needing a shared secret.

---

## 🚀 API Endpoints Deep Dive

### 1. Token Operations
- `GET /api/Security/generate`: Simple token generation.
- `GET /api/Security/generate-self-contained`: Includes the public key directly in the header (`jwk`). Useful for debugging on `jwt.io`.
- `GET /api/Security/jwks`: Returns our Public Key parameters.
- `POST /api/Security/validate`: Validates using internal keys.
- `POST /api/Security/validate/jwks`: Takes a token + raw RSA parameters (`n`, `e`) and proves the signature is valid.
- `POST /api/Security/validate/certificate`: Validates using a Base64-encoded X.509 certificate.
- `POST /api/Security/validate/pem`: Validates using a raw RSA Public Key in PEM format.

---

## 🛠 Advanced Concept: Self-Contained JWTs (JWK Header)

### Why did jwt.io show an error?
Standard JWT debuggers like `jwt.io` look at the `iss` (Issuer) claim. 
1. If `iss` is a URL, they attempt to find keys at `URL/.well-known/openid-configuration`.
2. If `iss` is just a string, they have no way of knowing how to verify the signature.

### The solution: The `jwk` Header
By including the `jwk` (JSON Web Key) parameter in the JWT **header**, we make the token "Self-Contained". The header now contains everything needed to verify the payload, even if the server is offline.

**Structure of a Self-Contained Header:**
```json
{
  "alg": "RS256",
  "typ": "JWT",
  "jwk": {
    "kty": "RSA",
    "use": "sig",
    "n": "...",
    "e": "AQAB",
    "kid": "..."
  }
}
```

---

### 2. Data Protection
- `POST /api/Security/encrypt`: Uses our Public Key to turn text into a "Secret Code" (Base64 Cipher).
- `POST /api/Security/decrypt`: Uses our Private Key to turn that Cipher back into original text.
- `POST /api/Security/encrypt-external`: Simulates a third party encrypting data using *your* public key parameters.
- `POST /api/Security/decrypt-external`: Decrypts data using a PEM-formatted private key. The counterpart to encrypt-external.
- `POST /api/Security/secure-consume`: The "Power Endpoint". Validates a JWT AND decrypts data in a single call.

### 3. Raw Data Signing
- `POST /api/Security/sign`: Creates a digital fingerprint of any text string.
- `POST /api/Security/verify`: Proves that the text hasn't been tampered with by checking the signature.

### 4. Metadata
- `GET /api/Security/key-info`: Returns technical metadata about the server's current RSA key (Size, Algorithm, etc).
- `GET /api/Security/public-key`: Exports the RSA public key in PEM format. Paste this directly into `jwt.io` or any RSA verifier.

### 5. Flexible / Custom APIs (Multi-Algorithm)
- `POST /api/Security/generate-custom`: Generate a JWT with custom algorithm (**HS256**, **RS256**, **ES256**), custom claims, and custom headers.
- `POST /api/Security/validate-custom`: Validate any token. Auto-detects algorithm from token header. Supports user-provided PEM, JWKS (n+e), HMAC secret, or uses internal keys.
- `POST /api/Security/encrypt-custom`: Encrypt with selectable RSA padding: **RSA-OAEP-256** (default, SHA-256), **RSA-OAEP** (SHA-1), **RSA-PKCS1** (legacy).
- `POST /api/Security/decrypt-custom`: Decrypt with matching padding mode.

> **Note**: Only RSA can encrypt data. ECDSA (ES256) and HMAC (HS256) are signing-only.

> For deep cryptographic explanations (PEM formats, X.509 certificates, padding modes, algorithm comparison), see **CRYPTO_GUIDE.md**.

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
