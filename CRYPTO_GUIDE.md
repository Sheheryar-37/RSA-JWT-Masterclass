# 🔐 Cryptography Guide — Security Master Project

A complete educational reference for all the cryptographic concepts used in this project.

---

## 📜 PEM Format — What, Why, How

### What is PEM?

**PEM = Privacy Enhanced Mail.** It is a text format that wraps binary cryptographic data (called DER) in Base64 so it can be stored in text files, copied to clipboard, or transmitted over HTTP.

### Structure

```
-----BEGIN [TYPE]-----
Base64 encoded DER (binary) data
-----END [TYPE]-----
```

That's it. The `[TYPE]` label tells you what kind of data is inside.

### PEM vs DER vs Base64

| Format | Type | Example |
|--------|------|---------|
| **DER** | Raw binary bytes | `0x30 0x82 0x01 0x22 ...` (can't read) |
| **Base64** | Text encoding of DER | `MIIBIjANBgkqhkiG9w0...` (readable, no headers) |
| **PEM** | Base64 + headers | `-----BEGIN PUBLIC KEY-----\nMIIBIj...\n-----END PUBLIC KEY-----` |

Your other project stores keys as **Base64 only** (no PEM headers) in `appsettings.json`.
Our project uses **full PEM format** with headers.

### All PEM Section Types

| # | PEM Header | Format Name | Works With | Purpose |
|---|---|---|---|---|
| 1 | `-----BEGIN PRIVATE KEY-----` | PKCS#8 | RSA, ECDSA, EdDSA — **any algorithm** | Universal private key container |
| 2 | `-----BEGIN RSA PRIVATE KEY-----` | PKCS#1 | RSA only | RSA-specific private key |
| 3 | `-----BEGIN EC PRIVATE KEY-----` | SEC1 | ECDSA only | EC-specific private key |
| 4 | `-----BEGIN PUBLIC KEY-----` | SubjectPublicKeyInfo | RSA, ECDSA — **any algorithm** | Universal public key container |
| 5 | `-----BEGIN RSA PUBLIC KEY-----` | PKCS#1 Public | RSA only | RSA-specific public key |
| 6 | `-----BEGIN CERTIFICATE-----` | X.509 | Any | Certificate (public key + identity) |

> ⚠️ **Key Point**: `BEGIN PRIVATE KEY` (PKCS#8) is the **universal** format — it works for RSA, ECDSA, and any other algorithm. The others are algorithm-specific.

### Does PEM Contain Both Private and Public Key?

**No.** A single PEM contains only ONE thing. However:
- A **private key mathematically contains** the public key
- .NET can extract the public key from a private key (`ExportSubjectPublicKeyInfo()`)
- But the PEM file itself has only one section

---

## 📜 X.509 Certificates — The Windows Certificates

When you double-click a `.cer` or `.pfx` file on Windows and the install wizard opens — that's an **X.509 Certificate**.

### What's Inside an X.509 Certificate?

```
┌──────────────────────────────────────────────────────────────┐
│                     X.509 CERTIFICATE                        │
│                                                              │
│  Version:        v3                                          │
│  Serial Number:  03:A4:5B:...              (Unique ID)       │
│                                                              │
│  ISSUER (Who signed this cert):                              │
│    CN = DigiCert Global Root CA                              │
│    O  = DigiCert Inc                                         │
│                                                              │
│  VALIDITY:                                                   │
│    Not Before: Jan 1, 2024                                   │
│    Not After:  Dec 31, 2025                                  │
│                                                              │
│  SUBJECT (Who owns this cert):                               │
│    CN = www.example.com                                      │
│    O  = Example Corp                                         │
│                                                              │
│  PUBLIC KEY:                                                 │
│    Algorithm: RSA (2048 bit)                                 │
│    Modulus:   00:b3:51:a4:...                                │
│    Exponent:  65537 (0x10001)                                │
│                                                              │
│  EXTENSIONS:                                                 │
│    Subject Alt Names: *.example.com, example.com             │
│    Key Usage: Digital Signature, Key Encipherment            │
│                                                              │
│  SIGNATURE (Proof from Issuer):                              │
│    Algorithm: SHA256withRSA                                  │
│    Value:     4a:2c:f5:...                                   │
└──────────────────────────────────────────────────────────────┘
```

A certificate is like a **government-issued ID card** for a server. It says "I am example.com and DigiCert vouches for me."

### File Types

| Extension | Contains | Password? | Double-click installs? |
|-----------|----------|-----------|----------------------|
| `.cer` / `.crt` | Certificate only (public) | No | ✅ Into Windows Certificate Store |
| `.pem` | Certificate or Key (text) | No | Depends |
| `.pfx` / `.p12` | Certificate + Private Key | ✅ Yes | ✅ Asks for password |
| `.key` | Private key only | No | No |

### Trust Chain

```
Root CA (pre-installed in Windows/browsers)
  └── signs → Intermediate CA
                  └── signs → Your Server Certificate

Windows: "I trust Root CA → they trust Intermediate → Intermediate trusts this cert → ✅ Valid!"
```

---

## 🔑 JWT Signing — Step by Step

### Signing (Creating a Token)

```
1. Create JSON Header:   { "alg": "RS256", "typ": "JWT" }
2. Create JSON Payload:  { "sub": "ProUser", "exp": 1707849600, "iss": "http://localhost:5031" }
3. Base64Url encode both parts
4. Concatenate:          "base64(header).base64(payload)"
5. SIGN with Private Key → produces signature bytes
6. Final Token:          "header.payload.base64(signature)"
```

### Verification (Validating a Token)

```
1. Split token by dots → [header, payload, signature]
2. Read "alg" from decoded header → determines algorithm (RS256/ES256/HS256)
3. Get public key (from internal store, JWKS, PEM, or HMAC secret)
4. Verify: does signature match header.payload using this key?
5. Check: is token expired? Is issuer correct? Is audience correct?
```

---

## 🔑 Three Algorithm Families

### Comparison Table

| Feature | HS256 (HMAC) | RS256 (RSA) | ES256 (ECDSA) |
|---------|-------------|-------------|---------------|
| **Type** | Symmetric (shared secret) | Asymmetric (key pair) | Asymmetric (key pair) |
| **Key** | Same key signs + verifies | Private signs, Public verifies | Private signs, Public verifies |
| **Key Size** | 256-bit secret | 2048-4096 bit | 256-bit (P-256) |
| **Speed** | ⚡ Fastest | 🐢 Slowest | 🏃 Medium |
| **Can Encrypt?** | ❌ No | ✅ Yes | ❌ No |
| **JWKS Params** | N/A (secret) | `n`, `e` | `x`, `y`, `crv` |
| **Best For** | Internal services | Legacy, need encryption | Modern APIs, mobile |

### RSA Key Parameters (n, e)

RSA public keys consist of two numbers:
- **n (modulus)**: A very large number (2048 bits). Product of two secret primes.
- **e (exponent)**: Usually 65537 (0x10001). Used in the RSA math formula.
- Together, `{ n, e }` = the public key.

### ECDSA Key Parameters (x, y, crv)

ECDSA uses **elliptic curve math** — completely different from RSA:
- **crv**: Curve name (e.g., "P-256")
- **x**: X-coordinate of a point on the curve
- **y**: Y-coordinate of that same point
- Together, `{ x, y, crv }` = the public key.

> ECDSA does NOT have `n` or `e` — those are RSA-only concepts.

### ECDSA Curve Sizes

| Curve | Bits | JWT Algorithm | Security Equivalent |
|-------|------|---------------|-------------------|
| P-256 (secp256r1) | 256 | **ES256** | ~RSA-3072 |
| P-384 (secp384r1) | 384 | **ES384** | ~RSA-7680 |
| P-521 (secp521r1) | 521 | **ES512** | ~RSA-15360 |

---

## 🔒 RSA Encryption Padding Modes

**Only RSA can encrypt.** ECDSA and HMAC are signing-only algorithms.

### RSA Encrypt/Decrypt Direction

| Direction | Name | Purpose |
|-----------|------|---------|
| Encrypt with **Public Key** → Decrypt with **Private Key** | **Encryption** | Confidentiality |
| "Encrypt" with **Private Key** → "Decrypt" with **Public Key** | **Signing** | Authenticity |

> .NET's `RSA.Encrypt()` only works Public→Private. The reverse is `RSA.SignData()`.

### Padding Modes

| Padding | .NET Enum | Security | Description |
|---------|-----------|----------|-------------|
| **RSA-OAEP-256** | `OaepSHA256` | ✅ Best | SHA-256 mask generation. Modern standard. **Our default.** |
| **RSA-OAEP** | `OaepSHA1` | ✅ Good | SHA-1 mask. Deprecated hash but still safe for padding. |
| **RSA-PKCS1** | `Pkcs1` | ⚠️ Weak | PKCS#1 v1.5. Vulnerable to Bleichenbacher padding oracle attack. Legacy only. |

### How Padding Works

RSA needs randomized padding. Without it, the same plaintext always produces the same ciphertext.

```
OAEP:   PlainText → random mask + SHA hash → padded block → RSA encrypt
PKCS1:  PlainText → 0x00|0x02|random|0x00|data → RSA encrypt (predictable structure!)
```

---

## 🔧 Code Walkthrough: ImportPkcs8PrivateKey

From your other project's code:

```csharp
// appsettings.json stores: "PrivateKey": "MIGHAgEAMBMGByqGSM49..."
// This is Base64(PKCS#8 DER) — NOT a full PEM (no headers)

// 1. Read Base64 string from config
var privateKeyBase64 = configuration["Authentication:JwtBearer:ES256:PrivateKey"];

// 2. Decode Base64 → raw binary (DER) bytes
byte[] derBytes = Convert.FromBase64String(privateKeyBase64);
// Result: [0x30, 0x81, 0x87, 0x02, 0x01, 0x00, 0x30, 0x13, ...]
// This is PKCS#8 structure: version + algorithm ID (EC/P-256) + private key data

// 3. Import into ECDsa object
var ecDsa = ECDsa.Create();
ecDsa.ImportPkcs8PrivateKey(derBytes, out _);
// .NET internally:
//   a) Parses the PKCS#8 envelope → identifies algorithm as EC with P-256 curve
//   b) Extracts private scalar 'd' (32-byte secret number)
//   c) Computes public point (x, y) from 'd' via elliptic curve math
//   d) Object is now ready to SIGN (has private) and VERIFY (has derived public)

// 4. Create signing credentials for JWT
tokenAuthConfig.SecurityKey = new ECDsaSecurityKey(ecDsa);
tokenAuthConfig.SigningCredentials = new SigningCredentials(
    tokenAuthConfig.SecurityKey,
    SecurityAlgorithms.EcdsaSha256  // "ES256"
);
```

The public key import works similarly:
```csharp
// "PublicKey": "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE..."
var ecDsa = ECDsa.Create();
ecDsa.ImportSubjectPublicKeyInfo(Convert.FromBase64String(publicKeyBase64), out _);
// Can only VERIFY (no private key = can't sign)
```

---

## 📊 Startup Key Logging

When the application starts, it logs all key material for educational purposes:

### RSA Keys (RS256)
- Private Key (PEM — PKCS#8 format)
- Public Key (PEM — SubjectPublicKeyInfo)
- Public Key (Base64 only — like appsettings format)
- JWKS values: `kid`, `n`, `e`

### ECDSA Keys (ES256)
- Private Key (PEM — PKCS#8 format)
- Private Key (Base64 only — PKCS#8)
- Public Key (PEM — SubjectPublicKeyInfo)
- Public Key (Base64 only)
- JWKS values: `kid`, `crv`, `x`, `y`

### HMAC Secret (HS256)
- Shared Secret (Base64)
- ⚠️ Same key for signing AND verifying — never share in production
