# 📖 Project Context & Knowledge Base (Security Masterclass)

This file serves as a **persistent memory** for this project. If you start a new chat with an AI assistant, tell them to read this file first to understand our history, discussions, and the project's architecture.

---

## 🎯 Purpose & Vision
The **Security Master Project** was built to provide "Depth Knowledge" in modern web security. The goal is to move beyond "using" security libraries to "understanding" the mathematical and structural layers of **RSA**, **JWT**, **JWKS**, and **OAuth2**.

## 🚀 Scope
- **Identity Provider (IdP)**: Demonstrating how a server (like Kong or OneCert) signs tokens.
- **Self-Contained JWTs**: Tokens with the public key (JWK) embedded in the header for offline verification and easy debugging on `jwt.io`.
- **Verification Modes**: Implementing four distinct ways to validate trust:
  1. **Simple (Internal Key)**: Server-side validation using the private key.
  2. **JWKS (JSON Web Key Set)**: Mathematical verification using raw Modulus (n) and Exponent (e).
  3. **Certificates (X.509)**: Verification using a Base64-encoded public key certificate.
  4. **PEM Content**: Verification using a raw RSA Public Key in PEM format.
- **Data Protection**: Asymmetric encryption/decryption using RSA-OAEP-256.
- **Digital Signatures**: Raw data signing and verification for integrity/non-repudiation.
- **Secure Consume**: Combined flow that validates a JWT AND decrypts data in a single call.
- **Educational Context**: Line-by-line comments explaining *why* the code is written this way.

## 🧠 Key Logic & Analogies Discussed
To make complex security easy to understand, we established the following:

- **The Magic Padlock (RSA)**:
  - **Modulus (n)**: The scale/size of the padlock keyhole.
  - **Exponent (e)**: The closing mechanism that snaps the lock shut (Public).
  - **Private Key**: The actual metal key held only by the owner (Secret).
- **The Valet Key (OAuth2)**:
  - **OAuth2** is the *protocol* (the rules of the parking lot).
  - **JWT** is the *key format* (the physical valet key that keeps the trunk locked).
- **Decoding 'x5c'**:
  - We discussed how to decode the Base64 strings in the database to find real-world identifiers (like "Standard Chartered Bank") using tools like OpenSSL or online ASN.1 decoders.

## 🛠 Project Architecture
- **No Database**: Uses memory-based singleton services for demo clarity.
- **Controllers**: `SecurityController` exposes 20 endpoints for tokenization, validation, encryption, signing, metadata, and flexible multi-algorithm APIs.
- **Services**: `RsaService` is the heart of the project, containing the logic for all validation modes.
- **Models**: `SecurityDtos.cs` and `SecurityModels.cs` define the API contracts.

## 📊 Complete API Surface (20 Endpoints)
| Category | Endpoint | Method |
| :--- | :--- | :--- |
| Token Ops | `/api/Security/generate` | GET |
| Token Ops | `/api/Security/generate-self-contained` | GET |
| Token Ops | `/api/Security/jwks` | GET |
| Validation | `/api/Security/validate` | POST |
| Validation | `/api/Security/validate/jwks` | POST |
| Validation | `/api/Security/validate/certificate` | POST |
| Validation | `/api/Security/validate/pem` | POST |
| Encryption | `/api/Security/encrypt` | POST |
| Encryption | `/api/Security/decrypt` | POST |
| Encryption | `/api/Security/encrypt-external` | POST |
| Encryption | `/api/Security/decrypt-external` | POST |
| Signing | `/api/Security/sign` | POST |
| Signing | `/api/Security/verify` | POST |
| Combined | `/api/Security/secure-consume` | POST |
| Metadata | `/api/Security/key-info` | GET |
| Metadata | `/api/Security/public-key` | GET |
| Custom | `/api/Security/generate-custom` | POST |
| Custom | `/api/Security/validate-custom` | POST |
| Custom | `/api/Security/encrypt-custom` | POST |
| Custom | `/api/Security/decrypt-custom` | POST |

## 📝 Ongoing Scope & Next Steps
- [x] Initial RSA/JWT Setup.
- [x] JWKS/Certificate/PEM validation logic.
- [x] Self-Contained JWT (JWK Header) implementation.
- [x] Asymmetric Encryption & Digital Signatures.
- [x] Combined Secure Consume flow.
- [x] Postman collection for live testing (23 requests across 6 sections).
- [x] Comprehensive documentation (README, TECHNICAL_DOCS, KNOWLEDGE_BASE, CRYPTO_GUIDE).
- [x] Multi-algorithm support (HS256, RS256, ES256) with flexible APIs.
- [x] CRYPTO_GUIDE.md with PEM, X.509, padding modes, and algorithm deep dives.
- [ ] Add Entitlement/Role-based authorization (RBAC) deeper layers.
- [ ] Implement Key Rotation simulations.

*Keep this file updated to maintain the "brain" of the project.*
