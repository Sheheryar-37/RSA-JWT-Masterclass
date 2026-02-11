# 📖 Project Context & Knowledge Base (Security Masterclass)

This file serves as a **persistent memory** for this project. If you start a new chat with an AI assistant, tell them to read this file first to understand our history, discussions, and the project's architecture.

---

## 🎯 Purpose & Vision
The **Security Master Project** was built to provide "Depth Knowledge" in modern web security. The goal is to move beyond "using" security libraries to "understanding" the mathematical and structural layers of **RSA**, **JWT**, **JWKS**, and **OAuth2**.

## 🚀 Scope
- **Identity Provider (IdP)**: Demonstrating how a server (like Kong or OneCert) signs tokens.
- **Verification Modes**: Implementing three distinct ways to validate trust:
  1. **JWKS (JSON Web Key Set)**: Mathematical verification using raw Modulus (n) and Exponent (e).
  2. **Certificates (X.509)**: Verification using the "Badge" (Public Key Certificate).
  3. **PEM Files**: Loading keys from physical disk.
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
- **Controllers**: `SecurityController` exposes endpoints for tokenization and validation.
- **Services**: `RsaService` is the heart of the project, containing the logic for all three validation modes.

## 📝 Ongoing Scope & Next Steps
- [x] Initial RSA/JWT Setup.
- [x] JWKS/Certificate validation logic.
- [x] Postman collection for live testing.
- [ ] Add Entitlement/Role-based authorization (RBAC) deeper layers.
- [ ] Implement Key Rotation simulations.

*Keep this file updated to maintain the "brain" of the project.*
