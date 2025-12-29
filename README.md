# FIDO2/WebAuthn Passkey Demo

A minimal implementation of FIDO2/WebAuthn passkeys with **zero third-party dependencies** and **no persistent storage**. This demo demonstrates passkey registration, authentication, trusted device binding, and risk assessment.

## 🎯 What This Demo Shows

This application demonstrates the complete FIDO2/WebAuthn flow:

1. **Registration Flow** - Creating a new passkey with automatic device binding
2. **Authentication Flow** - Using an existing passkey to sign in with risk assessment
3. **Trusted Device Binding** - Device fingerprinting and risk scoring
4. **Account Recovery** - 6-digit code and magic link recovery flows
5. **Challenge-Response Protocol** - How the server and client communicate securely
6. **In-Memory Storage** - All credentials stored in memory (lost on server restart)

## 🚀 Quick Start

### Prerequisites

- Node.js 18+ (for Web Crypto API support)
- A modern browser with WebAuthn support (Chrome, Firefox, Safari, Edge)
- A device with a platform authenticator (Touch ID, Face ID, Windows Hello, etc.)

### Running the Demo

1. **Start the server:**
   ```bash
   cd passkey-demo
   node server.js
   ```

2. **Open your browser:**
   Navigate to `http://localhost:3000`

3. **Try it out:**
   - Register a new user with a passkey
   - Authenticate with that passkey
   - Refresh the page to see the in-memory storage reset

## 📚 How FIDO2/WebAuthn Works

### Key Concepts

**FIDO2** is a passwordless authentication standard that uses public-key cryptography. It consists of:
- **WebAuthn API** - The browser API for creating and using credentials
- **CTAP2** - The protocol for communicating with authenticators

### Registration Flow (Creating a Passkey)

```
1. User enters username
   ↓
2. Client requests registration challenge from server
   ↓
3. Server generates random challenge + user ID
   ↓
4. Client calls navigator.credentials.create() with challenge
   ↓
5. Browser prompts user for authenticator (Touch ID, etc.)
   ↓
6. Authenticator generates key pair:
   - Private key stays on device (never leaves)
   - Public key sent to server
   ↓
7. Client sends credential (public key + attestation) to server
   ↓
8. Server verifies and stores credential
```

### Authentication Flow (Using a Passkey)

```
1. User enters username
   ↓
2. Client requests authentication challenge from server
   ↓
3. Server generates random challenge
   ↓
4. Client calls navigator.credentials.get() with challenge
   ↓
5. Browser prompts user for authenticator
   ↓
6. Authenticator signs the challenge with private key
   ↓
7. Client sends signed assertion to server
   ↓
8. Server verifies signature using stored public key
```

### Security Features

- **No passwords** - Uses cryptographic keys instead
- **Phishing-resistant** - Credentials are bound to the origin (domain)
- **Private keys never leave device** - Only public keys are stored on server
- **Challenge-response** - Each authentication uses a unique, time-limited challenge
- **User verification** - Requires biometric or PIN confirmation

## 🏗️ Architecture

### Technology Stack

- **Frontend**: Vanilla JavaScript + HTML (no frameworks)
- **Backend**: Node.js with built-in `http` module (no Express)
- **Cryptography**: Web Crypto API (built into Node.js and browsers)
- **Storage**: In-memory JavaScript `Map` objects (no database)

### Why Minimal Dependencies?

This demo intentionally avoids:
- ❌ Third-party libraries (no `@simplewebauthn/server`, etc.)
- ❌ Frameworks (no Express, React, etc.)
- ❌ Databases (no SQLite, MongoDB, etc.)
- ❌ External services (no cloud providers)

**Why?** To demonstrate core concepts without abstraction layers.

### What's Simplified

This demo simplifies some aspects for clarity:

1. **Attestation Verification** - Real implementations verify the full attestation chain
2. **Signature Verification** - Full verification requires parsing COSE keys and verifying with the public key
3. **Counter Management** - Real implementations check and update authenticator counters to prevent replay attacks
4. **Origin Checking** - Production apps should strictly validate origins

## 📁 Project Structure

```
passkey-demo/
├── server.js      # Node.js server with FIDO2 logic
├── index.html     # Frontend UI
├── app.js         # Client-side WebAuthn API calls
├── package.json   # Minimal package config
└── README.md      # This file
```

## 🔍 Code Walkthrough

### Server (`server.js`)

- **Challenge Generation**: Creates random, base64url-encoded challenges
- **User Management**: Stores users and credentials in memory
- **Attestation Verification**: Validates credential creation (simplified)
- **Assertion Verification**: Validates authentication signatures (simplified)

### Client (`app.js`)

- **Registration**: Calls `navigator.credentials.create()`
- **Authentication**: Calls `navigator.credentials.get()`
- **Data Conversion**: Converts between ArrayBuffer and base64url formats

## 🧪 Testing Different Scenarios

1. **Register multiple users** - Each gets their own credentials
2. **Authenticate with wrong username** - Should fail
3. **Restart server** - All data is lost (demonstrates in-memory storage)
4. **Try on different devices** - Each device creates separate credentials

## 🔐 Security Notes

⚠️ **This is a demo tool, not production-ready!**

For production use, you should:
- Use a proper WebAuthn library (e.g., `@simplewebauthn/server`)
- Implement full attestation verification
- Implement proper signature verification with COSE key parsing
- Add counter checking to prevent replay attacks
- Use persistent, secure storage
- Implement proper origin validation
- Add rate limiting
- Use HTTPS (required for WebAuthn in production)

## 📖 Learn More

- [WebAuthn Specification](https://www.w3.org/TR/webauthn-2/)
- [FIDO2 Overview](https://fidoalliance.org/fido2/)
- [MDN WebAuthn Guide](https://developer.mozilla.org/en-US/docs/Web/API/Web_Authentication_API)

## 🐛 Troubleshooting

**"WebAuthn is not supported"**
- Use a modern browser (Chrome 67+, Firefox 60+, Safari 13+, Edge 18+)
- Ensure you're using HTTPS or localhost

**"User not found"**
- Make sure you registered the user first
- Server restart clears all data (by design)

**"Invalid challenge"**
- Challenges expire after 5 minutes
- Try registering/authenticating again

## 📝 License

MIT

---

🔐✨

