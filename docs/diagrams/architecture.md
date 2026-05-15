# SecureShield Diagrams

## Component Architecture

```mermaid
flowchart TB
  Client[Client Application] --> Auth[Authentication Server]
  Auth --> CA[Certificate Authority]
  Auth --> Storage[Secure File Storage]
  Client --> Channel[Secure Messaging Channel]
  Client --> TCP[Real TCP GUI Client]
  TCP --> Auth
  Channel --> ElGamal[ElGamal Session Seed Wrapping]
  Channel --> ChaCha[ChaCha20 Payload Encryption]
  Storage --> Rest[Blowfish-CBC or ChaCha20 At Rest]
  Storage --> Share[Shared File Copies for Recipients]
  Auth --> Logs[Security Logs]
```

## Login Sequence

```mermaid
sequenceDiagram
  participant U as User
  participant C as Client
  participant S as Auth Server
  participant CA as Certificate Authority
  U->>C: Enter credentials
  C->>S: Begin login(username)
  S-->>C: Random nonce
  C->>S: Challenge response + certificate
  S->>CA: Validate certificate
  CA-->>S: Valid / invalid
  S-->>C: Authenticated session
```

## Shared File Sequence

```mermaid
sequenceDiagram
  participant A as Sender GUI
  participant S as TCP Server
  participant B as Recipient GUI
  A->>S: Start upload(username, recipient, filename, size)
  A->>S: Send encrypted file chunks
  A->>S: Finish upload
  S->>S: Store encrypted copy for sender
  S->>S: Store encrypted copy for recipient
  S-->>A: Upload accepted
  B->>S: Refresh files
  S-->>B: Shared file appears
  B->>S: Download selected file
  S-->>B: Encrypted response with original file bytes
```
