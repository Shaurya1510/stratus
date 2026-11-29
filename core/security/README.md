# `core/security/` — encryption and identity

Owner: **Shaurya Jain**

| File | What it does |
|---|---|
| `e2ee.py` | Envelope encryption: one random content key per message, wrapped separately for each recipient. P-256 ECDH + HKDF-SHA256 + AES-256-GCM. |
| `identity.py` | Device identity, key generation, and trust-on-first-use key pinning. |

## How envelope encryption works

For every message or file:

1. Generate a random 256-bit **content key**
2. Encrypt the content **once** with AES-256-GCM under that key
3. For each recipient, do an ephemeral P-256 ECDH agreement with their public
   key, derive a wrapping key with HKDF-SHA256, and encrypt the content key
   with it
4. Send the ciphertext plus one small envelope per recipient

The host stores all of it and can open none of it. Encrypting the content once
rather than once per recipient is what keeps a 10 MB file from becoming 10 MB
times the number of members.

The conversation id is passed as **additional authenticated data**, so a message
captured from one conversation cannot be replayed into another — the tag will
not verify.

## Why P-256 and AES-GCM

P-256 ECDH, HKDF-SHA256 and AES-256-GCM are standard, widely reviewed and
implemented by Python's `cryptography` library on top of OpenSSL, so no
cryptography in Stratus is hand-written. AES-GCM also detects tampering: a
modified ciphertext or a wrong conversation id simply fails to decrypt.

Data written by version 1 of the format (X25519 with ChaCha20-Poly1305) still
decrypts, so no existing server loses its history.

## Key pinning

`pin_peer_keys()` implements trust-on-first-use. The first time you see a
device, its public key is recorded in `~/.config/stratus/known-peers.json`. If
that key ever changes, the function raises an error rather than silently
accepting what might be an impostor.

## What the host can and cannot see

**Can:** who is in a conversation, when messages were sent, how large the
ciphertext is, which devices exist.

**Cannot:** any message text, any filename, any file content.

`tests/test_e2ee.py` proves it, and `tests/test_friends_and_privacy.py` reads the server's stored data to show it holds no plaintext.
