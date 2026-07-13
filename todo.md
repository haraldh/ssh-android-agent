I want to build a minimal ssh-agent for Android/Termux, in Rust, where the
SSH private key never leaves Android's hardware-backed Keystore (TEE, or
StrongBox where available). Goal: use it with `ssh -A` for agent
forwarding from a Termux session to remote hosts.

Environment: Termux + Termux:API installed on the phone. Development
happens on my NixOS desktop; final binary gets cross-compiled or built
on-device for aarch64-android.

Requirements:

1. Research first:
   - The OpenSSH `ssh-agent` wire protocol (message types for
     SSH2_AGENTC_REQUEST_IDENTITIES, SSH2_AGENT_IDENTITIES_ANSWER,
     SSH2_AGENTC_SIGN_REQUEST, SSH2_AGENT_SIGN_RESPONSE — RFC draft
     draft-miller-ssh-agent).
   - `termux-keystore` from Termux:API: exact CLI/IPC interface for
     generating an EC key in Android Keystore (prefer StrongBox,
     fall back to TEE), signing arbitrary data with it, and exporting
     only the public key. Confirm whether it supports
     setUserAuthenticationRequired (biometric gate per sign) and
     setIsStrongBoxBacked.
   - Format for encoding an Android-Keystore ECDSA P-256 key as an
     `ecdsa-sha2-nistp256` SSH public key blob, and for encoding a
     raw ECDSA signature from Keystore into the SSH signature format
     (ASN.1 DER -> raw r,s -> SSH mpint encoding).

2. Build:
   - A Rust binary that listens on a Unix domain socket (SSH_AUTH_SOCK)
     and implements the agent protocol for exactly one identity: an
     ecdsa-sha2-nistp256 key.
   - On SIGN_REQUEST, shell out to termux-keystore (or call its
     underlying API directly if there's a cleaner path) to sign the
     challenge — key material must never appear in this process's
     memory, only the signature comes back.
   - A setup subcommand that generates the Keystore key (StrongBox
     preferred, user-auth required, biometric-gated) and prints the
     SSH public key line ready for authorized_keys.
   - Clear error handling for: StrongBox unavailable (fall back to
     TEE with a warning), biometric auth failure/cancel, Keystore
     key invalidated (e.g. biometric enrollment changed).

3. Constraints:
   - No key export path, anywhere, ever — that's the whole point.
   - Keep the agent protocol implementation minimal — just enough for
     interactive `ssh -A` sessions, not a general-purpose agent.
   - Prefer explicit, auditable code over dependencies where the
     ssh-agent protocol itself is concerned; crypto/ASN.1 parsing can
     use established crates.
   - Document the exact Termux setup steps (packages, permissions,
     authorized_keys entry) in a README.

Start by researching the termux-keystore interface and the agent
protocol message formats, summarize what you find, then propose a
short design before writing code.
