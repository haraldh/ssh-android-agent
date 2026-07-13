# ssh-android-agent

A minimal ssh-agent for [Termux](https://termux.dev) whose single ECDSA P-256
key lives in the **Android hardware Keystore** and never leaves it. Signing
happens inside the TEE via [Termux:API](https://wiki.termux.com/wiki/Termux:API);
this process only ever sees the public key and finished signatures. Built for
interactive `ssh -A` agent forwarding from a Termux session.

## Security model

- The private key is generated inside the Android Keystore
  (`termux-keystore generate -a EC -s 256`) with SIGN|VERIFY purposes only.
  There is **no export path** — Android Keystore keys are not extractable,
  and this tool has no code that could try.
- Every signature is produced by the Keystore (`SHA256withECDSA`, hashing
  included), reached through the `termux-keystore` CLI. The agent process
  never holds key material.
- **Unlock window** (TEE-enforced): with `--validity N` (default 300), the
  key only works for N seconds after a device unlock. Expired window →
  signing fails until you lock and unlock again.
- **Fingerprint gate** (soft): before each signature the agent shows the
  fingerprint dialog via `termux-fingerprint`. This is enforced by the agent
  process, *not* by the TEE — disable with `serve --no-fingerprint`.

Known ceilings of the termux-keystore interface (verified against its source):

- **No StrongBox**: `setIsStrongBoxBacked` is never called, so the key lands
  in the TEE, not the dedicated secure element. Setup verifies and reports
  `inside_secure_hardware`.
- **No TEE-enforced biometric-per-signature**: that would need a
  `BiometricPrompt` + `CryptoObject` inside the Termux:API app. The unlock
  window plus the soft fingerprint gate is the best available combination.

## Termux setup

1. Install **Termux** and the **Termux:API** app from the same source
   (F-Droid or GitHub — signatures must match).
2. In Termux:

   ```sh
   pkg install termux-api openssh
   ```

3. Build or copy the `ssh-android-agent` binary (see below) into `$PATH`.

## Usage

```sh
# once: generate the key (TEE, unlock window 300 s) and print the public key
ssh-android-agent setup                      # [--alias ssh] [--validity 300]

# append the printed ecdsa-sha2-nistp256 line to authorized_keys on your servers
ssh-android-agent pubkey >> somewhere        # reprints the line anytime

# each session: start the agent and point SSH at it
ssh-android-agent serve &                    # prints: export SSH_AUTH_SOCK=...
export SSH_AUTH_SOCK=$TMPDIR/ssh-android-agent.sock

ssh -A user@host
```

`ssh-add -L` should list the key; `ssh-add -T <(ssh-add -L)` performs a test
signature. The agent answers exactly two requests — list identities and sign
with its one key; everything else (adding keys, locking, extensions) is
refused.

## Errors you may see

| Symptom | Cause / fix |
|---|---|
| `agent refused operation`, log says `UserNotAuthenticatedException` | Unlock window expired — lock and unlock the phone, retry. |
| Log says `KeyPermanentlyInvalidatedException` | Lock screen / biometrics changed invalidated the key. `termux-keystore delete ssh`, re-run `setup`, update authorized_keys. |
| `fingerprint auth not granted` | Dialog cancelled or wrong finger. On devices without a fingerprint sensor `termux-fingerprint` reports `ERROR_NO_HARDWARE` — run `serve --no-fingerprint` there and rely on the unlock window. |
| `termux-keystore ... timed out` | Termux:API app missing, or its permission revoked. |
| `path must be shorter than SUN_LEN` | Socket path over ~104 bytes — pass a shorter `--socket`. |

## Building

On-device:

```sh
pkg install rust
cargo build --release
```

Cross-compiling from the Nix devshell (any Linux/macOS host):

```sh
nix develop .#android -c cargo ndk -t arm64-v8a build --release
# → target/aarch64-linux-android/release/ssh-android-agent
```

`nix develop` (default shell) has the host toolchain for `cargo test` — the
test suite runs the real binary against a fake `termux-keystore` backed by
openssl and verifies returned signatures independently.
