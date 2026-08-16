//! Subprocess boundary to Termux:API. The private key lives in the Android
//! Keystore; this module only ever sees the public key and signatures.

use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub const SIGN_ALGORITHM: &str = "SHA256withECDSA";

/// termux-api can hang forever when the Termux:API app is missing or its
/// broadcast receiver is not responding, so every call gets a deadline.
const CMD_TIMEOUT: Duration = Duration::from_secs(30);
/// The fingerprint dialog waits for the user's touch.
const FINGERPRINT_TIMEOUT: Duration = Duration::from_secs(120);

pub struct CmdOutput {
    pub stdout: Vec<u8>,
    pub stderr: String,
    pub success: bool,
}

fn run(
    program: &str,
    args: &[&str],
    stdin_data: Option<&[u8]>,
    timeout: Duration,
) -> Result<CmdOutput, String> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(if stdin_data.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to run {program}: {e} (is termux-api installed?)"))?;

    if let Some(data) = stdin_data {
        // Agent challenges are tiny, far below the pipe buffer; this
        // write cannot block even if the child never reads.
        let mut stdin = child.stdin.take().unwrap();
        stdin
            .write_all(data)
            .map_err(|e| format!("{program}: writing stdin: {e}"))?;
        drop(stdin);
    }

    let mut stdout_pipe = child.stdout.take().unwrap();
    let mut stderr_pipe = child.stderr.take().unwrap();
    let out_thread = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stdout_pipe.read_to_end(&mut buf);
        buf
    });
    let err_thread = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stderr_pipe.read_to_end(&mut buf);
        buf
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait().map_err(|e| e.to_string())? {
            Some(status) => break status,
            None if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!(
                    "{program} timed out after {}s (Termux:API app not responding?)",
                    timeout.as_secs()
                ));
            }
            None => std::thread::sleep(Duration::from_millis(50)),
        }
    };

    let stdout = out_thread.join().unwrap_or_default();
    let stderr = String::from_utf8_lossy(&err_thread.join().unwrap_or_default()).into_owned();
    Ok(CmdOutput {
        stdout,
        stderr,
        success: status.success(),
    })
}

/// Translate Android Keystore exception noise into something actionable.
fn keystore_hint(err_text: &str) -> &'static str {
    if err_text.contains("UserNotAuthenticatedException") {
        "; hint: the key requires a recent device unlock - lock and unlock your phone, then retry"
    } else if err_text.contains("KeyPermanentlyInvalidatedException") {
        "; hint: the key was invalidated (lock screen or biometrics changed) - delete it and re-run setup"
    } else if err_text.contains("UnrecoverableKeyException") || err_text.contains("KeyStoreException") {
        "; hint: the Keystore rejected the operation - check `termux-keystore list -d`"
    } else {
        ""
    }
}

/// Sign `data` with the Keystore key. Returns the ASN.1 DER ECDSA signature.
/// SHA-256 hashing happens inside the Keystore, matching ecdsa-sha2-nistp256.
pub fn sign(alias: &str, data: &[u8]) -> Result<Vec<u8>, String> {
    let out = run(
        "termux-keystore",
        &["sign", alias, SIGN_ALGORITHM],
        Some(data),
        CMD_TIMEOUT,
    )?;
    let err_text = out.stderr.trim();
    if !out.success || out.stdout.is_empty() {
        return Err(format!(
            "termux-keystore sign failed: {}{}",
            if err_text.is_empty() { "(no error output)" } else { err_text },
            keystore_hint(err_text)
        ));
    }
    Ok(out.stdout)
}

/// `termux-keystore list -d` as JSON.
pub fn list_detailed() -> Result<serde_json::Value, String> {
    let out = run("termux-keystore", &["list", "-d"], None, CMD_TIMEOUT)?;
    if !out.success {
        return Err(format!("termux-keystore list failed: {}", out.stderr.trim()));
    }
    serde_json::from_slice(&out.stdout)
        .map_err(|e| format!("could not parse termux-keystore list output: {e}"))
}

/// Generate a P-256 key in the Keystore. `validity` > 0 makes the key
/// usable only for that many seconds after a device unlock (TEE-enforced).
pub fn generate(alias: &str, validity: u32) -> Result<(), String> {
    let validity = validity.to_string();
    let out = run(
        "termux-keystore",
        &["generate", alias, "-a", "EC", "-s", "256", "-u", &validity],
        None,
        CMD_TIMEOUT,
    )?;
    if !out.success {
        return Err(format!(
            "termux-keystore generate failed: {}",
            out.stderr.trim()
        ));
    }
    Ok(())
}

/// Soft biometric gate: shows the fingerprint dialog and only returns Ok on
/// a successful match. Enforced by this process, not by the TEE.
pub fn fingerprint_gate() -> Result<(), String> {
    let out = run(
        "termux-fingerprint",
        &["-t", "ssh-android-agent", "-d", "Allow SSH signature?"],
        None,
        FINGERPRINT_TIMEOUT,
    );
    // The dialog runs in a Termux:API activity that stays in the foreground
    // after it closes; hand focus back to Termux either way.
    refocus_termux();
    let v: serde_json::Value = serde_json::from_slice(&out?.stdout)
        .map_err(|e| format!("could not parse termux-fingerprint output: {e}"))?;
    match v.get("auth_result").and_then(|r| r.as_str()) {
        Some("AUTH_RESULT_SUCCESS") => Ok(()),
        other => Err(format!(
            "fingerprint auth not granted: {}",
            other.unwrap_or("no result")
        )),
    }
}

/// The package name is supplied by the packaging environment at build time.
/// This also works with Termux App 0.118.0, which does not export
/// `TERMUX_APP__PACKAGE_NAME` at runtime.
const TERMUX_APP_PACKAGE_NAME: &str = match option_env!("TERMUX_APP__PACKAGE_NAME") {
    Some(package_name) => package_name,
    None => "com.termux",
};

/// Best effort; `am` is Termux's activity-manager wrapper and TermuxActivity
/// is singleTask, so this just brings the existing session to the front.
fn refocus_termux() {
    let _ = run(
        "am",
        &[
            "start",
            "-n",
            &format!("{TERMUX_APP_PACKAGE_NAME}/{TERMUX_APP_PACKAGE_NAME}.app.TermuxActivity"),
        ],
        None,
        Duration::from_secs(10),
    );
}
