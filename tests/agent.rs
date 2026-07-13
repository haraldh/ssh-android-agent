//! End-to-end test: run the real binary against a fake `termux-keystore`
//! backed by openssl, speak the agent protocol over the Unix socket, and
//! verify the returned signature with an independent P-256 implementation.

use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::time::{Duration, Instant};

use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use p256::FieldBytes;

use ssh_android_agent::wire;

struct TestEnv {
    dir: PathBuf,
    point: Vec<u8>, // SEC1 uncompressed, 65 bytes
    agent: Child,
    socket: PathBuf,
}

impl Drop for TestEnv {
    fn drop(&mut self) {
        let _ = self.agent.kill();
        let _ = self.agent.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn openssl(args: &[&str]) -> Vec<u8> {
    let out = Command::new("openssl").args(args).output().expect("openssl runs");
    assert!(out.status.success(), "openssl {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    out.stdout
}

fn write_script(path: &Path, body: &str) {
    std::fs::write(path, body).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

/// Mimic Java BigInteger.toString(16): lowercase, leading zeros stripped.
fn biginteger_hex(bytes: &[u8]) -> String {
    let full: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    let trimmed = full.trim_start_matches('0');
    if trimmed.is_empty() { "0".into() } else { trimmed.into() }
}

fn start_agent() -> TestEnv {
    let dir = std::env::temp_dir().join(format!("ssh-android-agent-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("bin")).unwrap();

    let key_pem = dir.join("key.pem");
    openssl(&["ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out",
        key_pem.to_str().unwrap()]);
    let spki = openssl(&["ec", "-in", key_pem.to_str().unwrap(), "-pubout", "-outform", "DER"]);
    let point = spki[spki.len() - 65..].to_vec();
    assert_eq!(point[0], 0x04);

    let list_json = serde_json::json!([{
        "alias": "testkey",
        "algorithm": "EC",
        "size": 256,
        "x": biginteger_hex(&point[1..33]),
        "y": biginteger_hex(&point[33..65]),
        "inside_secure_hardware": true,
        "user_authentication": {"required": false, "enforced_by_secure_hardware": false}
    }]);
    std::fs::write(dir.join("list.json"), list_json.to_string()).unwrap();

    write_script(
        &dir.join("bin/termux-keystore"),
        &format!(
            "#!/bin/sh\ncase \"$1\" in\n\
             list) cat '{d}/list.json' ;;\n\
             sign) [ \"$3\" = SHA256withECDSA ] || exit 1; \
             exec openssl dgst -sha256 -sign '{d}/key.pem' ;;\n\
             *) exit 1 ;;\nesac\n",
            d = dir.display()
        ),
    );
    write_script(
        &dir.join("bin/termux-fingerprint"),
        &format!(
            "#!/bin/sh\ntouch '{d}/fingerprint-called'\n\
             echo '{{\"auth_result\": \"AUTH_RESULT_SUCCESS\"}}'\n",
            d = dir.display()
        ),
    );

    let socket = dir.join("agent.sock");
    let path = format!(
        "{}:{}",
        dir.join("bin").display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let agent = Command::new(env!("CARGO_BIN_EXE_ssh-android-agent"))
        .args(["serve", "--alias", "testkey", "--socket", socket.to_str().unwrap()])
        .env("PATH", path)
        .spawn()
        .expect("agent starts");

    let deadline = Instant::now() + Duration::from_secs(10);
    while !socket.exists() {
        assert!(Instant::now() < deadline, "agent socket never appeared");
        std::thread::sleep(Duration::from_millis(50));
    }

    TestEnv { dir, point, agent, socket }
}

fn roundtrip(stream: &mut UnixStream, msg: &[u8]) -> Vec<u8> {
    wire::write_message(stream, msg).unwrap();
    wire::read_message(stream).unwrap().expect("reply")
}

fn mpint_to_32(mp: &[u8]) -> [u8; 32] {
    let mp = if mp.first() == Some(&0) { &mp[1..] } else { mp };
    assert!(mp.len() <= 32);
    let mut out = [0u8; 32];
    out[32 - mp.len()..].copy_from_slice(mp);
    out
}

#[test]
fn agent_end_to_end() {
    let env = start_agent();
    let expected_blob = wire::pubkey_blob(
        &env.point[1..33].try_into().unwrap(),
        &env.point[33..65].try_into().unwrap(),
    );
    let mut stream = UnixStream::connect(&env.socket).unwrap();

    // REQUEST_IDENTITIES -> exactly our one key
    let reply = roundtrip(&mut stream, &[wire::SSH_AGENTC_REQUEST_IDENTITIES]);
    assert_eq!(reply[0], wire::SSH_AGENT_IDENTITIES_ANSWER);
    let mut rd = wire::Reader::new(&reply[1..]);
    assert_eq!(rd.take_u32().unwrap(), 1);
    assert_eq!(rd.take_string().unwrap(), expected_blob.as_slice());
    assert_eq!(rd.take_string().unwrap(), b"android-keystore:testkey");
    rd.expect_done().unwrap();

    // SIGN_REQUEST -> signature that verifies against the public key
    let challenge = b"session-id-and-auth-request-bytes";
    let mut msg = vec![wire::SSH_AGENTC_SIGN_REQUEST];
    wire::put_string(&mut msg, &expected_blob);
    wire::put_string(&mut msg, challenge);
    wire::put_u32(&mut msg, 0);
    let reply = roundtrip(&mut stream, &msg);
    assert_eq!(reply[0], wire::SSH_AGENT_SIGN_RESPONSE, "sign failed: {reply:?}");

    let mut rd = wire::Reader::new(&reply[1..]);
    let sig_blob = rd.take_string().unwrap();
    rd.expect_done().unwrap();
    let mut srd = wire::Reader::new(sig_blob);
    assert_eq!(srd.take_string().unwrap(), wire::KEY_TYPE.as_bytes());
    let inner = srd.take_string().unwrap();
    srd.expect_done().unwrap();
    let mut ird = wire::Reader::new(inner);
    let r = mpint_to_32(ird.take_string().unwrap());
    let s = mpint_to_32(ird.take_string().unwrap());
    ird.expect_done().unwrap();

    let sig = Signature::from_scalars(FieldBytes::from(r), FieldBytes::from(s)).unwrap();
    VerifyingKey::from_sec1_bytes(&env.point)
        .unwrap()
        .verify(challenge, &sig)
        .expect("signature verifies against the Keystore public key");

    // the soft fingerprint gate ran before signing
    assert!(env.dir.join("fingerprint-called").exists());

    // sign request for a foreign key -> FAILURE
    let mut msg = vec![wire::SSH_AGENTC_SIGN_REQUEST];
    wire::put_string(&mut msg, b"not-our-key");
    wire::put_string(&mut msg, challenge);
    wire::put_u32(&mut msg, 0);
    assert_eq!(roundtrip(&mut stream, &msg), vec![wire::SSH_AGENT_FAILURE]);

    // unsupported message (ADD_IDENTITY = 17) -> FAILURE, connection stays up
    assert_eq!(roundtrip(&mut stream, &[17]), vec![wire::SSH_AGENT_FAILURE]);

    // extension probe (OpenSSH session-bind@openssh.com) -> FAILURE = "not supported"
    let mut msg = vec![wire::SSH_AGENTC_EXTENSION];
    wire::put_string(&mut msg, b"session-bind@openssh.com");
    assert_eq!(roundtrip(&mut stream, &msg), vec![wire::SSH_AGENT_FAILURE]);
    let reply = roundtrip(&mut stream, &[wire::SSH_AGENTC_REQUEST_IDENTITIES]);
    assert_eq!(reply[0], wire::SSH_AGENT_IDENTITIES_ANSWER);
}
