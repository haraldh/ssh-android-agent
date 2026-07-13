//! The agent itself: one Unix socket, one identity, four message types.

use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::Arc;

use crate::keystore;
use crate::wire;

pub struct Identity {
    pub alias: String,
    pub key_blob: Vec<u8>,
    pub comment: String,
}

pub struct Config {
    pub identity: Identity,
    pub fingerprint_gate: bool,
}

pub fn serve(socket_path: &Path, config: Config) -> std::io::Result<()> {
    if socket_path.exists() {
        if UnixStream::connect(socket_path).is_ok() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AddrInUse,
                format!("another agent is already listening on {}", socket_path.display()),
            ));
        }
        std::fs::remove_file(socket_path)?;
    }
    if let Some(dir) = socket_path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let listener = UnixListener::bind(socket_path)?;
    std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o600))?;

    println!("export SSH_AUTH_SOCK={}", socket_path.display());
    eprintln!(
        "ssh-android-agent: serving key '{}' ({}), fingerprint gate {}",
        config.identity.alias,
        wire::KEY_TYPE,
        if config.fingerprint_gate { "on" } else { "off" }
    );

    let config = Arc::new(config);
    for stream in listener.incoming() {
        match stream {
            Ok(stream) => {
                let config = Arc::clone(&config);
                std::thread::spawn(move || {
                    if let Err(e) = handle_connection(stream, &config) {
                        eprintln!("ssh-android-agent: connection error: {e}");
                    }
                });
            }
            Err(e) => eprintln!("ssh-android-agent: accept failed: {e}"),
        }
    }
    Ok(())
}

fn handle_connection(mut stream: UnixStream, config: &Config) -> std::io::Result<()> {
    while let Some(msg) = wire::read_message(&mut stream)? {
        let reply = match msg[0] {
            wire::SSH_AGENTC_REQUEST_IDENTITIES if msg.len() == 1 => identities_answer(config),
            wire::SSH_AGENTC_SIGN_REQUEST => match handle_sign(&msg[1..], config) {
                Ok(reply) => reply,
                Err(e) => {
                    eprintln!("ssh-android-agent: sign refused: {e}");
                    vec![wire::SSH_AGENT_FAILURE]
                }
            },
            // OpenSSH probes every agent with a session-bind@openssh.com
            // extension; FAILURE is the specified "not supported" answer and
            // the client proceeds without it.
            wire::SSH_AGENTC_EXTENSION => vec![wire::SSH_AGENT_FAILURE],
            other => {
                // Minimal agent: everything else (add/remove/lock)
                // fails gracefully per draft-miller-ssh-agent.
                eprintln!("ssh-android-agent: refusing unsupported message type {other}");
                vec![wire::SSH_AGENT_FAILURE]
            }
        };
        wire::write_message(&mut stream, &reply)?;
    }
    stream.flush()
}

fn identities_answer(config: &Config) -> Vec<u8> {
    let mut reply = vec![wire::SSH_AGENT_IDENTITIES_ANSWER];
    wire::put_u32(&mut reply, 1);
    wire::put_string(&mut reply, &config.identity.key_blob);
    wire::put_string(&mut reply, config.identity.comment.as_bytes());
    reply
}

fn handle_sign(payload: &[u8], config: &Config) -> Result<Vec<u8>, String> {
    let req = wire::parse_sign_request(payload)?;
    if req.key_blob != config.identity.key_blob.as_slice() {
        return Err("sign request for an unknown key".into());
    }
    if config.fingerprint_gate {
        keystore::fingerprint_gate()?;
    }
    let der = keystore::sign(&config.identity.alias, req.data)?;
    let sig = wire::signature_blob(&der)?;
    eprintln!(
        "ssh-android-agent: signed a {}-byte challenge with key '{}'",
        req.data.len(),
        config.identity.alias
    );

    let mut reply = vec![wire::SSH_AGENT_SIGN_RESPONSE];
    wire::put_string(&mut reply, &sig);
    Ok(reply)
}
