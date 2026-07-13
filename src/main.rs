//! ssh-android-agent: a minimal ssh-agent whose single ECDSA P-256 identity
//! lives in the Android hardware Keystore, reached via Termux:API. The
//! private key never enters this process; only DER signatures come back.

use ssh_android_agent::{agent, setup};

use std::path::PathBuf;
use std::process::ExitCode;

const DEFAULT_ALIAS: &str = "ssh";
const DEFAULT_VALIDITY_SECS: u32 = 300;

fn usage() -> &'static str {
    "Usage: ssh-android-agent <command> [options]

Commands:
  setup   [--alias A] [--validity SECS]   Generate the Keystore key (EC P-256)
                                          and print the authorized_keys line.
                                          --validity N: key usable only N seconds
                                          after a device unlock (default 300,
                                          0 disables the requirement).
  pubkey  [--alias A]                     Print the authorized_keys line again.
  serve   [--alias A] [--socket PATH] [--no-fingerprint]
                                          Run the agent on a Unix socket
                                          (default $TMPDIR/ssh-android-agent.sock)
                                          and print the SSH_AUTH_SOCK export.
                                          --no-fingerprint disables the
                                          per-signature fingerprint dialog."
}

struct Args {
    alias: String,
    validity: u32,
    socket: Option<PathBuf>,
    fingerprint: bool,
}

fn parse_flags(args: &[String]) -> Result<Args, String> {
    let mut parsed = Args {
        alias: DEFAULT_ALIAS.to_string(),
        validity: DEFAULT_VALIDITY_SECS,
        socket: None,
        fingerprint: true,
    };
    let mut it = args.iter();
    while let Some(flag) = it.next() {
        let mut value = |name: &str| {
            it.next()
                .cloned()
                .ok_or(format!("{name} needs a value"))
        };
        match flag.as_str() {
            "--alias" => parsed.alias = value("--alias")?,
            "--validity" => {
                parsed.validity = value("--validity")?
                    .parse()
                    .map_err(|_| "--validity must be a number of seconds".to_string())?
            }
            "--socket" => parsed.socket = Some(PathBuf::from(value("--socket")?)),
            "--no-fingerprint" => parsed.fingerprint = false,
            other => return Err(format!("unknown option {other}")),
        }
    }
    Ok(parsed)
}

fn default_socket() -> PathBuf {
    let tmp = std::env::var("TMPDIR").unwrap_or_else(|_| "/tmp".to_string());
    PathBuf::from(tmp).join("ssh-android-agent.sock")
}

fn run() -> Result<(), String> {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let (command, rest) = match argv.split_first() {
        Some((c, rest)) => (c.as_str(), rest),
        None => return Err(usage().to_string()),
    };
    let args = parse_flags(rest)?;

    match command {
        "setup" => setup::cmd_setup(&args.alias, args.validity),
        "pubkey" => setup::cmd_pubkey(&args.alias),
        "serve" => {
            let status = setup::find_identity(&args.alias)?;
            let socket = args.socket.unwrap_or_else(default_socket);
            agent::serve(
                &socket,
                agent::Config {
                    identity: status.identity,
                    fingerprint_gate: args.fingerprint,
                },
            )
            .map_err(|e| format!("agent failed: {e}"))
        }
        "-h" | "--help" | "help" => {
            println!("{}", usage());
            Ok(())
        }
        other => Err(format!("unknown command '{other}'\n\n{}", usage())),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("ssh-android-agent: {e}");
            ExitCode::FAILURE
        }
    }
}
