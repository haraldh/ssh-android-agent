//! Key generation and public-key export via `termux-keystore`.

use crate::agent::Identity;
use crate::keystore;
use crate::wire;

pub struct KeyStatus {
    pub identity: Identity,
    pub inside_secure_hardware: Option<bool>,
    pub user_auth_required: Option<bool>,
    pub user_auth_hw_enforced: Option<bool>,
}

/// Look up `alias` in `termux-keystore list -d` and build the SSH identity
/// from its public point. Errors if the alias is missing or not EC P-256.
pub fn find_identity(alias: &str) -> Result<KeyStatus, String> {
    let list = keystore::list_detailed()?;
    let entries = list
        .as_array()
        .ok_or("unexpected termux-keystore list output (not an array)")?;
    let entry = entries
        .iter()
        .find(|e| e.get("alias").and_then(|a| a.as_str()) == Some(alias))
        .ok_or(format!(
            "no key '{alias}' in the Android Keystore - run `ssh-android-agent setup` first"
        ))?;

    let algorithm = entry.get("algorithm").and_then(|v| v.as_str()).unwrap_or("");
    let size = entry.get("size").and_then(|v| v.as_u64()).unwrap_or(0);
    if !algorithm.starts_with("EC") || size != 256 {
        return Err(format!(
            "key '{alias}' is {algorithm}-{size}, not EC-256; this agent only supports ecdsa-sha2-nistp256"
        ));
    }

    let coord = |name: &str| -> Result<[u8; 32], String> {
        let hex = entry
            .get(name)
            .and_then(|v| v.as_str())
            .ok_or(format!("termux-keystore list is missing the '{name}' coordinate"))?;
        wire::hex_to_coord(hex)
    };
    let key_blob = wire::pubkey_blob(&coord("x")?, &coord("y")?);

    let auth = entry.get("user_authentication");
    Ok(KeyStatus {
        identity: Identity {
            alias: alias.to_string(),
            key_blob,
            comment: format!("android-keystore:{alias}"),
        },
        inside_secure_hardware: entry
            .get("inside_secure_hardware")
            .and_then(|v| v.as_bool()),
        user_auth_required: auth
            .and_then(|a| a.get("required"))
            .and_then(|v| v.as_bool()),
        user_auth_hw_enforced: auth
            .and_then(|a| a.get("enforced_by_secure_hardware"))
            .and_then(|v| v.as_bool()),
    })
}

fn alias_exists(alias: &str) -> Result<bool, String> {
    let list = keystore::list_detailed()?;
    Ok(list
        .as_array()
        .map(|entries| {
            entries
                .iter()
                .any(|e| e.get("alias").and_then(|a| a.as_str()) == Some(alias))
        })
        .unwrap_or(false))
}

pub fn cmd_setup(alias: &str, validity: u32) -> Result<(), String> {
    if alias_exists(alias)? {
        return Err(format!(
            "key '{alias}' already exists; use `ssh-android-agent pubkey` to print it, \
             or `termux-keystore delete {alias}` to start over"
        ));
    }

    keystore::generate(alias, validity)?;
    eprintln!("Generated EC P-256 key '{alias}' in the Android Keystore.");

    let status = find_identity(alias)?;
    report_status(&status, validity);
    println!("{}", wire::authorized_key_line(&status.identity.key_blob, &status.identity.comment));
    Ok(())
}

pub fn cmd_pubkey(alias: &str) -> Result<(), String> {
    let status = find_identity(alias)?;
    println!("{}", wire::authorized_key_line(&status.identity.key_blob, &status.identity.comment));
    Ok(())
}

fn report_status(status: &KeyStatus, validity: u32) {
    match status.inside_secure_hardware {
        Some(true) => eprintln!("Key is inside secure hardware (TEE/StrongBox): yes"),
        Some(false) => eprintln!(
            "WARNING: key is NOT hardware-backed on this device - it lives in the \
             software Keystore. The no-export property still holds, but there is no TEE."
        ),
        None => eprintln!("Note: could not determine whether the key is hardware-backed."),
    }
    // termux-api never requests StrongBox (no setIsStrongBoxBacked call),
    // so TEE is the best available through this interface.
    eprintln!("Note: StrongBox cannot be requested through termux-keystore; TEE is the ceiling here.");
    if validity > 0 {
        match status.user_auth_hw_enforced {
            Some(true) => eprintln!(
                "User authentication: required, usable {validity}s after device unlock (enforced by secure hardware)"
            ),
            _ => eprintln!(
                "User authentication: required, usable {validity}s after device unlock"
            ),
        }
    } else {
        eprintln!("User authentication: not required (key usable whenever the device is on)");
    }
}
