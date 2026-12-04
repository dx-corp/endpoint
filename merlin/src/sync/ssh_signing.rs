//! Inventory of classical signing keys in standard OpenSSH public-key files.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;

use super::DeviceSCAResult;
use super::agent_discovery::{open_agent_child_dir, open_agent_directory};
use super::agent_read::open_agent_regular_file_sized_at;

const HOST_FILES: &[&str] = &[
    "ssh_host_rsa_key.pub",
    "ssh_host_dsa_key.pub",
    "ssh_host_ecdsa_key.pub",
    "ssh_host_ed25519_key.pub",
];
const IDENTITY_FILES: &[&str] = &[
    "id_rsa.pub",
    "id_dsa.pub",
    "id_ecdsa.pub",
    "id_ed25519.pub",
    "id_ecdsa_sk.pub",
    "id_ed25519_sk.pub",
];
const MAX_PUBLIC_KEY_BYTES: u64 = 16 * 1024;
const SCOPE: &str = "Standard OpenSSH public-key paths only. File presence does not establish use.";

pub(super) fn assess(homes: &[PathBuf]) -> DeviceSCAResult {
    assess_paths(Path::new("/etc/ssh"), homes)
}

fn assess_paths(host_path: &Path, homes: &[PathBuf]) -> DeviceSCAResult {
    let mut host = BTreeMap::new();
    let mut identities = BTreeMap::new();
    if let Some(directory) = open_agent_directory(host_path) {
        count_keys(&directory, HOST_FILES, &mut host);
    }
    for home in homes {
        if let Some(ssh) =
            open_agent_directory(home).and_then(|home| open_agent_child_dir(&home, b".ssh"))
        {
            count_keys(&ssh, IDENTITY_FILES, &mut identities);
        }
    }

    let found = !host.is_empty() || !identities.is_empty();
    let mut observations = Vec::new();
    for (label, keys) in [("Host keys", host), ("Local identity keys", identities)] {
        if !keys.is_empty() {
            let algorithms = keys
                .iter()
                .map(|(algorithm, files)| format!("{files} {algorithm}"))
                .collect::<Vec<_>>()
                .join(", ");
            observations.push(format!("{label} observed: {algorithms}."));
        }
    }
    if !found {
        observations.push("No classical signing keys were identified in the sampled files.".into());
    }
    observations.push(SCOPE.into());
    DeviceSCAResult {
        id: "linux.ssh.classical_signing_keys".into(),
        title: if found {
            "SSH signing keys are not post-quantum resistant"
        } else {
            "Post-quantum readiness of SSH signing keys"
        }
        .into(),
        status: if found { "fail" } else { "unknown" }.into(),
        severity: if found { "medium" } else { "" }.into(),
        detail: observations.join(" "),
        frameworks: Vec::new(),
    }
}

fn count_keys(directory: &File, filenames: &[&str], counts: &mut BTreeMap<&'static str, usize>) {
    for name in filenames {
        if let Some(algorithm) = read_public_key(directory, name) {
            *counts.entry(algorithm).or_default() += 1;
        }
    }
}

fn read_public_key(directory: &File, name: &str) -> Option<&'static str> {
    let (file, size) = open_agent_regular_file_sized_at(directory, OsStr::new(name))?;
    if size > MAX_PUBLIC_KEY_BYTES {
        return None;
    }
    let mut body = Vec::new();
    file.take(MAX_PUBLIC_KEY_BYTES + 1)
        .read_to_end(&mut body)
        .ok()?;
    if body.len() as u64 > MAX_PUBLIC_KEY_BYTES {
        return None;
    }
    classical_algorithm(&body)
}

fn classical_algorithm(public_key: &[u8]) -> Option<&'static str> {
    let line = public_key.split(|byte| *byte == b'\n').next()?;
    let mut fields = line
        .split(u8::is_ascii_whitespace)
        .filter(|field| !field.is_empty());
    let key_type = fields.next()?;
    let (name, field_count) = match key_type {
        b"ssh-rsa" => ("RSA", 2),
        b"ssh-dss" => ("DSA", 4),
        b"ecdsa-sha2-nistp256" | b"ecdsa-sha2-nistp384" | b"ecdsa-sha2-nistp521" => ("ECDSA", 2),
        b"ssh-ed25519" => ("Ed25519", 1),
        b"sk-ecdsa-sha2-nistp256@openssh.com" => ("FIDO ECDSA", 3),
        b"sk-ssh-ed25519@openssh.com" => ("FIDO Ed25519", 2),
        _ => return None,
    };
    let decoded = STANDARD.decode(fields.next()?).ok()?;
    let mut blob = decoded.as_slice();
    // OpenSSH encodes the key type and public fields as length-prefixed strings.
    // Require a matching type and a complete wire record before counting a file.
    if ssh_string(&mut blob)? != key_type {
        return None;
    }
    for _ in 0..field_count {
        if ssh_string(&mut blob)?.is_empty() {
            return None;
        }
    }
    blob.is_empty().then_some(name)
}

fn ssh_string<'a>(blob: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (size, rest) = blob.split_first_chunk::<4>()?;
    let (field, tail) = rest.split_at_checked(u32::from_be_bytes(*size) as usize)?;
    *blob = tail;
    Some(field)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::symlink;

    fn key_line(algorithm: &str, fields: &[&[u8]]) -> String {
        let mut wire = Vec::new();
        for field in std::iter::once(algorithm.as_bytes()).chain(fields.iter().copied()) {
            wire.extend((field.len() as u32).to_be_bytes());
            wire.extend_from_slice(field);
        }
        format!("{algorithm} {} local-comment", STANDARD.encode(wire))
    }

    #[test]
    fn recognizes_classical_wire_records_but_neither_hybrid_nor_malformed_data() {
        for (algorithm, fields, expected) in [
            ("ssh-rsa", 2, Some("RSA")),
            ("ssh-dss", 4, Some("DSA")),
            ("ecdsa-sha2-nistp256", 2, Some("ECDSA")),
            ("ssh-ed25519", 1, Some("Ed25519")),
            ("sk-ecdsa-sha2-nistp256@openssh.com", 3, Some("FIDO ECDSA")),
            ("sk-ssh-ed25519@openssh.com", 2, Some("FIDO Ed25519")),
            ("ssh-mldsa44-ed25519", 1, None),
            ("future-signature", 1, None),
            ("ssh-ed25519", 0, None),
        ] {
            let line = key_line(algorithm, &vec![b"field".as_slice(); fields]);
            assert_eq!(
                classical_algorithm(line.as_bytes()),
                expected,
                "{algorithm}"
            );
        }
        assert_eq!(classical_algorithm(b"ssh-rsa not-a-key"), None);
        let mismatched = key_line("ssh-ed25519", &[b"field"]).replacen("ssh-ed25519", "ssh-rsa", 1);
        assert_eq!(classical_algorithm(mismatched.as_bytes()), None);
    }

    #[test]
    fn reports_observed_algorithms_by_role_without_exporting_contents() {
        let root = std::env::temp_dir().join(format!("merlin-ssh-signing-{}", std::process::id()));
        let etc = root.join("etc/ssh");
        let home = root.join("account");
        fs::create_dir_all(&etc).unwrap();
        fs::create_dir_all(home.join(".ssh")).unwrap();
        let ed25519 = key_line("ssh-ed25519", &[b"field"]);
        fs::write(
            etc.join("ssh_host_rsa_key.pub"),
            key_line("ssh-rsa", &[b"e", b"n"]),
        )
        .unwrap();
        fs::write(home.join(".ssh/id_ed25519.pub"), &ed25519).unwrap();
        fs::write(home.join(".ssh/id_dsa"), &ed25519).unwrap();
        fs::write(
            home.join(".ssh/id_ecdsa.pub"),
            vec![0; MAX_PUBLIC_KEY_BYTES as usize + 1],
        )
        .unwrap();
        symlink("id_ed25519.pub", home.join(".ssh/id_rsa.pub")).unwrap();

        let result = assess_paths(&etc, std::slice::from_ref(&home));
        assert_eq!(result.status, "fail");
        assert_eq!(
            result.detail,
            format!("Host keys observed: 1 RSA. Local identity keys observed: 1 Ed25519. {SCOPE}")
        );
        let wire = serde_json::to_value(&result).unwrap();
        assert!(wire.get("remediation").is_none());
        assert!(!result.detail.contains("local-comment"));

        fs::remove_file(etc.join("ssh_host_rsa_key.pub")).unwrap();
        fs::remove_file(home.join(".ssh/id_ed25519.pub")).unwrap();
        let result = assess_paths(&etc, &[home]);
        assert_eq!(result.status, "unknown");
        fs::remove_dir_all(root).unwrap();
    }
}
