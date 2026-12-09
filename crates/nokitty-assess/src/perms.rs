//! Key-file permission assessment. **The file is never opened or read**: only filesystem metadata is
//! inspected, so private-key contents cannot enter the process, a log or a report.

use crate::finding::{Classification as C, Confidence as Conf, Draft, Finding, Severity as S, ev};
use std::path::Path;

const STD: &str = "NoKitty PUBLIC_API.md section 6 (private-key files must not be group- or world-accessible); OpenSSH and GnuPG practice";

fn d(id: &'static str, c: C, s: S, conf: Conf, why: &str, fix: &str, lim: &'static str) -> Draft {
    Draft {
        id,
        classification: c,
        severity: s,
        confidence: conf,
        standard: STD,
        explanation: why.to_owned(),
        remediation: fix.to_owned(),
        limitations: lim,
    }
}

/// Assess one selected key file. Returns the findings and whether the inspection was complete.
#[cfg(unix)]
pub(crate) fn assess(asset: &str, path: &Path) -> (Vec<Finding>, bool) {
    use std::os::unix::fs::PermissionsExt;
    let mut out = Vec::new();
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) => {
            out.push(
                d(
                    "NKA-KEYFILE-004",
                    C::IncompleteInspection,
                    S::Low,
                    Conf::High,
                    "The file could not be inspected, so its permissions were not assessed.",
                    "Check the path and your access to it.",
                    "Nothing about the file was determined.",
                )
                .finish(
                    asset,
                    vec![ev("reason", format!("{:?}", e.kind()).to_lowercase())],
                ),
            );
            return (out, false);
        }
    };
    if meta.file_type().is_symlink() {
        out.push(
            d("NKA-KEYFILE-002", C::PotentialWeakness, S::Medium, Conf::High,
              "The selected path is a symbolic link. Its target was not followed, so the permissions of the actual key file were not assessed. A link in a key path can redirect a program to a different file.",
              "Assess the real file directly, and avoid symbolic links for key paths.",
              "The link target was deliberately not examined.")
            .finish(asset, vec![ev("file_type", "symlink")]),
        );
        return (out, false);
    }
    if !meta.is_file() {
        out.push(
            d(
                "NKA-KEYFILE-004",
                C::IncompleteInspection,
                S::Low,
                Conf::High,
                "The selected path is not a regular file, so it was not assessed.",
                "Select the key file itself.",
                "Nothing about the target was determined.",
            )
            .finish(asset, vec![ev("reason", "not-a-regular-file")]),
        );
        return (out, false);
    }
    let mode = meta.permissions().mode() & 0o7777;
    if mode & 0o077 != 0 {
        let who = match (mode & 0o070 != 0, mode & 0o007 != 0) {
            (true, true) => "group and others",
            (true, false) => "group",
            _ => "others",
        };
        out.push(
            d("NKA-KEYFILE-001", C::PotentialWeakness, S::High, Conf::Medium,
              &format!("Permission bits allow {who} to access this file (a confirmed property). The file was not opened, so it is assumed, because you selected it as a key file, to hold a private key that other local accounts can then read or alter."),
              "Restrict it to the owner, for example `chmod 600 <file>`. If the key may have been read by others, treat it as exposed and rotate it.",
              "Permission bits only. Whether the file holds a key, who the owner is, ACLs and mounted-filesystem semantics were not examined.")
            .finish(asset, vec![ev("mode", format!("{mode:04o}"))]),
        );
    }
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if let Ok(dm) = std::fs::metadata(dir) {
        let dmode = dm.permissions().mode() & 0o7777;
        if dmode & 0o002 != 0 && dmode & 0o1000 == 0 {
            out.push(
                d("NKA-KEYFILE-003", C::PotentialWeakness, S::Low, Conf::Medium,
                  "The containing directory is writable by everyone and has no sticky bit, so another account could replace the key file even if the file itself is protected.",
                  "Restrict the directory (for example `chmod 700`) or move the key to a private directory.",
                  "Only the immediate parent directory was examined.")
                .finish(asset, vec![ev("directory_mode", format!("{dmode:04o}"))]),
            );
        }
    }
    (out, true)
}

#[cfg(not(unix))]
pub(crate) fn assess(asset: &str, _path: &Path) -> (Vec<Finding>, bool) {
    (
        vec![
            d(
                "NKA-KEYFILE-005",
                C::UnsupportedConfiguration,
                S::Info,
                Conf::High,
                "Key-file permission assessment is implemented for Unix permission bits only.",
                "No action is implied.",
                "No assessment was made on this platform.",
            )
            .finish(asset, vec![ev("platform", std::env::consts::OS)]),
        ],
        false,
    )
}
