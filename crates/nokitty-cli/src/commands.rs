//! Command implementations (`specifications/PUBLIC_API.md` §6). Every cryptographic operation goes through the
//! `nokitty` facade; this module holds argument handling, file handling and text output only.

use nokitty::policy::Builtin;
use nokitty::{Algorithm, Context, Error, ErrorKind, SignatureContext, keyfile, registry};
use std::fmt::Write as _;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;

/// Result of a command: text for stdout, or a failure.
pub(crate) type CmdResult = Result<String, Failure>;

/// A command failure with the exit status and message to print.
#[derive(Debug)]
pub(crate) struct Failure {
    pub(crate) code: i32,
    pub(crate) message: String,
}

impl Failure {
    pub(crate) fn usage(msg: impl Into<String>) -> Self {
        Failure {
            code: crate::EXIT_USAGE,
            message: msg.into(),
        }
    }
    fn input(msg: impl Into<String>) -> Self {
        Failure {
            code: i32::from(ErrorKind::MalformedEncoding.exit_code()),
            message: msg.into(),
        }
    }
}

impl From<Error> for Failure {
    fn from(e: Error) -> Self {
        Failure {
            code: i32::from(e.kind().exit_code()),
            message: e.to_string(),
        }
    }
}

// ------------------------------------------------------------------------------------------ arguments

/// Parsed `--flag value` options plus positionals. Unknown, duplicate and missing flags are usage errors.
struct Args {
    flags: Vec<(String, String)>,
    positional: Vec<String>,
}

impl Args {
    fn parse(args: &[&str], allowed: &[&str]) -> Result<Args, Failure> {
        let mut flags: Vec<(String, String)> = Vec::new();
        let mut positional = Vec::new();
        let mut it = args.iter();
        while let Some(a) = it.next() {
            if let Some(name) = a.strip_prefix("--") {
                if !allowed.contains(&name) {
                    return Err(Failure::usage(format!("unexpected argument {a:?}")));
                }
                let Some(v) = it.next() else {
                    return Err(Failure::usage(format!("missing value for {a:?}")));
                };
                if flags.iter().any(|(n, _)| n == name) {
                    return Err(Failure::usage(format!("duplicate argument {a:?}")));
                }
                flags.push((name.to_owned(), (*v).to_owned()));
            } else {
                positional.push((*a).to_owned());
            }
        }
        Ok(Args { flags, positional })
    }

    fn get(&self, name: &str) -> Option<&str> {
        self.flags
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }

    fn require(&self, name: &str) -> Result<&str, Failure> {
        self.get(name)
            .ok_or_else(|| Failure::usage(format!("missing required argument --{name}")))
    }

    fn no_positional(&self) -> Result<(), Failure> {
        match self.positional.first() {
            Some(p) => Err(Failure::usage(format!("unexpected argument {p:?}"))),
            None => Ok(()),
        }
    }

    fn algorithm(&self) -> Result<Algorithm, Failure> {
        let id = self.require("alg")?;
        Algorithm::from_canonical_id(id).ok_or_else(|| {
            Failure::from(Error::new(
                ErrorKind::UnknownAlgorithmIdentifier,
                "unknown algorithm identifier",
            ))
        })
    }
}

// ------------------------------------------------------------------------------------------- file I/O

/// Largest file the CLI reads for each purpose (`RESOURCE_LIMITS.md` §2).
const MAX_PEM: usize = nokitty::formats::pem::MAX_PEM_BYTES;
const MAX_MESSAGE: usize = nokitty::MAX_SIGNATURE_MESSAGE;
const MAX_SMALL: usize = 64 * 1024;

/// Read at most `limit` bytes. The size is checked through `metadata()` and the read itself is bounded with
/// `take(limit + 1)`, which defeats growth between the check and the read.
fn read_bounded(path: &str, limit: usize) -> Result<Vec<u8>, Failure> {
    let f = File::open(path)
        .map_err(|e| Failure::input(format!("cannot open {path:?}: {}", e.kind())))?;
    let meta = f
        .metadata()
        .map_err(|e| Failure::input(format!("cannot stat {path:?}: {}", e.kind())))?;
    if !meta.is_file() {
        return Err(Failure::input(format!("{path:?} is not a regular file")));
    }
    if usize::try_from(meta.len()).map_or(true, |n| n > limit) {
        return Err(Failure::from(Error::new(
            ErrorKind::ResourceLimitExceeded,
            "input file exceeds the limit",
        )));
    }
    let mut buf = Vec::new();
    f.take(limit as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| Failure::input(format!("cannot read {path:?}: {}", e.kind())))?;
    if buf.len() > limit {
        return Err(Failure::from(Error::new(
            ErrorKind::ResourceLimitExceeded,
            "input file exceeds the limit",
        )));
    }
    Ok(buf)
}

/// Create a public output file exclusively (`O_EXCL`): an existing file is never overwritten.
fn write_new(path: &str, bytes: &[u8]) -> Result<(), Failure> {
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|e| Failure::input(format!("cannot create {path:?}: {}", e.kind())))?;
    f.write_all(bytes)
        .map_err(|e| Failure::input(format!("cannot write {path:?}: {}", e.kind())))
}

/// Create a secret output file: exclusive, mode 0600 (`keyfile`).
fn write_secret(path: &str, bytes: &[u8]) -> Result<(), Failure> {
    keyfile::create_private_key_file(Path::new(path), bytes).map_err(Failure::from)
}

fn read_private_pem(path: &str) -> Result<nokitty::SecretVec, Failure> {
    keyfile::read_private_key_file(Path::new(path), MAX_PEM).map_err(Failure::from)
}

fn context(text: &str) -> Result<SignatureContext, Failure> {
    SignatureContext::new(text.as_bytes()).map_err(Failure::from)
}

fn bound_context(profile: Builtin) -> Result<Context, Failure> {
    let provider = nokitty::openssl_provider()?;
    Context::builder()
        .policy(profile)
        .provider(provider)
        .build()
        .map_err(Failure::from)
}

// ---------------------------------------------------------------------------------------------- commands

pub(crate) fn providers(rest: &[&str]) -> CmdResult {
    Args::parse(rest, &[])?.no_positional()?;
    let ctx = bound_context(Builtin::Default)?;
    let mut out = String::new();
    for r in ctx.providers() {
        let _ = writeln!(
            out,
            "provider {}: {} {}.{}.{}, class {:?}, bound by policy: {}",
            r.id,
            r.implementation,
            r.version.0,
            r.version.1,
            r.version.2,
            r.class,
            r.bound_by_policy
        );
        let _ = writeln!(out, "  build: {}", r.build_info);
        let _ = writeln!(
            out,
            "  self-tested capabilities (capability is not authorization):"
        );
        for (alg, op) in &r.capabilities {
            let _ = writeln!(out, "    {} {:?}", alg.canonical_id(), op);
        }
    }
    Ok(out)
}

pub(crate) fn policy_show(rest: &[&str]) -> CmdResult {
    let a = Args::parse(rest, &["profile"])?;
    a.no_positional()?;
    let profile = match a.get("profile") {
        None => Builtin::Default,
        Some(n) => Builtin::from_name(n).ok_or_else(|| {
            Failure::usage(format!(
                "unknown profile {n:?} (expected default or strict)"
            ))
        })?,
    };
    let policy = profile.policy();
    let d = policy.document();
    let mut out = String::new();
    let _ = writeln!(out, "policy {} v{} ({:?} mode)", d.id, d.version, d.mode);
    let _ = writeln!(out, "registry version: v0.1");
    let _ = writeln!(out, "minimum security category: {}", d.min_category);
    let name = |a: Option<Algorithm>| a.map_or("none", Algorithm::canonical_id);
    let _ = writeln!(out, "default kem: {}", name(policy.default_kem()));
    let _ = writeln!(
        out,
        "default signature: {}",
        name(policy.default_signature())
    );
    let _ = writeln!(
        out,
        "seal with imported symmetric key: {}",
        d.allow_seal_with_imported_symmetric_key
    );
    for p in &d.providers {
        let _ = write!(
            out,
            "provider {} ({:?}), accepted versions:",
            p.id.0, p.class
        );
        for r in p.accepted {
            let _ = write!(
                out,
                " [{}.{}.{}, {}.{}.{})",
                r.min.0, r.min.1, r.min.2, r.max_exclusive.0, r.max_exclusive.1, r.max_exclusive.2
            );
        }
        let _ = writeln!(out);
    }
    for r in &d.rules {
        let ops: Vec<String> = r.operations.iter().map(|o| format!("{o:?}")).collect();
        let _ = writeln!(
            out,
            "{:?} {}: {}",
            r.effect,
            r.algorithm.canonical_id(),
            ops.join(", ")
        );
    }
    Ok(out)
}

pub(crate) fn registry_table(rest: &[&str]) -> CmdResult {
    Args::parse(rest, &[])?.no_positional()?;
    let mut out = String::new();
    for e in registry::V0_1 {
        let _ = writeln!(
            out,
            "{:<28} {:?} (basis {:?}, in default policy: {})",
            e.algorithm.canonical_id(),
            e.classification,
            e.basis,
            e.in_default_policy
        );
    }
    Ok(out)
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

pub(crate) fn hash(rest: &[&str]) -> CmdResult {
    let a = Args::parse(rest, &["alg"])?;
    let alg = a.algorithm()?;
    if a.positional.len() > 1 {
        return Err(Failure::usage("at most one FILE argument"));
    }
    let ctx = bound_context(Builtin::Default)?;
    let mut hasher = ctx.digest().hasher(alg)?;
    let mut reader: Box<dyn Read> = match a.positional.first() {
        Some(p) => {
            let f = File::open(p)
                .map_err(|e| Failure::input(format!("cannot open {p:?}: {}", e.kind())))?;
            Box::new(f)
        }
        None => Box::new(std::io::stdin()),
    };
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| Failure::input(format!("read failed: {}", e.kind())))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n])?;
    }
    let name = a.positional.first().map_or("-", String::as_str);
    Ok(format!("{}  {}\n", hex(&hasher.finish()?), name))
}

pub(crate) fn sign_keygen(rest: &[&str]) -> CmdResult {
    let a = Args::parse(rest, &["alg", "out-key", "out-pub"])?;
    a.no_positional()?;
    let alg = a.algorithm()?;
    let (out_key, out_pub) = (a.require("out-key")?, a.require("out-pub")?);
    let ctx = bound_context(Builtin::Default)?;
    let pair = ctx.signature().generate(alg)?;
    let priv_pem = ctx.signature().export_private_key_pem(&pair.signing)?;
    let pub_pem = ctx.signature().export_verifying_key_pem(&pair.verifying)?;
    write_secret(out_key, priv_pem.expose_secret())?;
    write_new(out_pub, pub_pem.as_bytes())?;
    Ok(format!("generated {} key pair\n", alg.canonical_id()))
}

pub(crate) fn sign_create(rest: &[&str]) -> CmdResult {
    let a = Args::parse(rest, &["key", "context", "in", "out"])?;
    a.no_positional()?;
    let (key_path, input, out) = (a.require("key")?, a.require("in")?, a.require("out")?);
    let sctx = context(a.require("context")?)?;
    let pem = read_private_pem(key_path)?;
    let ctx = bound_context(Builtin::Default)?;
    let key = ctx
        .signature()
        .import_signing_key_pem(pem.expose_secret())?;
    let msg = read_bounded(input, MAX_MESSAGE)?;
    let sig = ctx.signature().sign(&key, &msg, &sctx)?;
    write_new(out, &sig)?;
    Ok(format!("signed with {}\n", key.algorithm().canonical_id()))
}

pub(crate) fn sign_verify(rest: &[&str]) -> CmdResult {
    let a = Args::parse(rest, &["alg", "pub", "context", "in", "sig"])?;
    a.no_positional()?;
    let alg = a.algorithm()?;
    let (pub_path, input, sig_path) = (a.require("pub")?, a.require("in")?, a.require("sig")?);
    let sctx = context(a.require("context")?)?;
    let ctx = bound_context(Builtin::Default)?;
    let pk = ctx
        .signature()
        .import_verifying_key_pem(&read_bounded(pub_path, MAX_PEM)?)?;
    let msg = read_bounded(input, MAX_MESSAGE)?;
    let sig = read_bounded(sig_path, MAX_SMALL)?;
    ctx.signature().verify(alg, &pk, &msg, &sctx, &sig)?;
    Ok("signature valid\n".to_owned())
}

pub(crate) fn kem_keygen(rest: &[&str]) -> CmdResult {
    let a = Args::parse(rest, &["alg", "out-key", "out-pub"])?;
    a.no_positional()?;
    let alg = a.algorithm()?;
    let (out_key, out_pub) = (a.require("out-key")?, a.require("out-pub")?);
    let ctx = bound_context(Builtin::Default)?;
    let pair = ctx.kem().generate(alg)?;
    let priv_pem = ctx.kem().export_private_key_pem(&pair.decapsulation)?;
    let pub_pem = ctx
        .kem()
        .export_encapsulation_key_pem(&pair.encapsulation)?;
    write_secret(out_key, priv_pem.expose_secret())?;
    write_new(out_pub, pub_pem.as_bytes())?;
    Ok(format!("generated {} key pair\n", alg.canonical_id()))
}

pub(crate) fn kem_encapsulate(rest: &[&str]) -> CmdResult {
    let a = Args::parse(rest, &["pub", "out-ct", "out-secret"])?;
    a.no_positional()?;
    let (pub_path, out_ct, out_secret) = (
        a.require("pub")?,
        a.require("out-ct")?,
        a.require("out-secret")?,
    );
    let ctx = bound_context(Builtin::Default)?;
    let ek = ctx
        .kem()
        .import_encapsulation_key_pem(&read_bounded(pub_path, MAX_PEM)?)?;
    let (ct, ss) = ctx.kem().encapsulate(&ek)?;
    write_new(out_ct, &ct)?;
    write_secret(out_secret, ss.expose_secret())?;
    Ok(format!(
        "encapsulated to {} key; shared secret written to the secret file\n",
        ek.algorithm().canonical_id()
    ))
}

pub(crate) fn kem_decapsulate(rest: &[&str]) -> CmdResult {
    let a = Args::parse(rest, &["key", "in-ct", "out-secret"])?;
    a.no_positional()?;
    let (key_path, in_ct, out_secret) = (
        a.require("key")?,
        a.require("in-ct")?,
        a.require("out-secret")?,
    );
    let pem = read_private_pem(key_path)?;
    let ctx = bound_context(Builtin::Default)?;
    let dk = ctx
        .kem()
        .import_decapsulation_key_pem(pem.expose_secret())?;
    let ct = read_bounded(in_ct, MAX_SMALL)?;
    let ss = ctx.kem().decapsulate(&dk, &ct)?;
    write_secret(out_secret, ss.expose_secret())?;
    Ok("decapsulated; shared secret written to the secret file\n".to_owned())
}

// ----------------------------------------------------------------------------------------------- assessment

/// `assess cert|pubkey|keyfile`: read-only health check of explicitly named files. It needs no provider and
/// performs no network access; exit status is `nokitty_assess::exit_status`.
pub(crate) fn assess(sub: &str, rest: &[&str]) -> Result<(String, i32), Failure> {
    use nokitty_assess::{Kind, Report, inspect};
    let a = Args::parse(rest, &["format", "paths", "now"])?;
    if a.positional.is_empty() {
        return Err(Failure::usage(
            "at least one FILE is required (no directory is searched)",
        ));
    }
    let json = match a.get("format") {
        None | Some("text") => false,
        Some("json") => true,
        Some(other) => return Err(Failure::usage(format!("unknown --format {other:?}"))),
    };
    let redact = match a.get("paths") {
        None | Some("show") => false,
        Some("redact") => true,
        Some(other) => return Err(Failure::usage(format!("unknown --paths {other:?}"))),
    };
    let now = match a.get("now") {
        None => nokitty_assess::now_unix(),
        Some(v) => v
            .parse::<i64>()
            .map_err(|_| Failure::usage("--now must be an integer number of Unix seconds"))?,
    };
    let kind = match sub {
        "cert" => Kind::Certificate,
        "pubkey" => Kind::PublicKey,
        _ => Kind::KeyFile,
    };
    let mut report = Report {
        evaluated_at: now,
        ..Report::default()
    };
    for p in &a.positional {
        inspect(&mut report, kind, Path::new(p));
    }
    if redact {
        report.redact_assets();
    }
    let status = nokitty_assess::exit_status(&report);
    Ok((
        if json {
            report.to_json()
        } else {
            report.to_text()
        },
        status,
    ))
}
