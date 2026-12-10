//! Synthetic DER builders for tests. They assemble *structure only* with dummy signature bytes; no key
//! material of any kind is involved.
#![allow(dead_code)]
// `missing_docs` (workspace lint, for public API) does not apply to this test-only helper module,
// which Cargo also builds as its own test target.
#![allow(
    missing_docs,
    unreachable_pub,
    missing_debug_implementations,
    clippy::print_stderr,
    clippy::nonminimal_bool,
    clippy::elidable_lifetime_names,
    clippy::format_push_string,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::must_use_candidate,
    clippy::missing_panics_doc,
    clippy::too_many_lines,
    clippy::similar_names
)]

pub fn tlv(tag: u8, c: &[u8]) -> Vec<u8> {
    let mut o = vec![tag];
    match c.len() {
        n if n < 0x80 => o.push(u8::try_from(n).unwrap()),
        n if n < 0x100 => o.extend([0x81, u8::try_from(n).unwrap()]),
        n => o.extend([
            0x82,
            u8::try_from(n >> 8).unwrap(),
            u8::try_from(n & 0xff).unwrap(),
        ]),
    }
    o.extend(c);
    o
}
pub fn seq(parts: &[&[u8]]) -> Vec<u8> {
    tlv(0x30, &parts.concat())
}
pub fn oid(dotted: &str) -> Vec<u8> {
    let arcs: Vec<u64> = dotted.split('.').map(|p| p.parse().unwrap()).collect();
    nokitty_core::oid::encode(&arcs).unwrap()
}
pub fn alg(dotted: &str) -> Vec<u8> {
    seq(&[&oid(dotted)])
}
pub fn int(bytes: &[u8]) -> Vec<u8> {
    tlv(0x02, bytes)
}
pub fn bit_string(c: &[u8]) -> Vec<u8> {
    let mut v = vec![0u8];
    v.extend(c);
    tlv(0x03, &v)
}

/// SPKI for RSA with an `bits`-bit modulus (top bit set, otherwise 0xff filler).
pub fn rsa_spki(bits: usize) -> Vec<u8> {
    let mut n = vec![0u8];
    n.extend(vec![0xffu8; bits / 8]);
    let key = seq(&[&int(&n), &int(&[0x01, 0x00, 0x01])]);
    seq(&[
        &seq(&[&oid("1.2.840.113549.1.1.1"), &[0x05, 0x00]]),
        &bit_string(&key),
    ])
}
pub fn ec_spki(curve: &str) -> Vec<u8> {
    seq(&[
        &seq(&[&oid("1.2.840.10045.2.1"), &oid(curve)]),
        &bit_string(&[0x04; 65]),
    ])
}
pub fn plain_spki(alg_oid: &str, key_len: usize) -> Vec<u8> {
    seq(&[&alg(alg_oid), &bit_string(&vec![0x5a; key_len])])
}

pub struct Cert<'a> {
    pub inner_sig: &'a str,
    pub outer_sig: &'a str,
    pub spki: Vec<u8>,
    pub not_before: &'a str,
    pub not_after: &'a str,
    pub self_issued: bool,
    pub ca: bool,
}

impl<'a> Cert<'a> {
    pub fn good(spki: Vec<u8>) -> Self {
        Cert {
            inner_sig: "1.2.840.113549.1.1.11",
            outer_sig: "1.2.840.113549.1.1.11",
            spki,
            not_before: "20200101000000Z",
            not_after: "20400101000000Z",
            self_issued: false,
            ca: false,
        }
    }
    pub fn der(&self) -> Vec<u8> {
        let name = |cn: &str| {
            seq(&[&tlv(
                0x31,
                &seq(&[&oid("2.5.4.3"), &tlv(0x0c, cn.as_bytes())]),
            )])
        };
        let issuer = name("synthetic-issuer");
        let subject = if self.self_issued {
            issuer.clone()
        } else {
            name("synthetic-subject")
        };
        let time = |s: &str| tlv(if s.len() == 13 { 0x17 } else { 0x18 }, s.as_bytes());
        let mut parts: Vec<Vec<u8>> = vec![
            tlv(0xa0, &int(&[2])),
            int(&[0x01]),
            alg(self.inner_sig),
            issuer,
            seq(&[&time(self.not_before), &time(self.not_after)]),
            subject,
            self.spki.clone(),
        ];
        if self.ca {
            let bc = seq(&[&tlv(0x01, &[0xff])]);
            let ext = seq(&[&oid("2.5.29.19"), &tlv(0x04, &bc)]);
            parts.push(tlv(0xa3, &seq(&[&ext])));
        }
        let refs: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
        let tbs = seq(&refs);
        seq(&[&tbs, &alg(self.outer_sig), &bit_string(&[0xaa; 32])])
    }
}

pub fn pem(label: &str, der: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::new();
    for ch in der.chunks(3) {
        let b = [ch[0], *ch.get(1).unwrap_or(&0), *ch.get(2).unwrap_or(&0)];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= ch.len() {
                s.push(A[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                s.push('=');
            }
        }
    }
    let mut out = format!("-----BEGIN {label}-----\n");
    for line in s.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line).unwrap());
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

/// Epoch seconds of 2026-12-10T00:00:00Z: after the fixtures were generated (2026-12-09), fixed for determinism.
pub const NOW: i64 = 1_796_860_800;

pub fn ids(findings: &[nokitty_assess::Finding]) -> Vec<&'static str> {
    let mut v: Vec<&'static str> = findings.iter().map(|f| f.id).collect();
    v.sort_unstable();
    v
}
