//! The only module in this crate containing `unsafe` code.
//!
//! liboqs performs NO length validation on caller buffers (finding F1/F3): every input length is checked here,
//! against the lengths the library itself reports, before a pointer crosses the boundary. A failure of liboqs'
//! internal RNG calls `exit()` and cannot be caught (finding F2); that is why this provider is research-only
//! and why process isolation is the recommended deployment (`PROVIDER_COMPATIBILITY.md` section 5).
#![allow(unsafe_code)]

use nokitty_core::errors::{Error, ErrorKind};
use std::ffi::{CStr, CString, c_char, c_int};
use zeroize::Zeroize;

type Status = c_int; // OQS_STATUS: 0 success

/// Prefix of `OQS_KEM` (liboqs 0.16.0 `kem.h`); the function pointers that follow are never read from Rust.
#[repr(C)]
struct RawKem {
    method_name: *const c_char,
    alg_version: *const c_char,
    claimed_nist_level: u8,
    ind_cca: bool,
    length_public_key: usize,
    length_secret_key: usize,
    length_ciphertext: usize,
    length_shared_secret: usize,
    length_keypair_seed: usize,
    length_encaps_seed: usize,
}

/// Prefix of `OQS_SIG` (liboqs 0.16.0 `sig.h`).
#[repr(C)]
struct RawSig {
    method_name: *const c_char,
    alg_version: *const c_char,
    claimed_nist_level: u8,
    euf_cma: bool,
    suf_cma: bool,
    sig_with_ctx_support: bool,
    length_public_key: usize,
    length_secret_key: usize,
    length_signature: usize,
}

unsafe extern "C" {
    fn OQS_init();
    fn OQS_version() -> *const c_char;
    fn OQS_KEM_new(name: *const c_char) -> *mut RawKem;
    fn OQS_KEM_free(k: *mut RawKem);
    fn OQS_KEM_keypair(k: *const RawKem, pk: *mut u8, sk: *mut u8) -> Status;
    fn OQS_KEM_keypair_derand(
        k: *const RawKem,
        pk: *mut u8,
        sk: *mut u8,
        seed: *const u8,
    ) -> Status;
    fn OQS_KEM_encaps(k: *const RawKem, ct: *mut u8, ss: *mut u8, pk: *const u8) -> Status;
    fn OQS_KEM_decaps(k: *const RawKem, ss: *mut u8, ct: *const u8, sk: *const u8) -> Status;
    fn OQS_SIG_new(name: *const c_char) -> *mut RawSig;
    fn OQS_SIG_free(s: *mut RawSig);
    fn OQS_SIG_keypair(s: *const RawSig, pk: *mut u8, sk: *mut u8) -> Status;
    #[allow(clippy::too_many_arguments)]
    fn OQS_SIG_sign_with_ctx_str(
        s: *const RawSig,
        sig: *mut u8,
        sig_len: *mut usize,
        m: *const u8,
        ml: usize,
        ctx: *const u8,
        cl: usize,
        sk: *const u8,
    ) -> Status;
    #[allow(clippy::too_many_arguments)]
    fn OQS_SIG_verify_with_ctx_str(
        s: *const RawSig,
        m: *const u8,
        ml: usize,
        sig: *const u8,
        sl: usize,
        ctx: *const u8,
        cl: usize,
        pk: *const u8,
    ) -> Status;
}

fn err(kind: ErrorKind, ctx: &'static str) -> Error {
    Error::new(kind, ctx)
}

/// Pointer for an optional input buffer: NULL when empty. The liboqs header (`sig.h`, `ctx_str` parameter of
/// `OQS_SIG_sign_with_ctx_str` / `OQS_SIG_verify_with_ctx_str`) documents NULL with length 0 for "no context
/// string", whereas the dangling pointer of an empty Rust slice is not a documented value.
fn opt_ptr(b: &[u8]) -> *const u8 {
    if b.is_empty() {
        std::ptr::null()
    } else {
        b.as_ptr()
    }
}

fn need(len: usize, want: usize) -> Result<(), Error> {
    if len == want {
        Ok(())
    } else {
        Err(err(
            ErrorKind::InvalidInputLength,
            "input has the wrong length",
        ))
    }
}

/// Initialise liboqs (idempotent) and return its version `(major, minor, patch)`.
pub(crate) fn init_and_version() -> Option<(u32, u32, u32)> {
    // SAFETY: OQS_init has no preconditions and is idempotent.
    unsafe { OQS_init() };
    // SAFETY: returns a pointer to a static NUL-terminated string owned by the library.
    let s = unsafe { CStr::from_ptr(OQS_version()) }
        .to_string_lossy()
        .into_owned();
    let mut it = s.split(['.', '-']).map(|p| p.parse::<u32>().ok());
    Some((it.next()??, it.next()??, it.next()??))
}

/// Sizes reported by the library for a KEM.
#[derive(Clone, Copy, Debug)]
pub(crate) struct KemSizes {
    pub(crate) pk: usize,
    pub(crate) sk: usize,
    pub(crate) ct: usize,
    pub(crate) ss: usize,
    pub(crate) seed: usize,
}

/// Owned `OQS_KEM`.
pub(crate) struct Kem {
    raw: *mut RawKem,
}

// SAFETY: an OQS_KEM object is an immutable table of lengths and function pointers after creation; all
// operations take only `const` references to it and operate on caller buffers, so sharing across threads is sound.
unsafe impl Send for Kem {}
// SAFETY: see `Send`.
unsafe impl Sync for Kem {}

impl std::fmt::Debug for Kem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Kem(..)")
    }
}

impl Drop for Kem {
    fn drop(&mut self) {
        // SAFETY: `raw` is non-null, returned by OQS_KEM_new, and freed exactly once here.
        unsafe { OQS_KEM_free(self.raw) }
    }
}

impl Kem {
    pub(crate) fn new(name: &str) -> Result<Kem, Error> {
        let n = CString::new(name).map_err(|_| err(ErrorKind::Internal, "interior NUL"))?;
        // SAFETY: `n` is a valid C string; the call returns NULL when the algorithm is unknown or disabled.
        let p = unsafe { OQS_KEM_new(n.as_ptr()) };
        if p.is_null() {
            return Err(err(
                ErrorKind::UnsupportedAlgorithm,
                "algorithm not enabled in this liboqs build",
            ));
        }
        Ok(Kem { raw: p })
    }

    pub(crate) fn sizes(&self) -> KemSizes {
        // SAFETY: `raw` is non-null and valid for the life of `self`; the prefix layout mirrors liboqs 0.16.0 kem.h.
        let r = unsafe { &*self.raw };
        KemSizes {
            pk: r.length_public_key,
            sk: r.length_secret_key,
            ct: r.length_ciphertext,
            ss: r.length_shared_secret,
            seed: r.length_keypair_seed,
        }
    }

    pub(crate) fn keypair(&self) -> Result<(Vec<u8>, Vec<u8>), Error> {
        let s = self.sizes();
        let (mut pk, mut sk) = (vec![0u8; s.pk], vec![0u8; s.sk]);
        // SAFETY: both buffers are exactly the lengths liboqs reports for this algorithm.
        if unsafe { OQS_KEM_keypair(self.raw, pk.as_mut_ptr(), sk.as_mut_ptr()) } != 0 {
            sk.zeroize();
            return Err(err(ErrorKind::InternalProviderFailure, "keypair"));
        }
        Ok((pk, sk))
    }

    pub(crate) fn keypair_from_seed(&self, seed: &[u8]) -> Result<(Vec<u8>, Vec<u8>), Error> {
        let s = self.sizes();
        need(seed.len(), s.seed)?;
        let (mut pk, mut sk) = (vec![0u8; s.pk], vec![0u8; s.sk]);
        // SAFETY: output buffers have the reported lengths; the seed length was validated above.
        if unsafe {
            OQS_KEM_keypair_derand(self.raw, pk.as_mut_ptr(), sk.as_mut_ptr(), seed.as_ptr())
        } != 0
        {
            sk.zeroize();
            return Err(err(ErrorKind::InternalProviderFailure, "keypair from seed"));
        }
        Ok((pk, sk))
    }

    pub(crate) fn encaps(&self, pk: &[u8]) -> Result<(Vec<u8>, Vec<u8>), Error> {
        let s = self.sizes();
        need(pk.len(), s.pk)?;
        let (mut ct, mut ss) = (vec![0u8; s.ct], vec![0u8; s.ss]);
        // SAFETY: `pk` length validated; ct/ss buffers sized per the reported lengths.
        if unsafe { OQS_KEM_encaps(self.raw, ct.as_mut_ptr(), ss.as_mut_ptr(), pk.as_ptr()) } != 0 {
            ss.zeroize();
            return Err(err(ErrorKind::InvalidKey, "encapsulation"));
        }
        Ok((ct, ss))
    }

    pub(crate) fn decaps(&self, ct: &[u8], sk: &[u8]) -> Result<Vec<u8>, Error> {
        let s = self.sizes();
        need(ct.len(), s.ct)?;
        need(sk.len(), s.sk)?;
        let mut ss = vec![0u8; s.ss];
        // SAFETY: `ct` and `sk` lengths validated; `ss` sized per the reported length.
        if unsafe { OQS_KEM_decaps(self.raw, ss.as_mut_ptr(), ct.as_ptr(), sk.as_ptr()) } != 0 {
            ss.zeroize();
            return Err(err(ErrorKind::InvalidInputLength, "decapsulation"));
        }
        Ok(ss)
    }
}

/// Sizes reported by the library for a signature scheme.
#[derive(Clone, Copy, Debug)]
pub(crate) struct SigSizes {
    pub(crate) pk: usize,
    pub(crate) sk: usize,
    pub(crate) sig: usize,
    pub(crate) ctx_support: bool,
}

/// Owned `OQS_SIG`.
pub(crate) struct Sig {
    raw: *mut RawSig,
}

// SAFETY: as for `Kem`: immutable after creation; operations read it and write only caller buffers.
unsafe impl Send for Sig {}
// SAFETY: see `Send`.
unsafe impl Sync for Sig {}

impl std::fmt::Debug for Sig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Sig(..)")
    }
}

impl Drop for Sig {
    fn drop(&mut self) {
        // SAFETY: `raw` is non-null, returned by OQS_SIG_new, and freed exactly once here.
        unsafe { OQS_SIG_free(self.raw) }
    }
}

impl Sig {
    pub(crate) fn new(name: &str) -> Result<Sig, Error> {
        let n = CString::new(name).map_err(|_| err(ErrorKind::Internal, "interior NUL"))?;
        // SAFETY: `n` is a valid C string; NULL when unknown or disabled.
        let p = unsafe { OQS_SIG_new(n.as_ptr()) };
        if p.is_null() {
            return Err(err(
                ErrorKind::UnsupportedAlgorithm,
                "algorithm not enabled in this liboqs build",
            ));
        }
        Ok(Sig { raw: p })
    }

    pub(crate) fn sizes(&self) -> SigSizes {
        // SAFETY: non-null and valid while `self` lives; prefix layout mirrors liboqs 0.16.0 sig.h.
        let r = unsafe { &*self.raw };
        SigSizes {
            pk: r.length_public_key,
            sk: r.length_secret_key,
            sig: r.length_signature,
            ctx_support: r.sig_with_ctx_support,
        }
    }

    pub(crate) fn keypair(&self) -> Result<(Vec<u8>, Vec<u8>), Error> {
        let s = self.sizes();
        let (mut pk, mut sk) = (vec![0u8; s.pk], vec![0u8; s.sk]);
        // SAFETY: buffers sized per the reported lengths.
        if unsafe { OQS_SIG_keypair(self.raw, pk.as_mut_ptr(), sk.as_mut_ptr()) } != 0 {
            sk.zeroize();
            return Err(err(ErrorKind::InternalProviderFailure, "keypair"));
        }
        Ok((pk, sk))
    }

    pub(crate) fn sign(&self, msg: &[u8], ctx: &[u8], sk: &[u8]) -> Result<Vec<u8>, Error> {
        let s = self.sizes();
        need(sk.len(), s.sk)?;
        if ctx.len() > 255 || !s.ctx_support {
            return Err(err(
                ErrorKind::InvalidInputLength,
                "context unsupported or longer than 255 bytes",
            ));
        }
        let mut sig = vec![0u8; s.sig];
        let mut sl = sig.len();
        // SAFETY: `sig` has capacity `sl`; `sk` length validated; msg/ctx are readable for their lengths.
        let st = unsafe {
            OQS_SIG_sign_with_ctx_str(
                self.raw,
                sig.as_mut_ptr(),
                &raw mut sl,
                msg.as_ptr(),
                msg.len(),
                opt_ptr(ctx),
                ctx.len(),
                sk.as_ptr(),
            )
        };
        if st != 0 || sl != s.sig {
            return Err(err(ErrorKind::InternalProviderFailure, "sign"));
        }
        Ok(sig)
    }

    /// `Ok(true)` valid, `Ok(false)` rejected. The caller-visible signature length must equal the scheme's exactly
    /// (liboqs 0.16.0 does not check it; finding F1).
    pub(crate) fn verify(
        &self,
        msg: &[u8],
        ctx: &[u8],
        sig: &[u8],
        pk: &[u8],
    ) -> Result<bool, Error> {
        let s = self.sizes();
        need(pk.len(), s.pk)?;
        need(sig.len(), s.sig)?;
        if ctx.len() > 255 || !s.ctx_support {
            return Err(err(
                ErrorKind::InvalidInputLength,
                "context unsupported or longer than 255 bytes",
            ));
        }
        // SAFETY: pk and sig lengths validated against the scheme; msg/ctx readable for their lengths.
        let st = unsafe {
            OQS_SIG_verify_with_ctx_str(
                self.raw,
                msg.as_ptr(),
                msg.len(),
                sig.as_ptr(),
                sig.len(),
                opt_ptr(ctx),
                ctx.len(),
                pk.as_ptr(),
            )
        };
        Ok(st == 0)
    }
}

#[cfg(test)]
mod tests {
    use super::{RawKem, RawSig};
    use std::mem::offset_of;

    /// Offsets from `oqs/kem.h` (`struct OQS_KEM`) for liboqs 0.16.0 on LP64, confirmed with `offsetof` by the C
    /// compiler (`docs/security/FFI_REVIEW.md`). A field reorder in a future liboqs would change them.
    #[test]
    #[cfg(target_pointer_width = "64")]
    fn raw_kem_prefix_matches_kem_h() {
        assert_eq!(offset_of!(RawKem, method_name), 0);
        assert_eq!(offset_of!(RawKem, alg_version), 8);
        assert_eq!(offset_of!(RawKem, claimed_nist_level), 16);
        assert_eq!(offset_of!(RawKem, ind_cca), 17);
        assert_eq!(offset_of!(RawKem, length_public_key), 24);
        assert_eq!(offset_of!(RawKem, length_secret_key), 32);
        assert_eq!(offset_of!(RawKem, length_ciphertext), 40);
        assert_eq!(offset_of!(RawKem, length_shared_secret), 48);
        assert_eq!(offset_of!(RawKem, length_keypair_seed), 56);
        assert_eq!(offset_of!(RawKem, length_encaps_seed), 64);
    }

    /// Offsets from `oqs/sig.h` (`struct OQS_SIG`) for liboqs 0.16.0 on LP64.
    #[test]
    #[cfg(target_pointer_width = "64")]
    fn raw_sig_prefix_matches_sig_h() {
        assert_eq!(offset_of!(RawSig, method_name), 0);
        assert_eq!(offset_of!(RawSig, alg_version), 8);
        assert_eq!(offset_of!(RawSig, claimed_nist_level), 16);
        assert_eq!(offset_of!(RawSig, euf_cma), 17);
        assert_eq!(offset_of!(RawSig, suf_cma), 18);
        assert_eq!(offset_of!(RawSig, sig_with_ctx_support), 19);
        assert_eq!(offset_of!(RawSig, length_public_key), 24);
        assert_eq!(offset_of!(RawSig, length_secret_key), 32);
        assert_eq!(offset_of!(RawSig, length_signature), 40);
    }

    #[test]
    fn opt_ptr_is_null_exactly_for_empty() {
        assert!(super::opt_ptr(&[]).is_null());
        assert!(!super::opt_ptr(&[1]).is_null());
    }
}
