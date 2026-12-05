//! liboqs 0.16.x research-provider adapter (hand-written FFI; the `oqs`/`oqs-sys` crates on
//! crates.io lag upstream — see LIBOQS_INTEGRATION.md).
//!
//! liboqs performs NO length validation on caller buffers: every function receives raw pointers and
//! trusts the caller. This wrapper therefore validates every input length against the
//! `length_*` fields reported by the library *before* crossing the FFI boundary.
//! Randomness failure inside liboqs calls `exit(EXIT_FAILURE)` (void-returning RNG); it cannot be caught.
use crate::error::{Error, Kind, Result};
use crate::secret::Secret;
use std::ffi::{c_char, c_int, c_void, CStr, CString};

type Status = c_int; // OQS_STATUS: 0 = success, -1 = error, 50 = external (OpenSSL) lib error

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
    // function pointers follow in the C struct; never accessed from Rust.
}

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
    // function pointers follow in the C struct; never accessed from Rust.
}

extern "C" {
    fn OQS_init();
    fn OQS_version() -> *const c_char;
    fn OQS_KEM_alg_count() -> c_int;
    fn OQS_KEM_alg_identifier(i: usize) -> *const c_char;
    fn OQS_KEM_alg_is_enabled(name: *const c_char) -> c_int;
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
    fn OQS_KEM_encaps_derand(
        k: *const RawKem,
        ct: *mut u8,
        ss: *mut u8,
        pk: *const u8,
        seed: *const u8,
    ) -> Status;
    fn OQS_KEM_decaps(k: *const RawKem, ss: *mut u8, ct: *const u8, sk: *const u8) -> Status;

    fn OQS_SIG_alg_count() -> c_int;
    fn OQS_SIG_alg_identifier(i: usize) -> *const c_char;
    fn OQS_SIG_alg_is_enabled(name: *const c_char) -> c_int;
    fn OQS_SIG_new(name: *const c_char) -> *mut RawSig;
    fn OQS_SIG_free(s: *mut RawSig);
    fn OQS_SIG_keypair(s: *const RawSig, pk: *mut u8, sk: *mut u8) -> Status;
    fn OQS_SIG_sign(
        s: *const RawSig,
        sig: *mut u8,
        sig_len: *mut usize,
        m: *const u8,
        ml: usize,
        sk: *const u8,
    ) -> Status;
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
    fn OQS_SIG_verify(
        s: *const RawSig,
        m: *const u8,
        ml: usize,
        sig: *const u8,
        sl: usize,
        pk: *const u8,
    ) -> Status;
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
    #[allow(dead_code)]
    fn OQS_MEM_cleanse(p: *mut c_void, len: usize);
}

/// Initialise liboqs (CPU-feature detection, dispatch tables). Safe to call repeatedly.
pub fn init() {
    // SAFETY: OQS_init has no preconditions and is idempotent.
    unsafe { OQS_init() }
}

pub fn version() -> String {
    // SAFETY: returns a pointer to a static NUL-terminated string.
    unsafe { CStr::from_ptr(OQS_version()) }
        .to_string_lossy()
        .into_owned()
}

fn cstr(s: &str) -> Result<CString> {
    CString::new(s).map_err(|_| {
        Error::new(
            Kind::UnsupportedAlgorithm,
            "cstring",
            "interior NUL in name",
        )
    })
}

fn ident_list(count: c_int, f: unsafe extern "C" fn(usize) -> *const c_char) -> Vec<String> {
    (0..count.max(0) as usize)
        .filter_map(|i| {
            // SAFETY: i < alg_count; the library returns a static NUL-terminated string or NULL.
            let p = unsafe { f(i) };
            if p.is_null() {
                None
            } else {
                // SAFETY: non-null static C string.
                Some(unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned())
            }
        })
        .collect()
}

/// All KEM identifiers *compiled into this liboqs build* (enabled or not).
pub fn kem_algs() -> Vec<String> {
    // SAFETY: no preconditions.
    ident_list(unsafe { OQS_KEM_alg_count() }, OQS_KEM_alg_identifier)
}
pub fn sig_algs() -> Vec<String> {
    // SAFETY: no preconditions.
    ident_list(unsafe { OQS_SIG_alg_count() }, OQS_SIG_alg_identifier)
}
pub fn kem_enabled(name: &str) -> bool {
    cstr(name)
        // SAFETY: valid C string for the duration of the call.
        .map(|n| unsafe { OQS_KEM_alg_is_enabled(n.as_ptr()) } == 1)
        .unwrap_or(false)
}
pub fn sig_enabled(name: &str) -> bool {
    cstr(name)
        // SAFETY: valid C string for the duration of the call.
        .map(|n| unsafe { OQS_SIG_alg_is_enabled(n.as_ptr()) } == 1)
        .unwrap_or(false)
}

fn chk(st: Status, op: &'static str, kind: Kind) -> Result<()> {
    if st == 0 {
        Ok(())
    } else {
        Err(Error::new(kind, op, format!("liboqs returned status {st}")))
    }
}

fn need(len: usize, want: usize, op: &'static str) -> Result<()> {
    if len == want {
        Ok(())
    } else {
        Err(Error::new(
            Kind::InvalidInputLength,
            op,
            format!("got {len} bytes, expected {want}"),
        ))
    }
}

pub struct Kem {
    raw: *mut RawKem,
}
impl Drop for Kem {
    fn drop(&mut self) {
        // SAFETY: `raw` is non-null, returned by OQS_KEM_new, and freed exactly once here.
        unsafe { OQS_KEM_free(self.raw) }
    }
}

#[derive(Debug, Clone)]
pub struct KemInfo {
    pub name: String,
    pub version: String,
    pub nist_level: u8,
    pub ind_cca: bool,
    pub pk: usize,
    pub sk: usize,
    pub ct: usize,
    pub ss: usize,
    pub keypair_seed: usize,
    pub encaps_seed: usize,
}

impl Kem {
    pub fn new(name: &str) -> Result<Kem> {
        let n = cstr(name)?;
        // SAFETY: valid C string; returns NULL when the algorithm is unknown or disabled.
        let p = unsafe { OQS_KEM_new(n.as_ptr()) };
        if p.is_null() {
            return Err(Error::new(
                Kind::UnsupportedAlgorithm,
                "OQS_KEM_new",
                format!("{name} not enabled in this liboqs build"),
            ));
        }
        Ok(Kem { raw: p })
    }
    fn r(&self) -> &RawKem {
        // SAFETY: `raw` is non-null and valid for the lifetime of `self`; the prefix layout mirrors liboqs 0.16.0 kem.h.
        unsafe { &*self.raw }
    }
    pub fn info(&self) -> KemInfo {
        let r = self.r();
        // SAFETY: method_name/alg_version are static NUL-terminated strings owned by the library.
        let (name, version) = unsafe {
            (
                CStr::from_ptr(r.method_name).to_string_lossy().into_owned(),
                CStr::from_ptr(r.alg_version).to_string_lossy().into_owned(),
            )
        };
        KemInfo {
            name,
            version,
            nist_level: r.claimed_nist_level,
            ind_cca: r.ind_cca,
            pk: r.length_public_key,
            sk: r.length_secret_key,
            ct: r.length_ciphertext,
            ss: r.length_shared_secret,
            keypair_seed: r.length_keypair_seed,
            encaps_seed: r.length_encaps_seed,
        }
    }
    pub fn keypair(&self) -> Result<(Vec<u8>, Secret)> {
        let i = self.info();
        let mut pk = vec![0u8; i.pk];
        let mut sk = Secret::zeroed(i.sk);
        // SAFETY: both buffers are exactly the lengths liboqs documents for this algorithm.
        let st =
            unsafe { OQS_KEM_keypair(self.raw, pk.as_mut_ptr(), sk.expose_mut().as_mut_ptr()) };
        chk(st, "OQS_KEM_keypair", Kind::Internal)?;
        Ok((pk, sk))
    }
    /// Deterministic key generation from a (d||z) seed. TEST/KAT ONLY.
    pub fn keypair_derand(&self, seed: &[u8]) -> Result<(Vec<u8>, Secret)> {
        let i = self.info();
        need(seed.len(), i.keypair_seed, "keypair_derand")?;
        let mut pk = vec![0u8; i.pk];
        let mut sk = Secret::zeroed(i.sk);
        // SAFETY: output buffers sized per library lengths; seed length validated above.
        let st = unsafe {
            OQS_KEM_keypair_derand(
                self.raw,
                pk.as_mut_ptr(),
                sk.expose_mut().as_mut_ptr(),
                seed.as_ptr(),
            )
        };
        chk(st, "OQS_KEM_keypair_derand", Kind::Internal)?;
        Ok((pk, sk))
    }
    pub fn encaps(&self, pk: &[u8]) -> Result<(Vec<u8>, Secret)> {
        let i = self.info();
        need(pk.len(), i.pk, "encaps")?;
        let mut ct = vec![0u8; i.ct];
        let mut ss = Secret::zeroed(i.ss);
        // SAFETY: pk length validated; ct/ss buffers sized per library lengths.
        let st = unsafe {
            OQS_KEM_encaps(
                self.raw,
                ct.as_mut_ptr(),
                ss.expose_mut().as_mut_ptr(),
                pk.as_ptr(),
            )
        };
        chk(st, "OQS_KEM_encaps", Kind::InvalidKey)?;
        Ok((ct, ss))
    }
    /// Deterministic encapsulation with caller entropy. TEST/KAT ONLY.
    pub fn encaps_derand(&self, pk: &[u8], seed: &[u8]) -> Result<(Vec<u8>, Secret)> {
        let i = self.info();
        need(pk.len(), i.pk, "encaps_derand")?;
        need(seed.len(), i.encaps_seed, "encaps_derand")?;
        let mut ct = vec![0u8; i.ct];
        let mut ss = Secret::zeroed(i.ss);
        // SAFETY: pk/seed lengths validated; outputs sized per library lengths.
        let st = unsafe {
            OQS_KEM_encaps_derand(
                self.raw,
                ct.as_mut_ptr(),
                ss.expose_mut().as_mut_ptr(),
                pk.as_ptr(),
                seed.as_ptr(),
            )
        };
        chk(st, "OQS_KEM_encaps_derand", Kind::InvalidKey)?;
        Ok((ct, ss))
    }
    pub fn decaps(&self, ct: &[u8], sk: &[u8]) -> Result<Secret> {
        let i = self.info();
        need(ct.len(), i.ct, "decaps")?;
        need(sk.len(), i.sk, "decaps")?;
        let mut ss = Secret::zeroed(i.ss);
        // SAFETY: ct/sk lengths validated; ss sized per library length.
        let st = unsafe {
            OQS_KEM_decaps(
                self.raw,
                ss.expose_mut().as_mut_ptr(),
                ct.as_ptr(),
                sk.as_ptr(),
            )
        };
        chk(st, "OQS_KEM_decaps", Kind::InvalidCiphertext)?;
        Ok(ss)
    }
}

pub struct Sig {
    raw: *mut RawSig,
}
impl Drop for Sig {
    fn drop(&mut self) {
        // SAFETY: non-null pointer from OQS_SIG_new, freed exactly once.
        unsafe { OQS_SIG_free(self.raw) }
    }
}

#[derive(Debug, Clone)]
pub struct SigInfo {
    pub name: String,
    pub version: String,
    pub nist_level: u8,
    pub euf_cma: bool,
    pub suf_cma: bool,
    pub ctx_support: bool,
    pub pk: usize,
    pub sk: usize,
    pub sig: usize,
}

impl Sig {
    pub fn new(name: &str) -> Result<Sig> {
        let n = cstr(name)?;
        // SAFETY: valid C string; NULL when unknown/disabled.
        let p = unsafe { OQS_SIG_new(n.as_ptr()) };
        if p.is_null() {
            return Err(Error::new(
                Kind::UnsupportedAlgorithm,
                "OQS_SIG_new",
                format!("{name} not enabled in this liboqs build"),
            ));
        }
        Ok(Sig { raw: p })
    }
    fn r(&self) -> &RawSig {
        // SAFETY: non-null, valid while `self` lives; prefix layout mirrors liboqs 0.16.0 sig.h.
        unsafe { &*self.raw }
    }
    pub fn info(&self) -> SigInfo {
        let r = self.r();
        // SAFETY: static NUL-terminated strings owned by the library.
        let (name, version) = unsafe {
            (
                CStr::from_ptr(r.method_name).to_string_lossy().into_owned(),
                CStr::from_ptr(r.alg_version).to_string_lossy().into_owned(),
            )
        };
        SigInfo {
            name,
            version,
            nist_level: r.claimed_nist_level,
            euf_cma: r.euf_cma,
            suf_cma: r.suf_cma,
            ctx_support: r.sig_with_ctx_support,
            pk: r.length_public_key,
            sk: r.length_secret_key,
            sig: r.length_signature,
        }
    }
    pub fn keypair(&self) -> Result<(Vec<u8>, Secret)> {
        let i = self.info();
        let mut pk = vec![0u8; i.pk];
        let mut sk = Secret::zeroed(i.sk);
        // SAFETY: buffers sized per library lengths.
        let st =
            unsafe { OQS_SIG_keypair(self.raw, pk.as_mut_ptr(), sk.expose_mut().as_mut_ptr()) };
        chk(st, "OQS_SIG_keypair", Kind::Internal)?;
        Ok((pk, sk))
    }
    /// Sign with an optional context string (FIPS 204/205 "ctx"; max 255 bytes, enforced here).
    pub fn sign(&self, msg: &[u8], ctx: Option<&[u8]>, sk: &[u8]) -> Result<Vec<u8>> {
        let i = self.info();
        need(sk.len(), i.sk, "sign")?;
        let mut sig = vec![0u8; i.sig];
        let mut sl: usize = sig.len();
        let st = match ctx {
            None => {
                // SAFETY: sig has capacity `sl`; sk length validated; msg readable for msg.len().
                unsafe {
                    OQS_SIG_sign(
                        self.raw,
                        sig.as_mut_ptr(),
                        &mut sl,
                        msg.as_ptr(),
                        msg.len(),
                        sk.as_ptr(),
                    )
                }
            }
            Some(c) => {
                if c.len() > 255 || !i.ctx_support {
                    return Err(Error::new(
                        Kind::InvalidInputLength,
                        "sign",
                        "context unsupported or longer than 255 bytes",
                    ));
                }
                // SAFETY: as above; c readable for c.len() bytes.
                unsafe {
                    OQS_SIG_sign_with_ctx_str(
                        self.raw,
                        sig.as_mut_ptr(),
                        &mut sl,
                        msg.as_ptr(),
                        msg.len(),
                        c.as_ptr(),
                        c.len(),
                        sk.as_ptr(),
                    )
                }
            }
        };
        chk(st, "OQS_SIG_sign", Kind::InvalidKey)?;
        if sl > sig.len() {
            return Err(Error::new(
                Kind::Internal,
                "sign",
                "library reported signature longer than its own maximum",
            ));
        }
        sig.truncate(sl);
        Ok(sig)
    }
    /// Ok(true) valid; Ok(false) rejected; Err only for caller-side length violations.
    pub fn verify(&self, msg: &[u8], sig: &[u8], ctx: Option<&[u8]>, pk: &[u8]) -> Result<bool> {
        let i = self.info();
        need(pk.len(), i.pk, "verify")?;
        // liboqs 0.16.0 does not length-check signatures: SLH-DSA verify segfaults inside memcpy on a short
        // signature (see tools/short_sig_experiment.sh). Fixed-length schemes therefore require exact length.
        let fixed = i.name.starts_with("ML-DSA")
            || i.name.starts_with("SLH_DSA")
            || i.name.contains("padded");
        if sig.len() > i.sig || (fixed && sig.len() != i.sig) {
            return Err(Error::new(
                Kind::InvalidInputLength,
                "verify",
                format!(
                    "signature {} bytes; scheme {} bytes ({})",
                    sig.len(),
                    i.sig,
                    if fixed { "exact" } else { "maximum" }
                ),
            ));
        }
        let st = match ctx {
            None => {
                // SAFETY: pk length validated; sig/msg readable for their lengths.
                unsafe {
                    OQS_SIG_verify(
                        self.raw,
                        msg.as_ptr(),
                        msg.len(),
                        sig.as_ptr(),
                        sig.len(),
                        pk.as_ptr(),
                    )
                }
            }
            Some(c) => {
                if c.len() > 255 || !i.ctx_support {
                    return Err(Error::new(
                        Kind::InvalidInputLength,
                        "verify",
                        "context unsupported or longer than 255 bytes",
                    ));
                }
                // SAFETY: as above; c readable for c.len() bytes.
                unsafe {
                    OQS_SIG_verify_with_ctx_str(
                        self.raw,
                        msg.as_ptr(),
                        msg.len(),
                        sig.as_ptr(),
                        sig.len(),
                        c.as_ptr(),
                        c.len(),
                        pk.as_ptr(),
                    )
                }
            }
        };
        Ok(st == 0)
    }
}

/// EXPERIMENT ONLY: call OQS_SIG_verify with NO wrapper length validation, to record how liboqs behaves on a
/// malformed (short) signature. Run exclusively in a throw-away child process (tools/short_sig_experiment.sh).
///
/// # Safety
/// Deliberately violates liboqs' undocumented precondition `sig_len == length_signature`. The call may read out of
/// bounds or crash; the caller must treat the process as expendable. `msg`, `sig` and `pk` are valid Rust slices
/// and `pk` has the correct length, so the only violated precondition is the signature length.
pub unsafe fn verify_unchecked_experiment(s: &Sig, msg: &[u8], sig: &[u8], pk: &[u8]) -> bool {
    // SAFETY: see function-level safety section; pointer/length pairs describe valid readable memory.
    unsafe {
        OQS_SIG_verify(
            s.raw,
            msg.as_ptr(),
            msg.len(),
            sig.as_ptr(),
            sig.len(),
            pk.as_ptr(),
        ) == 0
    }
}
