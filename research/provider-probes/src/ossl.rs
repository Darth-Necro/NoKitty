//! OpenSSL 3.5+/4.x provider adapter (research probe).
//!
//! All `unsafe` for ML-KEM / ML-DSA / SLH-DSA / SHAKE lives in this file. Conventions:
//! * Every native handle is owned by exactly one Rust guard whose `Drop` frees it with the matching
//!   OpenSSL `*_free` function. No guard implements `Send`/`Sync` (raw pointers make them `!Send`,
//!   `!Sync`); OpenSSL objects are thread-compatible but cross-thread sharing is not claimed.
//! * Every length crossing the FFI boundary is a Rust `usize` passed as `size_t`, never narrowed.
//! * Output buffers are sized by a first "length query" call, zero-initialised, and truncated to the
//!   length reported by the second call. After any error return the buffer contents are discarded.
//! * The OpenSSL error queue is drained on every failure so stale errors cannot leak into later calls.
//!   Only `ERR_error_string_n` text (library/function/reason) is surfaced — never key material.
use crate::error::{Error, Kind, Result};
use crate::secret::Secret;
use openssl_sys as ffi;
use std::ffi::{c_char, c_int, c_uint, c_void, CStr, CString};
use std::ptr;

extern "C" {
    // Not exported by openssl-sys 0.9.118; declared per OpenSSL 3/4 headers (err.h, evp.h).
    fn ERR_error_string_n(e: std::ffi::c_ulong, buf: *mut c_char, len: usize);
    fn EVP_PKEY_CTX_new_from_pkey(
        libctx: *mut c_void,
        pkey: *mut ffi::EVP_PKEY,
        propquery: *const c_char,
    ) -> *mut ffi::EVP_PKEY_CTX;
}

/// Drain the thread's OpenSSL error queue into a diagnostic string.
fn drain_errors() -> String {
    let mut out = String::new();
    loop {
        // SAFETY: ERR_get_error has no preconditions; it pops from the calling thread's queue.
        let code = unsafe { ffi::ERR_get_error() };
        if code == 0 {
            break;
        }
        let mut buf = [0 as c_char; 256];
        // SAFETY: `buf` is a valid writable buffer of exactly 256 bytes; ERR_error_string_n
        // NUL-terminates within the stated length.
        unsafe { ERR_error_string_n(code, buf.as_mut_ptr(), buf.len()) };
        // SAFETY: ERR_error_string_n wrote a NUL-terminated string inside `buf`.
        let s = unsafe { CStr::from_ptr(buf.as_ptr()) }.to_string_lossy();
        if !out.is_empty() {
            out.push_str(" | ");
        }
        out.push_str(&s);
    }
    out
}

fn fail(kind: Kind, op: &'static str) -> Error {
    let d = drain_errors();
    Error::new(
        kind,
        op,
        if d.is_empty() {
            "provider returned failure (empty error queue)".to_string()
        } else {
            d
        },
    )
}

pub fn version_text() -> String {
    openssl::version::version().to_string()
}

pub fn version_num() -> u64 {
    openssl::version::number() as u64
}

/// Initialise OpenSSL exactly once (idempotent; wraps OPENSSL_init_ssl via the safe crate).
pub fn init() {
    openssl::init();
}

// ---------------------------------------------------------------------------------------------
// RAII guards
// ---------------------------------------------------------------------------------------------
struct PkeyCtx(*mut ffi::EVP_PKEY_CTX);
impl Drop for PkeyCtx {
    fn drop(&mut self) {
        // SAFETY: pointer was obtained from an EVP_PKEY_CTX_new* call and is owned solely by this guard.
        unsafe { ffi::EVP_PKEY_CTX_free(self.0) }
    }
}

struct MdCtx(*mut ffi::EVP_MD_CTX);
impl Drop for MdCtx {
    fn drop(&mut self) {
        // SAFETY: pointer obtained from EVP_MD_CTX_new, owned solely by this guard.
        unsafe { ffi::EVP_MD_CTX_free(self.0) }
    }
}

/// An OpenSSL key object (public-only or key pair). Private material stays inside OpenSSL; it can only
/// leave through `export_priv` / `export_seed`, which return zeroizing [`Secret`] values.
pub struct Pkey {
    ptr: *mut ffi::EVP_PKEY,
}
impl Drop for Pkey {
    fn drop(&mut self) {
        // SAFETY: `ptr` came from EVP_PKEY_keygen / EVP_PKEY_fromdata / EVP_PKEY_new_raw_*, is non-null and owned here.
        unsafe { ffi::EVP_PKEY_free(self.ptr) }
    }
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

fn new_ctx_from_name(alg: &str, op: &'static str) -> Result<PkeyCtx> {
    let name = cstr(alg)?;
    // SAFETY: NULL libctx selects the default context; `name` is a valid NUL-terminated string that
    // outlives the call; NULL property query is permitted.
    let p = unsafe { ffi::EVP_PKEY_CTX_new_from_name(ptr::null_mut(), name.as_ptr(), ptr::null()) };
    if p.is_null() {
        return Err(fail(Kind::UnsupportedAlgorithm, op));
    }
    Ok(PkeyCtx(p))
}

/// True when the default provider offers a key-management implementation for `alg`.
pub fn pkey_alg_available(alg: &str) -> bool {
    new_ctx_from_name(alg, "capability").is_ok()
}

impl Pkey {
    /// Generate a fresh key pair using OpenSSL's CSPRNG (the default provider's DRBG).
    pub fn generate(alg: &str) -> Result<Pkey> {
        let ctx = new_ctx_from_name(alg, "keygen")?;
        // SAFETY: `ctx.0` is a valid EVP_PKEY_CTX owned by the guard.
        if unsafe { ffi::EVP_PKEY_keygen_init(ctx.0) } <= 0 {
            return Err(fail(Kind::Internal, "keygen_init"));
        }
        let mut pk: *mut ffi::EVP_PKEY = ptr::null_mut();
        // SAFETY: `ctx.0` is initialised for keygen; `&mut pk` is a valid out-pointer.
        if unsafe { ffi::EVP_PKEY_keygen(ctx.0, &mut pk) } <= 0 || pk.is_null() {
            return Err(fail(Kind::Internal, "keygen"));
        }
        Ok(Pkey { ptr: pk })
    }

    /// Import via EVP_PKEY_fromdata with octet-string parameters (`pub`, `priv`, `seed`).
    /// `selection` is EVP_PKEY_KEYPAIR or EVP_PKEY_PUBLIC_KEY.
    pub fn from_octet_params(
        alg: &str,
        params: &[(&str, &[u8])],
        selection: c_int,
    ) -> Result<Pkey> {
        let ctx = new_ctx_from_name(alg, "fromdata")?;
        let keys: Vec<CString> = params.iter().map(|(k, _)| cstr(k)).collect::<Result<_>>()?;
        let mut arr: Vec<ffi::OSSL_PARAM> = Vec::with_capacity(params.len() + 1);
        for (i, (_, v)) in params.iter().enumerate() {
            // SAFETY: key CString and value slice outlive `arr`'s use below; OpenSSL only *reads*
            // the buffer for fromdata, so the const->mut cast is never written through.
            arr.push(unsafe {
                ffi::OSSL_PARAM_construct_octet_string(
                    keys[i].as_ptr(),
                    v.as_ptr() as *mut c_void,
                    v.len(),
                )
            });
        }
        // SAFETY: no preconditions; returns the array terminator by value.
        arr.push(unsafe { ffi::OSSL_PARAM_construct_end() });
        // SAFETY: `ctx.0` is a valid EVP_PKEY_CTX.
        if unsafe { ffi::EVP_PKEY_fromdata_init(ctx.0) } <= 0 {
            return Err(fail(Kind::Internal, "fromdata_init"));
        }
        let mut pk: *mut ffi::EVP_PKEY = ptr::null_mut();
        // SAFETY: ctx initialised for fromdata; `arr` is a terminated OSSL_PARAM array that references
        // live buffers; `&mut pk` is a valid out-pointer.
        let r = unsafe { ffi::EVP_PKEY_fromdata(ctx.0, &mut pk, selection, arr.as_mut_ptr()) };
        if r <= 0 || pk.is_null() {
            return Err(fail(Kind::InvalidKey, "fromdata"));
        }
        Ok(Pkey { ptr: pk })
    }

    /// Deterministic key generation from a seed: keygen_init, then "seed" set on the keygen context
    /// (the mechanism OpenSSL's own ACVP tests use). TEST/KAT ONLY -- never for production keys.
    pub fn generate_from_seed(alg: &str, seed: &[u8]) -> Result<Pkey> {
        let ctx = new_ctx_from_name(alg, "keygen_seed")?;
        // SAFETY: `ctx.0` valid.
        if unsafe { ffi::EVP_PKEY_keygen_init(ctx.0) } <= 0 {
            return Err(fail(Kind::Internal, "keygen_init"));
        }
        let key = cstr("seed")?;
        // SAFETY: `key`/`seed` outlive the set_params call; the buffer is only read.
        let arr = [
            unsafe {
                ffi::OSSL_PARAM_construct_octet_string(
                    key.as_ptr(),
                    seed.as_ptr() as *mut c_void,
                    seed.len(),
                )
            },
            // SAFETY: no preconditions.
            unsafe { ffi::OSSL_PARAM_construct_end() },
        ];
        // SAFETY: `arr` is a terminated OSSL_PARAM array referencing live buffers.
        if unsafe { ffi::EVP_PKEY_CTX_set_params(ctx.0, arr.as_ptr()) } <= 0 {
            return Err(fail(Kind::InvalidInputLength, "keygen_set_seed"));
        }
        let mut pk: *mut ffi::EVP_PKEY = ptr::null_mut();
        // SAFETY: ctx initialised; valid out-pointer.
        if unsafe { ffi::EVP_PKEY_keygen(ctx.0, &mut pk) } <= 0 || pk.is_null() {
            return Err(fail(Kind::Internal, "keygen"));
        }
        Ok(Pkey { ptr: pk })
    }
    /// Import a seed through EVP_PKEY_fromdata (works for ML-KEM/ML-DSA; see findings for SLH-DSA).
    pub fn from_seed(alg: &str, seed: &[u8]) -> Result<Pkey> {
        Pkey::from_octet_params(alg, &[("seed", seed)], ffi::EVP_PKEY_KEYPAIR)
    }
    pub fn from_public(alg: &str, public: &[u8]) -> Result<Pkey> {
        Pkey::from_octet_params(alg, &[("pub", public)], ffi::EVP_PKEY_PUBLIC_KEY)
    }
    /// Import an expanded private key encoding ("priv" parameter).
    pub fn from_expanded_private(alg: &str, privkey: &[u8]) -> Result<Pkey> {
        Pkey::from_octet_params(alg, &[("priv", privkey)], ffi::EVP_PKEY_KEYPAIR)
    }

    fn get_octets(&self, key: &str, op: &'static str) -> Result<Vec<u8>> {
        let k = cstr(key)?;
        let mut len: usize = 0;
        // SAFETY: length query — NULL buffer with max 0 is the documented way to obtain the size.
        let r = unsafe {
            ffi::EVP_PKEY_get_octet_string_param(self.ptr, k.as_ptr(), ptr::null_mut(), 0, &mut len)
        };
        if r != 1 {
            return Err(fail(Kind::Internal, op));
        }
        let mut buf = vec![0u8; len];
        let mut out = 0usize;
        // SAFETY: `buf` is writable for `len` bytes (passed as max size); `out` is a valid out-pointer.
        let r = unsafe {
            ffi::EVP_PKEY_get_octet_string_param(
                self.ptr,
                k.as_ptr(),
                buf.as_mut_ptr(),
                buf.len(),
                &mut out,
            )
        };
        if r != 1 || out > buf.len() {
            return Err(fail(Kind::Internal, op));
        }
        buf.truncate(out);
        Ok(buf)
    }

    pub fn export_pub(&self) -> Result<Vec<u8>> {
        self.get_octets("pub", "export_pub")
    }
    /// Expanded private key encoding. Returned as a zeroizing `Secret`.
    pub fn export_priv(&self) -> Result<Secret> {
        self.get_octets("priv", "export_priv").map(Secret::new)
    }
    /// Seed (d||z for ML-KEM, xi for ML-DSA, sk_seed||sk_prf||pk_seed for SLH-DSA) when retained.
    pub fn export_seed(&self) -> Result<Secret> {
        self.get_octets("seed", "export_seed").map(Secret::new)
    }

    // ---- KEM ---------------------------------------------------------------------------------
    /// Encapsulate. `ikme` (test-only deterministic entropy) is passed as the "ikme" parameter.
    pub fn encapsulate(&self, ikme: Option<&[u8]>) -> Result<(Vec<u8>, Secret)> {
        // SAFETY: `self.ptr` is a valid EVP_PKEY; NULL libctx/propq select defaults.
        let p = unsafe { EVP_PKEY_CTX_new_from_pkey(ptr::null_mut(), self.ptr, ptr::null()) };
        if p.is_null() {
            return Err(fail(Kind::Internal, "encap_ctx"));
        }
        let ctx = PkeyCtx(p);
        let key = cstr("ikme")?;
        let mut params: Vec<ffi::OSSL_PARAM> = Vec::new();
        if let Some(e) = ikme {
            // SAFETY: `key` and `e` outlive the init call; buffer is only read.
            params.push(unsafe {
                ffi::OSSL_PARAM_construct_octet_string(
                    key.as_ptr(),
                    e.as_ptr() as *mut c_void,
                    e.len(),
                )
            });
            // SAFETY: no preconditions.
            params.push(unsafe { ffi::OSSL_PARAM_construct_end() });
        }
        let pp = if params.is_empty() {
            ptr::null()
        } else {
            params.as_ptr()
        };
        // SAFETY: ctx valid; `pp` is NULL or a terminated OSSL_PARAM array that is alive for the call.
        if unsafe { ffi::EVP_PKEY_encapsulate_init(ctx.0, pp) } <= 0 {
            return Err(fail(Kind::Internal, "encapsulate_init"));
        }
        let (mut wl, mut sl) = (0usize, 0usize);
        // SAFETY: length query (NULL output buffers) with valid length out-pointers.
        if unsafe {
            ffi::EVP_PKEY_encapsulate(ctx.0, ptr::null_mut(), &mut wl, ptr::null_mut(), &mut sl)
        } <= 0
        {
            return Err(fail(Kind::Internal, "encapsulate_len"));
        }
        let mut wrapped = vec![0u8; wl];
        let mut secret = Secret::zeroed(sl);
        // SAFETY: both buffers are writable for the lengths passed in `wl`/`sl` (in/out size_t).
        let r = unsafe {
            ffi::EVP_PKEY_encapsulate(
                ctx.0,
                wrapped.as_mut_ptr(),
                &mut wl,
                secret.expose_mut().as_mut_ptr(),
                &mut sl,
            )
        };
        if r <= 0 || wl > wrapped.len() || sl > secret.len() {
            return Err(fail(Kind::Internal, "encapsulate"));
        }
        wrapped.truncate(wl);
        secret.truncate(sl);
        Ok((wrapped, secret))
    }

    /// Decapsulate. ML-KEM uses implicit rejection: a well-formed but modified ciphertext yields a
    /// pseudorandom secret (Ok), NOT an error. Wrong-length ciphertexts are rejected (Err).
    pub fn decapsulate(&self, ct: &[u8]) -> Result<Secret> {
        // SAFETY: `self.ptr` valid EVP_PKEY.
        let p = unsafe { EVP_PKEY_CTX_new_from_pkey(ptr::null_mut(), self.ptr, ptr::null()) };
        if p.is_null() {
            return Err(fail(Kind::Internal, "decap_ctx"));
        }
        let ctx = PkeyCtx(p);
        // SAFETY: ctx valid; NULL params permitted.
        if unsafe { ffi::EVP_PKEY_decapsulate_init(ctx.0, ptr::null()) } <= 0 {
            return Err(fail(Kind::InvalidKey, "decapsulate_init"));
        }
        let mut sl = 0usize;
        // SAFETY: length query: NULL output, ciphertext slice valid for ct.len() bytes.
        if unsafe {
            ffi::EVP_PKEY_decapsulate(ctx.0, ptr::null_mut(), &mut sl, ct.as_ptr(), ct.len())
        } <= 0
        {
            return Err(fail(Kind::InvalidCiphertext, "decapsulate_len"));
        }
        let mut secret = Secret::zeroed(sl);
        // SAFETY: output writable for `sl` bytes; ciphertext readable for ct.len() bytes.
        let r = unsafe {
            ffi::EVP_PKEY_decapsulate(
                ctx.0,
                secret.expose_mut().as_mut_ptr(),
                &mut sl,
                ct.as_ptr(),
                ct.len(),
            )
        };
        if r <= 0 || sl > secret.len() {
            return Err(fail(Kind::InvalidCiphertext, "decapsulate"));
        }
        secret.truncate(sl);
        Ok(secret)
    }

    // ---- Signatures (ML-DSA / SLH-DSA, pure mode, message-encoding default) --------------------
    fn set_sig_params(
        pctx: *mut ffi::EVP_PKEY_CTX,
        context: Option<&[u8]>,
        deterministic: bool,
    ) -> Result<()> {
        let ck = cstr("context-string")?;
        let dk = cstr("deterministic")?;
        let mut det: c_uint = 1;
        let mut arr: Vec<ffi::OSSL_PARAM> = Vec::new();
        if let Some(c) = context {
            // SAFETY: `ck` and `c` outlive the set_params call below; buffer only read.
            arr.push(unsafe {
                ffi::OSSL_PARAM_construct_octet_string(
                    ck.as_ptr(),
                    c.as_ptr() as *mut c_void,
                    c.len(),
                )
            });
        }
        if deterministic {
            // SAFETY: `dk` and `det` outlive the set_params call below.
            arr.push(unsafe { ffi::OSSL_PARAM_construct_uint(dk.as_ptr(), &mut det) });
        }
        if arr.is_empty() {
            return Ok(());
        }
        // SAFETY: no preconditions.
        arr.push(unsafe { ffi::OSSL_PARAM_construct_end() });
        // SAFETY: `pctx` is the live ctx owned by the enclosing MdCtx; `arr` terminated and alive.
        if unsafe { ffi::EVP_PKEY_CTX_set_params(pctx, arr.as_ptr()) } <= 0 {
            return Err(fail(Kind::Internal, "set_sig_params"));
        }
        Ok(())
    }

    pub fn sign(&self, msg: &[u8], context: Option<&[u8]>, deterministic: bool) -> Result<Vec<u8>> {
        // SAFETY: no preconditions.
        let m = unsafe { ffi::EVP_MD_CTX_new() };
        if m.is_null() {
            return Err(fail(Kind::Internal, "md_ctx_new"));
        }
        let md = MdCtx(m);
        let mut pctx: *mut ffi::EVP_PKEY_CTX = ptr::null_mut();
        // SAFETY: NULL digest = "pure" signing for ML-DSA/SLH-DSA; `pctx` is borrowed from `md` and is
        // freed with it; self.ptr is a valid key.
        if unsafe {
            ffi::EVP_DigestSignInit(md.0, &mut pctx, ptr::null(), ptr::null_mut(), self.ptr)
        } <= 0
        {
            return Err(fail(Kind::InvalidKey, "sign_init"));
        }
        Self::set_sig_params(pctx, context, deterministic)?;
        let mut sl = 0usize;
        // SAFETY: length query (NULL sig); msg valid for msg.len() bytes.
        if unsafe { ffi::EVP_DigestSign(md.0, ptr::null_mut(), &mut sl, msg.as_ptr(), msg.len()) }
            <= 0
        {
            return Err(fail(Kind::Internal, "sign_len"));
        }
        let mut sig = vec![0u8; sl];
        // SAFETY: sig writable for `sl` bytes (in/out), msg readable for msg.len() bytes.
        if unsafe { ffi::EVP_DigestSign(md.0, sig.as_mut_ptr(), &mut sl, msg.as_ptr(), msg.len()) }
            <= 0
            || sl > sig.len()
        {
            return Err(fail(Kind::Internal, "sign"));
        }
        sig.truncate(sl);
        Ok(sig)
    }

    /// Ok(true)=valid, Ok(false)=signature did not verify, Err=malformed input / provider error.
    pub fn verify(&self, msg: &[u8], sig: &[u8], context: Option<&[u8]>) -> Result<bool> {
        // SAFETY: no preconditions.
        let m = unsafe { ffi::EVP_MD_CTX_new() };
        if m.is_null() {
            return Err(fail(Kind::Internal, "md_ctx_new"));
        }
        let md = MdCtx(m);
        let mut pctx: *mut ffi::EVP_PKEY_CTX = ptr::null_mut();
        // SAFETY: as in `sign`.
        if unsafe {
            ffi::EVP_DigestVerifyInit(md.0, &mut pctx, ptr::null(), ptr::null_mut(), self.ptr)
        } <= 0
        {
            return Err(fail(Kind::InvalidKey, "verify_init"));
        }
        Self::set_sig_params(pctx, context, false)?;
        // SAFETY: sig/msg readable for their lengths.
        let r = unsafe {
            ffi::EVP_DigestVerify(md.0, sig.as_ptr(), sig.len(), msg.as_ptr(), msg.len())
        };
        match r {
            1 => Ok(true),
            0 => {
                drain_errors();
                Ok(false)
            }
            _ => Err(fail(Kind::VerificationFailure, "verify")),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// SHAKE / generic digest via EVP_MD_fetch (safe crate lacks XOF output)
// ---------------------------------------------------------------------------------------------
pub fn md_available(name: &str) -> bool {
    let Ok(n) = cstr(name) else { return false };
    // SAFETY: NULL libctx/propq are permitted; n is a valid C string.
    let md = unsafe { ffi::EVP_MD_fetch(ptr::null_mut(), n.as_ptr(), ptr::null()) };
    if md.is_null() {
        drain_errors();
        return false;
    }
    // SAFETY: `md` is a non-null fetched EVP_MD we own.
    unsafe { ffi::EVP_MD_free(md) };
    true
}

pub fn xof(name: &str, msg: &[u8], out_len: usize) -> Result<Vec<u8>> {
    let n = cstr(name)?;
    // SAFETY: as in md_available.
    let md = unsafe { ffi::EVP_MD_fetch(ptr::null_mut(), n.as_ptr(), ptr::null()) };
    if md.is_null() {
        return Err(fail(Kind::UnsupportedAlgorithm, "md_fetch"));
    }
    struct MdGuard(*mut ffi::EVP_MD);
    impl Drop for MdGuard {
        fn drop(&mut self) {
            // SAFETY: non-null fetched EVP_MD owned by this guard.
            unsafe { ffi::EVP_MD_free(self.0) }
        }
    }
    let mdg = MdGuard(md);
    // SAFETY: no preconditions.
    let c = unsafe { ffi::EVP_MD_CTX_new() };
    if c.is_null() {
        return Err(fail(Kind::Internal, "md_ctx_new"));
    }
    let ctx = MdCtx(c);
    // SAFETY: ctx and md are valid and owned by guards that outlive this call.
    if unsafe { ffi::EVP_DigestInit_ex(ctx.0, mdg.0, ptr::null_mut()) } != 1 {
        return Err(fail(Kind::Internal, "digest_init"));
    }
    // SAFETY: msg readable for msg.len() bytes.
    if unsafe { ffi::EVP_DigestUpdate(ctx.0, msg.as_ptr() as *const c_void, msg.len()) } != 1 {
        return Err(fail(Kind::Internal, "digest_update"));
    }
    let mut out = vec![0u8; out_len];
    // SAFETY: `out` writable for out_len bytes.
    if unsafe { ffi::EVP_DigestFinalXOF(ctx.0, out.as_mut_ptr(), out.len()) } != 1 {
        return Err(fail(Kind::Internal, "digest_final_xof"));
    }
    Ok(out)
}

/// Names of every key-management algorithm the probes enumerate for the capability report.
pub const PKEY_ALGS: &[&str] = &[
    "ML-KEM-512",
    "ML-KEM-768",
    "ML-KEM-1024",
    "ML-DSA-44",
    "ML-DSA-65",
    "ML-DSA-87",
    "SLH-DSA-SHA2-128s",
    "SLH-DSA-SHA2-128f",
    "SLH-DSA-SHA2-192s",
    "SLH-DSA-SHA2-192f",
    "SLH-DSA-SHA2-256s",
    "SLH-DSA-SHA2-256f",
    "SLH-DSA-SHAKE-128s",
    "SLH-DSA-SHAKE-128f",
    "SLH-DSA-SHAKE-192s",
    "SLH-DSA-SHAKE-192f",
    "SLH-DSA-SHAKE-256s",
    "SLH-DSA-SHAKE-256f",
    "X25519",
    "ED25519",
];
