//! The only module in this crate that contains `unsafe` code (`FFI_SECURITY.md` §2).
//!
//! Conventions, enforced by review and by `clippy::undocumented_unsafe_blocks = deny`:
//! * Every native handle is owned by exactly one Rust guard that frees it in `Drop`.
//! * Lengths cross the boundary as `usize`/`size_t`; output sizes are checked after every call.
//! * Every fetch uses the private library context and the property query `provider=default`.
//! * The OpenSSL error queue is cleared on every failure; error text is never surfaced, so a
//!   provider message cannot carry secret-dependent data (`ERROR_CONTRACT.md`).
#![allow(unsafe_code)]

use nokitty_core::errors::{Error, ErrorKind};
use openssl_sys as sys;
use std::ffi::{CString, c_char, c_int, c_uint, c_void};
use std::ptr;
use std::sync::Arc;
use zeroize::Zeroize;

unsafe extern "C" {
    // Not exported by openssl-sys 0.9.118; declared per OpenSSL 3.5/4.x headers.
    fn EVP_PKEY_CTX_new_from_pkey(
        libctx: *mut sys::OSSL_LIB_CTX,
        pkey: *mut sys::EVP_PKEY,
        propquery: *const c_char,
    ) -> *mut sys::EVP_PKEY_CTX;
    fn OSSL_PARAM_construct_utf8_string(
        key: *const c_char,
        buf: *mut c_char,
        bsize: usize,
    ) -> sys::OSSL_PARAM;
    fn RAND_bytes_ex(
        libctx: *mut sys::OSSL_LIB_CTX,
        buf: *mut u8,
        num: usize,
        strength: c_uint,
    ) -> c_int;
    fn EVP_DigestSignInit_ex(
        ctx: *mut sys::EVP_MD_CTX,
        pctx: *mut *mut sys::EVP_PKEY_CTX,
        mdname: *const c_char,
        libctx: *mut sys::OSSL_LIB_CTX,
        props: *const c_char,
        pkey: *mut sys::EVP_PKEY,
        params: *const sys::OSSL_PARAM,
    ) -> c_int;
    fn EVP_DigestVerifyInit_ex(
        ctx: *mut sys::EVP_MD_CTX,
        pctx: *mut *mut sys::EVP_PKEY_CTX,
        mdname: *const c_char,
        libctx: *mut sys::OSSL_LIB_CTX,
        props: *const c_char,
        pkey: *mut sys::EVP_PKEY,
        params: *const sys::OSSL_PARAM,
    ) -> c_int;
    fn OPENSSL_version_major() -> c_uint;
    fn OPENSSL_version_minor() -> c_uint;
    fn OPENSSL_version_patch() -> c_uint;
}

const PROPQ: &[u8] = b"provider=default\0";
const EVP_CTRL_AEAD_SET_IVLEN: c_int = 0x9;
const EVP_CTRL_AEAD_GET_TAG: c_int = 0x10;
const EVP_CTRL_AEAD_SET_TAG: c_int = 0x11;

fn propq() -> *const c_char {
    PROPQ.as_ptr().cast()
}

fn clear_errors() {
    // SAFETY: ERR_clear_error has no preconditions; it empties the calling thread's error queue.
    unsafe { sys::ERR_clear_error() };
}

/// Clear the error queue and build a secret-free error.
fn fail(kind: ErrorKind, ctx: &'static str) -> Error {
    clear_errors();
    Error::new(kind, ctx)
}

fn cstr(s: &str) -> Result<CString, Error> {
    CString::new(s).map_err(|_| Error::new(ErrorKind::Internal, "interior NUL"))
}

/// Runtime library version `(major, minor, patch)` reported by the loaded library (not the headers).
pub(crate) fn runtime_version() -> (u32, u32, u32) {
    // SAFETY: these three functions take no arguments and have no preconditions.
    unsafe {
        (
            OPENSSL_version_major(),
            OPENSSL_version_minor(),
            OPENSSL_version_patch(),
        )
    }
}

/// A private library context with the `default` provider loaded into it. Never the process default.
pub(crate) struct LibCtx {
    ctx: *mut sys::OSSL_LIB_CTX,
    prov: *mut sys::OSSL_PROVIDER,
}

// SAFETY: (Send) moving the owning struct to another thread is sound because openssl-threads(7)
// documents no thread affinity for library objects, and the context and provider pointers are never
// handed out; they are freed exactly once in `Drop`, after every `Pkey`/`Digest` holding the `Arc`
// is gone. FINDING (UNSAFE_INVENTORY.md T-3): OPENSSL_init_crypto(3) (OpenSSL 3.5.10) says
// OPENSSL_thread_stop_ex "should be called on all threads that will exit after the OSSL_LIB_CTX is
// freed". Freeing a context while threads that used it are still alive leaked their per-thread DRBGs
// (observed under ASan). The provider therefore uses one process-wide context that is never freed
// (`LibCtx::shared`); contexts from `LibCtx::new` are freed in `Drop` and are used only by unit tests
// on the creating thread. Regression test: `worker_threads_may_exit_after_the_context_is_dropped`.
unsafe impl Send for LibCtx {}
// SAFETY: (Sync) ossl-guide-libraries-introduction(7) (OpenSSL 3.5.10, "MULTI-THREADED APPLICATIONS",
// lines 126-127): "it is always safe to use an OSSL_LIB_CTX in multiple threads". After `new` returns,
// the context is only passed to fetch and `*_new_from_*` functions (EVP_MD_fetch, EVP_CIPHER_fetch,
// EVP_KDF_fetch, EVP_PKEY_CTX_new_from_name/_from_pkey); the provider is never reconfigured, and
// OSSL_LIB_CTX_load_config, the one function OSSL_LIB_CTX(3) says "must not be called concurrently
// from multiple threads on a single ctx", is never called. Exercised by
// `crates/nokitty/tests/concurrency.rs` under ThreadSanitizer (`scripts/ci-tsan.sh`).
unsafe impl Sync for LibCtx {}

impl std::fmt::Debug for LibCtx {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LibCtx(..)")
    }
}

/// The process-wide private library context used by every `OpenSslProvider` (see [`LibCtx::shared`]).
static SHARED: std::sync::Mutex<Option<Arc<LibCtx>>> = std::sync::Mutex::new(None);

/// Serializes every provider load and unload this crate performs (`LibCtx::new`, `LibCtx::drop`).
///
/// Loading the `default` provider runs `ossl_prov_bio_from_dispatch` (OpenSSL 3.5.10,
/// `providers/common/bio_prov.c`), which does an unsynchronized check-then-set on ten process-global
/// function pointers (`c_bio_new_file` ... `c_bio_vprintf`). Two loads into different library
/// contexts at the same time are a data race in C, reported by the thread sanitizer
/// (`UNSAFE_INVENTORY.md` T-4). This lock removes the race between loads made by this crate; loads made
/// concurrently by other code in the same process cannot be serialized from here.
static PROVIDER_LOAD: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn provider_load_guard() -> std::sync::MutexGuard<'static, ()> {
    // The guarded data is `()`: a poisoned lock carries no broken invariant.
    PROVIDER_LOAD
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl LibCtx {
    /// The process-wide private library context, created on first use and never freed.
    ///
    /// libcrypto keeps per-thread state for each library context it is used with (for example the
    /// per-thread public and private DRBGs, `rand_new_drbg`). It releases that state when a thread
    /// exits only while the context is still alive; `OPENSSL_init_crypto(3)` (OpenSSL 3.5.10) asks
    /// callers to run `OPENSSL_thread_stop_ex` on every thread that exits after the context is freed,
    /// which a library cannot do on its callers' threads. Freeing a context per provider therefore
    /// leaked about 5.9 KB per thread (`UNSAFE_INVENTORY.md` T-3; regression test
    /// `worker_threads_may_exit_after_the_context_is_dropped` with the address sanitizer). Keeping one context for the
    /// life of the process removes that order. It is still a private context with only the `default`
    /// provider loaded, never the process default context.
    ///
    /// A failed creation is not cached; the next call tries again.
    pub(crate) fn shared() -> Result<Arc<LibCtx>, Error> {
        // Held across creation so that exactly one context is ever created (no loser to free).
        let mut slot = SHARED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(l) = slot.as_ref() {
            return Ok(Arc::clone(l));
        }
        let l = LibCtx::new()?;
        *slot = Some(Arc::clone(&l));
        Ok(l)
    }

    pub(crate) fn new() -> Result<Arc<LibCtx>, Error> {
        let _load = provider_load_guard();
        // SAFETY: no preconditions; returns NULL on allocation failure.
        let ctx = unsafe { sys::OSSL_LIB_CTX_new() };
        if ctx.is_null() {
            return Err(fail(ErrorKind::ProviderInitialization, "library context"));
        }
        // SAFETY: `ctx` is a live library context; the C-string literal is NUL-terminated and static.
        // (No fallible step sits between OSSL_LIB_CTX_new and the paired free, so no `?` can leak `ctx`.)
        let prov = unsafe { sys::OSSL_PROVIDER_load(ctx, c"default".as_ptr()) };
        if prov.is_null() {
            // SAFETY: `ctx` was created above and is not used again.
            unsafe { sys::OSSL_LIB_CTX_free(ctx) };
            return Err(fail(
                ErrorKind::ProviderInitialization,
                "default provider load",
            ));
        }
        Ok(Arc::new(LibCtx { ctx, prov }))
    }
}

impl Drop for LibCtx {
    fn drop(&mut self) {
        let _load = provider_load_guard();
        // SAFETY: `prov` was loaded into `ctx` and `ctx` was created by OSSL_LIB_CTX_new; both are owned
        // here and freed exactly once, provider first.
        unsafe {
            sys::OSSL_PROVIDER_unload(self.prov);
            sys::OSSL_LIB_CTX_free(self.ctx);
        }
    }
}

struct PkeyCtx(*mut sys::EVP_PKEY_CTX);
impl Drop for PkeyCtx {
    fn drop(&mut self) {
        // SAFETY: obtained from an EVP_PKEY_CTX_new* call and owned solely by this guard.
        unsafe { sys::EVP_PKEY_CTX_free(self.0) }
    }
}

struct MdCtx(*mut sys::EVP_MD_CTX);
impl Drop for MdCtx {
    fn drop(&mut self) {
        // SAFETY: obtained from EVP_MD_CTX_new and owned solely by this guard.
        unsafe { sys::EVP_MD_CTX_free(self.0) }
    }
}

struct CipherCtx(*mut sys::EVP_CIPHER_CTX);
impl Drop for CipherCtx {
    fn drop(&mut self) {
        // SAFETY: obtained from EVP_CIPHER_CTX_new and owned solely by this guard.
        unsafe { sys::EVP_CIPHER_CTX_free(self.0) }
    }
}

fn new_ctx_from_name(lib: &LibCtx, alg: &str, op: &'static str) -> Result<PkeyCtx, Error> {
    let name = cstr(alg)?;
    // SAFETY: `lib.ctx` is live (borrowed); `name` and the property query are NUL-terminated and valid.
    let p = unsafe { sys::EVP_PKEY_CTX_new_from_name(lib.ctx, name.as_ptr(), propq()) };
    if p.is_null() {
        return Err(fail(ErrorKind::UnsupportedAlgorithm, op));
    }
    Ok(PkeyCtx(p))
}

/// Fill `buf` from the library context's DRBG.
pub(crate) fn random_bytes(lib: &LibCtx, buf: &mut [u8]) -> Result<(), Error> {
    // SAFETY: `buf` is writable for `buf.len()` bytes; `lib.ctx` is live. Strength 0 selects the default.
    let r = unsafe { RAND_bytes_ex(lib.ctx, buf.as_mut_ptr(), buf.len(), 0) };
    if r == 1 {
        Ok(())
    } else {
        Err(fail(ErrorKind::RandomnessFailure, "random generation"))
    }
}

/// An owned `EVP_PKEY`, bound to the library context that created it (kept alive by the `Arc`).
pub(crate) struct Pkey {
    ptr: *mut sys::EVP_PKEY,
    lib: Arc<LibCtx>,
}

// SAFETY: (Send) an EVP_PKEY has no thread affinity in openssl-threads(7); ownership moves with the
// struct and the key is freed exactly once in `Drop`, before `lib`. `lib` is `Send + Sync`.
unsafe impl Send for Pkey {}
// SAFETY: (Sync) after EVP_PKEY_keygen/EVP_PKEY_fromdata returns, the key is never modified: through
// `&self` it is only read by EVP_PKEY_get_octet_string_param (a getter) and used as the key of a fresh,
// per-call EVP_PKEY_CTX or EVP_MD_CTX (EVP_PKEY_CTX_new_from_pkey, EVP_DigestSign/Verify,
// EVP_PKEY_encapsulate/decapsulate). Parameters are set on those per-call contexts, never on the key.
// openssl-threads(7) (OpenSSL 3.5.10, "DESCRIPTION"): objects are thread-safe while the APIs invoked do
// not modify them; reference counts and cached values are updated under locks; "two threads can
// calculate a signature using two different EVP_PKEY_CTX objects"; it is not safe to mutate a key while
// another thread uses it, which this type never does. FINDING (UNSAFE_INVENTORY.md T-1): the manual
// states this as general guidance, not as a guarantee on the EVP_PKEY page; exercised by
// `crates/nokitty/tests/concurrency.rs` under ThreadSanitizer.
unsafe impl Sync for Pkey {}

impl Drop for Pkey {
    fn drop(&mut self) {
        // SAFETY: `ptr` came from EVP_PKEY_keygen/EVP_PKEY_fromdata, is non-null, and is owned here; it is
        // freed before `lib` (field drop order), so the context outlives the key.
        unsafe { sys::EVP_PKEY_free(self.ptr) }
    }
}

fn octet_param(key: &CString, v: &[u8]) -> sys::OSSL_PARAM {
    // SAFETY: `key` and `v` outlive every use of the returned parameter within the calling function;
    // OpenSSL only reads the buffer for the parameters used here (import, context string).
    unsafe {
        sys::OSSL_PARAM_construct_octet_string(
            key.as_ptr(),
            v.as_ptr().cast_mut().cast::<c_void>(),
            v.len(),
        )
    }
}

fn end_param() -> sys::OSSL_PARAM {
    // SAFETY: no preconditions; returns the array terminator by value.
    unsafe { sys::OSSL_PARAM_construct_end() }
}

impl Pkey {
    /// Generate a fresh key pair from the library context's DRBG.
    pub(crate) fn generate(lib: &Arc<LibCtx>, alg: &str) -> Result<Pkey, Error> {
        let ctx = new_ctx_from_name(lib, alg, "keygen context")?;
        // SAFETY: `ctx.0` is a live EVP_PKEY_CTX owned by the guard.
        if unsafe { sys::EVP_PKEY_keygen_init(ctx.0) } <= 0 {
            return Err(fail(ErrorKind::InternalProviderFailure, "keygen init"));
        }
        let mut pk: *mut sys::EVP_PKEY = ptr::null_mut();
        // SAFETY: `ctx.0` is initialised for keygen; `&mut pk` is a valid out-pointer.
        let r = unsafe { sys::EVP_PKEY_keygen(ctx.0, &raw mut pk) };
        // Take ownership of any non-null output first, so a failure return cannot leak it.
        let key = Pkey::adopt(pk, lib);
        match key {
            Some(k) if r > 0 => Ok(k),
            _ => Err(fail(ErrorKind::InternalProviderFailure, "keygen")),
        }
    }

    fn from_params(
        lib: &Arc<LibCtx>,
        alg: &str,
        name: &str,
        value: &[u8],
        selection: c_int,
    ) -> Result<Pkey, Error> {
        let ctx = new_ctx_from_name(lib, alg, "import context")?;
        let key = cstr(name)?;
        let mut arr = [octet_param(&key, value), end_param()];
        // SAFETY: `ctx.0` is a live EVP_PKEY_CTX.
        if unsafe { sys::EVP_PKEY_fromdata_init(ctx.0) } <= 0 {
            return Err(fail(ErrorKind::InternalProviderFailure, "import init"));
        }
        let mut pk: *mut sys::EVP_PKEY = ptr::null_mut();
        // SAFETY: ctx is initialised for fromdata; `arr` is a terminated OSSL_PARAM array referencing
        // buffers that are alive for the call; `&mut pk` is a valid out-pointer.
        let r = unsafe { sys::EVP_PKEY_fromdata(ctx.0, &raw mut pk, selection, arr.as_mut_ptr()) };
        // Take ownership of any non-null output first, so a failure return cannot leak it.
        match Pkey::adopt(pk, lib) {
            Some(k) if r > 0 => Ok(k),
            _ => Err(fail(ErrorKind::InvalidKey, "key import")),
        }
    }

    /// Wrap a possibly-null `EVP_PKEY` output pointer; `None` for NULL. A non-null pointer is owned from here on.
    fn adopt(ptr: *mut sys::EVP_PKEY, lib: &Arc<LibCtx>) -> Option<Pkey> {
        if ptr.is_null() {
            None
        } else {
            Some(Pkey {
                ptr,
                lib: Arc::clone(lib),
            })
        }
    }

    /// Import a raw public key (`pub` parameter).
    pub(crate) fn from_public(lib: &Arc<LibCtx>, alg: &str, public: &[u8]) -> Result<Pkey, Error> {
        Pkey::from_params(lib, alg, "pub", public, sys::EVP_PKEY_PUBLIC_KEY)
    }

    /// Import a private key from its seed (`seed` parameter); the expanded form is never accepted here.
    pub(crate) fn from_seed(lib: &Arc<LibCtx>, alg: &str, seed: &[u8]) -> Result<Pkey, Error> {
        Pkey::from_params(lib, alg, "seed", seed, sys::EVP_PKEY_KEYPAIR)
    }

    fn get_octets(&self, name: &str, op: &'static str) -> Result<Vec<u8>, Error> {
        let k = cstr(name)?;
        let mut len: usize = 0;
        // SAFETY: length query: NULL buffer with maximum size 0 is the documented way to obtain the size.
        let r = unsafe {
            sys::EVP_PKEY_get_octet_string_param(
                self.ptr,
                k.as_ptr(),
                ptr::null_mut(),
                0,
                &raw mut len,
            )
        };
        if r != 1 {
            return Err(fail(ErrorKind::UnsupportedOperation, op));
        }
        let mut buf = vec![0u8; len];
        let mut out = 0usize;
        // SAFETY: `buf` is writable for `buf.len()` bytes (passed as the maximum); `out` is a valid out-pointer.
        let r = unsafe {
            sys::EVP_PKEY_get_octet_string_param(
                self.ptr,
                k.as_ptr(),
                buf.as_mut_ptr(),
                buf.len(),
                &raw mut out,
            )
        };
        if r != 1 || out > buf.len() {
            buf.zeroize();
            return Err(fail(ErrorKind::InternalProviderFailure, op));
        }
        buf.truncate(out);
        Ok(buf)
    }

    pub(crate) fn export_public(&self) -> Result<Vec<u8>, Error> {
        self.get_octets("pub", "public key export")
    }

    /// Seed export. The returned `Vec` is the caller's to zeroize.
    pub(crate) fn export_seed(&self) -> Result<Vec<u8>, Error> {
        self.get_octets("seed", "seed export")
    }

    fn op_ctx(&self, op: &'static str) -> Result<PkeyCtx, Error> {
        // SAFETY: `self.ptr` is a live EVP_PKEY; the library context is live (held by `self.lib`).
        let p = unsafe { EVP_PKEY_CTX_new_from_pkey(self.lib.ctx, self.ptr, propq()) };
        if p.is_null() {
            return Err(fail(ErrorKind::InternalProviderFailure, op));
        }
        Ok(PkeyCtx(p))
    }

    /// ML-KEM encapsulation. `ct_len` and `ss_len` are the exact sizes required by FIPS 203; the
    /// provider's reported sizes are checked against them.
    ///
    /// `ikme = None` (every production call) leaves OpenSSL to draw the FIPS 203 randomness `m`.
    /// `Some(m)` fixes it through OpenSSL's `ikme` parameter; only the `kat-internal` feature passes `Some`.
    pub(crate) fn encapsulate(
        &self,
        ct_len: usize,
        ss_len: usize,
        ikme: Option<&[u8; 32]>,
    ) -> Result<(Vec<u8>, Vec<u8>), Error> {
        let ctx = self.op_ctx("encapsulation context")?;
        let key = cstr("ikme")?;
        let fixed;
        let params = match ikme {
            None => ptr::null(),
            Some(m) => {
                fixed = [octet_param(&key, m), end_param()];
                fixed.as_ptr()
            }
        };
        // SAFETY: ctx is live; `params` is NULL or a terminated array whose key and buffer outlive the
        // call (`key`, `ikme` and `fixed` are alive until the end of this function).
        if unsafe { sys::EVP_PKEY_encapsulate_init(ctx.0, params) } <= 0 {
            return Err(fail(ErrorKind::InvalidKey, "encapsulate init"));
        }
        let (mut wl, mut sl) = (0usize, 0usize);
        // SAFETY: length query (NULL output buffers) with valid length out-pointers.
        if unsafe {
            sys::EVP_PKEY_encapsulate(
                ctx.0,
                ptr::null_mut(),
                &raw mut wl,
                ptr::null_mut(),
                &raw mut sl,
            )
        } <= 0
        {
            return Err(fail(
                ErrorKind::InternalProviderFailure,
                "encapsulate length",
            ));
        }
        if wl != ct_len || sl != ss_len {
            return Err(fail(
                ErrorKind::InternalProviderFailure,
                "unexpected encapsulation size",
            ));
        }
        let mut wrapped = vec![0u8; wl];
        let mut secret = vec![0u8; sl];
        // SAFETY: both buffers are writable for the lengths passed in `wl`/`sl` (in/out size_t).
        let r = unsafe {
            sys::EVP_PKEY_encapsulate(
                ctx.0,
                wrapped.as_mut_ptr(),
                &raw mut wl,
                secret.as_mut_ptr(),
                &raw mut sl,
            )
        };
        if r <= 0 || wl != ct_len || sl != ss_len {
            secret.zeroize();
            return Err(fail(ErrorKind::InternalProviderFailure, "encapsulate"));
        }
        Ok((wrapped, secret))
    }

    /// ML-KEM decapsulation. `ct` must already have the exact length. Implicit rejection means a
    /// modified ciphertext of the right length yields a pseudorandom secret, not an error.
    pub(crate) fn decapsulate(&self, ct: &[u8], ss_len: usize) -> Result<Vec<u8>, Error> {
        let ctx = self.op_ctx("decapsulation context")?;
        // SAFETY: ctx is live; NULL params are permitted.
        if unsafe { sys::EVP_PKEY_decapsulate_init(ctx.0, ptr::null()) } <= 0 {
            return Err(fail(ErrorKind::InvalidKey, "decapsulate init"));
        }
        let mut sl = ss_len;
        let mut secret = vec![0u8; ss_len];
        // SAFETY: `secret` is writable for `sl` bytes; `ct` is readable for `ct.len()` bytes.
        let r = unsafe {
            sys::EVP_PKEY_decapsulate(
                ctx.0,
                secret.as_mut_ptr(),
                &raw mut sl,
                ct.as_ptr(),
                ct.len(),
            )
        };
        if r <= 0 || sl != ss_len {
            secret.zeroize();
            return Err(fail(ErrorKind::InvalidInputLength, "decapsulate"));
        }
        Ok(secret)
    }

    fn set_context_string(pctx: *mut sys::EVP_PKEY_CTX, context: &[u8]) -> Result<(), Error> {
        let ck = cstr("context-string")?;
        let arr = [octet_param(&ck, context), end_param()];
        // SAFETY: `pctx` is the live context owned by the enclosing MdCtx; `arr` is terminated and its
        // referenced buffers are alive for the call.
        if unsafe { sys::EVP_PKEY_CTX_set_params(pctx, arr.as_ptr()) } <= 0 {
            return Err(fail(ErrorKind::InternalProviderFailure, "context string"));
        }
        Ok(())
    }

    /// ML-DSA pure-mode sign. No `deterministic` parameter is ever set.
    ///
    /// `rnd = None` (every production call) signs hedged with fresh randomness. `Some(rnd)` fixes the
    /// FIPS 204 randomness through OpenSSL's `test-entropy` parameter (`rnd = 0^32` is the deterministic
    /// variant); only the `kat-internal` feature passes `Some`.
    pub(crate) fn sign(
        &self,
        msg: &[u8],
        context: &[u8],
        sig_len: usize,
        rnd: Option<&[u8; 32]>,
    ) -> Result<Vec<u8>, Error> {
        // SAFETY: no preconditions; returns NULL on allocation failure.
        let m = unsafe { sys::EVP_MD_CTX_new() };
        if m.is_null() {
            return Err(fail(ErrorKind::InternalProviderFailure, "digest context"));
        }
        let md = MdCtx(m);
        let mut pctx: *mut sys::EVP_PKEY_CTX = ptr::null_mut();
        // SAFETY: NULL digest selects pure signing; `pctx` is borrowed from `md` and freed with it;
        // `self.ptr` is a live key.
        if unsafe {
            EVP_DigestSignInit_ex(
                md.0,
                &raw mut pctx,
                ptr::null(),
                self.lib.ctx,
                propq(),
                self.ptr,
                ptr::null(),
            )
        } <= 0
        {
            return Err(fail(ErrorKind::InvalidKey, "sign init"));
        }
        Pkey::set_context_string(pctx, context)?;
        if let Some(r) = rnd {
            let key = cstr("test-entropy")?;
            let arr = [octet_param(&key, r), end_param()];
            // SAFETY: `pctx` is the live context owned by `md`; `arr` is terminated and its key and buffer
            // are alive for the call.
            if unsafe { sys::EVP_PKEY_CTX_set_params(pctx, arr.as_ptr()) } <= 0 {
                return Err(fail(ErrorKind::InternalProviderFailure, "test entropy"));
            }
        }
        let mut sl = 0usize;
        // SAFETY: length query (NULL signature buffer); `msg` is readable for `msg.len()` bytes.
        if unsafe {
            sys::EVP_DigestSign(md.0, ptr::null_mut(), &raw mut sl, msg.as_ptr(), msg.len())
        } <= 0
        {
            return Err(fail(ErrorKind::InternalProviderFailure, "sign length"));
        }
        if sl != sig_len {
            return Err(fail(
                ErrorKind::InternalProviderFailure,
                "unexpected signature size",
            ));
        }
        let mut sig = vec![0u8; sl];
        // SAFETY: `sig` is writable for `sl` bytes (in/out); `msg` is readable for `msg.len()` bytes.
        if unsafe {
            sys::EVP_DigestSign(md.0, sig.as_mut_ptr(), &raw mut sl, msg.as_ptr(), msg.len())
        } <= 0
            || sl != sig_len
        {
            return Err(fail(ErrorKind::InternalProviderFailure, "sign"));
        }
        Ok(sig)
    }

    /// Verify. `Ok(true)` valid, `Ok(false)` did not verify, `Err` provider/usage failure. The caller has
    /// already checked the exact signature length.
    pub(crate) fn verify(&self, msg: &[u8], context: &[u8], sig: &[u8]) -> Result<bool, Error> {
        // SAFETY: no preconditions; returns NULL on allocation failure.
        let m = unsafe { sys::EVP_MD_CTX_new() };
        if m.is_null() {
            return Err(fail(ErrorKind::InternalProviderFailure, "digest context"));
        }
        let md = MdCtx(m);
        let mut pctx: *mut sys::EVP_PKEY_CTX = ptr::null_mut();
        // SAFETY: as in `sign`.
        if unsafe {
            EVP_DigestVerifyInit_ex(
                md.0,
                &raw mut pctx,
                ptr::null(),
                self.lib.ctx,
                propq(),
                self.ptr,
                ptr::null(),
            )
        } <= 0
        {
            return Err(fail(ErrorKind::InvalidKey, "verify init"));
        }
        Pkey::set_context_string(pctx, context)?;
        // SAFETY: `sig` and `msg` are readable for their lengths.
        let r = unsafe {
            sys::EVP_DigestVerify(md.0, sig.as_ptr(), sig.len(), msg.as_ptr(), msg.len())
        };
        match r {
            1 => Ok(true),
            0 => {
                clear_errors();
                Ok(false)
            }
            _ => Err(fail(ErrorKind::InternalProviderFailure, "verify")),
        }
    }
}

/// AES-256-GCM seal. Returns `(ciphertext, tag)`; nonce is supplied by the caller (generated in `lib.rs`).
pub(crate) fn gcm_seal(
    lib: &LibCtx,
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    pt: &[u8],
) -> Result<(Vec<u8>, [u8; 16]), Error> {
    let cipher = fetch_cipher(lib)?;
    let ctx = cipher_ctx_init(&cipher, key, nonce, true)?;
    let mut out = vec![0u8; pt.len()];
    update_aad(&ctx, aad)?;
    let mut n: c_int = 0;
    if !pt.is_empty() {
        let len = c_int::try_from(pt.len())
            .map_err(|_| Error::new(ErrorKind::ResourceLimitExceeded, "plaintext too long"))?;
        // SAFETY: `out` is writable for `pt.len()` bytes; `pt` is readable for `len` bytes.
        if unsafe { sys::EVP_EncryptUpdate(ctx.0, out.as_mut_ptr(), &raw mut n, pt.as_ptr(), len) }
            != 1
            || usize::try_from(n) != Ok(pt.len())
        {
            return Err(fail(ErrorKind::InternalProviderFailure, "encrypt update"));
        }
    }
    let mut fin = [0u8; 16];
    let mut fl: c_int = 0;
    // SAFETY: GCM finalisation writes no bytes; `fin` is a valid scratch buffer.
    if unsafe { sys::EVP_EncryptFinal_ex(ctx.0, fin.as_mut_ptr(), &raw mut fl) } != 1 || fl != 0 {
        return Err(fail(ErrorKind::InternalProviderFailure, "encrypt final"));
    }
    let mut tag = [0u8; 16];
    // SAFETY: GET_TAG writes exactly 16 bytes into `tag`.
    if unsafe {
        sys::EVP_CIPHER_CTX_ctrl(
            ctx.0,
            EVP_CTRL_AEAD_GET_TAG,
            16,
            tag.as_mut_ptr().cast::<c_void>(),
        )
    } != 1
    {
        return Err(fail(ErrorKind::InternalProviderFailure, "tag retrieval"));
    }
    Ok((out, tag))
}

/// AES-256-GCM open. The plaintext buffer is zeroized and dropped unless the tag verified.
pub(crate) fn gcm_open(
    lib: &LibCtx,
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ct: &[u8],
    tag: &[u8; 16],
) -> Result<Vec<u8>, Error> {
    let cipher = fetch_cipher(lib)?;
    let ctx = cipher_ctx_init(&cipher, key, nonce, false)?;
    let mut tag_copy = *tag;
    // SAFETY: SET_TAG reads exactly 16 bytes from `tag_copy`.
    if unsafe {
        sys::EVP_CIPHER_CTX_ctrl(
            ctx.0,
            EVP_CTRL_AEAD_SET_TAG,
            16,
            tag_copy.as_mut_ptr().cast::<c_void>(),
        )
    } != 1
    {
        return Err(fail(ErrorKind::InternalProviderFailure, "tag set"));
    }
    update_aad(&ctx, aad)?;
    let mut out = vec![0u8; ct.len()];
    let mut n: c_int = 0;
    if !ct.is_empty() {
        let len = c_int::try_from(ct.len())
            .map_err(|_| Error::new(ErrorKind::ResourceLimitExceeded, "ciphertext too long"))?;
        // SAFETY: `out` is writable for `ct.len()` bytes; `ct` is readable for `len` bytes.
        if unsafe { sys::EVP_DecryptUpdate(ctx.0, out.as_mut_ptr(), &raw mut n, ct.as_ptr(), len) }
            != 1
            || usize::try_from(n) != Ok(ct.len())
        {
            out.zeroize();
            return Err(fail(ErrorKind::AuthenticationFailed, "decrypt"));
        }
    }
    let mut fin = [0u8; 16];
    let mut fl: c_int = 0;
    // SAFETY: GCM finalisation verifies the tag and writes no bytes; `fin` is a valid scratch buffer.
    if unsafe { sys::EVP_DecryptFinal_ex(ctx.0, fin.as_mut_ptr(), &raw mut fl) } != 1 {
        out.zeroize();
        return Err(fail(ErrorKind::AuthenticationFailed, "authentication"));
    }
    Ok(out)
}

struct Cipher(*mut sys::EVP_CIPHER);
impl Drop for Cipher {
    fn drop(&mut self) {
        // SAFETY: obtained from EVP_CIPHER_fetch and owned solely by this guard.
        unsafe { sys::EVP_CIPHER_free(self.0) }
    }
}

fn fetch_cipher(lib: &LibCtx) -> Result<Cipher, Error> {
    let name = cstr("AES-256-GCM")?;
    // SAFETY: `lib.ctx` is live; `name` and the property query are NUL-terminated and valid.
    let c = unsafe { sys::EVP_CIPHER_fetch(lib.ctx, name.as_ptr(), propq()) };
    if c.is_null() {
        return Err(fail(ErrorKind::UnsupportedAlgorithm, "cipher fetch"));
    }
    Ok(Cipher(c))
}

fn cipher_ctx_init(
    cipher: &Cipher,
    key: &[u8; 32],
    nonce: &[u8; 12],
    enc: bool,
) -> Result<CipherCtx, Error> {
    // SAFETY: no preconditions; returns NULL on allocation failure.
    let c = unsafe { sys::EVP_CIPHER_CTX_new() };
    if c.is_null() {
        return Err(fail(ErrorKind::InternalProviderFailure, "cipher context"));
    }
    let ctx = CipherCtx(c);
    // SAFETY: ctx and cipher are live; key/iv are NULL so only the algorithm is selected here.
    let r = unsafe {
        if enc {
            sys::EVP_EncryptInit_ex(ctx.0, cipher.0, ptr::null_mut(), ptr::null(), ptr::null())
        } else {
            sys::EVP_DecryptInit_ex(ctx.0, cipher.0, ptr::null_mut(), ptr::null(), ptr::null())
        }
    };
    if r != 1 {
        return Err(fail(ErrorKind::InternalProviderFailure, "cipher init"));
    }
    // SAFETY: SET_IVLEN takes an integer argument and a NULL pointer; the context is initialised.
    if unsafe { sys::EVP_CIPHER_CTX_ctrl(ctx.0, EVP_CTRL_AEAD_SET_IVLEN, 12, ptr::null_mut()) } != 1
    {
        return Err(fail(ErrorKind::InternalProviderFailure, "nonce length"));
    }
    // SAFETY: `key` is 32 readable bytes and `nonce` is 12 readable bytes, as AES-256-GCM requires.
    let r = unsafe {
        if enc {
            sys::EVP_EncryptInit_ex(
                ctx.0,
                ptr::null(),
                ptr::null_mut(),
                key.as_ptr(),
                nonce.as_ptr(),
            )
        } else {
            sys::EVP_DecryptInit_ex(
                ctx.0,
                ptr::null(),
                ptr::null_mut(),
                key.as_ptr(),
                nonce.as_ptr(),
            )
        }
    };
    if r != 1 {
        return Err(fail(ErrorKind::InternalProviderFailure, "key and nonce"));
    }
    Ok(ctx)
}

fn update_aad(ctx: &CipherCtx, aad: &[u8]) -> Result<(), Error> {
    if aad.is_empty() {
        return Ok(());
    }
    let len = c_int::try_from(aad.len())
        .map_err(|_| Error::new(ErrorKind::ResourceLimitExceeded, "aad too long"))?;
    let mut n: c_int = 0;
    // SAFETY: NULL output selects AAD processing; `aad` is readable for `len` bytes.
    let r = unsafe { sys::EVP_CipherUpdate(ctx.0, ptr::null_mut(), &raw mut n, aad.as_ptr(), len) };
    if r != 1 {
        return Err(fail(ErrorKind::InternalProviderFailure, "aad"));
    }
    Ok(())
}

struct Md(*mut sys::EVP_MD);
impl Drop for Md {
    fn drop(&mut self) {
        // SAFETY: obtained from EVP_MD_fetch and owned solely by this guard.
        unsafe { sys::EVP_MD_free(self.0) }
    }
}

/// An in-progress digest. Holds the fetched `EVP_MD` for as long as the context uses it.
pub(crate) struct Digest {
    ctx: MdCtx,
    _md: Md,
    _lib: Arc<LibCtx>,
}

// SAFETY: (Send only; `Digest` is deliberately not `Sync`): the EVP_MD_CTX and EVP_MD are owned solely
// by this value and are mutated only through `&mut self`, so at most one thread touches them at a time.
// openssl-threads(7) (OpenSSL 3.5.10, "DESCRIPTION") states that the same APIs "can usually be used
// simultaneously on different objects without interference" and documents no thread affinity, so a
// context created on one thread may be updated and finalized on another. `_lib` is `Send + Sync`.
// FINDING (UNSAFE_INVENTORY.md T-2): the absence of thread affinity is inferred from the manual's
// silence, not stated; exercised by moving `Hasher`s between threads in
// `crates/nokitty/tests/concurrency.rs`.
unsafe impl Send for Digest {}

impl Digest {
    pub(crate) fn new(lib: &Arc<LibCtx>, name: &str) -> Result<Digest, Error> {
        let n = cstr(name)?;
        // SAFETY: `lib.ctx` is live; `n` and the property query are NUL-terminated and valid.
        let md = unsafe { sys::EVP_MD_fetch(lib.ctx, n.as_ptr(), propq()) };
        if md.is_null() {
            return Err(fail(ErrorKind::UnsupportedAlgorithm, "digest fetch"));
        }
        let md = Md(md);
        // SAFETY: no preconditions; returns NULL on allocation failure.
        let c = unsafe { sys::EVP_MD_CTX_new() };
        if c.is_null() {
            return Err(fail(ErrorKind::InternalProviderFailure, "digest context"));
        }
        let ctx = MdCtx(c);
        // SAFETY: ctx and md are live and owned by guards that outlive this call.
        if unsafe { sys::EVP_DigestInit_ex(ctx.0, md.0, ptr::null_mut()) } != 1 {
            return Err(fail(ErrorKind::InternalProviderFailure, "digest init"));
        }
        Ok(Digest {
            ctx,
            _md: md,
            _lib: Arc::clone(lib),
        })
    }

    pub(crate) fn update(&mut self, data: &[u8]) -> Result<(), Error> {
        // SAFETY: `data` is readable for `data.len()` bytes; the context is live and initialised.
        if unsafe { sys::EVP_DigestUpdate(self.ctx.0, data.as_ptr().cast::<c_void>(), data.len()) }
            != 1
        {
            return Err(fail(ErrorKind::InternalProviderFailure, "digest update"));
        }
        Ok(())
    }

    /// Fixed-output finalisation into exactly `out_len` bytes (the caller checks it equals the digest size).
    pub(crate) fn finish_fixed(self, out_len: usize) -> Result<Vec<u8>, Error> {
        let mut out = vec![0u8; out_len];
        let mut n: c_uint = 0;
        // SAFETY: `out` is writable for `out_len` bytes, which equals the digest size (checked by caller).
        if unsafe { sys::EVP_DigestFinal_ex(self.ctx.0, out.as_mut_ptr(), &raw mut n) } != 1
            || usize::try_from(n) != Ok(out_len)
        {
            return Err(fail(ErrorKind::InternalProviderFailure, "digest final"));
        }
        Ok(out)
    }

    /// XOF finalisation.
    pub(crate) fn finish_xof(self, out_len: usize) -> Result<Vec<u8>, Error> {
        let mut out = vec![0u8; out_len];
        // SAFETY: `out` is writable for `out_len` bytes.
        if unsafe { sys::EVP_DigestFinalXOF(self.ctx.0, out.as_mut_ptr(), out.len()) } != 1 {
            return Err(fail(ErrorKind::InternalProviderFailure, "xof final"));
        }
        Ok(out)
    }
}

struct Kdf(*mut sys::EVP_KDF);
impl Drop for Kdf {
    fn drop(&mut self) {
        // SAFETY: obtained from EVP_KDF_fetch and owned solely by this guard.
        unsafe { sys::EVP_KDF_free(self.0) }
    }
}
struct KdfCtx(*mut sys::EVP_KDF_CTX);
impl Drop for KdfCtx {
    fn drop(&mut self) {
        // SAFETY: obtained from EVP_KDF_CTX_new and owned solely by this guard.
        unsafe { sys::EVP_KDF_CTX_free(self.0) }
    }
}

/// HKDF (extract-and-expand). `digest` is the OpenSSL digest name, e.g. `SHA2-256`.
pub(crate) fn hkdf(
    lib: &LibCtx,
    digest: &str,
    ikm: &[u8],
    salt: &[u8],
    info: &[u8],
    out_len: usize,
) -> Result<Vec<u8>, Error> {
    let name = cstr("HKDF")?;
    // SAFETY: `lib.ctx` is live; `name` and the property query are NUL-terminated and valid.
    let kdf = unsafe { sys::EVP_KDF_fetch(lib.ctx, name.as_ptr(), propq()) };
    if kdf.is_null() {
        return Err(fail(ErrorKind::UnsupportedAlgorithm, "kdf fetch"));
    }
    let kdf = Kdf(kdf);
    // SAFETY: `kdf.0` is a live EVP_KDF.
    let c = unsafe { sys::EVP_KDF_CTX_new(kdf.0) };
    if c.is_null() {
        return Err(fail(ErrorKind::InternalProviderFailure, "kdf context"));
    }
    let ctx = KdfCtx(c);
    let k_digest = cstr("digest")?;
    let k_key = cstr("key")?;
    let k_salt = cstr("salt")?;
    let k_info = cstr("info")?;
    let mut dg = cstr(digest)?.into_bytes_with_nul();
    // SAFETY: `dg` is a NUL-terminated buffer that outlives the derive call; its length excludes the NUL.
    let p_digest = unsafe {
        OSSL_PARAM_construct_utf8_string(
            k_digest.as_ptr(),
            dg.as_mut_ptr().cast::<c_char>(),
            dg.len() - 1,
        )
    };
    let params = [
        p_digest,
        octet_param(&k_key, ikm),
        octet_param(&k_salt, salt),
        octet_param(&k_info, info),
        end_param(),
    ];
    let mut out = vec![0u8; out_len];
    // SAFETY: `out` is writable for `out_len` bytes; `params` is terminated and all referenced buffers
    // (`dg`, `ikm`, `salt`, `info`, key names) are alive for the call.
    let r = unsafe { sys::EVP_KDF_derive(ctx.0, out.as_mut_ptr(), out.len(), params.as_ptr()) };
    if r != 1 {
        out.zeroize();
        return Err(fail(ErrorKind::InternalProviderFailure, "hkdf"));
    }
    Ok(out)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    /// `OSSL_PARAM` is returned by value from the hand-declared `OSSL_PARAM_construct_utf8_string`; its layout
    /// must equal `struct ossl_param_st` in `openssl/core.h` (offsets 0, 8, 16, 24, 32; size 40 on LP64).
    #[test]
    #[cfg(target_pointer_width = "64")]
    fn ossl_param_layout_matches_core_h() {
        assert_eq!(size_of::<sys::OSSL_PARAM>(), 40);
        assert_eq!(offset_of!(sys::OSSL_PARAM, key), 0);
        assert_eq!(offset_of!(sys::OSSL_PARAM, data_type), 8);
        assert_eq!(offset_of!(sys::OSSL_PARAM, data), 16);
        assert_eq!(offset_of!(sys::OSSL_PARAM, data_size), 24);
        assert_eq!(offset_of!(sys::OSSL_PARAM, return_size), 32);
    }

    /// Repeated create/drop of the private library context exercises the matched
    /// `OSSL_PROVIDER_unload` / `OSSL_LIB_CTX_free` path (leaks surface under Valgrind).
    #[test]
    #[ignore = "requires OpenSSL >= 3.5 at runtime"]
    fn lib_ctx_create_drop_cycles() {
        for _ in 0..64 {
            let lib = LibCtx::new().expect("context");
            let mut b = [0u8; 16];
            random_bytes(&lib, &mut b).expect("rng");
        }
    }

    /// A key must keep its library context alive: dropping every other `Arc` first must not free the context
    /// under the key (use-after-free would surface under Valgrind).
    #[test]
    #[ignore = "requires OpenSSL >= 3.5 at runtime"]
    fn key_outlives_every_other_context_handle() {
        let lib = LibCtx::new().expect("context");
        let key = Pkey::generate(&lib, "ML-DSA-44").expect("keygen");
        drop(lib);
        let public = key.export_public().expect("export");
        assert_eq!(public.len(), 1312);
        let sig = key.sign(b"m", b"ctx", 2420, None).expect("sign");
        assert!(key.verify(b"m", b"ctx", &sig).expect("verify"));
        drop(key);
    }

    /// Failure paths must free what they allocated (Valgrind) and report errors rather than panic.
    #[test]
    #[ignore = "requires OpenSSL >= 3.5 at runtime"]
    fn failure_paths_do_not_leak() {
        let lib = LibCtx::new().expect("context");
        assert!(Pkey::generate(&lib, "NO-SUCH-ALGORITHM").is_err());
        assert!(Pkey::from_public(&lib, "ML-DSA-44", &[0u8; 5]).is_err());
        assert!(Pkey::from_seed(&lib, "ML-KEM-768", &[0u8; 3]).is_err());
        assert!(Digest::new(&lib, "NO-SUCH-DIGEST").is_err());
        assert!(hkdf(&lib, "NO-SUCH-DIGEST", b"k", b"s", b"i", 16).is_err());
        let key = [0u8; 32];
        let nonce = [0u8; 12];
        let tag = [0u8; 16];
        assert!(gcm_open(&lib, &key, &nonce, b"aad", b"ciphertext", &tag).is_err());
    }
}
