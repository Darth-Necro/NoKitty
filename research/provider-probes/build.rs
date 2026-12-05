//! Link configuration for the research probes.
//!
//! OpenSSL is located by `openssl-sys` (OPENSSL_DIR / OPENSSL_LIB_DIR). liboqs is located via
//! NK_LIBOQS_DIR (an install prefix containing lib/liboqs.so). rpaths are embedded so the probe
//! binaries run without LD_LIBRARY_PATH and cannot silently pick up a different system copy.
use std::env;

fn main() {
    println!("cargo:rerun-if-env-changed=NK_LIBOQS_DIR");
    println!("cargo:rerun-if-env-changed=OPENSSL_DIR");
    println!("cargo:rerun-if-env-changed=OPENSSL_LIB_DIR");

    let oqs = env::var("NK_LIBOQS_DIR").unwrap_or_else(|_| {
        panic!("NK_LIBOQS_DIR must name a liboqs install prefix; see docs/development/LIBOQS_INTEGRATION.md")
    });
    println!("cargo:rerun-if-env-changed=NK_LIBOQS_STATIC");
    println!("cargo:rustc-link-search=native={oqs}/lib");
    if env::var("NK_LIBOQS_STATIC").is_ok_and(|v| v == "1") {
        // Requires a liboqs built with -DBUILD_SHARED_LIBS=OFF (liboqs.a). Verified: see PROVIDER_VERIFICATION.md.
        println!("cargo:rustc-link-lib=static=oqs");
    } else {
        println!("cargo:rustc-link-lib=dylib=oqs");
        println!("cargo:rustc-link-arg=-Wl,-rpath,{oqs}/lib");
    }

    let ossl_lib = env::var("OPENSSL_LIB_DIR")
        .ok()
        .or_else(|| env::var("OPENSSL_DIR").ok().map(|d| format!("{d}/lib")));
    if let Some(dir) = ossl_lib {
        println!("cargo:rustc-link-arg=-Wl,-rpath,{dir}");
    }
}
