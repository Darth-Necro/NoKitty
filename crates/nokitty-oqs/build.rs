//! Locates liboqs through `NK_LIBOQS_DIR` (an install prefix containing `lib/liboqs.so`) and embeds an rpath so
//! the binary cannot silently pick up a different system copy. There is deliberately no fallback search.
use std::env;

fn main() {
    println!("cargo:rerun-if-env-changed=NK_LIBOQS_DIR");
    let Ok(dir) = env::var("NK_LIBOQS_DIR") else {
        println!(
            "cargo:warning=NK_LIBOQS_DIR is not set; set it to a liboqs install prefix (docs/development/LIBOQS_INTEGRATION.md)"
        );
        std::process::exit(1);
    };
    println!("cargo:rustc-link-search=native={dir}/lib");
    println!("cargo:rustc-link-lib=dylib=oqs");
    println!("cargo:rustc-link-arg=-Wl,-rpath,{dir}/lib");
    if let Ok(o) =
        env::var("OPENSSL_LIB_DIR").or_else(|_| env::var("OPENSSL_DIR").map(|d| format!("{d}/lib")))
    {
        println!("cargo:rustc-link-arg=-Wl,-rpath,{o}");
    }
}
