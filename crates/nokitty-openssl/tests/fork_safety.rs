//! C-4 evidence: random output after `fork()` (contract assumption C-4, fork-safe reseeding).
//!
//! This test lives in its own test binary so that the process holds no other test threads when it forks. The
//! child calls into OpenSSL after `fork`; an `alarm` bounds a deadlock. Run through `scripts/provider-verify.sh`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::items_after_statements,
    clippy::undocumented_unsafe_blocks,
    unsafe_code
)]

use nokitty_core::ids::{Algorithm, Operation};
use nokitty_core::key_lifecycle::KeyState;
use nokitty_core::policy::{
    Decision, Effect, Grant, KeyContext, KeyOrigin, Mode, OPENSSL, OPENSSL_ACCEPTED, Policy,
    PolicyDocument, ProviderClass, ProviderDescriptor, ProviderRequirement, Request, Rule,
};
use nokitty_core::provider::Provider;
use nokitty_openssl::OpenSslProvider;
use std::sync::Arc;

unsafe extern "C" {
    fn fork() -> i32;
    fn pipe(fds: *mut i32) -> i32;
    fn read(fd: i32, buf: *mut u8, n: usize) -> isize;
    fn write(fd: i32, buf: *const u8, n: usize) -> isize;
    fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
    fn alarm(seconds: u32) -> u32;
    fn _exit(code: i32) -> !;
}

struct Env {
    p: Arc<OpenSslProvider>,
    policy: Policy,
    desc: ProviderDescriptor,
}

fn env() -> Env {
    let p = OpenSslProvider::initialize().expect("provider initialization");
    let mut rules: Vec<Rule> = Vec::new();
    for &(a, o) in p.capabilities() {
        match rules.iter_mut().find(|r| r.algorithm == a) {
            Some(r) => r.operations.push(o),
            None => rules.push(Rule {
                effect: Effect::Allow,
                algorithm: a,
                operations: vec![o],
            }),
        }
    }
    let policy = Policy::new(PolicyDocument {
        id: "test".into(),
        version: 1,
        mode: Mode::Operational,
        min_category: 1,
        providers: vec![ProviderRequirement {
            id: OPENSSL,
            class: ProviderClass::Operational,
            accepted: OPENSSL_ACCEPTED,
        }],
        rules,
        allow_seal_with_imported_symmetric_key: true,
        not_after: None,
    })
    .unwrap();
    let desc = ProviderDescriptor {
        id: OPENSSL,
        version: p.identity().implementation_version,
        class: ProviderClass::Operational,
        capabilities: p.capabilities().to_vec(),
    };
    Env { p, policy, desc }
}

impl Env {
    fn g(&self, alg: Algorithm, op: Operation) -> Grant {
        let needs = !matches!(
            op,
            Operation::GenerateKey
                | Operation::ImportPublicKey
                | Operation::ImportPrivateKey
                | Operation::Digest
        );
        let key = needs.then_some(KeyContext {
            algorithm: alg,
            state: KeyState::Active,
            origin: KeyOrigin::Generated,
        });
        match self.policy.evaluate(&Request {
            algorithm: alg,
            operation: op,
            provider: &self.desc,
            key,
            now: None,
        }) {
            Decision::Allow(g) => g,
            Decision::Deny(r) => panic!("grant denied for {alg:?} {op:?}: {r:?}"),
        }
    }
}

fn seal_nonce(e: &Env) -> [u8; 12] {
    let aead = e.p.aead().unwrap();
    let a = Algorithm::Aes256Gcm;
    let k = aead
        .generate_key(&e.g(a, Operation::GenerateKey), a)
        .unwrap();
    aead.seal(&e.g(a, Operation::Seal), k.as_ref(), b"", b"x")
        .unwrap()
        .nonce
}

#[test]
#[ignore = "requires OpenSSL >= 3.5 at runtime"]
fn child_after_fork_does_not_repeat_parent_random_output() {
    let e = env();
    let before = seal_nonce(&e);
    let mut fds = [0i32; 2];
    assert_eq!(unsafe { pipe(fds.as_mut_ptr()) }, 0);
    let pid = unsafe { fork() };
    assert!(pid >= 0, "fork failed");
    if pid == 0 {
        unsafe { alarm(60) };
        let n = seal_nonce(&e);
        let w = unsafe { write(fds[1], n.as_ptr(), n.len()) };
        unsafe { _exit(i32::from(w != 12)) };
    }
    let parent = seal_nonce(&e);
    let mut child = [0u8; 12];
    let r = unsafe { read(fds[0], child.as_mut_ptr(), 12) };
    let mut status = 0i32;
    assert_eq!(unsafe { waitpid(pid, &raw mut status, 0) }, pid);
    assert_eq!(r, 12, "child did not report a nonce (status {status})");
    assert_eq!(status, 0, "child exited abnormally");
    assert_ne!(
        child, parent,
        "child and parent produced the same nonce after fork"
    );
    assert_ne!(child, before, "child repeated a pre-fork nonce");
    assert_ne!(parent, before, "parent repeated a pre-fork nonce");
}
