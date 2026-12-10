# Public API snapshots

`nokitty.txt` and `nokitty-core.txt` list every public item of the two library crates, with default
features, as produced by `cargo-public-api` 0.53.0 on `nightly-2026-12-05` with `--simplified` (blanket
impls omitted; auto-trait impls such as `Send` and `Sync` kept, because they are part of the API).

`scripts/check-public-api.sh` regenerates both listings and fails on any difference. The `public-api`
job in `.github/workflows/assurance.yml` runs it on every pull request that touches Rust code.

After an intended API change, run `scripts/check-public-api.sh --bless` and commit the updated files,
so that the change is visible in review. The listings depend on the nightly's rustdoc JSON (for
example, nightly-only marker traits appear in them); bump the nightly and cargo-public-api together and
re-bless in the same commit.

The API is not stable (`SECURITY_LIMITATIONS.md` SL-12). The snapshots make changes visible; they do
not promise compatibility.
