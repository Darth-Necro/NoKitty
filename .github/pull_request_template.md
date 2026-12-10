<!-- Base branch must be `main`. It is not the GitHub default branch yet, so check the base selector. -->

## Requirement identifier

<!-- Example: NK-FND-004. "None" only for maintenance with no requirement impact; explain. -->

## Description of changes

<!-- What changed and why. One logical change per pull request. -->

## Files or subsystems affected

<!-- List paths or crates. -->

## Test evidence

<!-- Paste the commands run and their exit status. Example:
     cargo test --workspace --locked -> exit 0 (17 passed)
     Do not state a result that was not executed. -->

## Security implications

<!-- Effects on confidentiality, integrity, availability, key handling, unsafe code, CI permissions,
     or supply chain. Write "None identified" only after review. -->

## Dependency changes

<!-- New, updated, or removed crates or actions. For each: version, license, reason, and the
     cargo-deny result. Write "None" if none. -->

## Documentation changes

<!-- Files updated. State whether ACCEPTANCE.md and PROJECT_STATUS.md were updated for this change. -->

## Known limitations

<!-- What this change does not do or does not verify. -->

## Breaking changes

<!-- Changes to CLI behavior, exit codes, public APIs, file formats, or configuration. Write "None" if none. -->

## Reviewer requirements

- [ ] Standard review (non-security change)
- [ ] Security-sensitive review required (cryptographic code, key or format handling, unsafe code,
      CI permissions or secrets, dependency with native or cryptographic content)
- [ ] Owner approval required (governance, licensing, release, ADR acceptance)
- [ ] Author did not approve their own security-sensitive change

