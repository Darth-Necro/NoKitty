# The Kitchen: what the name means

This is the project's framing story, moved out of the README so the README can stay technical.
It explains the metaphor only. It makes no claim about what the code does; for that, read the
[README](../../README.md) and [SECURITY_LIMITATIONS.md](../security/SECURITY_LIMITATIONS.md).

**Not your keys. Not your data. Not your pot pie.**

There is a chicken pot pie on the counter.

There is a cat.

The cat wants the pot pie. The cat is not authorized to have the pot pie. The cat has never once
respected an access control, and lately it has been borrowing better computers.

NoKitty is an open-source cryptographic engineering and research project from Grey Hat Cartel LLC.
It asks a practical question: when the cat gets smarter, how do you swap out the lock without
rebuilding the kitchen?

## The Kitty is getting smarter

Cryptographic algorithms age. Mathematical assumptions get challenged. Computers improve. Standards
get revised. None of that means today's encryption has collapsed. It means that a system with one
hard-coded defense, one provider, and no inventory of where cryptography is used is expensive to
fix on the day something changes.

NoKitty investigates the unglamorous part of that problem, which is replacement:

- **Post-quantum cryptography.** NIST has standardized ML-KEM (FIPS 203) and ML-DSA (FIPS 204)
  as quantum-resistant mechanisms. NoKitty intends to use those standardized algorithms, not
  invent new ones.
- **Cryptographic agility.** Swap algorithms, providers, and keys without rewriting the system
  around them.
- **Policy.** A written, enforceable answer to "which algorithms are allowed here, and who says so?"
- **Migration and recovery.** Moving off a weakened mechanism is hard. Recovering trust after one
  falls is harder. Both are in scope as research.

The pot pie is your data. The Kitty is any adversary, including the ones who have not been born
yet. The Guardian is NoKitty. The Kitchen is wherever it runs. The Recipe is the set of approved
standards and configurations. The Backup Oven is independently authorized recovery. The metaphors
explain; the algorithms keep their real names.

## The shape of the plan

This is the intended design, not a description of running code.

```
  YOUR DATA  ->  THE POT PIE
                     |
                  NOKITTY
                     |-- cryptographic protection (standardized algorithms)
                     |-- algorithm authorization (policy)
                     |-- provider abstraction (OpenSSL; liboqs for research)
                     |-- migration when a mechanism weakens
                     '-- independently authorized recovery
                     |
                     v
              ACCESS DENIED, KITTY
```

*Serious cryptography. Questionable threat actor.*
