#!/usr/bin/env python3
"""Mutation check for nokitty-mathref (NK-MATH-004/005/009 test sensitivity).

Copies the crate to a scratch directory, applies ONE source mutation at a time, runs the crate's tests
and requires them to FAIL. A mutant that survives is a gap in the tests and fails this script.
The product tree is never modified. Usage: python3 -I tools/mutation_check.py
"""
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
CRATE = os.path.normpath(os.path.join(HERE, ".."))

# (id, file, old text (must occur exactly once), new text, what a surviving mutant would mean)
MUTANTS = [
    ("M01", "src/compress.rs", "Ok(((num / (2 * u64::from(Q))) % (1 << d)) as u32)", "Ok((num / (2 * u64::from(Q))) as u32)", "Compress without the mod 2^d wrap"),
    ("M02", "src/compress.rs", "let num = (u64::from(x) << (d + 1)) + u64::from(Q);", "let num = u64::from(x) << (d + 1);", "Compress rounds down instead of to nearest"),
    ("M03", "src/compress.rs", "let num = 2 * u64::from(Q) * u64::from(y) + (1_u64 << d);", "let num = 2 * u64::from(Q) * u64::from(y) + (1_u64 << d) - 1;", "Decompress ties round downward"),
    ("M04", "src/compress.rs", "Ok((Q + (1 << d)) >> (d + 1))", "Ok(Q >> (d + 1))", "error bound uses floor instead of round"),
    ("M05", "src/zq.rs", "pub fn add(self, a: u32, b: u32) -> Result<u32, ZqError> {\n        self.check(a)?;\n        self.check(b)?;", "pub fn add(self, a: u32, b: u32) -> Result<u32, ZqError> {", "add accepts non-canonical operands"),
    ("M06", "src/zq.rs", "Ok(self.reduce(u64::from(a) + u64::from(self.q) - u64::from(b)))", "Ok(self.reduce(u64::from(a).wrapping_sub(u64::from(b))))", "sub is wrong when a < b"),
    ("M07", "src/zq.rs", "Ok(s0.rem_euclid(i64::from(self.q)) as u32)", "Ok(s0 as u32)", "inverse not reduced to canonical form"),
    ("M08", "src/zq.rs", "pub const MLKEM_ZETA: u32 = 17;", "pub const MLKEM_ZETA: u32 = 19;", "wrong ML-KEM root of unity"),
    ("M09", "src/rounding.rs", "if diff == i64::from(Q) - 1 {\n        Ok((0, r0 - 1))", "if false {\n        Ok((0, r0 - 1))", "Decompose omits the wrap-around case"),
    ("M10", "src/rounding.rs", "Ok(if r0 > alpha / 2 {", "Ok(if r0 >= alpha / 2 {", "mod± range boundary (alpha/2 belongs to the upper half)"),
    ("M11", "src/probability.rs", "let pairs2 = u128::from(q) * u128::from(q.saturating_sub(1)); // = q(q-1); q = 0 gives 0", "let pairs2 = u128::from(q) * u128::from(q);", "collision bound uses q^2 instead of q(q-1)"),
    ("M12", "src/probability.rs", "let ok = |q: u64| u128::from(q) * u128::from(q - 1) <= limit;", "let ok = |q: u64| u128::from(q) * u128::from(q - 1) < limit;", "max_invocations off by one at an exactly-tight boundary"),
    ("M13", "src/probability.rs", "Some(shift) => self.num <= (1_u128 << shift),", "Some(shift) => self.num < (1_u128 << shift),", "at_most treated as strictly less"),
    ("M14", "src/probability.rs", "16 * ((1_u64 << 32) - 2)", "16 * ((1_u64 << 32) - 1)", "GCM maximum plaintext off by one block"),
    ("N01", "src/ntt.rs", "pub const INV_128: u32 = 3303;", "pub const INV_128: u32 = 3304;", "ML-KEM inverse scaling constant wrong"),
    ("N02", "src/ntt.rs", "Ok(MLKEM.pow(MLKEM_ZETA, u64::from(2 * bit_reverse(i as u32, 7) + 1))?)", "Ok(MLKEM.pow(MLKEM_ZETA, u64::from(2 * bit_reverse(i as u32, 7)))?)", "gamma exponent loses its +1"),
    ("N03", "src/ntt.rs", "MLKEM.add(MLKEM.mul(a0, b0)?, MLKEM.mul(MLKEM.mul(a1, b1)?, gamma)?)?;", "MLKEM.add(MLKEM.mul(a0, b0)?, MLKEM.mul(a1, b1)?)?;", "BaseCaseMultiply ignores gamma"),
    ("N04", "src/ntt.rs", "let z = MLDSA.neg(zetas(m)?)?;", "let z = zetas(m)?;", "ML-DSA inverse omits the negation of the zeta"),
    ("N05", "src/ntt.rs", "pub const INV_256: u32 = 8_347_681;", "pub const INV_256: u32 = 8_347_682;", "ML-DSA inverse scaling constant wrong"),
    ("N06", "src/ntt.rs", "                let z = zetas(m)?;\n                for j in start..start + len {\n                    let t = MLDSA.mul(z, wh[j + len])?;", "                let z = zetas(m - 1)?;\n                for j in start..start + len {\n                    let t = MLDSA.mul(z, wh[j + len])?;", "ML-DSA forward transform reads the wrong zeta"),
    ("N07", "src/ntt.rs", "match f.iter().position(|&x| !m.is_canonical(x)) {", "match f.iter().position(|&x| x > m.value()) {", "the value q is accepted as a canonical coefficient"),
    ("N08", "src/ntt.rs", "r |= ((i >> b) & 1) << (bits - 1 - b);", "r |= ((i >> b) & 1) << (bits - b);", "bit reversal off by one position"),
    ("N09", "src/ntt.rs", "        if i >= 128 {\n            return Err(NttError::IndexOutOfRange);\n        }\n        Ok(MLKEM.pow(MLKEM_ZETA, u64::from(bit_reverse(i as u32, 7)))?)", "        if i > 128 {\n            return Err(NttError::IndexOutOfRange);\n        }\n        Ok(MLKEM.pow(MLKEM_ZETA, u64::from(bit_reverse(i as u32, 7)))?)", "zeta table accepts index 128"),
    ("N10", "src/ntt.rs", "                i -= 1; // 127 blocks in total: i runs 127 ..= 1 and ends at 0\n", "", "ML-KEM inverse never advances its zeta index"),
    ("N11", "src/ntt.rs", "                    fh[j + len] = MLKEM.sub(fh[j], t)?;\n                    fh[j] = MLKEM.add(fh[j], t)?;", "                    fh[j + len] = MLKEM.add(fh[j], t)?;\n                    fh[j] = MLKEM.add(fh[j], t)?;", "forward butterfly adds instead of subtracting"),
    ("N12", "src/ntt.rs", "        while len >= 2 {\n            let mut start = 0;\n            while start < N {\n                let zeta = zeta_bitrev7(i)?;\n                i += 1;", "        while len >= 4 {\n            let mut start = 0;\n            while start < N {\n                let zeta = zeta_bitrev7(i)?;\n                i += 1;", "ML-KEM forward transform stops a layer early"),
]


def run(cmd, cwd, env):
    return subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True)


def main() -> int:
    survivors, results = [], []
    with tempfile.TemporaryDirectory() as tmp:
        env = dict(os.environ, CARGO_TARGET_DIR=os.path.join(tmp, "target"), CARGO_TERM_COLOR="never")
        base = os.path.join(tmp, "base")
        shutil.copytree(CRATE, base, ignore=shutil.ignore_patterns("target"))
        r = run(["cargo", "test", "--locked", "--offline", "--release", "-q"], base, env)
        if r.returncode != 0:
            print("baseline tests fail; refusing to mutate\n" + r.stdout[-2000:] + r.stderr[-2000:])
            return 2
        for mid, rel, old, new, meaning in MUTANTS:
            work = os.path.join(tmp, mid)
            shutil.copytree(base, work)
            path = os.path.join(work, rel)
            text = open(path).read()
            if text.count(old) != 1:
                print(f"{mid}: pattern occurs {text.count(old)} times in {rel}; the mutant list is stale")
                return 2
            open(path, "w").write(text.replace(old, new))
            r = run(["cargo", "test", "--locked", "--offline", "--release", "-q", "--no-fail-fast"], work, env)
            killed = r.returncode != 0
            compiled = "error[" not in r.stderr and "could not compile" not in r.stderr
            results.append((mid, killed, compiled, meaning))
            if not killed:
                survivors.append(mid)
            shutil.rmtree(work)
    for mid, killed, compiled, meaning in results:
        state = "KILLED  " if killed else "SURVIVED"
        note = "" if compiled else "  (note: mutant failed to compile; not a valid mutant)"
        print(f"{mid} {state} {meaning}{note}")
    bad = [m for m, k, c, _ in results if not c]
    print(f"{len(results) - len(survivors)}/{len(results)} killed; survivors: {survivors or 'none'}; non-compiling mutants: {bad or 'none'}")
    return 1 if survivors or bad else 0


if __name__ == "__main__":
    sys.exit(main())
