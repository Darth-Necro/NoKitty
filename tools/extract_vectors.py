#!/usr/bin/env python3
"""Select and reformat upstream test vectors (NKV1 format) into an output directory.

VERIFICATION_STRATEGY.md section 4.2 rule 2: this script only selects records and changes
their layout. It never computes an expected value. The one structural split it performs is
ML-DSA `sm` -> `sig` (sm = sig || msg, as the post-quantum-cryptography/KAT MLDSA README
defines), and the script asserts that the split-off tail equals `msg` byte for byte.

Usage (run with -I so no module is imported from the upstream directory):

    python3 -I tools/extract_vectors.py <upstream-dir> <output-dir>

The committed subset lives in crates/nokitty/tests/vectors/. <upstream-dir> must hold the
files listed in UPSTREAM below, retrieved at the pinned
revisions. Each file's SHA-256 is checked before use; a mismatch aborts.

Output format (NKV1): UTF-8 text. `#` starts a comment line. Records are separated by one
blank line. A record is a sequence of `field = value` lines (`field =` for an empty value);
values are lower-case hex, decimal integers, or bare identifiers.
"""

import hashlib
import json
import os
import sys

ACVP = "c719d09ba78c58c8a2083f0967c23fafb2e088bc"
PQKAT = "f238e347b1323344208eb316df9993c923334817"
OSSL = "938b2b47eb2a7c2d12fd0f23aa14b560249883ca"
WYCHE = "c0cfeee0654850a5f407628a00381e6e685227cd"

# local file name -> (canonical URL, sha256 of upstream bytes)
UPSTREAM = {
    "acvp/ML-KEM-keyGen-FIPS203/internalProjection.json": (
        f"https://github.com/usnistgov/ACVP-Server/blob/{ACVP}/gen-val/json-files/ML-KEM-keyGen-FIPS203/internalProjection.json",
        "1708c2d54d17a53577cd56694c002ef7a6687baaf05d567a077fee770a56d713"),
    "acvp/ML-KEM-encapDecap-FIPS203/internalProjection.json": (
        f"https://github.com/usnistgov/ACVP-Server/blob/{ACVP}/gen-val/json-files/ML-KEM-encapDecap-FIPS203/internalProjection.json",
        "42d4cf0816c9998fd43259ffd28773944be096a94dff2140346fa3f6de75f055"),
    "acvp/ML-DSA-keyGen-FIPS204/internalProjection.json": (
        f"https://github.com/usnistgov/ACVP-Server/blob/{ACVP}/gen-val/json-files/ML-DSA-keyGen-FIPS204/internalProjection.json",
        "d4f2771fcb883f8cb77503b6e10416b0e2d4f7c20f5cd4998fa387a3b8ac9c8c"),
    "acvp/ML-DSA-sigVer-FIPS204/internalProjection.json": (
        f"https://github.com/usnistgov/ACVP-Server/blob/{ACVP}/gen-val/json-files/ML-DSA-sigVer-FIPS204/internalProjection.json",
        "4854f7925098fab1a5d934ad9d18c7173588257fded326749977630d5fe9173a"),
    "kat_MLKEM_512.rsp": (f"https://github.com/post-quantum-cryptography/KAT/blob/{PQKAT}/MLKEM/kat_MLKEM_512.rsp",
        "783106e35afb1ab9aba557630f5380f3ffa40b83abfbe75a03059b5986702017"),
    "kat_MLKEM_768.rsp": (f"https://github.com/post-quantum-cryptography/KAT/blob/{PQKAT}/MLKEM/kat_MLKEM_768.rsp",
        "6ecab47c229a80b85afd8e9b1b76e604317b2505ac35382b0e288116e1ba860a"),
    "kat_MLKEM_1024.rsp": (f"https://github.com/post-quantum-cryptography/KAT/blob/{PQKAT}/MLKEM/kat_MLKEM_1024.rsp",
        "ed23c551c53761649a2dd9573eda2f49f58285675d639fe8c0d585e21f37896c"),
    "kat_MLDSA_44_det_pure.rsp": (f"https://github.com/post-quantum-cryptography/KAT/blob/{PQKAT}/MLDSA/kat_MLDSA_44_det_pure.rsp",
        "0899c4ef2621e1ef73ebe38f84c9ce9195329b6d0a08ccaee42c8054cdf0b099"),
    "kat_MLDSA_65_det_pure.rsp": (f"https://github.com/post-quantum-cryptography/KAT/blob/{PQKAT}/MLDSA/kat_MLDSA_65_det_pure.rsp",
        "cd64e9993263c34611a0e664de9b371c43c030a4295cb34809d6f496b96d0bd0"),
    "kat_MLDSA_87_det_pure.rsp": (f"https://github.com/post-quantum-cryptography/KAT/blob/{PQKAT}/MLDSA/kat_MLDSA_87_det_pure.rsp",
        "6ffa13735d29adc2f4d5ace33953b4f7763e7090b189953bded7872794b7b2bc"),
    "kat_MLDSA_44_hedged_pure.rsp": (f"https://github.com/post-quantum-cryptography/KAT/blob/{PQKAT}/MLDSA/kat_MLDSA_44_hedged_pure.rsp",
        "f56ef4d8ab2c580b93fecfdeb5c94b12941a0d1a25a5dabd9924cae68d2af84a"),
    "kat_MLDSA_65_hedged_pure.rsp": (f"https://github.com/post-quantum-cryptography/KAT/blob/{PQKAT}/MLDSA/kat_MLDSA_65_hedged_pure.rsp",
        "306a66596b797172bdcc3c03f39ad321460a818f16649352de3d2fa66241709e"),
    "kat_MLDSA_87_hedged_pure.rsp": (f"https://github.com/post-quantum-cryptography/KAT/blob/{PQKAT}/MLDSA/kat_MLDSA_87_hedged_pure.rsp",
        "fbff6a3294aaa56d41072b14f23d5dbb74032ace55639e84e008042aa9682023"),
    "evpciph_aes_common.txt": (f"https://github.com/openssl/openssl/blob/{OSSL}/test/recipes/30-test_evp_data/evpciph_aes_common.txt",
        "6d010340aed62f376905253680d5b856ee751ba663d85772774b56fa7e490936"),
    "evpkdf_hkdf.txt": (f"https://github.com/openssl/openssl/blob/{OSSL}/test/recipes/30-test_evp_data/evpkdf_hkdf.txt",
        "23ada7293032361dd635a8eb27a4ddc06c742b954d42d535a3b9df1414384f46"),
    "evpmd_sha.txt": (f"https://github.com/openssl/openssl/blob/{OSSL}/test/recipes/30-test_evp_data/evpmd_sha.txt",
        "1cdaa355477300fd3c0ad453d2f6c13f528f3b127af83ff03dbfbf2bf33029c4"),
    "hkdf_sha256_test.json": (f"https://github.com/C2SP/wycheproof/blob/{WYCHE}/testvectors_v1/hkdf_sha256_test.json",
        "bb2b462a38b251cb52a2aede706d6d4b62b26864f4e80c95497507ddb07c5f1e"),
    "aes_gcm_test.json": (f"https://github.com/C2SP/wycheproof/blob/{WYCHE}/testvectors_v1/aes_gcm_test.json",
        "985e5ecc172e181eaf49e89508b9470dcf478002eb7e8559c707eb42dc97dfe7"),
    "hkdf_sha384_test.json": (f"https://github.com/C2SP/wycheproof/blob/{WYCHE}/testvectors_v1/hkdf_sha384_test.json",
        "69ff6ea3657bb9c1b8cdffbbb4e7832353d08fd15c0d9997b03f7a6b180e3678"),
    "hkdf_sha512_test.json": (f"https://github.com/C2SP/wycheproof/blob/{WYCHE}/testvectors_v1/hkdf_sha512_test.json",
        "bb9a21f4e86041caf5d7792b030349f8ff289087f195b2fbc0fc0afc39deca6f"),
}

# Retrieval date per upstream file; files not listed were retrieved on 2026-12-04. A manifest records the
# latest retrieval date among its sources.
RETRIEVED = {"hkdf_sha256_test.json": "2026-12-09", "aes_gcm_test.json": "2026-12-09"}

LICENSES = {
    "ACVP-Server": "NIST software and data notice: public domain in the United States (17 U.S.C. 105), as stated in the repository",
    "KAT": "As stated in the post-quantum-cryptography/KAT repository; vectors used as test data only",
    "openssl": "Apache-2.0 (OpenSSL 3.x)",
    "wycheproof": "Apache-2.0 (C2SP/wycheproof)",
}


def load(src, name):
    raw = open(os.path.join(src, name), "rb").read()
    url, want = UPSTREAM[name]
    got = hashlib.sha256(raw).hexdigest()
    if got != want:
        sys.exit(f"sha256 mismatch for {name}: {got} != {want}")
    return raw


def rsp_records(raw):
    rec, out = {}, []
    for line in raw.decode().splitlines():
        if not line.strip():
            continue
        k, _, v = line.partition(" = ")
        if k == "count" and rec:
            out.append(rec)
            rec = {}
        rec[k] = v.strip()
    if rec:
        out.append(rec)
    return out


def emit(out_dir, fname, header, records, sources, original, role, transformation):
    path = os.path.join(out_dir, fname)
    with open(path, "w", newline="\n") as f:
        f.write("# NKV1 test-vector file. Generated by tools/extract_vectors.py; do not edit.\n")
        for h in header:
            f.write(f"# {h}\n")
        for rec in records:
            f.write("\n")
            for k, v in rec:
                f.write(f"{k} = {v.lower() if isinstance(v, str) else v}".rstrip() + "\n")
    derived = hashlib.sha256(open(path, "rb").read()).hexdigest()
    with open(path[: -len(".txt")] + ".provenance.toml", "w", newline="\n") as f:
        f.write("# VERIFICATION_STRATEGY.md section 4.2 provenance manifest.\n")
        f.write(f'role           = "{role}"\n')
        f.write(f'original       = "{original}"\n')
        f.write("sources        = [\n")
        for name in sources:
            url, sha = UPSTREAM[name]
            f.write(f'  {{ url = "{url}", sha256 = "{sha}" }},\n')
        f.write("]\n")
        lic = sorted({v for k, v in LICENSES.items() if any(k in UPSTREAM[n][0] for n in sources)})
        f.write(f"license        = {json.dumps(lic)}\n")
        f.write(f'retrieved      = "{max(RETRIEVED.get(n, "2026-12-04") for n in sources)}"\n')
        f.write(f'transformation = "{transformation}"\n')
        f.write(f'derived_sha256 = "{derived}"\n')
        f.write('reviewed_by    = "Agent 03 (pending independent review)"\n')
    print(f"{fname}: {len(records)} records, sha256 {derived}")


def acvp(src, d):
    return json.loads(load(src, f"acvp/{d}/internalProjection.json"))


def main(src, out):
    os.makedirs(out, exist_ok=True)
    T = "tools/extract_vectors.py (selection and layout only)"

    # ---- ML-KEM keyGen (ACVP, primary) ----
    kg = acvp(src, "ML-KEM-keyGen-FIPS203")
    recs = [[("set", g["parameterSet"]), ("tcid", t["tcId"]), ("d", t["d"]), ("z", t["z"]), ("ek", t["ek"])]
            for g in kg["testGroups"] for t in g["tests"]]
    emit(out, "acvp_mlkem_keygen.txt", ["ACVP ML-KEM keyGen (FIPS 203 Algorithm 16 with seed d || z); every AFT case; dk omitted (seed-only key format)"],
         recs, ["acvp/ML-KEM-keyGen-FIPS203/internalProjection.json"], "NIST ACVP-Server", "primary", T)

    # ---- ML-KEM encapsulation and encapsulation-key check (ACVP, primary) ----
    ed = acvp(src, "ML-KEM-encapDecap-FIPS203")
    enc, ekc = [], []
    for g in ed["testGroups"]:
        for t in g["tests"]:
            if g["function"] == "encapsulation":
                enc.append([("set", g["parameterSet"]), ("tcid", t["tcId"]), ("ek", t["ek"]), ("m", t["m"]), ("c", t["c"]), ("k", t["k"])])
            elif g["function"] == "encapsulationKeyCheck":
                ekc.append([("set", g["parameterSet"]), ("tcid", t["tcId"]), ("valid", int(t["testPassed"])), ("ek", t["ek"])])
    emit(out, "acvp_mlkem_encap.txt", ["ACVP ML-KEM encapDecap, function = encapsulation (FIPS 203 Algorithm 17 with fixed m); every AFT case; dk omitted"],
         enc, ["acvp/ML-KEM-encapDecap-FIPS203/internalProjection.json"], "NIST ACVP-Server", "primary", T)
    emit(out, "acvp_mlkem_ekcheck.txt", ["ACVP ML-KEM encapDecap, function = encapsulationKeyCheck (FIPS 203 section 7.2); valid = testPassed"],
         ekc, ["acvp/ML-KEM-encapDecap-FIPS203/internalProjection.json"], "NIST ACVP-Server", "primary", T)

    # ---- ML-DSA keyGen (ACVP, primary) ----
    dk = acvp(src, "ML-DSA-keyGen-FIPS204")
    recs = [[("set", g["parameterSet"]), ("tcid", t["tcId"]), ("xi", t["seed"]), ("pk", t["pk"])]
            for g in dk["testGroups"] for t in g["tests"]]
    emit(out, "acvp_mldsa_keygen.txt", ["ACVP ML-DSA keyGen (FIPS 204 Algorithm 1 with seed xi); every AFT case; sk omitted (seed-only key format)"],
         recs, ["acvp/ML-DSA-keyGen-FIPS204/internalProjection.json"], "NIST ACVP-Server", "primary", T)

    # ---- ML-DSA sigVer, external interface, pure, no external mu (ACVP, primary) ----
    sv = acvp(src, "ML-DSA-sigVer-FIPS204")
    recs = []
    for g in sv["testGroups"]:
        if g["signatureInterface"] == "external" and g["preHash"] == "pure" and not g["externalMu"]:
            for t in g["tests"]:
                recs.append([("set", g["parameterSet"]), ("tcid", t["tcId"]), ("valid", int(t["testPassed"])),
                             ("pk", t["pk"]), ("msg", t["message"]), ("ctx", t["context"]), ("sig", t["signature"])])
    emit(out, "acvp_mldsa_sigver_pure.txt", ["ACVP ML-DSA sigVer, signatureInterface = external, preHash = pure, externalMu = false (FIPS 204 Algorithm 3); valid = testPassed"],
         recs, ["acvp/ML-DSA-sigVer-FIPS204/internalProjection.json"], "NIST ACVP-Server", "primary", T)

    # ---- Initialization self-test subset (embedded in the provider binary) ----
    # Selection rule: per parameter set, the first ML-KEM keyGen, the first ML-KEM
    # encapsulation, the first ML-DSA keyGen, and the first valid and first invalid
    # ML-DSA sigVer (external/pure) case, in file order.
    def first(groups, fn, setname):
        for g in groups:
            if g["parameterSet"] == setname:
                for t in g["tests"]:
                    if fn(g, t):
                        return g, t
        raise SystemExit(f"no case for {setname}")
    recs = []
    for s in ("ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"):
        _, t = first(kg["testGroups"], lambda g, t: True, s)
        recs.append([("kind", "mlkem-keygen"), ("set", s), ("tcid", t["tcId"]), ("d", t["d"]), ("z", t["z"]), ("ek", t["ek"])])
        _, t = first(ed["testGroups"], lambda g, t: g["function"] == "encapsulation", s)
        recs.append([("kind", "mlkem-encap"), ("set", s), ("tcid", t["tcId"]), ("ek", t["ek"]), ("m", t["m"]), ("c", t["c"]), ("k", t["k"])])
    pure = lambda g: g["signatureInterface"] == "external" and g["preHash"] == "pure" and not g["externalMu"]
    for s in ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87"):
        _, t = first(dk["testGroups"], lambda g, t: True, s)
        recs.append([("kind", "mldsa-keygen"), ("set", s), ("tcid", t["tcId"]), ("xi", t["seed"]), ("pk", t["pk"])])
        for want in (True, False):
            _, t = first(sv["testGroups"], lambda g, t, w=want: pure(g) and t["testPassed"] == w, s)
            recs.append([("kind", "mldsa-sigver"), ("set", s), ("tcid", t["tcId"]), ("valid", int(t["testPassed"])),
                         ("pk", t["pk"]), ("msg", t["message"]), ("ctx", t["context"]), ("sig", t["signature"])])
    emit(out, "selftest_acvp.txt", ["Initialization self-test subset of the ACVP files above (selection rule in tools/extract_vectors.py)"],
         recs, ["acvp/ML-KEM-keyGen-FIPS203/internalProjection.json", "acvp/ML-KEM-encapDecap-FIPS203/internalProjection.json",
                "acvp/ML-DSA-keyGen-FIPS204/internalProjection.json", "acvp/ML-DSA-sigVer-FIPS204/internalProjection.json"],
         "NIST ACVP-Server", "primary", T)

    # ---- pq-crypto KAT: seed-based end-to-end (independent secondary) ----
    names = {"512": "ML-KEM-512", "768": "ML-KEM-768", "1024": "ML-KEM-1024"}
    recs, srcs = [], []
    for lvl, setname in names.items():
        fn = f"kat_MLKEM_{lvl}.rsp"
        srcs.append(fn)
        r = rsp_records(load(src, fn))[0]
        assert r["count"] == "0"
        recs.append([("set", setname), ("count", 0)] + [(k, r[k]) for k in ("d", "z", "msg", "pk", "ct", "ss", "ct_n", "ss_n")])
    emit(out, "pqkat_mlkem.txt", ["post-quantum-cryptography/KAT ML-KEM, record count = 0 per parameter set; fields verbatim",
                                  "msg = encapsulation randomness m; ct_n = invalid ciphertext; ss_n = implicit-rejection secret (MLKEM README)"],
         recs, srcs, "post-quantum-cryptography/KAT (generated by an implementation independent of NIST's, per its README)", "secondary-independent", T)
    recs, srcs = [], []
    for mode in ("det", "hedged"):
        for lvl in ("44", "65", "87"):
            fn = f"kat_MLDSA_{lvl}_{mode}_pure.rsp"
            srcs.append(fn)
            r = rsp_records(load(src, fn))[0]
            assert r["count"] == "0"
            sm, mlen, smlen = bytes.fromhex(r["sm"]), int(r["mlen"]), int(r["smlen"])
            assert len(sm) == smlen and sm[smlen - mlen:] == bytes.fromhex(r["msg"])
            rec = [("set", f"ML-DSA-{lvl}"), ("mode", mode), ("count", 0), ("xi", r["xi"])]
            if mode == "hedged":
                rec.append(("rnd", r["rng"]))
            rec += [("pk", r["pk"]), ("msg", r["msg"]), ("ctx", r["ctx"]), ("sig", sm[: smlen - mlen].hex())]
            recs.append(rec)
    emit(out, "pqkat_mldsa_pure.txt", ["post-quantum-cryptography/KAT ML-DSA pure (FIPS 204 Algorithms 1-3), record count = 0 per file",
                                       "sig = sm[0 .. smlen - mlen] (sm = sig || msg); rnd = the README's rng field; det means rnd = 0^256"],
         recs, srcs, "post-quantum-cryptography/KAT (generated by an implementation independent of NIST's, per its README)", "secondary-independent", T)

    # ---- AES-256-GCM: McGrew-Viega test cases 13-16 via OpenSSL test data (secondary) ----
    L = load(src, "evpciph_aes_common.txt").decode().splitlines()
    recs = []
    for start, tc in ((810, 13), (818, 14), (827, 15), (836, 16)):
        block = {}
        for line in L[start - 1:]:
            if not line.strip():
                break
            k, _, v = line.partition("=")
            block[k.strip()] = v.strip()
        assert block["Cipher"] == "aes-256-gcm" and len(block["IV"]) == 24, (tc, block)
        recs.append([("source_line", start), ("mv_test_case", tc), ("key", block["Key"]), ("iv", block["IV"]),
                     ("aad", block["AAD"]), ("pt", block["Plaintext"]), ("ct", block["Ciphertext"]), ("tag", block["Tag"])])
    emit(out, "aes256gcm.txt", ["McGrew-Viega GCM specification test cases 13-16 (AES-256, 96-bit IV), as carried in OpenSSL evpciph_aes_common.txt",
                                "source_line = first line of the record in that file; mv_test_case = McGrew-Viega test case number"],
         recs, ["evpciph_aes_common.txt"], "McGrew and Viega, The Galois/Counter Mode of Operation (GCM), test cases 13-16", "secondary", T)

    # ---- HKDF ----
    L = load(src, "evpkdf_hkdf.txt").decode().splitlines()
    blk = L[15:21]
    assert blk[0] == "KDF = HKDF" and blk[1] == "Ctrl.digest = digest:SHA256"
    def ctl(line, pfx):
        v = line.split(" = ", 1)[1]
        assert v.startswith(pfx), line
        return v[len(pfx):]
    recs = [[("alg", "HKDF-SHA256"), ("source", "rfc5869-a1"), ("ikm", ctl(blk[2], "hexkey:")), ("salt", ctl(blk[3], "hexsalt:")),
             ("info", ctl(blk[4], "hexinfo:")), ("okm", blk[5].split(" = ", 1)[1])]]
    # RFC 5869 A.2 (lines 37-42) and A.3 (lines 58-63) as carried in the same OpenSSL file. Each is
    # checked field by field against the Wycheproof hkdf_sha256 record that carries the same RFC case
    # (tcId 3 = A.2, tcId 2 = A.3, comment "RFC 5869"): two independent carriers, no value computed here.
    w256 = {t["tcId"]: t for g in json.loads(load(src, "hkdf_sha256_test.json"))["testGroups"] for t in g["tests"]}
    for tag, start, tcid in (("rfc5869-a2", 37, 3), ("rfc5869-a3", 58, 2)):
        b = L[start - 1:start + 5]
        assert b[0] == "KDF = HKDF" and b[1] == "Ctrl.digest = digest:SHA256", b
        salt = b[3].split(" = ", 1)[1]
        info = b[4].split(" = ", 1)[1]
        salt = "" if salt == "salt:" else salt[len("hexsalt:"):]
        info = "" if info == "info:" else info[len("hexinfo:"):]
        rec = {"ikm": ctl(b[2], "hexkey:"), "salt": salt, "info": info, "okm": b[5].split(" = ", 1)[1]}
        w = w256[tcid]
        assert w["comment"] == "RFC 5869" and w["result"] == "valid", w
        for k in ("ikm", "salt", "info", "okm"):
            assert rec[k].lower() == w[k].lower(), (tag, k)
        recs.append([("alg", "HKDF-SHA256"), ("source", tag), ("ikm", rec["ikm"]), ("salt", rec["salt"]),
                     ("info", rec["info"]), ("okm", rec["okm"])])
    srcs = ["evpkdf_hkdf.txt", "hkdf_sha256_test.json"]
    for bits in ("384", "512"):
        fn = f"hkdf_sha{bits}_test.json"
        srcs.append(fn)
        d = json.loads(load(src, fn))
        t = [t for g in d["testGroups"] for t in g["tests"] if t["tcId"] == 11][0]
        assert t["result"] == "valid" and t["size"] * 2 == len(t["okm"])
        recs.append([("alg", f"HKDF-SHA{bits}"), ("source", "wycheproof-tcid-11"), ("ikm", t["ikm"]), ("salt", t["salt"]),
                     ("info", t["info"]), ("okm", t["okm"])])
    emit(out, "hkdf.txt", ["HKDF extract-then-expand. SHA-256: RFC 5869 Appendix A.1, A.2, A.3 as carried in OpenSSL evpkdf_hkdf.txt",
                           "lines 16-21, 37-42, 58-63; A.2 and A.3 equal Wycheproof hkdf_sha256 tcId 3 and 2 field by field.",
                           "SHA-384 and SHA-512: Wycheproof tcId 11 (RFC 5869 defines no SHA-384/512 vectors)."],
         recs, srcs, "RFC 5869 Appendix A.1-A.3; C2SP Wycheproof", "secondary", T)

    # ---- AES-256-GCM decryption: Wycheproof, every 256-bit-key, 96-bit-IV, 128-bit-tag case ----
    d = json.loads(load(src, "aes_gcm_test.json"))
    recs = []
    for g in d["testGroups"]:
        if (g["keySize"], g["ivSize"], g["tagSize"]) != (256, 96, 128):
            continue
        for t in g["tests"]:
            assert t["result"] in ("valid", "invalid"), t
            recs.append([("tcid", t["tcId"]), ("result", t["result"]), ("flags", ",".join(t["flags"])),
                         ("key", t["key"]), ("iv", t["iv"]), ("aad", t["aad"]), ("ct", t["ct"]), ("tag", t["tag"]),
                         ("pt", t["msg"])])
    assert len(recs) == 66, len(recs)
    emit(out, "wycheproof_aes256gcm.txt", ["C2SP Wycheproof aes_gcm_test.json: every case with keySize 256, ivSize 96, tagSize 128.",
                                           "result = valid: open returns pt; result = invalid: open fails (flags name the defect)."],
         recs, ["aes_gcm_test.json"], "C2SP Wycheproof AES-GCM", "secondary", T)

    # ---- Digests ----
    L = load(src, "evpmd_sha.txt").decode().splitlines()
    recs = []
    for alg, ln in (("SHA-256", 45), ("SHA-384", 80), ("SHA-512", 94), ("SHA3-256", 197), ("SHA3-512", 233), ("SHAKE128", 250), ("SHAKE256", 267)):
        assert L[ln - 1].startswith("Digest = "), L[ln - 1]
        i = L[ln].split(" = ", 1)[1]
        msg = {'"abc"': "616263", '""': ""}[i]
        recs.append([("alg", alg), ("source_line", ln), ("msg", msg), ("out", L[ln + 1].split(" = ", 1)[1])])
    emit(out, "digests.txt", ["FIPS 180-4 / FIPS 202 example digests as carried in OpenSSL evpmd_sha.txt; source_line = the Digest line",
                              "msg is the record's quoted input (\"abc\" or \"\") written in hex; SHAKE out is the full source output"],
         recs, ["evpmd_sha.txt"], "NIST FIPS 180-4 and FIPS 202 example values", "secondary", T)


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    main(sys.argv[1], sys.argv[2])
