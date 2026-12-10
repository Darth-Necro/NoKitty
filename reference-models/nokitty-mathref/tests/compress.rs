//! FIPS 203 Compress/Decompress against the independent oracle (NK-MATH-004, NK-MATH-005, NK-MATH-014).
mod support;
use nokitty_mathref::compress::{
    CompressError, Q, compress, cyclic_distance, decompress, roundtrip_error_bound,
};
use support::data_lines;

const TABLES: [(u32, &str, &str); 5] = [
    (
        1,
        include_str!("../fixtures/compress_d1.txt"),
        include_str!("../fixtures/decompress_d1.txt"),
    ),
    (
        4,
        include_str!("../fixtures/compress_d4.txt"),
        include_str!("../fixtures/decompress_d4.txt"),
    ),
    (
        5,
        include_str!("../fixtures/compress_d5.txt"),
        include_str!("../fixtures/decompress_d5.txt"),
    ),
    (
        10,
        include_str!("../fixtures/compress_d10.txt"),
        include_str!("../fixtures/decompress_d10.txt"),
    ),
    (
        11,
        include_str!("../fixtures/compress_d11.txt"),
        include_str!("../fixtures/decompress_d11.txt"),
    ),
];

fn parse(s: &str) -> Vec<u32> {
    data_lines(s).map(|l| l.parse().unwrap()).collect()
}

#[test]
fn full_tables_match_the_exact_rational_oracle() {
    for (d, comp, dec) in TABLES {
        let (comp, dec) = (parse(comp), parse(dec));
        assert_eq!(comp.len(), Q as usize);
        assert_eq!(dec.len(), 1 << d);
        for x in 0..Q {
            assert_eq!(compress(x, d), Ok(comp[x as usize]), "Compress_{d}({x})");
        }
        for y in 0..(1 << d) {
            assert_eq!(decompress(y, d), Ok(dec[y as usize]), "Decompress_{d}({y})");
        }
    }
}

#[test]
fn roundtrip_error_never_exceeds_the_standards_bound() {
    for d in 1..=11 {
        let bound = roundtrip_error_bound(d).unwrap();
        let mut worst = 0;
        for x in 0..Q {
            let err =
                cyclic_distance(decompress(compress(x, d).unwrap(), d).unwrap() % Q, x).unwrap();
            worst = worst.max(err);
            assert!(err <= bound, "d={d} x={x}: error {err} > bound {bound}");
        }
        // The bound is attained for every width, so the model is not vacuous.
        assert_eq!(worst, bound, "bound is tight at d={d}");
    }
}

#[test]
fn compress_inverts_decompress_exactly() {
    // FIPS 203 §4.2.1: Compress_d(Decompress_d(y)) = y for y in Z_{2^d} (decompression loses nothing the next compress needs).
    for d in 1..=11 {
        for y in 0..(1 << d) {
            assert_eq!(compress(decompress(y, d).unwrap(), d), Ok(y), "d={d} y={y}");
        }
    }
}

#[test]
fn rounding_ties_go_upward() {
    // q is odd, so Compress never meets a tie, but Decompress does: q * 2^(d-1) / 2^d = 1664.5.
    for d in 1..=11 {
        assert_eq!(
            decompress(1 << (d - 1), d),
            Ok(1665),
            "tie must round up at d={d}"
        );
    }
}

#[test]
fn compress_is_monotone_and_surjective() {
    for d in 1..=11 {
        let mut seen = vec![false; 1 << d];
        let mut prev_unwrapped = 0;
        for x in 0..Q {
            let c = compress(x, d).unwrap();
            seen[c as usize] = true;
            // Before the final wrap (x near q) the unreduced rounding value is non-decreasing.
            let unreduced = (u64::from(x) << (d + 1)) + u64::from(Q);
            let v = unreduced / (2 * u64::from(Q));
            assert!(v >= prev_unwrapped);
            prev_unwrapped = v;
        }
        assert!(seen.iter().all(|&s| s), "Compress_{d} is onto Z_(2^d)");
    }
}

#[test]
fn domain_errors() {
    assert_eq!(compress(0, 0), Err(CompressError::BadWidth));
    assert_eq!(compress(0, 12), Err(CompressError::BadWidth));
    assert_eq!(compress(Q, 4), Err(CompressError::OutOfDomain));
    assert_eq!(compress(u32::MAX, 4), Err(CompressError::OutOfDomain));
    assert_eq!(decompress(16, 4), Err(CompressError::OutOfDomain));
    assert_eq!(decompress(0, 0), Err(CompressError::BadWidth));
    assert_eq!(decompress(0, 12), Err(CompressError::BadWidth));
    assert_eq!(roundtrip_error_bound(0), Err(CompressError::BadWidth));
    assert_eq!(cyclic_distance(Q, 0), Err(CompressError::OutOfDomain));
}

#[test]
fn compress_reduces_modulo_two_to_the_d_exactly_when_rounding_reaches_it() {
    // FIPS 203 eq. (4.7) reduces mod 2^d: near x = q-1 the rounded value can equal 2^d, which must become 0.
    let mut wraps = Vec::new();
    for d in [1_u32, 4, 5, 10, 11] {
        let mut count = 0;
        for x in 0..Q {
            // Independent route: 128-bit arithmetic on the definition round(2^d x / q) = floor((2^(d+1) x + q) / 2q).
            let raw = ((u128::from(x) << (d + 1)) + u128::from(Q)) / (2 * u128::from(Q));
            let expect = if raw == 1 << d {
                count += 1;
                0
            } else {
                raw as u32
            };
            assert_eq!(compress(x, d), Ok(expect), "d={d} x={x}");
        }
        wraps.push((d, count));
    }
    // The wrap is exercised for d = 1, 4, 5, 10 and absent for d = 11 (2047.4 rounds down): a model that never
    // reduced mod 2^d would pass the d = 11 rows and fail the others.
    assert!(
        wraps.iter().filter(|(d, _)| *d != 11).all(|(_, c)| *c > 0),
        "{wraps:?}"
    );
    assert_eq!(wraps.iter().find(|(d, _)| *d == 11).unwrap().1, 0);
}
