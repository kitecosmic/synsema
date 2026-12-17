//! exp para entradas f32 contiguas. El contrato es exp en f64 redondeado a f32.
//! Se vuelve a la ruta original si el redondeo no se puede decidir con margen.

#[inline]
fn reference(x: f32) -> f32 {
    f64::from(x).exp() as f32
}

#[inline(always)]
fn ambiguous(factor: f64) -> bool {
    // Dentro de este intervalo el resultado es normal tanto en f32 como en f64.
    // El factor está entre 0.70 y 1.42. Para |r| <= 0.347 el resto de Taylor
    // de grado 11 es <= exp(0.347)*0.347^12/12! < 1e-14. El error de k*ln(2)
    // con |k| <= 116 y de las FMA queda también por debajo de 1e-13.
    // Al pasar de 52 a 23 bits, el punto medio está en 2^28 de los 29 bits
    // descartados. Reservamos 8192 ulp f64 a cada lado (> 9e-13 relativo).
    let low = factor.to_bits() & ((1 << 29) - 1);
    let distance = low.wrapping_sub((1 << 28) - 8192);
    distance <= 16384
}

#[inline(always)]
fn scale(biased: f64, factor: f64) -> f64 {
    // Los 12 bits bajos del entero sesgado codifican k. Sumar k al exponente
    // equivale a multiplicar por 2^k exactamente, incluso para k negativo.
    f64::from_bits(factor.to_bits().wrapping_add(biased.to_bits() << 52))
}

#[inline(always)]
fn block(simd: pulp::x86::V3, input: &[f32]) -> [f32; 4] {
    use std::f64::consts::{LN_2, LOG2_E};
    // Incluye NaN e infinitos. Evitar operaciones intermedias fuera de rango.
    if input[..4].iter().map(|v| v.abs().to_bits()).max().unwrap() > 80.0f32.to_bits() {
        return scalar_block(input);
    }
    let x = simd.convert_f32x4_to_f64x4(pulp::f32x4(input[0], input[1], input[2], input[3]));
    let splat = |v| simd.splat_f64x4(v);
    let fma = |a, b, c| simd.mul_add_f64x4(a, b, c);
    // A esta magnitud el paso de f64 es uno. Redondear al entero más próximo
    // acota el intervalo del polinomio sin convertir los exponentes a enteros.
    const BIAS: f64 = 6755399441055744.0;
    let biased = fma(x, splat(LOG2_E), splat(BIAS));
    let k = fma(biased, splat(1.0), splat(-BIAS));
    let r = fma(k, splat(-LN_2), x);
    // Separar términos pares e impares para solapar dos cadenas de FMA.
    let z = fma(r, r, splat(0.0));
    let mut even = splat(1.0 / 3628800.0);
    let mut odd = splat(1.0 / 39916800.0);
    even = fma(even, z, splat(1.0 / 40320.0));
    odd = fma(odd, z, splat(1.0 / 362880.0));
    even = fma(even, z, splat(1.0 / 720.0));
    odd = fma(odd, z, splat(1.0 / 5040.0));
    even = fma(even, z, splat(1.0 / 24.0));
    odd = fma(odd, z, splat(1.0 / 120.0));
    even = fma(even, z, splat(0.5));
    odd = fma(odd, z, splat(1.0 / 6.0));
    even = fma(even, z, splat(1.0));
    odd = fma(odd, z, splat(1.0));
    let p = fma(odd, r, even);
    if ambiguous(p.0) | ambiguous(p.1) | ambiguous(p.2) | ambiguous(p.3) {
        return scalar_block(input);
    }
    let v = simd.convert_f64x4_to_f32x4(pulp::f64x4(
        scale(biased.0, p.0),
        scale(biased.1, p.1),
        scale(biased.2, p.2),
        scale(biased.3, p.3),
    ));
    [v.0, v.1, v.2, v.3]
}

#[cold]
fn scalar_block(input: &[f32]) -> [f32; 4] {
    [
        reference(input[0]),
        reference(input[1]),
        reference(input[2]),
        reference(input[3]),
    ]
}

pub(crate) const MIN_LEN: usize = 64;

/// `exp(x - centro)` por fila. Con un ancho múltiplo de cuatro cada
/// bloque coincide con el de vectorized sobre la matriz ya centrada.
#[inline(never)]
pub(crate) fn centered(input: &[f32], centers: &[f32], width: usize) -> Option<Vec<f32>> {
    if input.len() < MIN_LEN || width == 0 || !width.is_multiple_of(4)
        || centers.len().checked_mul(width) != Some(input.len())
    {
        return None;
    }
    let simd = pulp::x86::V3::try_new()?;
    Some(simd.vectorize(|| {
        let mut out = Vec::with_capacity(input.len());
        for (row, &center) in input.chunks_exact(width).zip(centers) {
            for chunk in row.chunks_exact(4) {
                let values: [f32; 4] = std::array::from_fn(|i| (chunk[i] as f64 - center as f64) as f32);
                out.extend_from_slice(&block(simd, &values));
            }
        }
        out
    }))
}

#[inline(never)]
pub(crate) fn vectorized(input: &[f32]) -> Option<Vec<f32>> {
    if input.len() >= MIN_LEN {
        let simd = pulp::x86::V3::try_new()?;
        return Some(simd.vectorize(|| {
            let mut out = Vec::with_capacity(input.len());
            let mut chunks = input.chunks_exact(4);
            for chunk in &mut chunks {
                out.extend_from_slice(&block(simd, chunk));
            }
            out.extend(chunks.remainder().iter().copied().map(reference));
            out
        }));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(input: &[f32]) {
        let got = vectorized(input).expect("V3 enabled");
        assert_eq!(got.len(), input.len());
        for (&x, y) in input.iter().zip(got) {
            let expected = reference(x);
            assert!(
                expected.to_bits() == y.to_bits() || (expected.is_nan() && y.is_nan()),
                "exp({x:?}) got {y:?}, expected {expected:?}"
            );
        }
    }

    #[test]
    fn edges_and_remainders() {
        assert!(vectorized(&[0.0; 63]).is_none());
        if !pulp::x86::V3::is_available() {
            assert!(vectorized(&[0.0; 128]).is_none());
            return;
        }
        let mut input = vec![
            0.0,
            -0.0,
            f32::NAN,
            f32::INFINITY,
            f32::NEG_INFINITY,
            -104.0,
            89.0,
            87.0,
        ];
        for k in -115..=115 {
            let x = (k as f32 + 0.5) * std::f32::consts::LN_2;
            input.extend([
                x,
                f32::from_bits(x.to_bits() + 1),
                f32::from_bits(x.to_bits() - 1),
            ]);
        }
        for x in [
            80.0f32,
            -80.0,
            f32::MIN_POSITIVE,
            f32::from_bits(1),
            f32::MAX,
        ] {
            input.extend([x, x, x, x]);
        }
        for n in 0..4 {
            check(&input[n..]);
        }
        assert!(ambiguous(f64::from_bits(1.0f64.to_bits() + (1 << 28))));
        assert!(!ambiguous(1.0));
    }

    #[test]
    #[ignore = "exhaustive check for release builds with AVX2/FMA"]
    fn all_nontrivial_inputs() {
        assert!(pulp::x86::V3::is_available());
        // For |x| < 2^-26, exp(x) rounds to 1 in f32. Outside [-80,80]
        // the vector path delegates to reference. Cover every bit pattern in between.
        let mut input = Vec::with_capacity(8192);
        for bits in (2.0f32.powi(-26)).to_bits()..=80.0f32.to_bits() {
            let x = f32::from_bits(bits);
            input.extend([x, -x]);
            if input.len() == 8192 {
                check(&input);
                input.clear();
            }
        }
        if !input.is_empty() {
            input.resize(8192, 0.0);
            check(&input);
        }
    }
}
