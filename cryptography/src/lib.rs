//! Construction 5.5, fixed-threshold batched IBE over BLS12-381.
//! Use authenticated setup, membership, hints, and ordered committee public keys.
//! Members must issue at most one fresh share per label. See README.md.
use ark_bls12_381::Bls12_381;
pub use ark_bls12_381::{Fr, G1Projective as G1, G2Projective as G2};
use ark_ec::{
    pairing::{Pairing, PairingOutput},
    PrimeGroup,
};
use ark_ff::{One, UniformRand, Zero};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use rand::rngs::OsRng;

pub type GT = PairingOutput<Bls12_381>;
pub type Error = &'static str;
type Outcome<T> = Result<T, Error>;

pub fn encode<T: CanonicalSerialize>(value: &T) -> Outcome<Vec<u8>> {
    let mut buf = Vec::new();
    value
        .serialize_compressed(&mut buf)
        .map_err(|_| "encode failed")?;
    Ok(buf)
}
pub fn decode<T: CanonicalDeserialize + CanonicalSerialize>(mut bytes: &[u8]) -> Outcome<T> {
    let original = bytes;
    let value = T::deserialize_compressed(&mut bytes).map_err(|_| "invalid canonical encoding")?;
    if !bytes.is_empty() {
        return Err("trailing bytes");
    }
    if encode(&value)? != original {
        return Err("noncanonical encoding");
    }
    Ok(value)
}
fn pair(a: G1, b: G2) -> GT {
    Bls12_381::pairing(a, b)
}
fn scalar(n: usize) -> Fr {
    Fr::from(n as u64)
}
fn sample() -> Fr {
    Fr::rand(&mut OsRng)
}
fn nonzero() -> Fr {
    loop {
        let x = sample();
        if !x.is_zero() {
            return x;
        }
    }
}
#[derive(Clone, CanonicalSerialize, CanonicalDeserialize)]
pub struct PublicParams {
    l: usize,
    t: usize,
    b: usize,
    tau1: G1,
    tau2: Vec<G2>,
    v1: G1,
    v2: G2,
    h1: G1,
    h2: G2,
    mask: GT,
    z0: G2,
    v0: Vec<G2>,
    p1: Vec<Vec<G1>>,
    p2: Vec<Vec<G2>>,
}
#[derive(Clone, CanonicalSerialize, CanonicalDeserialize)]
pub struct PublicKey {
    v: G1,
    h: G1,
    w: G1,
    alpha: GT,
}
#[derive(Clone, CanonicalSerialize, CanonicalDeserialize)]
pub struct Hint {
    alpha: Vec<G2>,
    w: Vec<Vec<G2>>,
}
pub struct Secret {
    scaled_alpha: G2,
    w: Fr,
    v: G2,
    h: G2,
}
#[derive(Clone, CanonicalSerialize, CanonicalDeserialize)]
pub struct EncryptionKey {
    v: G1,
    h: G1,
    w: G2,
    w_tau: G2,
    z: G2,
    mask: GT,
}
#[derive(Clone, CanonicalSerialize, CanonicalDeserialize)]
struct Row {
    base: Vec<G1>,
    d: Vec<G2>,
    v: G2,
}
#[derive(Clone, CanonicalSerialize, CanonicalDeserialize)]
pub struct AggregationKey {
    rows: Vec<Row>,
}
#[derive(Clone, CanonicalSerialize, CanonicalDeserialize)]
pub struct Ciphertext {
    first: G1,
    second: G2,
    third: G1,
    fourth: G2,
    fifth: GT,
}
#[derive(Clone, CanonicalSerialize, CanonicalDeserialize)]
pub struct Share {
    pub y: Fr,
    pub first: G2,
    pub second: G2,
}

fn dimensions(l: usize, t: usize, b: usize) -> Outcome<()> {
    if t == 0
        || t > l
        || b == 0
        || l.checked_mul(2)
            .and_then(|n| n.checked_mul(b.checked_add(1)?))
            .is_none()
    {
        return Err("invalid setup dimensions");
    }
    Ok(())
}
impl PublicParams {
    fn validate(&self) -> Outcome<()> {
        dimensions(self.l, self.t, self.b)?;
        if self.v0.len() != self.l
            || self.tau2.len() != self.b
            || self.p1.len() != 2 * self.l
            || self.p2.len() != 2 * self.l
            || self.p1.iter().any(|r| r.len() != self.b + 1)
            || self.p2.iter().any(|r| r.len() != self.b + 1)
        {
            return Err("malformed public parameter dimensions");
        }
        Ok(())
    }
}
pub fn setup(l: usize, t: usize, b: usize) -> Outcome<PublicParams> {
    dimensions(l, t, b)?;
    let coefficients: Vec<_> = (0..t).map(|_| sample()).collect();
    Ok(setup_fixed(
        l,
        b,
        sample(),
        sample(),
        sample(),
        sample(),
        &coefficients,
    ))
}
fn powers(x: Fr, max: usize) -> Vec<Fr> {
    let mut values = vec![Fr::one()];
    for i in 1..=max {
        values.push(values[i - 1] * x)
    }
    values
}
fn setup_fixed(l: usize, b: usize, c: Fr, tau: Fr, v: Fr, h: Fr, coeffs: &[Fr]) -> PublicParams {
    let g = G1::generator();
    let q = G2::generator();
    let cp = powers(c, 2 * l);
    let tp = powers(tau, b);
    let eval = |i| {
        coeffs
            .iter()
            .rev()
            .fold(Fr::zero(), |acc, k| acc * scalar(i) + k)
    };
    let z0 = (1..=l).map(|i| cp[i] * eval(i)).sum::<Fr>();
    let v0 = (1..=l)
        .map(|member| {
            q * (1..=l)
                .filter(|i| *i != member)
                .map(|i| cp[l + 1 - member + i] * eval(i))
                .sum::<Fr>()
        })
        .collect();
    let p1 = cp[1..]
        .iter()
        .map(|a| tp.iter().map(|z| g * (*a * z)).collect())
        .collect();
    let p2 = cp[1..]
        .iter()
        .map(|a| tp.iter().map(|z| q * (*a * z)).collect())
        .collect();
    PublicParams {
        l,
        t: coeffs.len(),
        b,
        tau1: g * tau,
        tau2: tp[1..].iter().map(|k| q * k).collect(),
        v1: g * v,
        v2: q * v,
        h1: g * h,
        h2: q * h,
        mask: pair(g, q) * (cp[l + 1] * coeffs[0]),
        z0: q * z0,
        v0,
        p1,
        p2,
    }
}
pub fn keygen(pp: &PublicParams) -> Outcome<(PublicKey, Hint, Secret)> {
    pp.validate()?;
    Ok(keygen_fixed(pp, sample(), sample()))
}
fn keygen_fixed(pp: &PublicParams, alpha: Fr, w: Fr) -> (PublicKey, Hint, Secret) {
    let scaled_alpha = pp.p2[pp.l][0] * alpha;
    let pk = PublicKey {
        v: pp.v1,
        h: pp.h1,
        w: G1::generator() * w,
        alpha: pair(G1::generator(), scaled_alpha),
    };
    let rows = pp.p2.iter().enumerate().filter(|(i, _)| *i != pp.l);
    let hint = Hint {
        alpha: rows.clone().map(|(_, row)| row[0] * alpha).collect(),
        w: rows
            .map(|(_, row)| row.iter().map(|p| *p * w).collect())
            .collect(),
    };
    (
        pk,
        hint,
        Secret {
            scaled_alpha,
            w,
            v: pp.v2,
            h: pp.h2,
        },
    )
}
pub fn preprocess(pp: &PublicParams, hints: &[Hint]) -> Outcome<(EncryptionKey, AggregationKey)> {
    pp.validate()?;
    let l = pp.l;
    if hints.len() != l
        || hints.iter().any(|a| {
            a.alpha.len() != 2 * l - 1
                || a.w.len() != 2 * l - 1
                || a.w.iter().any(|row| row.len() != pp.b + 1)
        })
    {
        return Err("malformed committee hints");
    }
    let mut ek = EncryptionKey {
        v: pp.v1,
        h: pp.h1,
        w: G2::zero(),
        w_tau: G2::zero(),
        z: pp.z0,
        mask: pp.mask,
    };
    for (i, hint) in hints.iter().enumerate() {
        ek.z += hint.alpha[i];
        ek.w += hint.w[i][0];
        ek.w_tau += hint.w[i][1]
    }
    let mut rows = Vec::with_capacity(l);
    for member in 1..=l {
        let mut v = pp.v0[member - 1];
        let mut d = vec![G2::zero(); pp.b + 1];
        for (pos, hint) in hints.iter().enumerate() {
            let i = pos + 1;
            if i == member {
                continue;
            }
            let exponent = l + 1 - member + i;
            // Hints omit exponent L+1; exponents and member IDs in the paper start at 1.
            let index = exponent - 1 - usize::from(exponent > l + 1);
            v += hint.alpha[index];
            for (sum, term) in d.iter_mut().zip(&hint.w[index]) {
                *sum += term
            }
        }
        rows.push(Row {
            base: pp.p1[l - member].clone(),
            d,
            v,
        });
    }
    Ok((ek, AggregationKey { rows }))
}
pub fn encrypt(ek: &EncryptionKey, msg: GT, id: Fr, tag: Fr) -> Ciphertext {
    encrypt_fixed(ek, msg, id, tag, sample())
}
fn encrypt_fixed(ek: &EncryptionKey, msg: GT, id: Fr, tag: Fr, s: Fr) -> Ciphertext {
    Ciphertext {
        first: G1::generator() * s,
        second: (ek.w_tau - ek.w * id) * s,
        third: (ek.v + ek.h * tag) * s,
        fourth: ek.z * s,
        fifth: ek.mask * s + msg,
    }
}
fn polynomial(ids: &[Fr]) -> Vec<Fr> {
    let mut p = vec![Fr::one()];
    for root in ids {
        let mut next = vec![Fr::zero(); p.len() + 1];
        for (j, k) in p.iter().enumerate() {
            next[j] -= *k * root;
            next[j + 1] += k
        }
        p = next;
    }
    p
}
fn evaluate<G: PrimeGroup<ScalarField = Fr>>(row: &[G], coeffs: &[Fr]) -> G {
    row.iter().zip(coeffs).map(|(g, k)| *g * k).sum()
}
pub fn digest(pp: &PublicParams, ids: &[Fr]) -> Outcome<G2> {
    pp.validate()?;
    if ids.len() > pp.b || ids.iter().collect::<std::collections::HashSet<_>>().len() != ids.len() {
        return Err("invalid identity set");
    }
    Ok(evaluate(&pp.p2[pp.l], &polynomial(ids)))
}
pub fn comp_key_share(secret: &Secret, dig: G2, tag: Fr) -> Share {
    share_fixed(secret, dig, tag, sample(), nonzero())
}
fn share_fixed(secret: &Secret, dig: G2, tag: Fr, r: Fr, y: Fr) -> Share {
    Share {
        y,
        first: G2::generator() * r,
        second: secret.scaled_alpha + (secret.v + secret.h * tag) * r + dig * (y * secret.w),
    }
}
pub fn verify_key_share(pk: &PublicKey, dig: G2, tag: Fr, share: &Share) -> bool {
    !share.y.is_zero()
        && pk.alpha
            == Bls12_381::multi_pairing(
                [G1::generator(), -(pk.v + pk.h * tag), -(pk.w * share.y)],
                [share.second, share.first, dig],
            )
}
struct Contributor {
    omega: Fr,
    share: Share,
    base: Vec<G1>,
    d_set: G2,
}
/// Validated shares and terms common to all ciphertexts of this batch.
pub struct Batch {
    ids: Vec<Fr>,
    members: Vec<Contributor>,
    weighted_v: G2,
}
pub fn prepare(
    pp: &PublicParams,
    ak: &AggregationKey,
    pks: &[PublicKey],
    ids: &[Fr],
    tag: Fr,
    shares: &[(usize, Share)],
) -> Outcome<Batch> {
    let dig = digest(pp, ids)?;
    if pks.len() != pp.l
        || ak.rows.len() != pp.l
        || ak
            .rows
            .iter()
            .any(|r| r.base.len() != pp.b + 1 || r.d.len() != pp.b + 1)
    {
        return Err("malformed committee material");
    }
    if shares.len() != pp.t {
        return Err("expected exactly T shares");
    }
    let mut seen = std::collections::HashSet::new();
    for (i, s) in shares {
        if *i == 0 || *i > pp.l || !seen.insert(*i) {
            return Err("invalid member index");
        }
        if !verify_key_share(&pks[*i - 1], dig, tag, s) {
            return Err("invalid share");
        }
    }
    let coefficients = polynomial(ids);
    let mut members = Vec::new();
    let mut weighted_v = G2::zero();
    for (i, s) in shares {
        let omega = shares
            .iter()
            .filter(|(j, _)| j != i)
            .map(|(j, _)| scalar(*j) / (scalar(*j) - scalar(*i)))
            .product();
        let row = &ak.rows[*i - 1];
        weighted_v += row.v * omega;
        members.push(Contributor {
            omega,
            share: s.clone(),
            base: row.base.clone(),
            d_set: evaluate(&row.d, &coefficients),
        });
    }
    Ok(Batch {
        ids: ids.to_vec(),
        members,
        weighted_v,
    })
}
pub fn decrypt(batch: &Batch, id: Fr, ct: &Ciphertext) -> Outcome<GT> {
    if !batch.ids.contains(&id) {
        return Err("identity outside batch");
    }
    let remaining: Vec<_> = batch.ids.iter().copied().filter(|x| *x != id).collect();
    let quotient = polynomial(&remaining);
    // Collect e(A,ct4), e(B,ct2), e(ct1,C) and e(ct3,D) from (5.4).
    let mut a = G1::zero();
    let mut b = G1::zero();
    let mut c = batch.weighted_v;
    let mut d = G2::zero();
    for m in &batch.members {
        a -= m.base[0] * m.omega;
        b -= evaluate(&m.base, &quotient) * (m.omega * m.share.y);
        c += (m.share.second + m.d_set * m.share.y) * m.omega;
        d -= m.share.first * m.omega;
    }
    Ok(ct.fifth
        + Bls12_381::multi_pairing([a, b, ct.first, ct.third], [ct.fourth, ct.second, c, d]))
}
#[cfg(test)]
mod reference_tests;
