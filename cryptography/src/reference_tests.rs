//! Test-only exponent oracle. It evaluates the paper over a scalar field without
//! using the implementation's group operations, polynomial builder or interpolation.

use super::*;
use ark_bls12_381::{Bls12_381, Fr, G1Projective, G2Projective};
use ark_ec::{pairing::Pairing, PrimeGroup};
use ark_ff::{Field, MontBackend, MontConfig, PrimeField};

#[derive(MontConfig)]
#[modulus = "101"]
#[generator = "2"]
struct SmallConfig;
type Small = ark_ff::Fp64<MontBackend<SmallConfig, 1>>;

struct ExponentOracle<F: PrimeField> {
    c: F,
    tau: F,
    v: F,
    h: F,
    coefficients: Vec<F>,
    alpha: Vec<F>,
    w: Vec<F>,
}

impl<F: PrimeField> ExponentOracle<F> {
    fn example() -> Self {
        Self {
            c: F::from(2),
            tau: F::from(7),
            v: F::from(11),
            h: F::from(13),
            coefficients: vec![F::from(17), F::from(19)],
            alpha: vec![F::from(23), F::from(29), F::from(31)],
            w: vec![F::from(37), F::from(41), F::from(43)],
        }
    }

    fn n(&self) -> usize {
        self.alpha.len()
    }

    fn power(&self, exponent: usize) -> F {
        self.c.pow([exponent as u64])
    }

    fn sharing_value(&self, member: usize) -> F {
        let x = F::from(member as u64);
        self.coefficients
            .iter()
            .rev()
            .fold(F::ZERO, |acc, a| acc * x + a)
    }

    fn z0(&self) -> F {
        (1..=self.n())
            .map(|i| self.power(i) * self.sharing_value(i))
            .sum()
    }

    fn v0(&self, member: usize) -> F {
        (1..=self.n())
            .filter(|&i| i != member)
            .map(|i| self.power(self.n() + 1 - member + i) * self.sharing_value(i))
            .sum()
    }

    fn z(&self) -> F {
        self.z0()
            + (1..=self.n())
                .map(|i| self.power(i) * self.alpha[i - 1])
                .sum::<F>()
    }

    fn aggregate_w(&self) -> F {
        (1..=self.n()).map(|i| self.power(i) * self.w[i - 1]).sum()
    }

    fn aggregate_v(&self, member: usize) -> F {
        self.v0(member)
            + (1..=self.n())
                .filter(|&i| i != member)
                .map(|i| self.power(self.n() + 1 - member + i) * self.alpha[i - 1])
                .sum::<F>()
    }

    fn aggregate_d(&self, member: usize) -> F {
        (1..=self.n())
            .filter(|&i| i != member)
            .map(|i| self.power(self.n() + 1 - member + i) * self.w[i - 1])
            .sum()
    }

    fn polynomial_at(&self, identities: &[F]) -> F {
        identities.iter().map(|id| self.tau - id).product()
    }

    fn digest(&self, identities: &[F]) -> F {
        self.power(self.n() + 1) * self.polynomial_at(identities)
    }

    fn ciphertext(&self, message: F, identity: F, tag: F, s: F) -> [F; 5] {
        [
            s,
            s * self.aggregate_w() * (self.tau - identity),
            s * (self.v + tag * self.h),
            s * self.z(),
            s * self.power(self.n() + 1) * self.coefficients[0] + message,
        ]
    }

    fn share(&self, member: usize, ids: &[F], tag: F, r: F, y: F) -> [F; 3] {
        [
            y,
            r,
            self.power(self.n() + 1) * self.alpha[member - 1]
                + r * (self.v + tag * self.h)
                + y * self.w[member - 1] * self.digest(ids),
        ]
    }

    fn weight(member: usize, subset: &[usize]) -> F {
        // Lagrange basis evaluated at zero, computed directly from member numbers.
        subset
            .iter()
            .filter(|&&other| other != member)
            .map(|&other| {
                let j = F::from(other as u64);
                -j * (F::from(member as u64) - j).inverse().unwrap()
            })
            .product()
    }

    fn decrypt(
        &self,
        ct: [F; 5],
        ids: &[F],
        identity: F,
        subset: &[usize],
        shares: &[[F; 3]],
    ) -> F {
        let omitted: Vec<_> = ids.iter().copied().filter(|id| *id != identity).collect();
        let mut output = ct[4];
        for &member in subset {
            let [y, r, sigma2] = shares[member - 1];
            let delta = ct[0] * sigma2
                - y * (self.power(self.n() + 1 - member) * self.polynomial_at(&omitted) * ct[1]
                    - ct[0] * self.aggregate_d(member) * self.polynomial_at(ids))
                - ct[2] * r;
            output += Self::weight(member, subset)
                * (-self.power(self.n() + 1 - member) * ct[3]
                    + delta
                    + ct[0] * self.aggregate_v(member));
        }
        output
    }
}

#[test]
fn independent_small_prime_equations_recover_both_selected_messages() {
    let model = ExponentOracle::<Small>::example();
    let ids = [Small::from(3), Small::from(5)];
    let tag = Small::from(47);
    let shares: Vec<_> = (1..=3)
        .map(|i| {
            model.share(
                i,
                &ids,
                tag,
                Small::from((49 + i) as u64),
                Small::from((59 + i) as u64),
            )
        })
        .collect();
    for (identity, message) in [(ids[0], Small::from(67)), (ids[1], Small::from(71))] {
        let ct = model.ciphertext(message, identity, tag, Small::from(73));
        for subset in [&[1, 2][..], &[1, 3][..], &[2, 3][..]] {
            assert_eq!(model.decrypt(ct, &ids, identity, subset, &shares), message);
        }
    }
    // Explicit arithmetic anchors ensure the toy fixture has an independently
    // checkable interpretation: F_S(7)=(7-3)(7-5)=8 and c^(L+1)=16.
    assert_eq!(model.polynomial_at(&ids), Small::from(8));
    assert_eq!(model.digest(&ids), Small::from(27));
    assert_eq!(model.z0(), Small::from(76));
    assert_eq!(model.z(), Small::from(82));
    assert_eq!(model.aggregate_w(), Small::from(77));
    assert_eq!(
        shares,
        vec![
            [Small::from(60), Small::from(50), Small::from(3)],
            [Small::from(61), Small::from(51), Small::from(26)],
            [Small::from(62), Small::from(52), Small::from(85)],
        ]
    );
    assert_eq!(
        model.ciphertext(Small::from(67), ids[0], tag, Small::from(73)),
        [
            Small::from(73),
            Small::from(62),
            Small::from(57),
            Small::from(27),
            Small::from(26)
        ]
    );
}

fn g1(exponent: Fr) -> G1Projective {
    G1Projective::generator() * exponent
}

fn g2(exponent: Fr) -> G2Projective {
    G2Projective::generator() * exponent
}

fn gt(exponent: Fr) -> ark_ec::pairing::PairingOutput<Bls12_381> {
    Bls12_381::pairing(G1Projective::generator(), G2Projective::generator()) * exponent
}

#[test]
fn real_curve_components_match_independent_exponent_oracle() {
    let oracle = ExponentOracle::<Fr>::example();
    let capacity = 4;
    let pp = setup_fixed(
        3,
        capacity,
        oracle.c,
        oracle.tau,
        oracle.v,
        oracle.h,
        &oracle.coefficients,
    );
    assert_eq!(pp.tau1, g1(oracle.tau));
    for j in 1..=capacity {
        assert_eq!(pp.tau2[j - 1], g2(oracle.tau.pow([j as u64])));
    }
    assert_eq!(pp.v1, g1(oracle.v));
    assert_eq!(pp.v2, g2(oracle.v));
    assert_eq!(pp.h1, g1(oracle.h));
    assert_eq!(pp.h2, g2(oracle.h));
    assert_eq!(pp.mask, gt(oracle.power(4) * oracle.coefficients[0]));
    assert_eq!(pp.z0, g2(oracle.z0()));
    for member in 1..=3 {
        assert_eq!(pp.v0[member - 1], g2(oracle.v0(member)));
    }
    for i in 1..=6 {
        for j in 0..=capacity {
            let exponent = oracle.power(i) * oracle.tau.pow([j as u64]);
            assert_eq!(pp.p1[i - 1][j], g1(exponent));
            assert_eq!(pp.p2[i - 1][j], g2(exponent));
        }
    }

    let registrations: Vec<_> = (0..3)
        .map(|i| keygen_fixed(&pp, oracle.alpha[i], oracle.w[i]))
        .collect();
    for (member_index, (pk, hint, _)) in registrations.iter().enumerate() {
        assert_eq!(pk.v, g1(oracle.v));
        assert_eq!(pk.h, g1(oracle.h));
        assert_eq!(pk.w, g1(oracle.w[member_index]));
        assert_eq!(pk.alpha, gt(oracle.power(4) * oracle.alpha[member_index]));
        for (position, i) in (1..=6).filter(|&i| i != 4).enumerate() {
            assert_eq!(
                hint.alpha[position],
                g2(oracle.power(i) * oracle.alpha[member_index])
            );
            for j in 0..=capacity {
                assert_eq!(
                    hint.w[position][j],
                    g2(oracle.power(i) * oracle.w[member_index] * oracle.tau.pow([j as u64]))
                );
            }
        }
    }
    let hints: Vec<_> = registrations
        .iter()
        .map(|(_, hint, _)| hint.clone())
        .collect();
    let public_keys: Vec<_> = registrations.iter().map(|(pk, _, _)| pk.clone()).collect();
    let (ek, ak) = preprocess(&pp, &hints).unwrap();
    assert_eq!(ek.v, g1(oracle.v));
    assert_eq!(ek.h, g1(oracle.h));
    assert_eq!(ek.w, g2(oracle.aggregate_w()));
    assert_eq!(ek.w_tau, g2(oracle.aggregate_w() * oracle.tau));
    assert_eq!(ek.z, g2(oracle.z()));
    assert_eq!(ek.mask, gt(oracle.power(4) * oracle.coefficients[0]));
    for member in 1..=3 {
        assert_eq!(ak.rows[member - 1].v, g2(oracle.aggregate_v(member)));
        for j in 0..=capacity {
            assert_eq!(
                ak.rows[member - 1].base[j],
                g1(oracle.power(4 - member) * oracle.tau.pow([j as u64]))
            );
            assert_eq!(
                ak.rows[member - 1].d[j],
                g2(oracle.aggregate_d(member) * oracle.tau.pow([j as u64]))
            );
        }
    }

    let ids = [Fr::from(3), Fr::from(5)];
    let tag = Fr::from(47);
    let dig = digest(&pp, &ids).unwrap();
    assert_eq!(dig, g2(oracle.digest(&ids)));
    let mut group_shares = Vec::new();
    let mut scalar_shares = Vec::new();
    for member in 1..=3 {
        let r = Fr::from((49 + member) as u64);
        let y = Fr::from((59 + member) as u64);
        let share = share_fixed(&registrations[member - 1].2, dig, tag, r, y);
        let expected = oracle.share(member, &ids, tag, r, y);
        assert_eq!(share.y, expected[0]);
        assert_eq!(share.first, g2(expected[1]));
        assert_eq!(share.second, g2(expected[2]));
        // The verification relation is independently evaluated in the exponent.
        assert_eq!(
            oracle.power(4) * oracle.alpha[member - 1],
            expected[2]
                - (oracle.v + tag * oracle.h) * expected[1]
                - expected[0] * oracle.w[member - 1] * oracle.digest(&ids)
        );
        scalar_shares.push(expected);
        group_shares.push((member, share));
    }
    for (identity, message) in [(ids[0], Fr::from(67)), (ids[1], Fr::from(71))] {
        let s = Fr::from(73);
        let ct = encrypt_fixed(&ek, gt(message), identity, tag, s);
        let expected = oracle.ciphertext(message, identity, tag, s);
        assert_eq!(ct.first, g1(expected[0]));
        assert_eq!(ct.second, g2(expected[1]));
        assert_eq!(ct.third, g1(expected[2]));
        assert_eq!(ct.fourth, g2(expected[3]));
        assert_eq!(ct.fifth, gt(expected[4]));
        for subset in [&[1, 2][..], &[1, 3][..], &[2, 3][..]] {
            let selected: Vec<_> = subset
                .iter()
                .map(|&i| group_shares[i - 1].clone())
                .collect();
            let batch = prepare(&pp, &ak, &public_keys, &ids, tag, &selected).unwrap();
            let expected_plaintext =
                oracle.decrypt(expected, &ids, identity, subset, &scalar_shares);
            assert_eq!(expected_plaintext, message);
            assert_eq!(
                decrypt(&batch, identity, &ct).unwrap(),
                gt(expected_plaintext)
            );
        }
    }
}
