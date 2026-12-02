use ark_bls12_381::{Bls12_381, Fq, G1Affine};
use ark_ec::{pairing::Pairing, PrimeGroup};
use ark_ff::Zero;
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use batch_ibe::*;
use std::process::Command;

fn message(n: u64) -> GT {
    Bls12_381::pairing(G1::generator(), G2::generator()) * Fr::from(n)
}

struct Fixture {
    pp: PublicParams,
    keys: Vec<PublicKey>,
    secrets: Vec<Secret>,
    ak: AggregationKey,
    ek: EncryptionKey,
}
impl Fixture {
    fn new(l: usize, t: usize, b: usize) -> Self {
        let pp = setup(l, t, b).unwrap();
        let mut keys = Vec::new();
        let mut hints = Vec::new();
        let mut secrets = Vec::new();
        for _ in 0..l {
            let (key, hint, secret) = keygen(&pp).unwrap();
            keys.push(key);
            hints.push(hint);
            secrets.push(secret);
        }
        let (ek, ak) = preprocess(&pp, &hints).unwrap();
        Self {
            pp,
            keys,
            secrets,
            ak,
            ek,
        }
    }
    fn shares(&self, ids: &[Fr], tag: Fr) -> Vec<(usize, Share)> {
        let d = digest(&self.pp, ids).unwrap();
        self.secrets
            .iter()
            .enumerate()
            .map(|(i, s)| (i + 1, comp_key_share(s, d, tag)))
            .collect()
    }
}

#[test]
fn all_two_of_three_subsets_use_the_same_ciphertexts_and_shares() {
    let f = Fixture::new(3, 2, 4);
    let ids = [Fr::from(10), Fr::from(30)];
    let tag = Fr::from(9);
    let shares = f.shares(&ids, tag);
    let cts = [
        encrypt(&f.ek, message(101), ids[0], tag),
        encrypt(&f.ek, message(303), ids[1], tag),
    ];
    for indexes in [[0, 1], [0, 2], [1, 2]] {
        let selected = vec![shares[indexes[0]].clone(), shares[indexes[1]].clone()];
        let batch = prepare(&f.pp, &f.ak, &f.keys, &ids, tag, &selected).unwrap();
        assert_eq!(decrypt(&batch, ids[0], &cts[0]).unwrap(), message(101));
        assert_eq!(decrypt(&batch, ids[1], &cts[1]).unwrap(), message(303));
        assert!(decrypt(
            &batch,
            Fr::from(20),
            &encrypt(&f.ek, message(202), Fr::from(20), tag)
        )
        .is_err());
    }
}

#[test]
fn threshold_and_batch_boundaries() {
    for (l, t, b, count) in [(3, 1, 4, 1), (3, 3, 4, 4), (1, 1, 1, 1)] {
        let f = Fixture::new(l, t, b);
        let ids: Vec<_> = (1..=count).map(|i| Fr::from(i as u64)).collect();
        let tag = Fr::from(90);
        let shares = f.shares(&ids, tag);
        let batch = prepare(&f.pp, &f.ak, &f.keys, &ids, tag, &shares[..t]).unwrap();
        for id in ids {
            assert_eq!(
                decrypt(&batch, id, &encrypt(&f.ek, message(4), id, tag)).unwrap(),
                message(4)
            );
        }
    }
}

#[test]
fn invalid_parameters_sets_and_members_are_rejected() {
    for (l, t, b) in [(0, 0, 4), (3, 0, 4), (3, 4, 4), (3, 2, 0)] {
        assert!(setup(l, t, b).is_err());
    }
    let f = Fixture::new(3, 2, 2);
    let ids = [Fr::from(10), Fr::from(30)];
    let tag = Fr::from(9);
    assert!(digest(&f.pp, &[ids[0], ids[0]]).is_err());
    assert!(digest(&f.pp, &[ids[0], ids[1], Fr::from(40)]).is_err());
    let shares = f.shares(&ids, tag);
    assert!(prepare(&f.pp, &f.ak, &f.keys, &ids, tag, &shares[..1]).is_err());
    let mut bad = shares[..2].to_vec();
    bad[1] = bad[0].clone();
    assert!(prepare(&f.pp, &f.ak, &f.keys, &ids, tag, &bad).is_err());
    for index in [0, 4] {
        let mut bad = shares[..2].to_vec();
        bad[0].0 = index;
        assert!(prepare(&f.pp, &f.ak, &f.keys, &ids, tag, &bad).is_err());
    }
}

#[test]
fn reordered_sets_are_equal_and_mismatches_fail_verification() {
    let f = Fixture::new(3, 2, 4);
    let ids = [Fr::from(10), Fr::from(30)];
    let tag = Fr::from(9);
    let d = digest(&f.pp, &ids).unwrap();
    assert_eq!(d, digest(&f.pp, &[ids[1], ids[0]]).unwrap());
    let shares = f.shares(&ids, tag);
    let original = &shares[0].1;
    assert!(verify_key_share(&f.keys[0], d, tag, original));
    assert!(!verify_key_share(
        &f.keys[0],
        d,
        tag + Fr::from(1),
        original
    ));
    assert!(!verify_key_share(
        &f.keys[0],
        digest(&f.pp, &[ids[0]]).unwrap(),
        tag,
        original
    ));
    let mut modified = original.clone();
    modified.second += G2::generator();
    assert!(!verify_key_share(&f.keys[0], d, tag, &modified));
    let mut bad = shares[..2].to_vec();
    bad[0].1 = modified;
    assert!(prepare(&f.pp, &f.ak, &f.keys, &ids, tag, &bad).is_err());
    let mut modified = original.clone();
    modified.y = Fr::zero();
    assert!(!verify_key_share(&f.keys[0], d, tag, &modified));
}

#[test]
fn canonical_encoding_rejects_truncation_trailing_and_invalid_points() {
    let point = G1::generator();
    let bytes = encode(&point).unwrap();
    assert_eq!(decode::<G1>(&bytes).unwrap(), point);
    assert!(decode::<G1>(&bytes[..bytes.len() - 1]).is_err());
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(decode::<G1>(&trailing).is_err());
    assert!(decode::<G1>(&[0xff; 48]).is_err());
    assert!(decode::<Fr>(&[0xff; 32]).is_err());
    // A point on the full curve but outside the prime-order subgroup must fail validation.
    let outside = (0u64..1000)
        .find_map(|x| {
            let point = G1Affine::get_point_from_x_unchecked(Fq::from(x), false)?;
            (!point.is_in_correct_subgroup_assuming_on_curve()).then_some(point)
        })
        .expect("small x produces a point outside the subgroup");
    let encoded_outside = encode(&outside).unwrap();
    assert!(decode::<G1>(&encoded_outside).is_err());
    let gt = message(7);
    assert_eq!(decode::<GT>(&encode(&gt).unwrap()).unwrap(), gt);
}

#[derive(ark_serialize::CanonicalSerialize, ark_serialize::CanonicalDeserialize)]
struct PublicFixture {
    pp: PublicParams,
    ak: AggregationKey,
    keys: Vec<PublicKey>,
    ids: Vec<Fr>,
    tag: Fr,
    shares: Vec<(usize, Share)>,
    ct: Ciphertext,
}
#[test]
fn serialized_material_decrypts_in_an_independent_process() {
    let f = Fixture::new(3, 2, 4);
    let ids = vec![Fr::from(10), Fr::from(30)];
    let tag = Fr::from(9);
    let shares = f.shares(&ids, tag);
    let expected = message(101);
    let ct = encrypt(&f.ek, expected, ids[0], tag);
    let fixture = PublicFixture {
        pp: f.pp,
        ak: f.ak,
        keys: f.keys,
        ids,
        tag,
        shares: shares[..2].to_vec(),
        ct,
    };
    let path = std::env::temp_dir().join(format!(
        "batch-ibe-public-fixture-{}.bin",
        std::process::id()
    ));
    std::fs::write(&path, encode(&fixture).unwrap()).unwrap();
    let output = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "subprocess_decode_child", "--nocapture"])
        .env("BATCH_IBE_PUBLIC_FIXTURE", &path)
        .output()
        .unwrap();
    std::fs::remove_file(&path).unwrap();
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let expected_output = format!("decrypted={:?}", encode(&expected).unwrap());
    assert!(String::from_utf8_lossy(&output.stdout).contains(&expected_output));
}
#[test]
fn subprocess_decode_child() {
    let Ok(path) = std::env::var("BATCH_IBE_PUBLIC_FIXTURE") else {
        return;
    };
    let f: PublicFixture = decode(&std::fs::read(path).unwrap()).unwrap();
    let batch = prepare(&f.pp, &f.ak, &f.keys, &f.ids, f.tag, &f.shares).unwrap();
    let plaintext = decrypt(&batch, f.ids[0], &f.ct).unwrap();
    println!("decrypted={:?}", encode(&plaintext).unwrap());
}
