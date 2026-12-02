//! Repeated single-threaded measurements. Run release builds and capture stdout.
use ark_bls12_381::Bls12_381;
use ark_ec::{pairing::Pairing, PrimeGroup};
use batch_ibe::*;
use std::time::Instant;

fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let numbers: Vec<usize> = args
        .iter()
        .map(|s| s.parse().expect("numeric arguments"))
        .collect();
    let [l, t, b, count, samples] = if numbers.is_empty() {
        [3, 2, 4, 2, 3]
    } else {
        numbers
            .try_into()
            .expect("usage: bench [L T B actual_batch samples]")
    };
    assert!(count > 0 && count <= b && samples > 0);
    println!("sample,L,T,B,actual_batch,stage,microseconds,bytes");
    for sample in 0..samples {
        let report = |stage: &str, start: Instant, bytes: usize| {
            println!(
                "{sample},{l},{t},{b},{count},{stage},{},{bytes}",
                start.elapsed().as_micros()
            );
        };
        let start = Instant::now();
        let pp = setup(l, t, b).unwrap();
        let elapsed = start.elapsed();
        let bytes = encode(&pp).unwrap().len();
        println!(
            "{sample},{l},{t},{b},{count},setup,{},{}",
            elapsed.as_micros(),
            bytes
        );
        let start = Instant::now();
        let mut keys = Vec::new();
        let mut hints = Vec::new();
        let mut secrets = Vec::new();
        for _ in 0..l {
            let (key, hint, secret) = keygen(&pp).unwrap();
            keys.push(key);
            hints.push(hint);
            secrets.push(secret);
        }
        let elapsed = start.elapsed();
        let bytes = hints
            .iter()
            .map(|x| encode(x).unwrap().len())
            .sum::<usize>();
        println!(
            "{sample},{l},{t},{b},{count},keygen_all,{},{}",
            elapsed.as_micros(),
            bytes
        );
        let start = Instant::now();
        let (ek, ak) = preprocess(&pp, &hints).unwrap();
        let elapsed = start.elapsed();
        println!(
            "{sample},{l},{t},{b},{count},preprocess,{},{}",
            elapsed.as_micros(),
            encode(&ak).unwrap().len()
        );
        let ids: Vec<_> = (1..=count).map(|x| Fr::from(x as u64)).collect();
        let tag = Fr::from(777);
        let message = Bls12_381::pairing(G1::generator(), G2::generator()) * Fr::from(13);
        let start = Instant::now();
        let cts: Vec<_> = ids
            .iter()
            .map(|&id| encrypt(&ek, message, id, tag))
            .collect();
        let elapsed = start.elapsed();
        println!(
            "{sample},{l},{t},{b},{count},encrypt_all,{},{}",
            elapsed.as_micros(),
            encode(&cts[0]).unwrap().len()
        );
        let start = Instant::now();
        let d = digest(&pp, &ids).unwrap();
        report("digest", start, 0);
        let start = Instant::now();
        let shares: Vec<_> = secrets[..t]
            .iter()
            .enumerate()
            .map(|(i, s)| (i + 1, comp_key_share(s, d, tag)))
            .collect();
        let elapsed = start.elapsed();
        println!(
            "{sample},{l},{t},{b},{count},shares_threshold,{},{}",
            elapsed.as_micros(),
            encode(&shares[0].1).unwrap().len()
        );
        let start = Instant::now();
        for (i, s) in &shares {
            assert!(verify_key_share(&keys[i - 1], d, tag, s));
        }
        report("verify_threshold", start, 0);
        let start = Instant::now();
        let batch = prepare(&pp, &ak, &keys, &ids, tag, &shares).unwrap();
        report("prepare_including_verify", start, 0);
        let start = Instant::now();
        for (&id, ct) in ids.iter().zip(&cts) {
            assert_eq!(decrypt(&batch, id, ct).unwrap(), message);
        }
        report("decrypt_all", start, 0);
    }
}
