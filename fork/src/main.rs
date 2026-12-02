//! Bridge between a chain-observed commitment and the local encrypted pool.
use batch_ibe::{encode, prepare, preprocess, setup};
use encrypted_mempool::{committee::Committee, seal, Context, Envelope, Pool};
use sha2::{Digest, Sha256};
use std::io::{self, BufRead, Write};
use std::path::Path;

const CONTEXT: Context = Context {
    chain_id: 31337,
    committee_version: 1,
    batch_number: 1,
};

/// Bind every public field, with fixed lengths or explicit framing.
fn commitment(envelope: &Envelope) -> Result<[u8; 32], String> {
    let mut hash = Sha256::new();
    hash.update(b"enc-mempool/fork-envelope/v1");
    hash.update(envelope.context.chain_id.to_be_bytes());
    hash.update(envelope.context.committee_version.to_be_bytes());
    hash.update(envelope.context.batch_number.to_be_bytes());
    hash.update(encode(&envelope.id)?);
    hash.update(envelope.nonce);
    hash.update((envelope.body.len() as u64).to_be_bytes());
    hash.update(&envelope.body);
    hash.update((envelope.capsule.len() as u64).to_be_bytes());
    hash.update(&envelope.capsule);
    Ok(hash.finalize().into())
}

fn read_values(input: &mut impl BufRead, expected: usize) -> Result<Vec<Vec<u8>>, String> {
    let mut line = String::new();
    if input.read_line(&mut line).map_err(|e| e.to_string())? == 0 {
        return Err("missing bridge input".into());
    }
    let values: Vec<Vec<u8>> = line
        .split_whitespace()
        .map(|value| hex::decode(value).map_err(|e| e.to_string()))
        .collect::<Result<_, _>>()?;
    if values.len() != expected {
        return Err(format!("expected {expected} values"));
    }
    Ok(values)
}

fn selected_indexes(values: &[Vec<u8>], tokens: &[[u8; 32]]) -> Result<Vec<usize>, String> {
    if values.len() != 2 || values[0] == values[1] {
        return Err("selection must contain two distinct commitments".into());
    }
    values
        .iter()
        .map(|token| {
            tokens
                .iter()
                .position(|known| known.as_slice() == token)
                .ok_or_else(|| "unknown envelope commitment".into())
        })
        .collect()
}

fn run() -> Result<(), String> {
    let args: Vec<_> = std::env::args_os().collect();
    if args.len() != 2 {
        return Err("usage: fork-bridge MEMBER_BINARY".into());
    }
    let mut input = io::stdin().lock();
    let transactions = read_values(&mut input, 3)?;
    let pp = setup(3, 2, 4)?;
    let mut committee = Committee::start(Path::new(&args[1]), &pp, 3)?;
    let (encryption, aggregation) = preprocess(&pp, &committee.hints)?;
    let mut pool = Pool::new(CONTEXT);
    let envelopes: Vec<_> = transactions
        .iter()
        .map(|raw| seal(&encryption, CONTEXT, raw))
        .collect::<Result<_, _>>()?;
    let tokens: Vec<_> = envelopes.iter().map(commitment).collect::<Result<_, _>>()?;
    if tokens[0] == tokens[1] || tokens[0] == tokens[2] || tokens[1] == tokens[2] {
        return Err("duplicate envelope commitments".into());
    }
    for envelope in &envelopes {
        pool.submit(envelope.clone())?;
    }
    let mut output = io::stdout().lock();
    writeln!(
        output,
        "{}",
        tokens.iter().map(hex::encode).collect::<Vec<_>>().join(" ")
    )
    .map_err(|e| e.to_string())?;
    output.flush().map_err(|e| e.to_string())?;

    // The caller sends this only after reading the canonical contract state.
    // All validation here precedes the first request for a decryption share.
    let selected = selected_indexes(&read_values(&mut input, 2)?, &tokens)?;
    let identities: Vec<_> = selected.iter().map(|&index| envelopes[index].id).collect();
    let shares = [
        committee.issue(1, &identities, CONTEXT.tag())?,
        committee.issue(2, &identities, CONTEXT.tag())?,
    ];
    let batch = prepare(
        &pp,
        &aggregation,
        &committee.public_keys,
        &identities,
        CONTEXT.tag(),
        &shares,
    )?;
    let opened = pool.open_selected(&batch, &identities)?;
    for (index, envelope) in envelopes.iter().enumerate() {
        if selected.contains(&index) {
            if pool.get(envelope.id).is_some() {
                return Err("selected transaction remains in pool".into());
            }
        } else if pool.get(envelope.id) != Some(envelope) {
            return Err("unselected envelope changed".into());
        }
    }
    for (transaction, index) in opened.iter().zip(&selected) {
        if transaction.raw != transactions[*index] {
            return Err("restored transaction differs from wallet input".into());
        }
    }
    writeln!(
        output,
        "{}",
        opened
            .iter()
            .map(|tx| hex::encode(&tx.raw))
            .collect::<Vec<_>>()
            .join(" ")
    )
    .map_err(|e| e.to_string())?;
    output.flush().map_err(|e| e.to_string())?;
    Ok(())
}

fn main() {
    if let Err(error) = run() {
        eprintln!("fork bridge: {error}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commitments_bind_every_envelope_field() {
        let original = Envelope {
            context: CONTEXT,
            id: 17u64.into(),
            nonce: [3; 12],
            body: vec![1, 2, 3],
            capsule: vec![4, 5, 6],
        };
        let expected = commitment(&original).unwrap();
        let mut changed = vec![original.clone(); 7];
        changed[0].context.chain_id += 1;
        changed[1].context.committee_version += 1;
        changed[2].context.batch_number += 1;
        changed[3].id += batch_ibe::Fr::from(1u64);
        changed[4].nonce[0] ^= 1;
        changed[5].body[0] ^= 1;
        changed[6].capsule[0] ^= 1;
        assert!(changed
            .iter()
            .all(|envelope| commitment(envelope).unwrap() != expected));
    }

    #[test]
    fn selection_rejects_unknown_and_duplicate_tokens() {
        let tokens = [[1; 32], [2; 32], [3; 32]];
        assert_eq!(
            selected_indexes(&[tokens[2].to_vec(), tokens[0].to_vec()], &tokens).unwrap(),
            [2, 0]
        );
        assert!(selected_indexes(&[tokens[0].to_vec(), tokens[0].to_vec()], &tokens).is_err());
        assert!(selected_indexes(&[tokens[0].to_vec(), vec![4; 32]], &tokens).is_err());
        assert!(selected_indexes(&[vec![1; 31], tokens[1].to_vec()], &tokens).is_err());
        assert!(read_values(&mut "aa zz\n".as_bytes(), 2).is_err());
        assert!(read_values(&mut "aa\n".as_bytes(), 2).is_err());
    }
}
