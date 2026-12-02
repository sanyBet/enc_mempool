//! Persistent local bridge for committee scaling and branch-change experiments.
use batch_ibe::{
    digest, encode, prepare, preprocess, setup, verify_key_share, AggregationKey, EncryptionKey,
    PublicParams,
};
use encrypted_mempool::{committee::Committee, seal, Context, Envelope, Pool};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::io::{self, BufRead, Write};
use std::path::Path;
use std::time::Instant;

fn millis(start: Instant) -> f64 {
    start.elapsed().as_secs_f64() * 1000.0
}

fn commitment(envelope: &Envelope) -> Result<String, String> {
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
    Ok(hex::encode(hash.finalize()))
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    Seal {
        batch: u64,
        raw: Vec<String>,
    },
    Open {
        tokens: Vec<String>,
    },
    Probe {
        tokens: Vec<String>,
        members: Vec<usize>,
    },
    Quit,
}

struct CurrentBatch {
    context: Context,
    pool: Pool,
    envelopes: Vec<Envelope>,
    tokens: Vec<String>,
    raw: Vec<Vec<u8>>,
}

struct Bridge {
    pp: PublicParams,
    committee: Committee,
    encryption: EncryptionKey,
    aggregation: AggregationKey,
    threshold: usize,
    capacity: usize,
    current: Option<CurrentBatch>,
}

impl Bridge {
    fn seal(&mut self, batch: u64, raw: Vec<String>) -> Result<Value, String> {
        if raw.is_empty() {
            return Err("submitted batch must contain transactions".into());
        }
        let start = Instant::now();
        let context = Context {
            chain_id: 31337,
            committee_version: 1,
            batch_number: batch,
        };
        let raw = raw
            .iter()
            .map(|value| hex::decode(value).map_err(|e| e.to_string()))
            .collect::<Result<Vec<_>, _>>()?;
        let envelopes = raw
            .iter()
            .map(|bytes| seal(&self.encryption, context, bytes))
            .collect::<Result<Vec<_>, _>>()?;
        let tokens = envelopes
            .iter()
            .map(commitment)
            .collect::<Result<Vec<_>, _>>()?;
        if tokens.iter().collect::<HashSet<_>>().len() != tokens.len() {
            return Err("duplicate envelope commitment".into());
        }
        let mut pool = Pool::new(context);
        for envelope in &envelopes {
            pool.submit(envelope.clone())?;
        }
        let response = json!({
            "tokens": tokens,
            "seal_ms": millis(start),
            "ciphertext_bytes": envelopes.iter().map(|e| e.capsule.len()).sum::<usize>(),
            "body_bytes": envelopes.iter().map(|e| e.body.len()).sum::<usize>(),
            "raw_bytes": raw.iter().map(Vec::len).sum::<usize>(),
        });
        self.current = Some(CurrentBatch {
            context,
            pool,
            envelopes,
            tokens,
            raw,
        });
        Ok(response)
    }

    fn open(&mut self, tokens: &[String], members: &[usize], probe: bool) -> Result<Value, String> {
        let batch = self.current.as_ref().ok_or("seal a batch before opening")?;
        if tokens.len() > self.capacity
            || tokens.is_empty()
            || tokens.iter().collect::<HashSet<_>>().len() != tokens.len()
        {
            return Err("empty or duplicate selection".into());
        }
        if members.is_empty() || members.iter().collect::<HashSet<_>>().len() != members.len() {
            return Err("empty or duplicate committee members".into());
        }
        let indexes = tokens
            .iter()
            .map(|token| {
                batch
                    .tokens
                    .iter()
                    .position(|known| known == token)
                    .ok_or("unknown envelope commitment")
            })
            .collect::<Result<Vec<_>, _>>()?;
        let ids = indexes
            .iter()
            .map(|&i| batch.envelopes[i].id)
            .collect::<Vec<_>>();
        let tag = batch.context.tag();
        let start = Instant::now();
        let mut accepted = Vec::new();
        let mut rejected = Vec::new();
        let mut shares = Vec::new();
        for &member in members {
            match self.committee.issue(member, &ids, tag) {
                Ok(share) => {
                    accepted.push(member);
                    shares.push(share);
                }
                Err(reason) => rejected.push(json!({"member":member,"reason":reason})),
            }
        }
        let share_ms = millis(start);
        let share_bytes = shares
            .iter()
            .map(|(_, share)| encode(share).map(|bytes| bytes.len()))
            .collect::<Result<Vec<_>, _>>()?
            .iter()
            .sum::<usize>();
        let start = Instant::now();
        let verified = if probe {
            let dig = digest(&self.pp, &ids)?;
            !shares.is_empty()
                && shares.iter().all(|(index, share)| {
                    self.committee
                        .public_keys
                        .get(index - 1)
                        .is_some_and(|pk| verify_key_share(pk, dig, tag, share))
                })
        } else {
            // Normal path verifies once in prepare; the probe also inspects sub-threshold shares.
            shares.len() >= self.threshold
        };
        let verification_ms = if probe { millis(start) } else { 0.0 };
        let quorum = verified && shares.len() >= self.threshold;
        if !quorum {
            return Ok(json!({"accepted": accepted, "rejected": rejected,
                "quorum": false, "verified": verified, "raw": [],
                "share_ms":share_ms,"verification_ms":verification_ms,
                "prepare_ms":0.0,"decrypt_ms":0.0,"share_bytes":share_bytes}));
        }
        let start = Instant::now();
        let prepared = prepare(
            &self.pp,
            &self.aggregation,
            &self.committee.public_keys,
            &ids,
            tag,
            &shares[..self.threshold],
        )?;
        let prepare_ms = millis(start);
        let start = Instant::now();
        let mut pool = batch.pool.clone();
        let opened = pool.open_selected(&prepared, &ids)?;
        for (transaction, &index) in opened.iter().zip(&indexes) {
            if transaction.raw != batch.raw[index] {
                return Err("restored bytes differ from wallet input".into());
            }
        }
        for (index, envelope) in batch.envelopes.iter().enumerate() {
            if indexes.contains(&index) {
                if pool.get(envelope.id).is_some() {
                    return Err("selected envelope remains after opening".into());
                }
            } else if pool.get(envelope.id) != Some(envelope) {
                return Err("unselected envelope changed".into());
            }
        }
        let decrypt_ms = millis(start);
        Ok(
            json!({"accepted":accepted,"rejected":rejected,"quorum":true,"verified":true,
            "raw":opened.iter().map(|tx| hex::encode(&tx.raw)).collect::<Vec<_>>(),
            "retained_count":batch.envelopes.len()-indexes.len(),"unselected_unchanged":true,
            "share_ms":share_ms,"verification_ms":verification_ms,
            "prepare_ms":prepare_ms,"decrypt_ms":decrypt_ms,"share_bytes":share_bytes}),
        )
    }
}

fn emit(output: &mut impl Write, value: &Value) -> Result<(), String> {
    serde_json::to_writer(&mut *output, value).map_err(|e| e.to_string())?;
    writeln!(output).map_err(|e| e.to_string())?;
    output.flush().map_err(|e| e.to_string())
}

fn run() -> Result<(), String> {
    let args = std::env::args().collect::<Vec<_>>();
    if args.len() != 5 {
        return Err("usage: round4-bridge MEMBER_BINARY L T B".into());
    }
    let parse = |i: usize| args[i].parse::<usize>().map_err(|e| e.to_string());
    let (l, t, b) = (parse(2)?, parse(3)?, parse(4)?);
    let start = Instant::now();
    let pp = setup(l, t, b)?;
    let setup_ms = millis(start);
    let start = Instant::now();
    let committee = Committee::start(Path::new(&args[1]), &pp, l)?;
    let registration_ms = millis(start);
    let start = Instant::now();
    let (encryption, aggregation) = preprocess(&pp, &committee.hints)?;
    let preprocess_ms = millis(start);
    let hints_bytes = committee
        .hints
        .iter()
        .map(|hint| encode(hint).map(|bytes| bytes.len()))
        .collect::<Result<Vec<_>, _>>()?
        .iter()
        .sum::<usize>();
    let mut output = io::stdout().lock();
    emit(
        &mut output,
        &json!({"ready":true,"l":l,"t":t,"b":b,
        "setup_ms":setup_ms,"registration_ms":registration_ms,"preprocess_ms":preprocess_ms,
        "pp_bytes":encode(&pp)?.len(),"hints_bytes":hints_bytes,
        "ek_bytes":encode(&encryption)?.len(),"ak_bytes":encode(&aggregation)?.len()}),
    )?;
    let mut bridge = Bridge {
        pp,
        committee,
        encryption,
        aggregation,
        threshold: t,
        capacity: b,
        current: None,
    };
    for line in io::stdin().lock().lines() {
        let line = line.map_err(|e| e.to_string())?;
        let request = serde_json::from_str::<Request>(&line);
        let response = match request {
            Ok(Request::Quit) => break,
            Ok(Request::Seal { batch, raw }) => bridge.seal(batch, raw),
            Ok(Request::Open { tokens }) => {
                let members = (1..=bridge.threshold).collect::<Vec<_>>();
                bridge.open(&tokens, &members, false)
            }
            Ok(Request::Probe { tokens, members }) => bridge.open(&tokens, &members, true),
            Err(error) => Err(error.to_string()),
        };
        let response = response.unwrap_or_else(|error| json!({"error":error}));
        emit(&mut output, &response)?;
    }
    Ok(())
}

fn main() {
    if let Err(error) = run() {
        eprintln!("round4 bridge: {error}");
        std::process::exit(1);
    }
}
