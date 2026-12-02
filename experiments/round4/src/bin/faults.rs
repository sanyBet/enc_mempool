//! Process lifecycle experiments against the unchanged member executable.
use batch_ibe::{
    decode, digest, encode, prepare, preprocess, setup, Fr, Hint, PublicKey, PublicParams, Share,
};
use encrypted_mempool::{seal, Context, Pool};
use serde_json::json;
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::time::Instant;

type Result<T> = std::result::Result<T, String>;

struct Member {
    child: Child,
    input: Option<ChildStdin>,
    output: BufReader<ChildStdout>,
    public_key: PublicKey,
    hint: Hint,
}

impl Member {
    fn start(path: &Path, pp: &PublicParams) -> Result<Self> {
        let mut child = Command::new(path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(|e| e.to_string())?;
        let mut input = child.stdin.take().ok_or("no child stdin")?;
        let mut output = BufReader::new(child.stdout.take().ok_or("no child stdout")?);
        writeln!(input, "init {}", hex::encode(encode(pp)?)).map_err(|e| e.to_string())?;
        input.flush().map_err(|e| e.to_string())?;
        let mut line = String::new();
        output.read_line(&mut line).map_err(|e| e.to_string())?;
        let fields: Vec<_> = line.split_whitespace().collect();
        if fields.len() != 3 || fields[0] != "ready" {
            return Err("member initialization failed".into());
        }
        let public_key = decode(&hex::decode(fields[1]).map_err(|e| e.to_string())?)?;
        let hint = decode(&hex::decode(fields[2]).map_err(|e| e.to_string())?)?;
        Ok(Self {
            child,
            input: Some(input),
            output,
            public_key,
            hint,
        })
    }
    fn issue(&mut self, index: usize, ids: &[Fr], tag: Fr) -> Result<(usize, Share)> {
        let input = self.input.as_mut().ok_or("member is offline")?;
        writeln!(
            input,
            "share {} {}",
            hex::encode(encode(&tag)?),
            hex::encode(encode(&ids.to_vec())?)
        )
        .map_err(|e| e.to_string())?;
        input.flush().map_err(|e| e.to_string())?;
        let mut line = String::new();
        if self
            .output
            .read_line(&mut line)
            .map_err(|e| e.to_string())?
            == 0
        {
            return Err("member stdout closed".into());
        }
        let payload = line
            .trim_end()
            .strip_prefix("share ")
            .ok_or_else(|| line.trim_end().to_string())?;
        Ok((
            index,
            decode(&hex::decode(payload).map_err(|e| e.to_string())?)?,
        ))
    }
    fn stop(&mut self) -> Result<serde_json::Value> {
        let pid = self.child.id();
        if let Some(mut input) = self.input.take() {
            writeln!(input, "quit").map_err(|e| e.to_string())?;
            input.flush().map_err(|e| e.to_string())?;
        }
        let status = self.child.wait().map_err(|e| e.to_string())?;
        let terminal = self.child.try_wait().map_err(|e| e.to_string())?.is_some();
        if !status.success() || !terminal {
            return Err("member did not exit successfully".into());
        }
        Ok(json!({"pid":pid,"exit_code":status.code(),"terminal_observed":terminal}))
    }
}
impl Drop for Member {
    fn drop(&mut self) {
        if let Some(mut input) = self.input.take() {
            let _ = writeln!(input, "quit");
            let _ = input.flush();
        }
        let _ = self.child.wait();
    }
}
fn check(condition: bool, message: &str) -> Result<()> {
    if condition {
        Ok(())
    } else {
        Err(message.into())
    }
}
fn millis(start: Instant) -> f64 {
    start.elapsed().as_secs_f64() * 1000.0
}

fn run(path: &Path) -> Result<serde_json::Value> {
    let pp = setup(3, 2, 4)?;
    let mut members = (0..3)
        .map(|_| Member::start(path, &pp))
        .collect::<Result<Vec<_>>>()?;
    let public_keys: Vec<_> = members.iter().map(|m| m.public_key.clone()).collect();
    let hints: Vec<_> = members.iter().map(|m| m.hint.clone()).collect();
    let (ek, ak) = preprocess(&pp, &hints)?;
    let raws = [
        include_str!("../../../../mempool/tests/fixtures/a.txt"),
        include_str!("../../../../mempool/tests/fixtures/c.txt"),
    ]
    .map(|f| hex::decode(f.lines().next().unwrap()).unwrap());
    let context = Context {
        chain_id: 31337,
        committee_version: 1,
        batch_number: 1,
    };
    let envelopes = raws
        .each_ref()
        .map(|raw| seal(&ek, context, raw))
        .into_iter()
        .collect::<Result<Vec<_>>>()?;
    let ids: Vec<_> = envelopes.iter().map(|e| e.id).collect();
    let mut pool = Pool::new(context);
    for e in &envelopes {
        pool.submit(e.clone())?;
    }
    // Establish a prior issuance that the replacement process cannot remember.
    let prior = members[0].issue(1, &ids, context.tag())?;
    let retry = members[0].issue(1, &ids, context.tag())?;
    check(
        encode(&prior.1)? == encode(&retry.1)?,
        "live retry changed share",
    )?;
    let stopped_first = members[0].stop()?;
    let first_offline = members[0]
        .issue(1, &ids, context.tag())
        .err()
        .ok_or("offline member answered")?;
    let survivors = [
        members[1].issue(2, &ids, context.tag())?,
        members[2].issue(3, &ids, context.tag())?,
    ];
    let batch = prepare(&pp, &ak, &public_keys, &ids, context.tag(), &survivors)?;
    let opened = pool.clone().open_selected(&batch, &ids)?;
    check(
        opened.iter().zip(&raws).all(|(o, r)| o.raw == *r),
        "survivor decryption mismatch",
    )?;
    let stopped_second = members[1].stop()?;
    let second_offline = members[1]
        .issue(2, &ids, context.tag())
        .err()
        .ok_or("offline member answered")?;
    let below = prepare(&pp, &ak, &public_keys, &ids, context.tag(), &survivors[1..])
        .err()
        .ok_or("below quorum accepted")?;

    let restarted_at = Instant::now();
    members[0] = Member::start(path, &pp)?;
    let restart_ms = millis(restarted_at);
    let changed_key = encode(&members[0].public_key)? != encode(&public_keys[0])?;
    check(changed_key, "replacement key unexpectedly unchanged")?;
    let alternate = [ids[0]];
    let fresh = members[0].issue(1, &alternate, context.tag())?;
    let dig = digest(&pp, &alternate)?;
    let valid_new =
        batch_ibe::verify_key_share(&members[0].public_key, dig, context.tag(), &fresh.1);
    let valid_old = batch_ibe::verify_key_share(&public_keys[0], dig, context.tag(), &fresh.1);
    check(
        valid_new && !valid_old,
        "replacement share verification did not isolate keys",
    )?;
    let original_retry_error = members[0]
        .issue(1, &ids, context.tag())
        .err()
        .ok_or("replacement history enforcement failed")?;

    let registration_at = Instant::now();
    members[1] = Member::start(path, &pp)?;
    let replacement_registration_ms = millis(registration_at);
    let new_keys: Vec<_> = members.iter().map(|m| m.public_key.clone()).collect();
    let new_hints: Vec<_> = members.iter().map(|m| m.hint.clone()).collect();
    let preprocessing_at = Instant::now();
    let (new_ek, new_ak) = preprocess(&pp, &new_hints)?;
    let preprocessing_ms = millis(preprocessing_at);
    let new_context = Context {
        committee_version: 2,
        ..context
    };
    let reencrypt_at = Instant::now();
    let renewed = raws
        .each_ref()
        .map(|raw| seal(&new_ek, new_context, raw))
        .into_iter()
        .collect::<Result<Vec<_>>>()?;
    let reencrypt_ms = millis(reencrypt_at);
    let new_ids: Vec<_> = renewed.iter().map(|e| e.id).collect();
    let mut new_pool = Pool::new(new_context);
    for e in renewed {
        new_pool.submit(e)?;
    }
    let restore_at = Instant::now();
    let new_shares = [
        members[0].issue(1, &new_ids, new_context.tag())?,
        members[1].issue(2, &new_ids, new_context.tag())?,
    ];
    let new_batch = prepare(
        &pp,
        &new_ak,
        &new_keys,
        &new_ids,
        new_context.tag(),
        &new_shares,
    )?;
    let restored = new_pool.open_selected(&new_batch, &new_ids)?;
    let restore_ms = millis(restore_at);
    check(
        restored.iter().zip(&raws).all(|(o, r)| o.raw == *r),
        "rotation failed to restore signed bytes",
    )?;
    let mut shutdown = Vec::new();
    for member in &mut members {
        shutdown.push(member.stop()?);
    }
    Ok(json!({
        "configuration":{"L":3,"T":2,"B":4,"transactions":2,"chain_id":31337},
        "dropout":{"stopped":stopped_first,"request_error":first_offline,"survivors":[2,3],"raw_bytes_restored":true},
        "below_quorum":{"stopped":stopped_second,"request_error":second_offline,"survivors":[3],"prepare_error":below},
        "restart":{"new_key":changed_key,"initialization_ms":restart_ms,"same_prior_label_alternate_set_accepted":true,
            "valid_under_new_key":valid_new,"valid_under_old_key":valid_old,"then_original_set_error":original_retry_error,
            "interpretation":"Restart regenerates the member key and loses the old issuance cache; old membership must reject the replacement key."},
        "rotation":{"committee_version":2,"replacement_registration_ms":replacement_registration_ms,
            "preprocess_ms":preprocessing_ms,"reencrypt_two_transactions_ms":reencrypt_ms,"issue_prepare_and_open_ms":restore_ms,
            "raw_bytes_restored":true,"scope":"Same public parameters, replaced members 1 and 2; member 3 retained. No persistence or network latency."},
        "final_shutdown":shutdown
    }))
}
fn main() {
    let args: Vec<_> = std::env::args_os().collect();
    if args.len() != 2 {
        eprintln!("usage: faults MEMBER_BINARY");
        std::process::exit(2)
    }
    match run(Path::new(&args[1])) {
        Ok(value) => println!("{}", serde_json::to_string_pretty(&value).unwrap()),
        Err(error) => {
            eprintln!("fault experiment: {error}");
            std::process::exit(1)
        }
    }
}
