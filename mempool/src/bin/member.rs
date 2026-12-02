//! One local committee member. Secret material never leaves this process.
use batch_ibe::{comp_key_share, decode, digest, encode, keygen, Fr, PublicParams, Share};
use std::collections::HashMap;
use std::io::{self, BufRead, Write};

fn serve() -> Result<(), String> {
    let stdin = io::stdin();
    let mut input = stdin.lock().lines();
    let mut output = io::BufWriter::new(io::stdout().lock());
    let init = input
        .next()
        .ok_or("missing initialization")?
        .map_err(|e| e.to_string())?;
    let parameter_bytes = hex::decode(init.strip_prefix("init ").ok_or("expected init")?)
        .map_err(|e| e.to_string())?;
    let pp: PublicParams = decode(&parameter_bytes)?;
    let (public_key, hint, secret) = keygen(&pp)?;
    writeln!(
        output,
        "ready {} {}",
        hex::encode(encode(&public_key)?),
        hex::encode(encode(&hint)?)
    )
    .map_err(|e| e.to_string())?;
    output.flush().map_err(|e| e.to_string())?;
    let mut issued: HashMap<Vec<u8>, (Vec<u8>, Share)> = HashMap::new();
    for line in input {
        let line = line.map_err(|e| e.to_string())?;
        if line == "quit" {
            return Ok(());
        }
        let response = (|| -> Result<String, String> {
            let fields: Vec<_> = line.split_whitespace().collect();
            if fields.len() != 3 || fields[0] != "share" {
                return Err("expected share with tag and identities".into());
            }
            let tag_bytes = hex::decode(fields[1]).map_err(|e| e.to_string())?;
            let tag: Fr = decode(&tag_bytes)?;
            let ids: Vec<Fr> = decode(&hex::decode(fields[2]).map_err(|e| e.to_string())?)?;
            let dig = digest(&pp, &ids)?;
            let digest_bytes = encode(&dig)?;
            let share = match issued.get(&tag_bytes) {
                Some((previous, share)) if previous == &digest_bytes => share.clone(),
                Some(_) => return Err("label already used for a different set".into()),
                None => {
                    let share = comp_key_share(&secret, dig, tag);
                    issued.insert(tag_bytes, (digest_bytes, share.clone()));
                    share
                }
            };
            Ok(format!("share {}", hex::encode(encode(&share)?)))
        })();
        match response {
            Ok(response) => writeln!(output, "{response}"),
            Err(error) => writeln!(output, "error {error}"),
        }
        .map_err(|e| e.to_string())?;
        output.flush().map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn main() {
    if let Err(error) = serve() {
        eprintln!("committee member: {error}");
        std::process::exit(1);
    }
}
