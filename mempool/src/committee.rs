//! Parent-side controller for independent local committee processes.
use batch_ibe::{decode, encode, Fr, Hint, PublicKey, PublicParams, Share};
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

struct Member {
    process: Child,
    input: Option<ChildStdin>,
    output: BufReader<ChildStdout>,
}

impl Member {
    fn exchange(&mut self, command: &str) -> Result<String, String> {
        let input = self.input.as_mut().ok_or("member input closed")?;
        writeln!(input, "{command}").map_err(|e| e.to_string())?;
        input.flush().map_err(|e| e.to_string())?;
        let mut response = String::new();
        if self
            .output
            .read_line(&mut response)
            .map_err(|e| e.to_string())?
            == 0
        {
            return Err("committee member exited before responding".into());
        }
        let response = response.trim_end().to_string();
        if let Some(error) = response.strip_prefix("error ") {
            return Err(error.to_string());
        }
        Ok(response)
    }
}

impl Drop for Member {
    fn drop(&mut self) {
        if let Some(mut input) = self.input.take() {
            let _ = writeln!(input, "quit");
            let _ = input.flush();
        }
        // Closing stdin also supplies graceful EOF if the quit write failed.
        let _ = self.process.wait();
    }
}

pub struct Committee {
    pub public_keys: Vec<PublicKey>,
    pub hints: Vec<Hint>,
    members: Vec<Member>,
}

impl Committee {
    pub fn start(path: &Path, pp: &PublicParams, count: usize) -> Result<Self, String> {
        if count == 0 {
            return Err("committee must contain at least one member".into());
        }
        let command = format!("init {}", hex::encode(encode(pp)?));
        let mut committee = Self {
            public_keys: Vec::with_capacity(count),
            hints: Vec::with_capacity(count),
            members: Vec::with_capacity(count),
        };
        for _ in 0..count {
            let mut process = Command::new(path)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit())
                .spawn()
                .map_err(|e| e.to_string())?;
            let input = process.stdin.take().ok_or("missing member stdin")?;
            let output = process.stdout.take().ok_or("missing member stdout")?;
            let mut member = Member {
                process,
                input: Some(input),
                output: BufReader::new(output),
            };
            let response = member.exchange(&command)?;
            let fields: Vec<_> = response.split_whitespace().collect();
            if fields.len() != 3 || fields[0] != "ready" {
                return Err("invalid committee initialization response".into());
            }
            committee
                .public_keys
                .push(decode(&hex::decode(fields[1]).map_err(|e| e.to_string())?)?);
            committee
                .hints
                .push(decode(&hex::decode(fields[2]).map_err(|e| e.to_string())?)?);
            committee.members.push(member);
        }
        Ok(committee)
    }

    pub fn issue(&mut self, member: usize, ids: &[Fr], tag: Fr) -> Result<(usize, Share), String> {
        let index = member.checked_sub(1).ok_or("member index starts at one")?;
        let process = self
            .members
            .get_mut(index)
            .ok_or("member index outside committee")?;
        let command = format!(
            "share {} {}",
            hex::encode(encode(&tag)?),
            hex::encode(encode(&ids.to_vec())?)
        );
        let response = process.exchange(&command)?;
        let payload = response
            .strip_prefix("share ")
            .ok_or("invalid share response")?;
        let share = decode(&hex::decode(payload).map_err(|e| e.to_string())?)?;
        Ok((member, share))
    }
}
