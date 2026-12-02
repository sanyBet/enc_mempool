//! Local encrypted pool for signed EIP-1559 transactions.
pub mod committee;
pub mod transaction;

use ark_ff::{PrimeField, UniformRand};
use batch_ibe::{decode, decrypt, encode, encrypt, Batch, Ciphertext, EncryptionKey, Fr, GT};
use chacha20poly1305::{
    aead::{Aead, Payload},
    ChaCha20Poly1305, KeyInit, Nonce,
};
use hkdf::Hkdf;
use rand::{rngs::OsRng, RngCore};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use transaction::{inspect, TxInfo};

/// Application domain used by both the sender and the committee.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Context {
    pub chain_id: u64,
    pub committee_version: u64,
    pub batch_number: u64,
}
impl Context {
    fn bytes(self) -> [u8; 24] {
        let mut bytes = [0; 24];
        bytes[..8].copy_from_slice(&self.chain_id.to_be_bytes());
        bytes[8..16].copy_from_slice(&self.committee_version.to_be_bytes());
        bytes[16..].copy_from_slice(&self.batch_number.to_be_bytes());
        bytes
    }
    pub fn tag(self) -> Fr {
        let digest = Sha256::new()
            .chain_update(b"enc-mempool/tag/v1")
            .chain_update(self.bytes())
            .finalize();
        Fr::from_be_bytes_mod_order(&digest)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Envelope {
    pub context: Context,
    pub id: Fr,
    pub nonce: [u8; 12],
    pub body: Vec<u8>,
    pub capsule: Vec<u8>,
}
impl Envelope {
    fn body_id(&self) -> Fr {
        // Defined before IBE wrapping. Changing public context, nonce or body changes the identity.
        let hash = Sha256::new()
            .chain_update(b"enc-mempool/id/v1")
            .chain_update(self.context.bytes())
            .chain_update(self.nonce)
            .chain_update(&self.body)
            .finalize();
        Fr::from_be_bytes_mod_order(&hash)
    }
}

fn cipher(secret: GT, context: Context) -> Result<ChaCha20Poly1305, String> {
    let mut key = [0; 32];
    Hkdf::<Sha256>::new(Some(b"enc-mempool/dem/v1"), &encode(&secret)?)
        .expand(&context.bytes(), &mut key)
        .map_err(|_| "invalid DEM key length")?;
    Ok(ChaCha20Poly1305::new((&key).into()))
}

/// Wallet entry point. Only the returned envelope is submitted to the pool.
pub fn seal(ek: &EncryptionKey, context: Context, signed: &[u8]) -> Result<Envelope, String> {
    inspect(signed, context.chain_id)?;
    let secret = GT::rand(&mut OsRng);
    let mut nonce = [0; 12];
    OsRng.fill_bytes(&mut nonce);
    let body = cipher(secret, context)?
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: signed,
                aad: &context.bytes(),
            },
        )
        .map_err(|_| "encryption failed")?;
    let mut envelope = Envelope {
        context,
        id: Fr::default(),
        nonce,
        body,
        capsule: Vec::new(),
    };
    envelope.id = envelope.body_id();
    envelope.capsule = encode(&encrypt(ek, secret, envelope.id, context.tag()))?;
    Ok(envelope)
}

pub struct OpenedTransaction {
    pub id: Fr,
    pub raw: Vec<u8>,
    pub info: TxInfo,
}

/// One in-memory batch. Removes selected envelopes only after the whole list opens successfully.
#[derive(Clone)]
pub struct Pool {
    context: Context,
    entries: HashMap<Fr, Envelope>,
}
impl Pool {
    pub fn new(context: Context) -> Self {
        Self {
            context,
            entries: HashMap::new(),
        }
    }
    pub fn get(&self, id: Fr) -> Option<&Envelope> {
        self.entries.get(&id)
    }

    pub fn submit(&mut self, envelope: Envelope) -> Result<(), String> {
        if envelope.context != self.context || envelope.id != envelope.body_id() {
            return Err("envelope domain or identity mismatch".into());
        }
        decode::<Ciphertext>(&envelope.capsule)?;
        if self.entries.contains_key(&envelope.id) {
            return Err("duplicate envelope".into());
        }
        self.entries.insert(envelope.id, envelope);
        Ok(())
    }

    pub fn open_selected(
        &mut self,
        batch: &Batch,
        ids: &[Fr],
    ) -> Result<Vec<OpenedTransaction>, String> {
        if ids.is_empty() || ids.iter().collect::<HashSet<_>>().len() != ids.len() {
            return Err("invalid selection".into());
        }
        let mut result = Vec::with_capacity(ids.len());
        for &id in ids {
            let envelope = self.entries.get(&id).ok_or("missing envelope")?;
            let secret = decrypt(batch, id, &decode(&envelope.capsule)?)?;
            let raw = cipher(secret, self.context)?
                .decrypt(
                    Nonce::from_slice(&envelope.nonce),
                    Payload {
                        msg: &envelope.body,
                        aad: &self.context.bytes(),
                    },
                )
                .map_err(|_| "transaction authentication failed")?;
            let info = inspect(&raw, self.context.chain_id)?;
            result.push(OpenedTransaction { id, raw, info });
        }
        for id in ids {
            self.entries.remove(id);
        }
        Ok(result)
    }
}
