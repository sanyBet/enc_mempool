use batch_ibe::{encode, prepare, preprocess, setup, AggregationKey, EncryptionKey, PublicParams};
use encrypted_mempool::{committee::Committee, seal, Context, OpenedTransaction, Pool};
use std::path::Path;

struct Fixture {
    raw: Vec<u8>,
    hash: Vec<u8>,
    sender: Vec<u8>,
}
impl Fixture {
    fn read(text: &str) -> Self {
        let mut lines = text.lines().map(|line| hex::decode(line.trim()).unwrap());
        Self {
            raw: lines.next().unwrap(),
            hash: lines.next().unwrap(),
            sender: lines.next().unwrap(),
        }
    }
    fn compare(&self, opened: &OpenedTransaction) {
        assert_eq!(self.raw, opened.raw);
        assert_eq!(self.hash, opened.info.hash);
        assert_eq!(self.sender, opened.info.sender);
    }
}

fn network() -> (PublicParams, Committee, EncryptionKey, AggregationKey) {
    let pp = setup(3, 2, 4).unwrap();
    let committee = Committee::start(Path::new(env!("CARGO_BIN_EXE_member")), &pp, 3).unwrap();
    let (ek, ak) = preprocess(&pp, &committee.hints).unwrap();
    (pp, committee, ek, ak)
}
const CONTEXT: Context = Context {
    chain_id: 31337,
    committee_version: 1,
    batch_number: 1,
};

#[test]
fn single_signed_transaction() {
    let (pp, mut committee, ek, ak) = network();
    let a = Fixture::read(include_str!("fixtures/a.txt"));
    let envelope = seal(&ek, CONTEXT, &a.raw).unwrap();
    let id = envelope.id;
    let mut pool = Pool::new(CONTEXT);
    pool.submit(envelope).unwrap();
    let first = committee.issue(1, &[id], CONTEXT.tag()).unwrap();
    assert!(prepare(
        &pp,
        &ak,
        &committee.public_keys,
        &[id],
        CONTEXT.tag(),
        std::slice::from_ref(&first)
    )
    .is_err());
    let second = committee.issue(2, &[id], CONTEXT.tag()).unwrap();
    let batch = prepare(
        &pp,
        &ak,
        &committee.public_keys,
        &[id],
        CONTEXT.tag(),
        &[first, second],
    )
    .unwrap();
    let opened = pool.open_selected(&batch, &[id]).unwrap();
    a.compare(&opened[0]);
    assert!(pool.get(id).is_none());
}

#[test]
fn three_submissions_two_selected() {
    let (pp, mut committee, ek, ak) = network();
    let fixtures = [
        include_str!("fixtures/a.txt"),
        include_str!("fixtures/b.txt"),
        include_str!("fixtures/c.txt"),
    ]
    .map(Fixture::read);
    let [a, b, c] = fixtures
        .each_ref()
        .map(|f| seal(&ek, CONTEXT, &f.raw).unwrap());
    let ids = [c.id, a.id];
    let mut submitted = Pool::new(CONTEXT);
    for envelope in [&a, &b, &c] {
        submitted.submit(envelope.clone()).unwrap()
    }
    assert!(submitted.submit(a.clone()).is_err());
    let shares: Vec<_> = (1..=3)
        .map(|i| committee.issue(i, &ids, CONTEXT.tag()).unwrap())
        .collect();
    let retry = committee.issue(1, &[a.id, c.id], CONTEXT.tag()).unwrap();
    assert_eq!(encode(&shares[0].1).unwrap(), encode(&retry.1).unwrap());
    assert!(committee.issue(1, &[b.id], CONTEXT.tag()).is_err());

    for [x, y] in [[0, 1], [0, 2], [1, 2]] {
        let batch = prepare(
            &pp,
            &ak,
            &committee.public_keys,
            &ids,
            CONTEXT.tag(),
            &[shares[x].clone(), shares[y].clone()],
        )
        .unwrap();
        let mut pool = submitted.clone();
        assert!(pool.open_selected(&batch, &[c.id, b.id]).is_err());
        assert_eq!(pool.get(c.id), Some(&c));
        let opened = pool.open_selected(&batch, &ids).unwrap();
        assert_eq!([opened[0].id, opened[1].id], ids);
        fixtures[2].compare(&opened[0]);
        fixtures[0].compare(&opened[1]);
        assert!(pool.get(c.id).is_none() && pool.get(a.id).is_none());
        assert_eq!(pool.get(b.id), Some(&b));
        assert!(pool.open_selected(&batch, &[b.id]).is_err());
        assert_eq!(pool.get(b.id), Some(&b));
    }

    let mut wrong_chain = a.clone();
    wrong_chain.context.chain_id += 1;
    let mut wrong_committee = a.clone();
    wrong_committee.context.committee_version += 1;
    let mut wrong_tag = a.clone();
    wrong_tag.context.batch_number += 1;
    let mut wrong_id = a.clone();
    wrong_id.id = b.id;
    let mut wrong_body = a.clone();
    wrong_body.body[0] ^= 1;
    for invalid in [
        wrong_chain,
        wrong_committee,
        wrong_tag,
        wrong_id,
        wrong_body,
    ] {
        assert!(Pool::new(CONTEXT).submit(invalid).is_err());
    }
    let mut swapped = a.clone();
    swapped.capsule = b.capsule.clone();
    let mut pool = Pool::new(CONTEXT);
    pool.submit(c.clone()).unwrap();
    pool.submit(swapped.clone()).unwrap();
    let batch = prepare(
        &pp,
        &ak,
        &committee.public_keys,
        &ids,
        CONTEXT.tag(),
        &shares[..2],
    )
    .unwrap();
    assert!(pool.open_selected(&batch, &ids).is_err());
    assert_eq!(pool.get(c.id), Some(&c));
    assert_eq!(pool.get(a.id), Some(&swapped));
}
