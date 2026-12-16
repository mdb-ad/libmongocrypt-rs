//! Schedule the real context request/commit paths using Loom's cache mutex.
//! Inputs stand in for already authenticated, unwrapped local vault replies.
use super::*;
use crate::keys::Entry;
use loom::thread;
use std::time::Instant;

fn client() -> Arc<Client> {
    Arc::new(Client::new(
        Providers::new(),
        Backend::default(),
        0,
        AnalysisConfig::default(),
    ))
}

fn entry(n: u8, alias: &str) -> Entry {
    Entry {
        id: [n; 16],
        key: Arc::new(Key::new([n; 96])),
        aliases: vec![alias.into()],
        master: crate::provider::Master::local("local"),
    }
}

fn pending(client: &Arc<Client>, requests: Vec<Request>) -> Context {
    let mut ctx = Context::new(client.clone());
    assert!(ctx.request_keys(requests).unwrap());
    ctx
}

fn pinned(ctx: &Context, selector: Request) -> u8 {
    let (id, material) = ctx.broker.resolve(&selector).unwrap();
    assert_eq!(id, [material[0]; 16]);
    id[0]
}

#[test]
fn overlapping_cold_misses_and_alias_reassignment() {
    loom::model(|| {
        let client = client();
        let alias = Request::Alias("color".into());
        let mut left = pending(&client, vec![alias.clone()]);
        let mut right = pending(&client, vec![Request::Id([2; 16])]);
        let other = thread::spawn(move || {
            right.broker.feed(entry(2, "color"), false).unwrap();
            right.done().unwrap();
            thread::yield_now();
            assert_eq!(pinned(&right, Request::Id([2; 16])), 2);
        });
        left.broker.feed(entry(1, "color"), false).unwrap();
        left.done().unwrap();
        let mut observer = Context::new(client.clone());
        assert!(!observer.request_keys([alias.clone()]).unwrap());
        let snapshot = pinned(&observer, alias.clone());
        other.join().unwrap();
        assert_eq!(pinned(&left, alias.clone()), 1);
        assert_eq!(pinned(&observer, alias.clone()), snapshot);
        let mut latest = Context::new(client.clone());
        assert!(!latest.request_keys([alias.clone()]).unwrap());
        let winner = pinned(&latest, alias);
        assert!(matches!(winner, 1 | 2));
        // Reusing an alias evicts the old UUID too, without changing active contexts.
        pending(&client, vec![Request::Id([3 - winner; 16])]);
    });
}

#[test]
fn expiry_and_publication_are_whole_batch() {
    loom::model(|| {
        let client = client();
        let requests = [Request::Id([1; 16]), Request::Alias("second".into())];
        let mut writer = pending(&client, requests.to_vec());
        let other = thread::spawn(move || {
            writer.broker.feed(entry(1, "first"), false).unwrap();
            thread::yield_now();
            writer.broker.feed(entry(2, "second"), false).unwrap();
            writer.done().unwrap();
            let mut cache = writer.client.cache.lock().unwrap();
            cache.expire_at(
                Duration::from_secs(1),
                Instant::now() + Duration::from_secs(2),
            );
        });
        let mut reader = Context::new(client.clone());
        let miss = reader.request_keys(requests.clone()).unwrap();
        other.join().unwrap();
        if miss {
            assert!(reader.broker.keys.is_empty());
        } else {
            for (i, request) in requests.iter().enumerate() {
                assert_eq!(pinned(&reader, request.clone()), (i + 1) as u8);
            }
        }
        assert!(pending(&client, requests.to_vec()).broker.keys.is_empty());
    });
}

#[test]
fn incomplete_batch_cannot_replace_a_successful_commit() {
    loom::model(|| {
        let client = client();
        let alias = Request::Alias("shared".into());
        let mut broken = pending(&client, vec![alias.clone(), Request::Id([3; 16])]);
        let mut good = pending(&client, vec![alias.clone()]);
        let other = thread::spawn(move || {
            broken.broker.feed(entry(1, "shared"), false).unwrap();
            assert!(broken.done().is_err());
        });
        good.broker.feed(entry(2, "shared"), false).unwrap();
        good.done().unwrap();
        other.join().unwrap();
        let mut reader = Context::new(client.clone());
        assert!(!reader.request_keys([alias.clone()]).unwrap());
        assert_eq!(pinned(&reader, alias), 2);
        pending(&client, vec![Request::Id([1; 16])]);
    });
}
