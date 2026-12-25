use super::*;
use crate::protocol::{EnvelopeV2, ProtocolMessage};

fn record(a: &Keypair, b: &Keypair, i: u8) -> MailboxRecord {
    let envelope = ProtocolMessage::new_v2_expiring(
        EnvelopeV2 {
            recipient: b.public().to_peer_id().to_bytes(),
            recipient_prekey: None,
            expires_at: 3000,
            timestamp: 1000,
            deniable: false,
        },
        vec![i; 32],
        a,
    )
    .unwrap();
    MailboxRecord::new(envelope.to_bytes().unwrap(), a, 1000).unwrap()
}
fn open(dir: &tempfile::TempDir, key: &Keypair) -> KeeperStore {
    KeeperStore::open(dir.path(), [93; 32], key.public().to_peer_id()).unwrap()
}
fn call(
    store: &mut KeeperStore,
    keeper: &Keypair,
    caller: &Keypair,
    body: RequestBody,
    now: i64,
) -> Result<ResponseBody> {
    let req = MailboxRequest::new(keeper.public().to_peer_id().to_bytes(), body, caller, now)?;
    let response = store.handle(&req, caller.public().to_peer_id(), keeper, now)?;
    response.verify(&req, &keeper.public().to_peer_id().to_bytes(), now)?;
    Ok(response.body)
}
fn page(
    store: &mut KeeperStore,
    k: &Keypair,
    b: &Keypair,
    after: u64,
    upper: Option<u64>,
    limit: u16,
    now: i64,
) -> ListPage {
    let ResponseBody::Page { page } = call(
        store,
        k,
        b,
        RequestBody::List {
            recipient: b.public().to_peer_id().to_bytes(),
            after,
            upper,
            limit,
        },
        now,
    )
    .unwrap() else {
        panic!("expected page")
    };
    page
}
fn count(store: &KeeperStore) -> i64 {
    store
        .inner
        .conn
        .query_row("SELECT count(*) FROM keeper_records", [], |r| r.get(0))
        .unwrap()
}

#[test]
fn append_only_index_keeps_forty_bidirectional_records_duplicates_and_snapshot_across_restart() {
    let dir = tempfile::tempdir().unwrap();
    let k = Keypair::generate_ed25519();
    let a = Keypair::generate_ed25519();
    let b = Keypair::generate_ed25519();
    let c = Keypair::generate_ed25519();
    let mut store = open(&dir, &k);
    let epoch = store.epoch;
    let mut originals = Vec::new();
    for (direction, (sender, recipient)) in [(&a, &b), (&b, &a)].into_iter().enumerate() {
        for i in (0..20).rev() {
            let drop = record(sender, recipient, i);
            let ResponseBody::Stored { receipt } = call(
                &mut store,
                &k,
                sender,
                RequestBody::Put {
                    record: drop.clone(),
                },
                1000 + (direction * 40 + usize::from(19 - i) * 2) as i64,
            )
            .unwrap() else {
                panic!("not stored")
            };
            receipt
                .verify(&drop, &k.public().to_peer_id().to_bytes(), 1100)
                .unwrap();
            originals.push((drop, receipt));
        }
    }
    assert_eq!(count(&store), 40);
    let first = page(&mut store, &k, &b, 0, None, 7, 1100);
    assert_eq!(first.upper, 40);
    assert_eq!(first.entries.len(), 7);
    // A concurrent append from another publisher belongs to the next snapshot.
    let later = record(&c, &b, 250);
    assert!(matches!(
        call(
            &mut store,
            &k,
            &c,
            RequestBody::Put {
                record: later.clone()
            },
            1101
        )
        .unwrap(),
        ResponseBody::Stored { .. }
    ));
    let mut discovered = first.entries.clone();
    let mut after = discovered.last().unwrap().sequence;
    loop {
        let next = page(
            &mut store,
            &k,
            &b,
            after,
            Some(first.upper),
            7,
            1102 + discovered.len() as i64,
        );
        if next.entries.is_empty() {
            break;
        }
        after = next.entries.last().unwrap().sequence;
        discovered.extend(next.entries);
    }
    assert_eq!(discovered.len(), 20);
    let distinct: std::collections::HashSet<_> = discovered.iter().map(|e| e.record_key).collect();
    assert_eq!(distinct.len(), 20);
    let next = page(&mut store, &k, &b, after, None, 7, 1200);
    assert_eq!(next.entries.len(), 1);
    assert_eq!(next.entries[0].record_key, later.record_key());
    for (drop, receipt) in &originals {
        let caller = if drop.sender == a.public().to_peer_id().to_bytes() {
            &a
        } else {
            &b
        };
        let ResponseBody::AlreadyStored { receipt: again } = call(
            &mut store,
            &k,
            caller,
            RequestBody::Put {
                record: drop.clone(),
            },
            1201 + receipt.committed_at - 1000,
        )
        .unwrap() else {
            panic!("duplicate")
        };
        assert_eq!(&again, receipt);
    }
    assert_eq!(count(&store), 41);
    std::mem::drop(store);
    let mut store = open(&dir, &k);
    assert_eq!(store.epoch, epoch);
    let drop = &originals[0].0;
    let loc = DropLocator::for_record(drop);
    let ResponseBody::Record { record: restored } = call(
        &mut store,
        &k,
        &b,
        RequestBody::Get {
            locator: loc.clone(),
        },
        1400,
    )
    .unwrap() else {
        panic!("lost record")
    };
    assert_eq!(restored, *drop);
    let ack = RecipientAck::applied(drop, &b).unwrap();
    assert!(matches!(
        call(
            &mut store,
            &k,
            &b,
            RequestBody::Ack { ack: ack.clone() },
            1401
        )
        .unwrap(),
        ResponseBody::AckStored { .. }
    ));
    assert!(matches!(
        call(
            &mut store,
            &k,
            &a,
            RequestBody::Put {
                record: drop.clone()
            },
            1402
        )
        .unwrap(),
        ResponseBody::AlreadyStored { .. }
    ));
    assert!(matches!(
        call(
            &mut store,
            &k,
            &b,
            RequestBody::Get {
                locator: loc.clone()
            },
            1403
        )
        .unwrap(),
        ResponseBody::NotFound
    ));
    let ResponseBody::Ack { ack: restored } = call(
        &mut store,
        &k,
        &a,
        RequestBody::GetAck {
            locator: loc.clone(),
        },
        1404,
    )
    .unwrap() else {
        panic!("lost ACK")
    };
    assert_eq!(restored, ack);
    std::mem::drop(store);
    let mut store = open(&dir, &k);
    assert!(matches!(
        call(
            &mut store,
            &k,
            &a,
            RequestBody::GetAck { locator: loc },
            1500
        )
        .unwrap(),
        ResponseBody::Ack { .. }
    ));
    assert_eq!(count(&store), 41);
    store.cleanup(3000).unwrap();
    assert_eq!(count(&store), 0);
    assert_eq!(page(&mut store, &k, &b, 41, None, 7, 3000).upper, 41);
}

#[test]
fn keeper_put_and_ack_write_and_commit_failures_never_return_storage_or_application_ack() {
    for fault in ["INSERT", "UPDATE", "COMMIT"] {
        let dir = tempfile::tempdir().unwrap();
        let k = Keypair::generate_ed25519();
        let a = Keypair::generate_ed25519();
        let b = Keypair::generate_ed25519();
        let drop = record(&a, &b, 1);
        let mut store = open(&dir, &k);
        if fault == "COMMIT" {
            store.inner.conn.execute_batch("CREATE TABLE parent(id INTEGER PRIMARY KEY);
                CREATE TABLE child(id INTEGER REFERENCES parent(id) DEFERRABLE INITIALLY DEFERRED);
                CREATE TRIGGER fault AFTER INSERT ON keeper_records BEGIN INSERT INTO child VALUES(1);END;").unwrap();
        } else {
            store.inner.conn.execute_batch(&format!("CREATE TRIGGER fault BEFORE {fault} ON keeper_records BEGIN SELECT RAISE(ABORT,'fault');END;")).unwrap();
        }
        assert!(
            call(
                &mut store,
                &k,
                &a,
                RequestBody::Put {
                    record: drop.clone()
                },
                1000
            )
            .is_err(),
            "put {fault}"
        );
        assert_eq!(count(&store), 0);
        store
            .inner
            .conn
            .execute_batch("DROP TRIGGER fault;")
            .unwrap();
        assert!(matches!(
            call(
                &mut store,
                &k,
                &a,
                RequestBody::Put {
                    record: drop.clone()
                },
                1001
            )
            .unwrap(),
            ResponseBody::Stored { .. }
        ));
        if fault != "INSERT" {
            if fault == "COMMIT" {
                store.inner.conn.execute_batch("CREATE TRIGGER fault AFTER UPDATE ON keeper_records BEGIN INSERT INTO child VALUES(1);END;").unwrap();
            } else {
                store.inner.conn.execute_batch("CREATE TRIGGER fault BEFORE UPDATE ON keeper_records BEGIN SELECT RAISE(ABORT,'fault');END;").unwrap();
            }
            let ack = RecipientAck::applied(&drop, &b).unwrap();
            assert!(
                call(
                    &mut store,
                    &k,
                    &b,
                    RequestBody::Ack { ack: ack.clone() },
                    1002
                )
                .is_err(),
                "ack {fault}"
            );
            assert!(matches!(
                store.load(&DropLocator::for_record(&drop), 1002).unwrap(),
                Some(Saved::Record { .. })
            ));
            store
                .inner
                .conn
                .execute_batch("DROP TRIGGER fault;")
                .unwrap();
            assert!(matches!(
                call(&mut store, &k, &b, RequestBody::Ack { ack }, 1003).unwrap(),
                ResponseBody::AckStored { .. }
            ));
        }
        std::mem::drop(store);
        let store = open(&dir, &k);
        assert_eq!(count(&store), 1);
    }
}

#[test]
fn keeper_quota_noise_rate_and_original_expiry_are_fail_closed() {
    let dir = tempfile::tempdir().unwrap();
    let k = Keypair::generate_ed25519();
    let a = Keypair::generate_ed25519();
    let b = Keypair::generate_ed25519();
    let mut store = open(&dir, &k);
    let drop = record(&a, &b, 1);
    for case in 0..5 {
        let mut limits = Limits::default();
        match case {
            0 => limits.total = 1,
            1 => limits.records = 0,
            2 => limits.recipient = 1,
            3 => limits.publisher = 1,
            _ => limits.pair = 1,
        };
        store.limits = limits;
        assert!(matches!(
            call(
                &mut store,
                &k,
                &a,
                RequestBody::Put {
                    record: drop.clone()
                },
                1000 + case
            )
            .unwrap(),
            ResponseBody::Rejected {
                code: RejectCode::QuotaExceeded
            }
        ));
        assert_eq!(count(&store), 0);
    }
    store.limits = Limits::default();
    store.limits.records = 1;
    let req = MailboxRequest::new(
        k.public().to_peer_id().to_bytes(),
        RequestBody::Put {
            record: drop.clone(),
        },
        &a,
        1010,
    )
    .unwrap();
    assert!(store
        .handle(&req, b.public().to_peer_id(), &k, 1010)
        .is_err());
    assert_eq!(count(&store), 0);
    assert!(matches!(
        call(
            &mut store,
            &k,
            &a,
            RequestBody::Put {
                record: drop.clone()
            },
            1010
        )
        .unwrap(),
        ResponseBody::Stored { .. }
    ));
    assert!(matches!(
        call(
            &mut store,
            &k,
            &a,
            RequestBody::Put {
                record: record(&a, &b, 2)
            },
            1011
        )
        .unwrap(),
        ResponseBody::Rejected {
            code: RejectCode::QuotaExceeded
        }
    ));
    store.rates.clear();
    let loc = DropLocator::for_record(&drop);
    for _ in 0..16 {
        assert!(matches!(
            call(
                &mut store,
                &k,
                &a,
                RequestBody::Get {
                    locator: loc.clone()
                },
                1020
            )
            .unwrap(),
            ResponseBody::Record { .. }
        ));
    }
    assert!(matches!(
        call(
            &mut store,
            &k,
            &a,
            RequestBody::Get {
                locator: loc.clone()
            },
            1020
        )
        .unwrap(),
        ResponseBody::Rejected {
            code: RejectCode::RateLimited
        }
    ));
    assert!(matches!(
        call(&mut store, &k, &a, RequestBody::Get { locator: loc }, 1021).unwrap(),
        ResponseBody::Record { .. }
    ));
    let mut changed = drop.clone();
    changed.expires_at = 2999;
    changed.signature = a
        .sign(&changed.signing_bytes())
        .unwrap()
        .try_into()
        .unwrap();
    assert!(call(
        &mut store,
        &k,
        &a,
        RequestBody::Put { record: changed },
        1030
    )
    .is_err());
    assert_eq!(
        store
            .load(&DropLocator::for_record(&drop), 2999)
            .unwrap()
            .unwrap()
            .receipt()
            .expires_at,
        3000
    );
    assert!(store
        .load(&DropLocator::for_record(&drop), 3000)
        .unwrap()
        .is_none());
}

#[test]
fn keeper_rejects_wrong_identity_dek_future_schema_and_cross_row_blob_substitution() {
    let dir = tempfile::tempdir().unwrap();
    let k = Keypair::generate_ed25519();
    let a = Keypair::generate_ed25519();
    let b = Keypair::generate_ed25519();
    let mut store = open(&dir, &k);
    for i in 0..2 {
        call(
            &mut store,
            &k,
            &a,
            RequestBody::Put {
                record: record(&a, &b, i),
            },
            1000 + i as i64,
        )
        .unwrap();
    }
    let blob: Vec<u8> = store
        .inner
        .conn
        .query_row(
            "SELECT body FROM keeper_records WHERE sequence=1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(!blob.windows(32).any(|w| w == &record(&a, &b, 0).wire[..32]));
    store
        .inner
        .conn
        .execute("UPDATE keeper_records SET body=?1 WHERE sequence=2", [blob])
        .unwrap();
    assert!(call(
        &mut store,
        &k,
        &b,
        RequestBody::Get {
            locator: DropLocator::for_record(&record(&a, &b, 1))
        },
        1003
    )
    .is_err());
    drop(store);
    assert!(KeeperStore::open(dir.path(), [94; 32], k.public().to_peer_id()).is_err());
    assert!(KeeperStore::open(dir.path(), [93; 32], a.public().to_peer_id()).is_err());
    let store = open(&dir, &k);
    store
        .inner
        .conn
        .execute_batch("PRAGMA user_version=2;")
        .unwrap();
    drop(store);
    assert!(KeeperStore::open(dir.path(), [93; 32], k.public().to_peer_id()).is_err());
}

#[test]
fn concurrent_publishers_and_duplicate_connections_never_overwrite_an_index_entry() {
    let dir = tempfile::tempdir().unwrap();
    let k = Keypair::generate_ed25519();
    let a = Keypair::generate_ed25519();
    let b = Keypair::generate_ed25519();
    let c = Keypair::generate_ed25519();
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(3));
    let mut handles = Vec::new();
    for worker in 0..3 {
        let mut store = open(&dir, &k);
        let k = k.clone();
        let a = a.clone();
        let b = b.clone();
        let c = c.clone();
        let barrier = barrier.clone();
        handles.push(std::thread::spawn(move || {
            barrier.wait();
            let mut now = 1000;
            for i in 0..20 {
                let publisher = if worker == 2 { &c } else { &a };
                let i = if worker == 1 { 19 - i } else { i };
                let message = record(publisher, &b, i);
                let deadline = std::time::Instant::now() + Duration::from_secs(10);
                loop {
                    match call(
                        &mut store,
                        &k,
                        publisher,
                        RequestBody::Put {
                            record: message.clone(),
                        },
                        now,
                    ) {
                        Ok(ResponseBody::Stored { .. } | ResponseBody::AlreadyStored { .. }) => {
                            break
                        }
                        Ok(ResponseBody::Rejected {
                            code: RejectCode::RateLimited,
                        })
                        | Err(_) => {
                            assert!(
                                std::time::Instant::now() < deadline,
                                "publication did not recover"
                            );
                            now += 1;
                            std::thread::sleep(Duration::from_millis(5));
                        }
                        _ => panic!("unexpected publication rejection"),
                    }
                }
                now += 2;
            }
        }));
    }
    for handle in handles {
        handle.join().unwrap();
    }
    let mut store = open(&dir, &k);
    assert_eq!(count(&store), 40);
    let page = page(&mut store, &k, &b, 0, None, 128, 2000);
    assert_eq!(page.entries.len(), 40);
    let found: std::collections::HashSet<_> = page.entries.iter().map(|e| e.record_key).collect();
    for publisher in [&a, &c] {
        for i in 0..20 {
            assert!(found.contains(&record(publisher, &b, i).record_key()));
        }
    }
}

#[test]
fn a_blocked_wal_checkpoint_stops_new_writes_and_recovers_after_reader_releases() {
    let dir = tempfile::tempdir().unwrap();
    let k = Keypair::generate_ed25519();
    let a = Keypair::generate_ed25519();
    let b = Keypair::generate_ed25519();
    let mut store = open(&dir, &k);
    store
        .inner
        .conn
        .execute_batch("CREATE TABLE test_padding(body BLOB);")
        .unwrap();
    let reader = Connection::open(dir.path().join("keeper.db")).unwrap();
    reader
        .execute_batch("BEGIN;SELECT count(*) FROM keeper_records;")
        .unwrap();
    store
        .inner
        .conn
        .execute("INSERT INTO test_padding VALUES(zeroblob(9437184))", [])
        .unwrap();
    assert!(std::fs::metadata(&store.wal_path).unwrap().len() > 8 * 1024 * 1024);
    let message = record(&a, &b, 1);
    assert!(call(
        &mut store,
        &k,
        &a,
        RequestBody::Put {
            record: message.clone()
        },
        1000
    )
    .is_err());
    assert_eq!(count(&store), 0);
    reader.execute_batch("COMMIT;").unwrap();
    assert!(matches!(
        call(
            &mut store,
            &k,
            &a,
            RequestBody::Put { record: message },
            1001
        )
        .unwrap(),
        ResponseBody::Stored { .. }
    ));
    assert!(std::fs::metadata(&store.wal_path).unwrap().len() < 8 * 1024 * 1024);
}

fn put(store: &mut KeeperStore, k: &Keypair, a: &Keypair, b: &Keypair, i: u8, at: i64) -> bool {
    let record = record(a, b, i);
    store.rates.clear();
    let body = call(store, k, a, RequestBody::Put { record }, at).unwrap();
    matches!(body, ResponseBody::Stored { .. })
}

#[test]
fn people_who_know_each_other_keep_their_part_when_strangers_fill_theirs() {
    let dir = tempfile::tempdir().unwrap();
    let k = Keypair::generate_ed25519();
    let [me, friend, asked] = std::array::from_fn(|_| Keypair::generate_ed25519());
    let mut store = open(&dir, &k);
    store.limits.records = 80;
    // One was confirmed by me, the other I wrote to first.
    assert!(put(&mut store, &k, &friend, &me, 1, 1000));
    let ack = RecipientAck::applied(&record(&friend, &me, 1), &me).unwrap();
    call(&mut store, &k, &me, RequestBody::Ack { ack }, 1001).unwrap();
    assert!(put(&mut store, &k, &me, &asked, 1, 1002));
    // 60 of 80 places are the most that strangers get, over any identities.
    let taken = (0..80)
        .filter(|_| put(&mut store, &k, &Keypair::generate_ed25519(), &me, 1, 1003))
        .count();
    assert_eq!(taken, 58);
    assert!(!put(
        &mut store,
        &k,
        &Keypair::generate_ed25519(),
        &me,
        1,
        1004
    ));
    // Writing to somebody does not make the writer known to them.
    assert!(!put(&mut store, &k, &me, &asked, 2, 1005));
    assert!(put(&mut store, &k, &friend, &me, 2, 1006));
    assert!(put(&mut store, &k, &asked, &me, 2, 1007));
}

#[test]
fn a_crowded_keeper_gives_one_stranger_only_a_small_share() {
    let dir = tempfile::tempdir().unwrap();
    let k = Keypair::generate_ed25519();
    let [me, stranger, next] = std::array::from_fn(|_| Keypair::generate_ed25519());
    let mut store = open(&dir, &k);
    store.limits.records = 40;
    let taken = (0..40).filter(|i| put(&mut store, &k, &stranger, &me, *i, 1000 + *i as i64));
    assert_eq!(taken.count(), 16);
    assert!(put(&mut store, &k, &next, &me, 1, 1100));
}

#[test]
fn acquaintances_are_bounded_per_person_and_expire() {
    let dir = tempfile::tempdir().unwrap();
    let k = Keypair::generate_ed25519();
    let store = open(&dir, &k);
    let tag = |i: i64| store.publisher_tag(&i.to_be_bytes());
    let (me, other) = (store.recipient_tag(b"me"), store.recipient_tag(b"other"));
    let known = |who: &[u8], i: i64| store.tie(who, &tag(i), 2000).unwrap() != Tie::Stranger;
    store.remember(&other, &tag(0), Mark::Wrote, 1000).unwrap();
    for i in 0..WRITTEN_PER_PERSON + 5 {
        store.remember(&me, &tag(i), Mark::Wrote, 1000 + i).unwrap();
    }
    assert!(!known(&me, 4));
    assert!(known(&me, 5));
    assert!(known(&other, 0));
    store.cleanup(1000 + KNOWN_FOR).unwrap();
    assert!(!known(&other, 0));
    assert!(known(&me, 5));
}

#[test]
fn taking_letters_of_outsiders_neither_makes_friends_nor_pushes_them_out() {
    let dir = tempfile::tempdir().unwrap();
    let k = Keypair::generate_ed25519();
    let store = open(&dir, &k);
    let tag = |i: i64| store.publisher_tag(&i.to_be_bytes());
    let me = store.recipient_tag(b"me");
    let day = CLOSE_AFTER;
    // As many friends as one person can have, all of them older than the outsiders.
    for i in 0..WRITTEN_PER_PERSON {
        store.remember(&me, &tag(i), Mark::Wrote, 1000).unwrap();
        store.remember(&me, &tag(i), Mark::Took, 1000).unwrap();
        assert_eq!(
            store.tie(&me, &tag(i), 1000 + day - 1).unwrap(),
            Tie::Written
        );
    }
    for i in 1000..1300 {
        store.remember(&me, &tag(i), Mark::Took, 2000).unwrap();
        // However old it gets, taking alone does not make a friend.
        assert!(store.tie(&me, &tag(i), 2000 + 2 * day).unwrap() <= Tie::Taken);
    }
    for i in 0..WRITTEN_PER_PERSON {
        assert_eq!(store.tie(&me, &tag(i), 1000 + day).unwrap(), Tie::Close);
    }
    let rows = |sql: &str| -> i64 { store.inner.conn.query_row(sql, [], |r| r.get(0)).unwrap() };
    assert_eq!(
        rows("SELECT count(*) FROM keeper_ties"),
        WRITTEN_PER_PERSON + TAKEN_PER_PERSON
    );
}

#[test]
fn a_full_list_of_acquaintances_still_learns_new_ones_from_whoever_has_the_most() {
    let dir = tempfile::tempdir().unwrap();
    let k = Keypair::generate_ed25519();
    let store = open(&dir, &k);
    let fill = "WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i+1 FROM n WHERE i<?1-2)
        INSERT INTO keeper_ties SELECT CAST('r'||(i/256) AS BLOB),CAST('p'||i AS BLOB),1,0,5,9000 FROM n";
    store.inner.conn.execute(fill, [KNOWN_TOTAL]).unwrap();
    let [me, a, b] = [b"me", b"aa", b"bb"].map(|v| v.to_vec());
    store.remember(&me, &a, Mark::Wrote, 1000).unwrap();
    store.remember(&me, &b, Mark::Wrote, 1000).unwrap();
    assert_eq!(store.tie(&me, &a, 1001).unwrap(), Tie::Written);
    assert_eq!(store.tie(&me, &b, 1001).unwrap(), Tie::Written);
    let total: i64 = store
        .inner
        .conn
        .query_row("SELECT count(*) FROM keeper_ties", [], |r| r.get(0))
        .unwrap();
    assert_eq!(total, KNOWN_TOTAL);
}

#[test]
fn a_file_of_the_previous_program_lists_the_same_and_goes_back() {
    let dir = tempfile::tempdir().unwrap();
    let k = Keypair::generate_ed25519();
    let [a, b] = std::array::from_fn(|_| Keypair::generate_ed25519());
    let mut store = open(&dir, &k);
    for i in 0..3 {
        assert!(put(&mut store, &k, &a, &b, i, 1000 + i as i64));
    }
    let ack = RecipientAck::applied(&record(&a, &b, 0), &b).unwrap();
    call(&mut store, &k, &b, RequestBody::Ack { ack }, 1010).unwrap();
    let before = page(&mut store, &k, &b, 0, None, 7, 1020).entries;
    // The previous program knows nothing about the new tables.
    let old = "DROP TRIGGER keeper_index_deleted;DROP TABLE keeper_index;
        DROP TABLE keeper_ties;DROP INDEX keeper_usage;";
    store.inner.conn.execute_batch(old).unwrap();
    drop(store);
    let mut store = open(&dir, &k);
    let tie = store
        .tie(
            &store.recipient_tag(&b.public().to_peer_id().to_bytes()),
            &store.publisher_tag(&a.public().to_peer_id().to_bytes()),
            2000,
        )
        .unwrap();
    assert_eq!(tie, Tie::Taken);
    for at in [1030, 1031] {
        let entries = page(&mut store, &k, &b, 0, None, 7, at).entries;
        assert_eq!(entries, before);
    }
    // Moving a row of the index to another record is noticed.
    let sql = "UPDATE keeper_index SET entry=(SELECT entry FROM keeper_index WHERE sequence=2) WHERE sequence=3";
    store.inner.conn.execute(sql, []).unwrap();
    let list = RequestBody::List {
        recipient: b.public().to_peer_id().to_bytes(),
        after: 0,
        upper: None,
        limit: 7,
    };
    assert!(call(&mut store, &k, &b, list, 1040).is_err());
    let version: i64 = store
        .inner
        .conn
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap();
    assert_eq!(version, 1);
    store.cleanup(3000).unwrap();
    let left: i64 = store
        .inner
        .conn
        .query_row("SELECT count(*) FROM keeper_index", [], |r| r.get(0))
        .unwrap();
    assert_eq!(left, 0);
}

fn put_n(store: &mut KeeperStore, k: &Keypair, a: &Keypair, b: &Keypair, n: u32, at: i64) -> bool {
    let envelope = ProtocolMessage::new_v2_expiring(
        EnvelopeV2 {
            recipient: b.public().to_peer_id().to_bytes(),
            recipient_prekey: None,
            expires_at: at + 100_000,
            timestamp: at,
            deniable: false,
        },
        n.to_be_bytes().to_vec(),
        a,
    )
    .unwrap();
    let record = MailboxRecord::new(envelope.to_bytes().unwrap(), a, at).unwrap();
    store.rates.clear();
    let body = call(store, k, a, RequestBody::Put { record }, at).unwrap();
    matches!(body, ResponseBody::Stored { .. })
}
fn take_all(store: &mut KeeperStore, k: &Keypair, b: &Keypair, at: i64) {
    for entry in page(store, k, b, 0, None, 128, at).entries {
        let locator = entry.locator(&b.public().to_peer_id().to_bytes());
        store.rates.clear();
        let ResponseBody::Record { record } =
            call(store, k, b, RequestBody::Get { locator }, at).unwrap()
        else {
            panic!("expected record")
        };
        let ack = RecipientAck::applied(&record, b).unwrap();
        store.rates.clear();
        call(store, k, b, RequestBody::Ack { ack }, at).unwrap();
    }
}
/// All production limits divided by 8, the shares stay the same.
fn eighth() -> Limits {
    Limits {
        total: 13 * MIB,
        records: 2048,
        recipient: 4 * MIB,
        publisher: MIB / 2,
        pair: MIB / 4,
        letters: 32,
    }
}

/// From the review before release: free identities that "know" each other took
/// the whole store, eight of them were enough.
#[test]
fn made_up_acquaintances_do_not_close_the_keeper_for_everybody() {
    let dir = tempfile::tempdir().unwrap();
    let k = Keypair::generate_ed25519();
    let mut store = open(&dir, &k);
    let off = "PRAGMA synchronous=OFF;";
    store.inner.conn.execute_batch(off).unwrap();
    let [me, friend] = std::array::from_fn(|_| Keypair::generate_ed25519());
    assert!(put(&mut store, &k, &friend, &me, 1, 1000));
    let ack = RecipientAck::applied(&record(&friend, &me, 1), &me).unwrap();
    call(&mut store, &k, &me, RequestBody::Ack { ack }, 1000).unwrap();
    assert!(put(&mut store, &k, &friend, &me, 2, 1000));
    store.limits = eighth();
    let ring: Vec<_> = (0..40).map(|_| Keypair::generate_ed25519()).collect();
    for i in 0..ring.len() {
        for step in [1, 2, 3] {
            // A letter to the author makes the author known.
            let from = &ring[(i + step) % ring.len()];
            put(&mut store, &k, from, &ring[i], 200, 1001);
        }
    }
    let mut serial = 0u32;
    let mut most = 0;
    for i in 0..ring.len() {
        let mut stored = 0;
        for step in [1, 2, 3] {
            loop {
                serial += 1;
                let to = &ring[(i + step) % ring.len()];
                if !put_n(&mut store, &k, &ring[i], to, serial, 1002) {
                    break;
                }
                stored += 1;
            }
        }
        most = most.max(stored);
        // The friend looks after every author. The letter of the look is taken
        // back, so that the looking itself does not use up the friend's share.
        serial += 1;
        assert!(put_n(&mut store, &k, &friend, &me, serial, 1003));
        let back =
            "DELETE FROM keeper_records WHERE sequence=(SELECT max(sequence) FROM keeper_records)";
        assert_eq!(store.inner.conn.execute(back, []).unwrap(), 1);
    }
    println!("records={} most per author={most}", count(&store));
    assert!(most <= 32);
    assert!(count(&store) < 1024, "forty authors must not take a half");
    assert!(put_n(&mut store, &k, &friend, &me, serial + 1, 1004));
    let first = Keypair::generate_ed25519();
    assert!(put_n(&mut store, &k, &first, &me, serial + 2, 1004));
}

/// As many made-up acquaintances as it takes, at the real limits. The rows of the
/// attackers are written directly, by the rule that `put` follows: signing 16384
/// letters takes many minutes. The friends go through the real door.
#[test]
fn old_acquaintances_have_a_place_at_real_limits_when_everybody_else_is_shut_out() {
    let dir = tempfile::tempdir().unwrap();
    let k = Keypair::generate_ed25519();
    let mut store = open(&dir, &k);
    let [me, friend, fresh, stranger] = std::array::from_fn(|_| Keypair::generate_ed25519());
    for step in 0..2 {
        assert!(put_n(&mut store, &k, &me, &friend, step, 1000));
        assert!(put_n(&mut store, &k, &friend, &me, step, 1000));
        take_all(&mut store, &k, &me, 1001);
        take_all(&mut store, &k, &friend, 1001);
    }
    let now = 1000 + CLOSE_AFTER;
    assert!(put_n(&mut store, &k, &me, &fresh, 9, now));

    let mut usage = Usage {
        count: count(&store),
        total: 0,
        inbox: 0,
        author: 0,
        author_count: 0,
        pair: 0,
    };
    let cost = 1900; // Measured by the review: the shortest letter.
    let mut identities = 0;
    let tx = store.inner.conn.unchecked_transaction().unwrap();
    loop {
        (usage.author, usage.author_count, usage.pair) = (0, 0, 0);
        while usage.fits(cost, Tie::Written, &store.limits) {
            tx.execute(
                "INSERT INTO keeper_records(record_tag,recipient_tag,publisher_tag,expires_at,bytes,acknowledged,body)
                VALUES(randomblob(32),zeroblob(32),randomblob(32),?1,?2,0,X'')",
                [now + 1000, cost],
            )
            .unwrap();
            usage.count += 1;
            usage.total += cost;
            usage.author += cost;
            usage.author_count += 1;
            // Everybody writes to many: the inbox and the pair do not stop them.
        }
        if usage.author_count == 0 {
            break;
        }
        identities += 1;
    }
    tx.commit().unwrap();
    println!("identities={identities} records={}", count(&store));
    assert!(identities > 150, "eleven were enough before");
    // Even those who prepared a day ahead cannot do it with a handful. This is
    // the price of the whole keeper that the threat model names.
    let (mut seen, mut prepared) = (Usage { count: 0, total: 0, ..usage }, 0);
    loop {
        (seen.author, seen.author_count) = (0, 0);
        while seen.fits(cost, Tie::Close, &store.limits) {
            seen.count += 1;
            seen.total += cost;
            seen.author += cost;
            seen.author_count += 1;
        }
        if seen.author_count == 0 {
            break;
        }
        prepared += 1;
    }
    assert_eq!((seen.count, prepared), (store.limits.records, 64));
    assert_eq!(count(&store), store.limits.records / 8 * 7);
    assert!(!put_n(&mut store, &k, &stranger, &me, 20, now));
    assert!(!put_n(&mut store, &k, &fresh, &me, 20, now));
    for n in 20..40 {
        assert!(put_n(&mut store, &k, &friend, &me, n, now));
        assert!(put_n(&mut store, &k, &me, &friend, n, now));
    }
}
