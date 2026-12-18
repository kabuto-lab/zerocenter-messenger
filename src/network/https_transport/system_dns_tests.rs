use super::*;
use crate::network::transport_failure::classify_transport_error;
use futures::future::{ready, Ready};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Condvar,
};
use tokio::time::timeout;

#[derive(Clone, Default)]
struct Probe {
    dials: Arc<Mutex<Vec<Multiaddr>>>,
    fail: bool,
}
impl Transport for Probe {
    type Output = Multiaddr;
    type Error = io::Error;
    type ListenerUpgrade = Ready<io::Result<Multiaddr>>;
    type Dial = Ready<io::Result<Multiaddr>>;
    fn listen_on(&mut self, _: ListenerId, _: Multiaddr) -> Result<(), TransportError<io::Error>> {
        Ok(())
    }
    fn remove_listener(&mut self, _: ListenerId) -> bool {
        true
    }
    fn dial(&mut self, addr: Multiaddr) -> Result<Self::Dial, TransportError<io::Error>> {
        self.dials.lock().unwrap().push(addr.clone());
        Ok(ready(if self.fail {
            Err(io::Error::from(io::ErrorKind::ConnectionRefused))
        } else {
            Ok(addr)
        }))
    }
    fn dial_as_listener(
        &mut self,
        addr: Multiaddr,
    ) -> Result<Self::Dial, TransportError<io::Error>> {
        self.dial(addr)
    }
    fn address_translation(&self, _: &Multiaddr, _: &Multiaddr) -> Option<Multiaddr> {
        None
    }
    fn poll(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<TransportEvent<Self::ListenerUpgrade, Self::Error>> {
        Poll::Pending
    }
}

fn address() -> Multiaddr {
    "/dns4/localhost/tcp/443".parse().unwrap()
}
fn fixture(probe: Probe, lookup: Lookup) -> SystemDns<Probe> {
    SystemDns {
        inner: Arc::new(Mutex::new(probe)),
        lookup,
    }
}
fn lookup(
    resolve: impl Fn(&str, u16, Family) -> io::Result<Vec<IpAddr>> + Send + Sync + 'static,
) -> Lookup {
    Lookup {
        slots: Arc::new(Semaphore::new(MAX_LOOKUPS)),
        resolve: Arc::new(resolve),
        deadline: Duration::from_millis(100),
    }
}

// Drop opens the gate even if an assertion panics, so a failed test cannot leave
// Tokio runtime shutdown waiting forever for deliberately blocked fixture jobs.
#[derive(Default)]
struct Gate {
    open: Mutex<bool>,
    changed: Condvar,
}
impl Gate {
    fn wait(&self) {
        let mut open = self.open.lock().unwrap();
        while !*open {
            open = self.changed.wait(open).unwrap();
        }
    }
    fn release(&self) {
        *self.open.lock().unwrap() = true;
        self.changed.notify_all();
    }
}
struct Release(Arc<Gate>);
impl Drop for Release {
    fn drop(&mut self) {
        self.0.release();
    }
}

#[test]
fn system_dns_production_pool_is_process_wide_and_answers_are_family_bounded() {
    let first = SystemDns::new(Probe::default());
    let second = SystemDns::new(Probe::default());
    assert!(Arc::ptr_eq(&first.lookup.slots, &second.lookup.slots));
    assert_eq!(first.lookup.deadline, Duration::from_secs(5));
    let v4: Vec<_> = (1..=12)
        .map(|n| IpAddr::V4([127, 0, 0, n].into()))
        .collect();
    let v6 = IpAddr::V6(std::net::Ipv6Addr::LOCALHOST);
    let all = std::iter::once(v6).chain(v4.clone()).chain(v4.clone());
    assert_eq!(bounded_addresses(all, Family::V4), v4[..8]);
    assert_eq!(
        bounded_addresses(v4.into_iter().chain([v6, v6]), Family::V6),
        [v6]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn system_dns_cancel_and_recreate_keeps_eight_worker_bound_and_no_late_tcp() {
    let gate = Arc::new(Gate::default());
    let _release_on_failure = Release(gate.clone());
    let calls = Arc::new(AtomicUsize::new(0));
    let (started_tx, mut started_rx) = tokio::sync::mpsc::unbounded_channel();
    let mut resolver = lookup({
        let gate = gate.clone();
        let calls = calls.clone();
        move |_, _, _| {
            calls.fetch_add(1, Ordering::SeqCst);
            started_tx.send(()).unwrap();
            gate.wait();
            Ok(vec![IpAddr::V4([127, 0, 0, 1].into())])
        }
    });
    resolver.deadline = Duration::from_secs(5);
    let probe = Probe::default();
    let mut jobs = Vec::new();
    for _ in 0..MAX_LOOKUPS {
        // Each generation constructs its own transport, sharing only the pool.
        let mut transport = fixture(probe.clone(), resolver.clone());
        jobs.push(tokio::spawn(transport.dial(address()).unwrap()));
    }
    for _ in 0..MAX_LOOKUPS {
        timeout(Duration::from_secs(2), started_rx.recv())
            .await
            .unwrap()
            .unwrap();
    }
    for job in jobs {
        assert!(!job.is_finished());
        job.abort();
        assert!(job.await.unwrap_err().is_cancelled());
    }
    assert_eq!(resolver.slots.available_permits(), 0);
    let mut next_lookup = resolver.clone();
    next_lookup.deadline = Duration::from_millis(100);
    let mut next_generation = fixture(probe.clone(), next_lookup);
    let error = next_generation.dial(address()).unwrap().await.unwrap_err();
    assert_eq!(classify_transport_error(&error), Kind::DnsFailed);
    assert_eq!(
        calls.load(Ordering::SeqCst),
        MAX_LOOKUPS,
        "ninth OS worker escaped the shared bound"
    );
    assert!(probe.dials.lock().unwrap().is_empty());
    gate.release();
    timeout(Duration::from_secs(2), async {
        while resolver.slots.available_permits() != MAX_LOOKUPS {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(
        probe.dials.lock().unwrap().is_empty(),
        "cancelled lookup started late TCP"
    );
    next_generation.dial(address()).unwrap().await.unwrap();
    assert_eq!(probe.dials.lock().unwrap().len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn system_dns_lookup_timeout_retains_slot_until_os_job_exits() {
    let gate = Arc::new(Gate::default());
    let _release_on_failure = Release(gate.clone());
    let resolver = lookup({
        let gate = gate.clone();
        move |_, _, _| {
            gate.wait();
            Ok(vec![IpAddr::V4([127, 0, 0, 1].into())])
        }
    });
    let probe = Probe::default();
    let mut transport = fixture(probe.clone(), resolver.clone());
    let error = transport.dial(address()).unwrap().await.unwrap_err();
    assert_eq!(classify_transport_error(&error), Kind::DnsFailed);
    assert_eq!(resolver.slots.available_permits(), MAX_LOOKUPS - 1);
    gate.release();
    timeout(Duration::from_secs(2), async {
        while resolver.slots.available_permits() != MAX_LOOKUPS {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(probe.dials.lock().unwrap().is_empty());
}

#[tokio::test]
async fn system_dns_failures_do_not_dial_and_tcp_failures_keep_their_type() {
    for resolver in [
        lookup(|_, _, _| Err(io::Error::from(io::ErrorKind::NotFound))),
        lookup(|_, _, _| Ok(Vec::new())),
        lookup(|_, _, _| Ok(vec![IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)])),
    ] {
        let probe = Probe::default();
        let mut transport = fixture(probe.clone(), resolver);
        let error = transport.dial(address()).unwrap().await.unwrap_err();
        assert_eq!(classify_transport_error(&error), Kind::DnsFailed);
        assert!(probe.dials.lock().unwrap().is_empty());
    }
    let mut transport = fixture(
        Probe {
            fail: true,
            ..Probe::default()
        },
        lookup(|_, _, _| Ok(vec![IpAddr::V4([127, 0, 0, 1].into())])),
    );
    let error = transport.dial(address()).unwrap().await.unwrap_err();
    assert_eq!(classify_transport_error(&error), Kind::TcpFailed);
}

#[tokio::test]
async fn substituted_address_is_tried_once_and_reported_as_dns_not_as_server_down() {
    let server: Multiaddr = "/dns4/relay.example/tcp/443".parse().unwrap();
    let answer = |ip: &str| {
        let ip: IpAddr = ip.parse().unwrap();
        lookup(move |_, _, _| Ok(vec![ip]))
    };
    let failing = || Probe {
        fail: true,
        ..Probe::default()
    };
    // 198.18.9.67 is the answer recorded in TEST.md.
    for ip in ["198.18.9.67", "127.0.0.1", "10.1.2.3", "100.64.0.1", "0.0.0.0"] {
        let probe = failing();
        let error = fixture(probe.clone(), answer(ip))
            .dial(server.clone())
            .unwrap()
            .await
            .unwrap_err();
        assert_eq!(classify_transport_error(&error), Kind::DnsFailed, "{ip}");
        assert_eq!(probe.dials.lock().unwrap().len(), 1, "{ip}");
    }
    // An ordinary public address that does not answer is a server problem.
    let error = fixture(failing(), answer("46.21.250.147"))
        .dial(server.clone())
        .unwrap()
        .await
        .unwrap_err();
    assert_eq!(classify_transport_error(&error), Kind::TcpFailed);
    // A "fake IP" proxy answers the same way and works; it must keep working.
    let dialed = fixture(Probe::default(), answer("198.18.9.67"))
        .dial(server)
        .unwrap()
        .await
        .unwrap();
    assert_eq!(dialed, "/ip4/198.18.9.67/tcp/443".parse().unwrap());
}

/// Publish a list as discovery does after verifying it. Hosts are unique per
/// test because the table is shared by the process.
fn publish(host: &str, addresses: &[&str], expires_in: i64) {
    use crate::network::bootstrap::{fallback, unix_now};
    let manifest = serde_json::from_value(serde_json::json!({
        "version":1, "issued_at":unix_now()-60, "expires_at":unix_now()+expires_in,
        "bootstraps":[], "https_endpoints":[{"peer_id":"unused","host":host,"port":443,
            "fallback_ipv4":addresses}]}))
    .unwrap();
    fallback::publish(&manifest);
}

fn dialed(probe: &Probe) -> Vec<String> {
    probe.dials.lock().unwrap().iter().map(ToString::to_string).collect()
}

#[tokio::test]
async fn signed_address_is_tried_after_the_resolver_fails_and_never_before_it() {
    const SIGNED: &str = "/ip4/46.21.250.147/tcp/443";
    publish("signed.example", &["46.21.250.147"], 600);
    let server: Multiaddr = "/dns4/signed.example/tcp/443".parse().unwrap();
    let missing = || lookup(|_, _, _| Err(io::Error::from(io::ErrorKind::NotFound)));
    let answer = |ip: &str| {
        let ip: IpAddr = ip.parse().unwrap();
        lookup(move |_, _, _| Ok(vec![ip]))
    };
    let failing = || Probe { fail: true, ..Probe::default() };

    let probe = Probe::default();
    fixture(probe.clone(), missing()).dial(server.clone()).unwrap().await.unwrap();
    assert_eq!(dialed(&probe), [SIGNED]);

    // A substituted answer still gets its one attempt first.
    let probe = failing();
    let error = fixture(probe.clone(), answer("198.18.9.67"))
        .dial(server.clone()).unwrap().await.unwrap_err();
    assert_eq!(dialed(&probe), ["/ip4/198.18.9.67/tcp/443", SIGNED]);
    assert_eq!(classify_transport_error(&error), Kind::DnsFailed);

    // So does a public one; its failure is still reported as a server problem.
    let probe = failing();
    let error = fixture(probe.clone(), answer("8.8.8.8"))
        .dial(server.clone()).unwrap().await.unwrap_err();
    assert_eq!(dialed(&probe), ["/ip4/8.8.8.8/tcp/443", SIGNED]);
    assert_eq!(classify_transport_error(&error), Kind::TcpFailed);

    // A correct answer is not dialed twice when the server is down.
    let probe = failing();
    fixture(probe.clone(), answer("46.21.250.147"))
        .dial(server.clone()).unwrap().await.unwrap_err();
    assert_eq!(dialed(&probe), [SIGNED]);

    // Another name or port has no signed address.
    for other in ["/dns4/other.example/tcp/443", "/dns4/signed.example/tcp/444"] {
        let probe = Probe::default();
        let error = fixture(probe.clone(), missing())
            .dial(other.parse().unwrap()).unwrap().await.unwrap_err();
        assert_eq!(classify_transport_error(&error), Kind::DnsFailed);
        assert!(dialed(&probe).is_empty(), "{other}");
    }
}

#[tokio::test]
async fn answer_that_accepts_tcp_but_does_not_serve_yields_to_the_signed_address_for_a_while() {
    const SIGNED: &str = "/ip4/46.21.250.147/tcp/443";
    // A local proxy that answers for every name, and a provider's block page.
    for (host, ip) in [("proxied.example", "198.18.9.67"), ("blocked.example", "8.8.8.8")] {
        publish(host, &["46.21.250.147"], 600);
        let server: Multiaddr = format!("/dns4/{host}/tcp/443").parse().unwrap();
        let answer: IpAddr = ip.parse().unwrap();
        let probe = Probe::default();
        let mut transport = fixture(probe.clone(), lookup(move |_, _, _| Ok(vec![answer])));
        for _ in 0..3 {
            transport.dial(server.clone()).unwrap().await.unwrap();
        }
        let dns = format!("/ip4/{ip}/tcp/443");
        assert_eq!(dialed(&probe), [dns.as_str(), SIGNED, SIGNED]);
        // The signed address may be the stale one, so DNS gets another chance.
        crate::network::bootstrap::fallback::age_doubt(host, 443);
        transport.dial(server).unwrap().await.unwrap();
        assert_eq!(dialed(&probe).last(), Some(&dns));
    }
    // Without a signed address, or with a matching one, nothing changes.
    publish("matching.example", &["46.21.250.147"], 600);
    for (host, ip) in [("unsigned.example", "198.18.9.67"), ("matching.example", "46.21.250.147")] {
        let answer: IpAddr = ip.parse().unwrap();
        let probe = Probe::default();
        let mut transport = fixture(probe.clone(), lookup(move |_, _, _| Ok(vec![answer])));
        for _ in 0..3 {
            let server = format!("/dns4/{host}/tcp/443").parse().unwrap();
            transport.dial(server).unwrap().await.unwrap();
        }
        assert_eq!(dialed(&probe), vec![format!("/ip4/{ip}/tcp/443"); 3]);
    }
}

#[tokio::test]
async fn signed_address_ends_with_the_list_and_can_be_withdrawn() {
    let missing = || lookup(|_, _, _| Err(io::Error::from(io::ErrorKind::NotFound)));
    let attempt = |host: &'static str| async move {
        let probe = Probe::default();
        let server = format!("/dns4/{host}/tcp/443").parse().unwrap();
        let _ = fixture(probe.clone(), missing()).dial(server).unwrap().await;
        dialed(&probe).len()
    };
    publish("brief.example", &["46.21.250.147"], 2);
    publish("withdrawn.example", &["46.21.250.147"], 600);
    assert_eq!(attempt("brief.example").await, 1);
    assert_eq!(attempt("withdrawn.example").await, 1);
    publish("withdrawn.example", &[], 600);
    assert_eq!(attempt("withdrawn.example").await, 0);
    tokio::time::sleep(Duration::from_millis(2100)).await;
    assert_eq!(attempt("brief.example").await, 0, "used after the list expired");
}

/// Never completes a connection, like a filter that drops packets.
struct Blackhole(Arc<Mutex<Vec<Multiaddr>>>);
impl Transport for Blackhole {
    type Output = ();
    type Error = io::Error;
    type ListenerUpgrade = Ready<io::Result<()>>;
    type Dial = futures::future::Pending<io::Result<()>>;
    fn listen_on(&mut self, _: ListenerId, _: Multiaddr) -> Result<(), TransportError<io::Error>> {
        Ok(())
    }
    fn remove_listener(&mut self, _: ListenerId) -> bool {
        true
    }
    fn dial(&mut self, addr: Multiaddr) -> Result<Self::Dial, TransportError<io::Error>> {
        self.0.lock().unwrap().push(addr);
        Ok(futures::future::pending())
    }
    fn dial_as_listener(&mut self, addr: Multiaddr) -> Result<Self::Dial, TransportError<io::Error>> {
        self.dial(addr)
    }
    fn address_translation(&self, _: &Multiaddr, _: &Multiaddr) -> Option<Multiaddr> {
        None
    }
    fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<TransportEvent<Self::ListenerUpgrade, Self::Error>> {
        Poll::Pending
    }
}

#[tokio::test]
async fn many_dead_false_answers_leave_time_for_every_signed_address() {
    publish("flooded.example", &["46.21.250.147", "46.21.250.148"], 600);
    let resolver = lookup(|_, _, _| {
        Ok((1..=8).map(|n| IpAddr::V4([198, 18, 0, n].into())).collect())
    });
    let dials = Arc::new(Mutex::new(Vec::new()));
    let mut transport = SystemDns {
        inner: Arc::new(Mutex::new(Blackhole(dials.clone()))),
        lookup: resolver,
    };
    let started = std::time::Instant::now();
    let error = transport
        .dial("/dns4/flooded.example/tcp/443".parse().unwrap())
        .unwrap()
        .await
        .unwrap_err();
    assert_eq!(classify_transport_error(&error), Kind::DnsFailed);
    assert!(started.elapsed() < Duration::from_secs(27), "{:?}", started.elapsed());
    let dialed: Vec<_> = dials.lock().unwrap().iter().map(ToString::to_string).collect();
    assert_eq!(dialed[dialed.len() - 2..],
        ["/ip4/46.21.250.147/tcp/443", "/ip4/46.21.250.148/tcp/443"]);
}

#[test]
fn special_use_addresses_exclude_every_public_neighbour() {
    for ip in [
        "198.18.0.0", "198.19.255.255", "172.16.0.1", "172.31.255.1", "192.168.1.1",
        "169.254.1.1", "100.127.0.1", "224.0.0.1", "255.255.255.255", "::1", "::",
        "fe80::1", "fd00::1", "2001:db8::1", "::ffff:198.18.9.67",
    ] {
        assert!(is_special_use(ip.parse().unwrap()), "{ip}");
    }
    for ip in [
        "198.17.255.255", "198.20.0.0", "172.15.0.1", "172.32.0.1", "192.167.1.1",
        "100.63.0.1", "100.128.0.1", "46.21.250.147", "8.8.8.8", "2a00:1450::1",
        "::ffff:8.8.8.8",
    ] {
        assert!(!is_special_use(ip.parse().unwrap()), "{ip}");
    }
    assert!(names_this_machine("LOCALHOST") && names_this_machine("a.localhost"));
    assert!(!names_this_machine("localhost.example"));
}

#[tokio::test]
async fn system_dns_requeries_each_dial_and_preserves_peer_and_answer_limit() {
    let calls = Arc::new(AtomicUsize::new(0));
    let resolver = lookup({
        let calls = calls.clone();
        move |_, _, _| {
            let call = calls.fetch_add(1, Ordering::SeqCst) as u8;
            Ok((1..=12)
                .map(|n| IpAddr::V4([127, 0, call, n].into()))
                .collect())
        }
    });
    let probe = Probe {
        fail: true,
        ..Probe::default()
    };
    let peer = libp2p::identity::Keypair::generate_ed25519()
        .public()
        .to_peer_id();
    let original = address().with(Protocol::P2p(peer));
    let mut transport = fixture(probe.clone(), resolver);
    for _ in 0..2 {
        assert!(transport.dial(original.clone()).unwrap().await.is_err());
    }
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    let actual = probe.dials.lock().unwrap();
    assert_eq!(actual.len(), MAX_IP_ANSWERS * 2);
    assert!(actual
        .iter()
        .all(|addr| addr.iter().last() == Some(Protocol::P2p(peer))));
    assert_eq!(
        actual[0].iter().next(),
        Some(Protocol::Ip4([127, 0, 0, 1].into()))
    );
    assert_eq!(
        actual[8].iter().next(),
        Some(Protocol::Ip4([127, 0, 1, 1].into()))
    );
}

#[tokio::test]
async fn system_dns_real_os_localhost_connects_without_resolver_configuration() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut transport = SystemDns::new(libp2p::tcp::tokio::Transport::new(
        libp2p::tcp::Config::default(),
    ));
    let address = Multiaddr::empty()
        .with(Protocol::Dns4("localhost".into()))
        .with(Protocol::Tcp(port));
    let (client, server) = timeout(Duration::from_secs(3), async {
        tokio::join!(transport.dial(address).unwrap(), listener.accept())
    })
    .await
    .unwrap();
    drop(client.unwrap());
    drop(server.unwrap());
}
