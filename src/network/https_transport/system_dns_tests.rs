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
