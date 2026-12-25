//! Windows may retain the reused TCP four-tuple after an abrupt relay loss.
//! Retry AddrInUse once with an ephemeral source port, before any upgrade bytes.
//! On macOS a dial over the retained four-tuple did not finish at all, so there a
//! dial that stays silent is joined by one from an ephemeral port.
use futures::{future::BoxFuture, FutureExt};
use libp2p::{
    core::transport::{ListenerId, TransportError, TransportEvent},
    tcp, Multiaddr, Transport,
};
use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};

type Tcp = tcp::tokio::Transport;
type Stream = <Tcp as Transport>::Output;

pub(crate) struct RecoverableTcp {
    reuse: Tcp,
    #[cfg(test)]
    fail_next: Option<io::ErrorKind>,
}

impl RecoverableTcp {
    pub(crate) fn new() -> Self {
        Self {
            reuse: Tcp::new(tcp::Config::default().port_reuse(true).nodelay(true)),
            #[cfg(test)]
            fail_next: None,
        }
    }
}

async fn fresh_connection(addr: Multiaddr) -> io::Result<Stream> {
    tracing::debug!("TCP source port busy; retrying with an ephemeral port");
    let mut fresh = Tcp::new(tcp::Config::default().port_reuse(false).nodelay(true));
    let dial = fresh.dial(addr).map_err(|error| match error {
        TransportError::Other(error) => error,
        TransportError::MultiaddrNotSupported(_) => io::ErrorKind::InvalidInput.into(),
    })?;
    dial.await
}

/// How long a dial from the shared port may stay silent before a second one starts.
#[cfg(any(target_os = "macos", test))]
const PATIENCE: std::time::Duration = std::time::Duration::from_secs(2);

/// The first connection wins; an error counts only when both attempts have failed.
#[cfg(any(target_os = "macos", test))]
async fn or_fresh(
    mut first: BoxFuture<'static, io::Result<Stream>>,
    addr: Multiaddr,
) -> io::Result<Stream> {
    use futures::future::{select, Either};
    match tokio::time::timeout(PATIENCE, &mut first).await {
        Ok(Err(error))
            if matches!(
                error.kind(),
                io::ErrorKind::AddrInUse | io::ErrorKind::AddrNotAvailable
            ) =>
        {
            fresh_connection(addr).await
        }
        Ok(result) => result,
        Err(_) => match select(first, fresh_connection(addr).boxed()).await {
            Either::Left((Err(_), other)) | Either::Right((Err(_), other)) => other.await,
            Either::Left((stream, _)) | Either::Right((stream, _)) => stream,
        },
    }
}

impl Transport for RecoverableTcp {
    type Output = Stream;
    type Error = io::Error;
    type ListenerUpgrade = <Tcp as Transport>::ListenerUpgrade;
    type Dial = BoxFuture<'static, io::Result<Stream>>;

    fn listen_on(
        &mut self,
        id: ListenerId,
        addr: Multiaddr,
    ) -> Result<(), TransportError<io::Error>> {
        self.reuse.listen_on(id, addr)
    }
    fn remove_listener(&mut self, id: ListenerId) -> bool {
        self.reuse.remove_listener(id)
    }
    fn dial(&mut self, addr: Multiaddr) -> Result<Self::Dial, TransportError<io::Error>> {
        #[cfg(test)]
        let first = if let Some(kind) = self.fail_next.take() {
            Ok(futures::future::ready(Err(io::Error::from(kind))).boxed())
        } else {
            self.reuse.dial(addr.clone()).map(FutureExt::boxed)
        };
        #[cfg(not(test))]
        let first = self.reuse.dial(addr.clone()).map(FutureExt::boxed);
        match first {
            Err(TransportError::Other(error)) if error.kind() == io::ErrorKind::AddrInUse => {
                Ok(fresh_connection(addr).boxed())
            }
            Err(error) => Err(error),
            #[cfg(target_os = "macos")]
            Ok(first) => Ok(or_fresh(first, addr).boxed()),
            #[cfg(not(target_os = "macos"))]
            Ok(first) => Ok(async move {
                match first.await {
                    Err(error) if error.kind() == io::ErrorKind::AddrInUse => {
                        fresh_connection(addr).await
                    }
                    result => result,
                }
            }
            .boxed()),
        }
    }
    fn dial_as_listener(
        &mut self,
        addr: Multiaddr,
    ) -> Result<Self::Dial, TransportError<io::Error>> {
        // Simultaneous TCP hole punching needs the original source port.
        self.reuse.dial_as_listener(addr).map(FutureExt::boxed)
    }
    fn poll(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<TransportEvent<Self::ListenerUpgrade, io::Error>> {
        Pin::new(&mut self.get_mut().reuse).poll(cx)
    }
    fn address_translation(&self, listen: &Multiaddr, observed: &Multiaddr) -> Option<Multiaddr> {
        self.reuse.address_translation(listen, observed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::AsyncWriteExt;
    use tokio::{
        io::AsyncReadExt,
        net::TcpListener,
        time::{timeout, Duration},
    };

    #[tokio::test]
    async fn busy_source_port_recovers_to_real_tcp_but_other_errors_do_not_retry() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr: Multiaddr = format!(
            "/ip4/127.0.0.1/tcp/{}",
            listener.local_addr().unwrap().port()
        )
        .parse()
        .unwrap();
        let mut transport = RecoverableTcp::new();
        transport.fail_next = Some(io::ErrorKind::AddrInUse);
        let mut stream = timeout(
            Duration::from_secs(3),
            transport.dial(addr.clone()).unwrap(),
        )
        .await
        .unwrap()
        .unwrap();
        let (mut accepted, _) = listener.accept().await.unwrap();
        stream.write_all(b"tcp-recovered").await.unwrap();
        let mut bytes = [0; 13];
        timeout(Duration::from_secs(3), accepted.read_exact(&mut bytes))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&bytes, b"tcp-recovered");
        transport.fail_next = Some(io::ErrorKind::ConnectionRefused);
        let error = transport.dial(addr).unwrap().await.err().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused);
        assert!(timeout(Duration::from_millis(100), listener.accept())
            .await
            .is_err());
    }

    #[tokio::test]
    async fn a_silent_dial_is_joined_by_one_from_another_port() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let addr: Multiaddr = format!("/ip4/127.0.0.1/tcp/{port}").parse().unwrap();
        let silent = futures::future::pending().boxed();
        timeout(Duration::from_secs(8), or_fresh(silent, addr.clone()))
            .await
            .unwrap()
            .unwrap();
        // A plain refusal is an answer, not silence: no second attempt.
        listener.accept().await.unwrap();
        let refused = futures::future::ready(Err(io::ErrorKind::ConnectionRefused.into())).boxed();
        let error = or_fresh(refused, addr).await.err().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused);
        assert!(timeout(Duration::from_millis(100), listener.accept())
            .await
            .is_err());
    }

    /// The other side restarts on its port and is dialed again at once from ours.
    #[tokio::test]
    async fn a_restarted_peer_is_reached_again_from_the_shared_port() {
        let mut transport = RecoverableTcp::new();
        transport
            .listen_on(ListenerId::next(), "/ip4/127.0.0.1/tcp/0".parse().unwrap())
            .unwrap();
        // The transport reuses a port only after it has reported the address.
        timeout(
            Duration::from_secs(3),
            futures::future::poll_fn(|cx| Pin::new(&mut transport).poll(cx)),
        )
        .await
        .unwrap();
        let listen = |port: u16| {
            let socket = tokio::net::TcpSocket::new_v4().unwrap();
            #[cfg(unix)]
            socket.set_reuseaddr(true).unwrap();
            socket.bind(([127, 0, 0, 1], port).into()).unwrap();
            socket.listen(8).unwrap()
        };
        let mut listener = listen(0);
        let port = listener.local_addr().unwrap().port();
        let addr: Multiaddr = format!("/ip4/127.0.0.1/tcp/{port}").parse().unwrap();
        for round in 0..3 {
            let started = std::time::Instant::now();
            let stream = timeout(
                Duration::from_secs(8),
                transport.dial(addr.clone()).unwrap(),
            )
            .await
            .expect("the dial hung")
            .unwrap();
            let (accepted, from) = listener.accept().await.unwrap();
            eprintln!("round {round}: {:?} from {from}", started.elapsed());
            // The restarted side closes first and keeps the four-tuple.
            drop((accepted, listener));
            tokio::time::sleep(Duration::from_millis(50)).await;
            drop(stream);
            listener = listen(port);
        }
    }
}
