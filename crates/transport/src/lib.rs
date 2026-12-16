mod link;
pub use link::{Link, Message};

use anyhow::{Result, bail, ensure};
use inputshare_core::PathKind;
use inputshare_protocol::{
    ALPN, ALPN_V2, Control, MAX_PACKET, PROTOCOL_REVISION, PeerStopReason, decode, encode,
};
use quinn::{
    Connection, ConnectionError, Endpoint, EndpointConfig, TokioRuntime, TransportConfig,
    crypto::rustls::{HandshakeData, QuicClientConfig, QuicServerConfig},
};
use rustls::{
    RootCertStore,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
    server::WebPkiClientVerifier,
};
use sha2::{Digest, Sha256};
use socket2::{Domain, Protocol, Socket, Type};
use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::{Semaphore, mpsc};
use tokio::task::JoinSet;
use tokio::time::timeout;

const NAME: &str = "inputshare.local";
const MAX_CERT: usize = 4096;
const HANDSHAKE: Duration = Duration::from_secs(6);
const MAX_PENDING_HANDSHAKES: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransportFailure {
    IncompatibleProtocol,
    IdentityMismatch(String),
    Timeout,
    ProtocolViolation(String),
    PathRejected(String),
    Closed,
    Other(String),
}

impl fmt::Display for TransportFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::IncompatibleProtocol => f.write_str("Update InputShare on both computers"),
            Self::IdentityMismatch(msg)
            | Self::ProtocolViolation(msg)
            | Self::PathRejected(msg)
            | Self::Other(msg) => f.write_str(msg),
            Self::Timeout => f.write_str("Connection timed out"),
            Self::Closed => f.write_str("Connection closed"),
        }
    }
}

impl std::error::Error for TransportFailure {}

pub fn fingerprint_bytes(cert: &[u8]) -> [u8; 32] {
    Sha256::digest(cert).into()
}

pub fn fingerprint(cert: &[u8]) -> String {
    fingerprint_bytes(cert)
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect()
}

pub fn short_id(digest: &[u8; 32]) -> String {
    digest[..4]
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect()
}

pub fn validate_cert(cert: &[u8]) -> Result<()> {
    let _ = roots(cert)?;
    Ok(())
}

fn roots(cert: &[u8]) -> Result<RootCertStore> {
    ensure!(
        !cert.is_empty() && cert.len() <= MAX_CERT,
        "Invalid certificate length"
    );
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(cert))?;
    Ok(roots)
}

pub struct Identity {
    pub cert: Vec<u8>,
    key: PrivateKeyDer<'static>,
}

impl Identity {
    pub fn generate() -> Result<Self> {
        let generated = rcgen::generate_simple_self_signed(vec![NAME.into()])?;
        Self::load(
            generated.cert.der().to_vec(),
            generated.signing_key.serialize_der(),
        )
    }

    pub fn load(cert: Vec<u8>, key: Vec<u8>) -> Result<Self> {
        let key: PrivateKeyDer = PrivatePkcs8KeyDer::from(key).into();
        let provider = rustls::crypto::aws_lc_rs::default_provider();
        rustls::sign::CertifiedKey::from_der(
            vec![cert.clone().into()],
            key.clone_key(),
            &provider,
        )?;
        Ok(Self { cert, key })
    }

    pub fn secret(&self) -> &[u8] {
        self.key.secret_der()
    }

    fn server(&self, pin: &[u8]) -> Result<quinn::ServerConfig> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let verifier =
            WebPkiClientVerifier::builder_with_provider(Arc::new(roots(pin)?), provider.clone())
                .build()?;
        let mut tls = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_client_cert_verifier(verifier)
            .with_single_cert(vec![self.cert.clone().into()], self.key.clone_key())?;
        // Include ALPN_V2 after ALPN so v1.0.0 peers negotiate v2 and we can
        // reject them immediately with an explicit IncompatibleProtocol reason.
        tls.alpn_protocols = vec![ALPN.into(), ALPN_V2.into()];
        tls.send_tls13_tickets = 0;
        let mut server =
            quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls)?));
        server.transport_config(transport());
        server.migration(false);
        Ok(server)
    }

    fn client(&self, pin: &[u8]) -> Result<quinn::ClientConfig> {
        let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots(pin)?)
        .with_client_auth_cert(vec![self.cert.clone().into()], self.key.clone_key())?;
        tls.alpn_protocols = vec![ALPN.into(), ALPN_V2.into()];
        tls.resumption = rustls::client::Resumption::disabled();
        let mut client = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls)?));
        client.transport_config(transport());
        Ok(client)
    }
}

fn transport() -> Arc<TransportConfig> {
    let mut cfg = TransportConfig::default();
    cfg.max_concurrent_bidi_streams(1u32.into())
        .max_concurrent_uni_streams(64u32.into())
        .receive_window((512 * 1024u32).into())
        .stream_receive_window((128 * 1024u32).into())
        .max_idle_timeout(Some(Duration::from_secs(6).try_into().unwrap()))
        .datagram_receive_buffer_size(None);
    Arc::new(cfg)
}

pub fn bind_udp_socket(addr: SocketAddr) -> Result<std::net::UdpSocket> {
    let domain = Domain::for_address(addr);
    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    if addr.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    socket.bind(&addr.into())?;
    Ok(socket.into())
}

pub fn bind_tcp_listener(addr: SocketAddr) -> Result<TcpListener> {
    let domain = Domain::for_address(addr);
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    if addr.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    #[cfg(unix)]
    socket.set_reuse_address(true)?;
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    socket.listen(16)?;
    Ok(TcpListener::from_std(socket.into())?)
}

async fn write_frame(out: &mut (impl AsyncWrite + Unpin), data: &[u8]) -> Result<()> {
    let mut frame = Vec::with_capacity(data.len() + 4);
    frame.extend_from_slice(&(data.len() as u32).to_be_bytes());
    frame.extend_from_slice(data);
    out.write_all(&frame).await?;
    Ok(())
}

async fn read_frame(input: &mut (impl AsyncRead + Unpin), limit: usize) -> Result<Vec<u8>> {
    let size = input.read_u32().await? as usize;
    ensure!(size <= limit, "Peer message too large");
    let mut buf = vec![0; size];
    input.read_exact(&mut buf).await?;
    Ok(buf)
}

async fn exchange_pairing_cert(local: &[u8], socket: &mut TcpStream) -> Result<Vec<u8>> {
    socket.write_all(ALPN).await?;
    write_frame(socket, local).await?;
    let mut version = vec![0; ALPN.len()];
    socket.read_exact(&mut version).await?;
    if version == ALPN_V2 {
        bail!(TransportFailure::IncompatibleProtocol);
    }
    ensure!(version == ALPN, "Incompatible pairing protocol");
    let cert = read_frame(socket, MAX_CERT).await?;
    ensure!(local != cert, "Cannot pair with yourself");
    roots(&cert)?;
    Ok(cert)
}

/// Bounded TCP pairing server across one or more concrete local addresses.
/// Invalid inbound attempts are dropped without ending the pairing window.
pub struct PairServer {
    listeners: Vec<TcpListener>,
}

impl PairServer {
    pub fn bind(addrs: &[SocketAddr]) -> Result<Self> {
        ensure!(!addrs.is_empty(), "No permitted local address for pairing");
        let mut listeners = Vec::with_capacity(addrs.len());
        for &addr in addrs {
            listeners.push(bind_tcp_listener(addr)?);
        }
        Ok(Self { listeners })
    }

    pub fn local_addrs(&self) -> Vec<SocketAddr> {
        self.listeners
            .iter()
            .filter_map(|l| l.local_addr().ok())
            .collect()
    }

    pub async fn accept<F>(
        &self,
        local_cert: &[u8],
        allow_remote: F,
    ) -> Result<(Vec<u8>, SocketAddr, SocketAddr)>
    where
        F: Fn(SocketAddr, SocketAddr) -> bool,
    {
        loop {
            let (mut socket, remote, local) = accept_any(&self.listeners).await?;
            if !allow_remote(remote, local) {
                continue;
            }
            match timeout(HANDSHAKE, exchange_pairing_cert(local_cert, &mut socket)).await {
                Ok(Ok(cert)) => return Ok((cert, remote, local)),
                Ok(Err(e)) => {
                    if let Some(TransportFailure::IncompatibleProtocol) =
                        e.downcast_ref::<TransportFailure>()
                    {
                        return Err(e);
                    }
                    // Ignore malformed scanners without breaking the pairing window.
                }
                Err(_) => {}
            }
        }
    }
}

async fn accept_any(listeners: &[TcpListener]) -> Result<(TcpStream, SocketAddr, SocketAddr)> {
    use std::future::poll_fn;
    poll_fn(|cx| {
        for listener in listeners {
            match listener.poll_accept(cx) {
                std::task::Poll::Ready(Ok((stream, remote))) => {
                    let local = stream
                        .local_addr()
                        .or_else(|_| listener.local_addr())
                        .unwrap_or(remote);
                    return std::task::Poll::Ready(Ok((stream, remote, local)));
                }
                std::task::Poll::Ready(Err(e)) => return std::task::Poll::Ready(Err(e.into())),
                std::task::Poll::Pending => {}
            }
        }
        std::task::Poll::Pending
    })
    .await
}

pub async fn pair_dial(
    local: &[u8],
    local_bind: Option<SocketAddr>,
    remote: SocketAddr,
) -> Result<Vec<u8>> {
    let mut socket = timeout(HANDSHAKE, async {
        match local_bind {
            Some(bind) => {
                let sock = if bind.is_ipv4() {
                    TcpSocket::new_v4()?
                } else {
                    TcpSocket::new_v6()?
                };
                sock.bind(bind)?;
                sock.connect(remote).await
            }
            None => TcpStream::connect(remote).await,
        }
    })
    .await
    .map_err(|_| TransportFailure::Timeout)??;
    timeout(HANDSHAKE, exchange_pairing_cert(local, &mut socket))
        .await
        .map_err(|_| TransportFailure::Timeout)?
}

fn classify_crypto_code(code: u64) -> Option<TransportFailure> {
    if code == 0x100 + 120 {
        Some(TransportFailure::IncompatibleProtocol)
    } else if matches!(
        code,
        0x12a | 0x12b | 0x12c | 0x12d | 0x12e | 0x130 | 0x133 | 0x174
    ) {
        Some(TransportFailure::IdentityMismatch(
            "Peer certificate rejected".into(),
        ))
    } else {
        None
    }
}

fn classify_quinn_error(err: ConnectionError) -> TransportFailure {
    match err {
        ConnectionError::ConnectionClosed(frame) => {
            if let Some(failure) = classify_crypto_code(u64::from(frame.error_code)) {
                failure
            } else {
                TransportFailure::Other(format!("Connection closed by peer: {frame}"))
            }
        }
        ConnectionError::TransportError(err) => {
            if let Some(failure) = classify_crypto_code(u64::from(err.code)) {
                failure
            } else {
                TransportFailure::Other(err.to_string())
            }
        }
        ConnectionError::ApplicationClosed(frame) => {
            TransportFailure::Other(format!("Peer closed connection: {frame}"))
        }
        ConnectionError::TimedOut => TransportFailure::Timeout,
        ConnectionError::LocallyClosed => TransportFailure::Closed,
        other => TransportFailure::Other(other.to_string()),
    }
}

fn check_alpn_and_pin(conn: &Connection, pin: &[u8]) -> Result<()> {
    if let Some(data) = conn
        .handshake_data()
        .and_then(|d| d.downcast::<HandshakeData>().ok())
    {
        match data.protocol.as_deref() {
            Some(p) if p == ALPN => {}
            Some(p) if p == ALPN_V2 => bail!(TransportFailure::IncompatibleProtocol),
            _ => bail!(TransportFailure::IncompatibleProtocol),
        }
    }
    verify_pin(conn, pin)
}

fn verify_pin(conn: &Connection, pin: &[u8]) -> Result<()> {
    let identity = conn
        .peer_identity()
        .ok_or_else(|| TransportFailure::IdentityMismatch("Missing peer identity".into()))?;
    let chain = identity
        .downcast::<Vec<CertificateDer<'static>>>()
        .ok()
        .ok_or_else(|| TransportFailure::IdentityMismatch("Invalid peer identity".into()))?;
    if chain.len() != 1 || chain[0].as_ref() != pin {
        bail!(TransportFailure::IdentityMismatch(
            "Peer certificate changed".into()
        ));
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub struct PeerIntroInfo {
    pub name: String,
    pub path: PathKind,
    pub allow_internet: bool,
    pub can_receive: bool,
}

pub struct DialedAttempt {
    endpoint: Endpoint,
    connection: Connection,
    tx: quinn::SendStream,
    rx: quinn::RecvStream,
    pub attempt_nonce: [u8; 16],
    pub local: SocketAddr,
    pub remote: SocketAddr,
    pub peer: PeerIntroInfo,
}

impl DialedAttempt {
    pub async fn select(mut self) -> Result<Link> {
        let nonce = self.attempt_nonce;
        timeout(HANDSHAKE, async {
            write_frame(&mut self.tx, &encode(&Control::Select(nonce))?).await?;
            let reply: Control = decode(&read_frame(&mut self.rx, MAX_PACKET).await?)?;
            match reply {
                Control::Selected(echo) if echo == nonce => Ok(()),
                Control::Stop(_) => bail!(TransportFailure::Closed),
                _ => bail!(TransportFailure::ProtocolViolation(
                    "Unexpected selection response".into()
                )),
            }
        })
        .await
        .map_err(|_| TransportFailure::Timeout)??;
        Ok(Link::new(
            Some(self.endpoint),
            self.connection,
            self.tx,
            self.rx,
        ))
    }

    pub fn cancel(self) {
        self.connection.close(0u32.into(), b"cancelled");
    }
}

/// Endpoint addresses and local capabilities for dialing an outbound handshake.
pub struct DialTarget {
    pub local_bind: SocketAddr,
    pub remote: SocketAddr,
    pub local_name: String,
    pub path: PathKind,
    pub allow_internet: bool,
    pub can_receive: bool,
}

pub async fn dial_intro(
    identity: &Identity,
    pin: &[u8],
    target: DialTarget,
) -> Result<DialedAttempt> {
    let mut attempt_nonce = [0u8; 16];
    getrandom::fill(&mut attempt_nonce)
        .map_err(|_| anyhow::anyhow!("Random generator unavailable"))?;
    let std_sock = bind_udp_socket(target.local_bind)?;
    let local_bound = std_sock.local_addr()?;
    let endpoint = Endpoint::new(
        EndpointConfig::default(),
        None,
        std_sock,
        Arc::new(TokioRuntime),
    )?;
    let connecting = endpoint.connect_with(identity.client(pin)?, target.remote, NAME)?;
    let connection = timeout(HANDSHAKE, connecting)
        .await
        .map_err(|_| TransportFailure::Timeout)?
        .map_err(classify_quinn_error)?;
    check_alpn_and_pin(&connection, pin)?;

    let local_ip = connection.local_ip().unwrap_or_else(|| local_bound.ip());
    let local_addr = SocketAddr::new(local_ip, local_bound.port());
    let remote_addr = connection.remote_address();

    let (tx, rx, peer) = timeout(HANDSHAKE, async {
        let (mut tx, mut rx) = connection.open_bi().await?;
        let intro = Control::Intro {
            revision: PROTOCOL_REVISION,
            attempt_nonce,
            name: target.local_name,
            path: target.path,
            allow_internet: target.allow_internet,
            can_receive: target.can_receive,
        };
        write_frame(&mut tx, &encode(&intro)?).await?;
        let reply: Control = decode(&read_frame(&mut rx, MAX_PACKET).await?)?;
        let Control::Intro {
            revision,
            attempt_nonce: echo,
            name,
            path: peer_path,
            allow_internet: peer_internet,
            can_receive: peer_receive,
        } = reply
        else {
            bail!(TransportFailure::ProtocolViolation(
                "Expected peer Intro".into()
            ));
        };
        if revision != PROTOCOL_REVISION {
            bail!(TransportFailure::IncompatibleProtocol);
        }
        if echo != attempt_nonce {
            bail!(TransportFailure::ProtocolViolation(
                "Attempt nonce mismatch".into()
            ));
        }
        if peer_path != target.path {
            bail!(TransportFailure::PathRejected(
                "Inconsistent path reported by peer".into()
            ));
        }
        Ok::<_, anyhow::Error>((
            tx,
            rx,
            PeerIntroInfo {
                name,
                path: peer_path,
                allow_internet: peer_internet,
                can_receive: peer_receive,
            },
        ))
    })
    .await
    .map_err(|_| TransportFailure::Timeout)??;

    Ok(DialedAttempt {
        endpoint,
        connection,
        tx,
        rx,
        attempt_nonce,
        local: local_addr,
        remote: remote_addr,
        peer,
    })
}

pub struct InboundSelection {
    connection: Connection,
    tx: quinn::SendStream,
    rx: quinn::RecvStream,
    pub attempt_nonce: [u8; 16],
    pub remote: SocketAddr,
    pub local: SocketAddr,
    pub peer: PeerIntroInfo,
}

impl InboundSelection {
    pub async fn accept(mut self) -> Result<Link> {
        let nonce = self.attempt_nonce;
        timeout(HANDSHAKE, async {
            write_frame(&mut self.tx, &encode(&Control::Selected(nonce))?).await
        })
        .await
        .map_err(|_| TransportFailure::Timeout)??;
        Ok(Link::new(None, self.connection, self.tx, self.rx))
    }

    pub fn reject(mut self, reason: PeerStopReason) {
        let conn = self.connection.clone();
        tokio::spawn(async move {
            if let Ok(bytes) = encode(&Control::Stop(reason)) {
                let _ = timeout(
                    Duration::from_millis(200),
                    write_frame(&mut self.tx, &bytes),
                )
                .await;
            }
            conn.close(0u32.into(), b"rejected");
        });
    }
}

pub enum ListenerEvent {
    Selection(InboundSelection),
    Rejected {
        remote: SocketAddr,
        failure: TransportFailure,
    },
}

pub struct SessionListener {
    endpoints: Vec<Endpoint>,
    tasks: JoinSet<()>,
    rx: mpsc::Receiver<ListenerEvent>,
}

impl SessionListener {
    pub fn bind<F>(
        identity: &Identity,
        pin: &[u8],
        addrs: &[SocketAddr],
        local_name: String,
        allow_internet: bool,
        can_receive: bool,
        validate_path: F,
    ) -> Result<Self>
    where
        F: Fn(SocketAddr, SocketAddr) -> Option<PathKind> + Send + Sync + 'static,
    {
        ensure!(!addrs.is_empty(), "No permitted local address to listen on");
        let server_cfg = identity.server(pin)?;
        let pin = Arc::<[u8]>::from(pin.to_vec());
        let local_name = Arc::<str>::from(local_name);
        let validate_path = Arc::new(validate_path);
        let pending_slots = Arc::new(Semaphore::new(MAX_PENDING_HANDSHAKES));
        let (tx, rx) = mpsc::channel(32);
        let mut endpoints = Vec::with_capacity(addrs.len());
        let mut tasks = JoinSet::new();

        for &addr in addrs {
            let std_sock = bind_udp_socket(addr)?;
            let bound = std_sock.local_addr()?;
            let endpoint = Endpoint::new(
                EndpointConfig::default(),
                Some(server_cfg.clone()),
                std_sock,
                Arc::new(TokioRuntime),
            )?;
            endpoints.push(endpoint.clone());

            let tx = tx.clone();
            let pin = pin.clone();
            let local_name = local_name.clone();
            let validate_path = validate_path.clone();
            let pending_slots = pending_slots.clone();

            tasks.spawn(async move {
                let mut active = JoinSet::new();
                while let Some(incoming) = endpoint.accept().await {
                    let Ok(permit) = pending_slots.clone().try_acquire_owned() else {
                        incoming.refuse();
                        continue;
                    };
                    let remote = incoming.remote_address();
                    let tx = tx.clone();
                    let pin = pin.clone();
                    let local_name = local_name.clone();
                    let validate_path = validate_path.clone();
                    active.spawn(async move {
                        let _permit = permit;
                        match handle_incoming(
                            incoming,
                            bound,
                            &pin,
                            &local_name,
                            allow_internet,
                            can_receive,
                            &*validate_path,
                        )
                        .await
                        {
                            Ok(sel) => {
                                let _ = tx.send(ListenerEvent::Selection(sel)).await;
                            }
                            Err(failure) => {
                                let _ = tx.send(ListenerEvent::Rejected { remote, failure }).await;
                            }
                        }
                    });
                }
            });
        }

        Ok(Self {
            endpoints,
            tasks,
            rx,
        })
    }

    pub fn local_addrs(&self) -> Vec<SocketAddr> {
        self.endpoints
            .iter()
            .filter_map(|e| e.local_addr().ok())
            .collect()
    }

    pub async fn next(&mut self) -> Option<ListenerEvent> {
        self.rx.recv().await
    }
}

impl Drop for SessionListener {
    fn drop(&mut self) {
        for ep in &self.endpoints {
            ep.set_server_config(None);
        }
        self.tasks.abort_all();
    }
}

async fn handle_incoming(
    incoming: quinn::Incoming,
    bound: SocketAddr,
    pin: &[u8],
    local_name: &str,
    allow_internet: bool,
    can_receive: bool,
    validate_path: &(dyn Fn(SocketAddr, SocketAddr) -> Option<PathKind> + Send + Sync),
) -> std::result::Result<InboundSelection, TransportFailure> {
    let conn = timeout(HANDSHAKE, incoming)
        .await
        .map_err(|_| TransportFailure::Timeout)?
        .map_err(classify_quinn_error)?;
    if let Err(err) = check_alpn_and_pin(&conn, pin) {
        conn.close(0u32.into(), b"rejected");
        if let Some(failure) = err.downcast_ref::<TransportFailure>() {
            return Err(failure.clone());
        }
        return Err(TransportFailure::IdentityMismatch(err.to_string()));
    }
    let remote = conn.remote_address();
    let local = SocketAddr::new(conn.local_ip().unwrap_or_else(|| bound.ip()), bound.port());
    let Some(expected_path) = validate_path(remote, local) else {
        conn.close(0u32.into(), b"policy");
        return Err(TransportFailure::PathRejected(
            "Remote address outside permitted scope".into(),
        ));
    };

    let res = timeout(HANDSHAKE, async {
        let (mut tx, mut rx) = conn
            .accept_bi()
            .await
            .map_err(|e| TransportFailure::Other(e.to_string()))?;
        let first_bytes = read_frame(&mut rx, MAX_PACKET)
            .await
            .map_err(|e| TransportFailure::ProtocolViolation(e.to_string()))?;
        let first: Control =
            decode(&first_bytes).map_err(|e| TransportFailure::ProtocolViolation(e.to_string()))?;
        let Control::Intro {
            revision,
            attempt_nonce,
            name,
            path,
            allow_internet: peer_internet,
            can_receive: peer_receive,
        } = first
        else {
            return Err(TransportFailure::ProtocolViolation(
                "Expected Intro message".into(),
            ));
        };
        if revision != PROTOCOL_REVISION {
            return Err(TransportFailure::IncompatibleProtocol);
        }
        if path != expected_path {
            return Err(TransportFailure::PathRejected(
                "Peer path does not match observed interface".into(),
            ));
        }
        let reply = Control::Intro {
            revision: PROTOCOL_REVISION,
            attempt_nonce,
            name: local_name.to_string(),
            path: expected_path,
            allow_internet,
            can_receive,
        };
        let encoded = encode(&reply).map_err(|e| TransportFailure::Other(e.to_string()))?;
        write_frame(&mut tx, &encoded)
            .await
            .map_err(|e| TransportFailure::Other(e.to_string()))?;

        // Wait for dialer's Select within the bounded selection deadline.
        let select_bytes = read_frame(&mut rx, MAX_PACKET)
            .await
            .map_err(|e| TransportFailure::ProtocolViolation(e.to_string()))?;
        let select_msg: Control = decode(&select_bytes)
            .map_err(|e| TransportFailure::ProtocolViolation(e.to_string()))?;
        match select_msg {
            Control::Select(sel) if sel == attempt_nonce => Ok(InboundSelection {
                connection: conn.clone(),
                tx,
                rx,
                attempt_nonce,
                remote,
                local,
                peer: PeerIntroInfo {
                    name,
                    path: expected_path,
                    allow_internet: peer_internet,
                    can_receive: peer_receive,
                },
            }),
            Control::Select(_) => Err(TransportFailure::ProtocolViolation(
                "Selection nonce mismatch".into(),
            )),
            Control::Intro { .. } => Err(TransportFailure::ProtocolViolation(
                "Duplicate Intro".into(),
            )),
            _ => Err(TransportFailure::ProtocolViolation(
                "Unexpected message before selection".into(),
            )),
        }
    })
    .await;

    match res {
        Ok(Ok(selection)) => Ok(selection),
        Ok(Err(err)) => {
            conn.close(0u32.into(), b"protocol");
            Err(err)
        }
        Err(_) => {
            conn.close(0u32.into(), b"timeout");
            Err(TransportFailure::Timeout)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn udp_loopback() -> SocketAddr {
        std::net::UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
    }

    #[tokio::test]
    async fn out_of_band_pins_and_mutual_tls_v3() -> Result<()> {
        let a = Identity::generate()?;
        let b = Identity::generate()?;
        assert_eq!(fingerprint(&a.cert).len(), 64);
        let pair_server = PairServer::bind(&["127.0.0.1:0".parse()?])?;
        let pair_addr = pair_server.local_addrs()[0];
        let (ours, theirs) = tokio::join!(biased;
            pair_server.accept(&a.cert, |_, _| true),
            pair_dial(&b.cert, None, pair_addr));
        assert_eq!(ours?.0, b.cert);
        assert_eq!(theirs?, a.cert);

        let listen_addr = udp_loopback();
        let mut listener = SessionListener::bind(
            &a,
            &b.cert,
            &[listen_addr],
            "Alpha".into(),
            false,
            true,
            |_, _| Some(PathKind::Lan),
        )?;
        let bound = listener.local_addrs()[0];
        let attempt = dial_intro(
            &b,
            &a.cert,
            DialTarget {
                local_bind: "127.0.0.1:0".parse()?,
                remote: bound,
                local_name: "Beta".into(),
                path: PathKind::Lan,
                allow_internet: false,
                can_receive: true,
            },
        )
        .await?;
        assert_eq!(attempt.peer.name, "Alpha");
        let (client_res, server_res) = tokio::join!(attempt.select(), async {
            let Some(ListenerEvent::Selection(sel)) = listener.next().await else {
                bail!("expected selection event");
            };
            assert_eq!(sel.peer.name, "Beta");
            sel.accept().await
        });
        let client = client_res?;
        let mut server = server_res?;
        client.send(Message::Control(Control::PresencePing(123)))?;
        assert!(matches!(
            timeout(HANDSHAKE, server.next()).await??,
            Message::Control(Control::PresencePing(123))
        ));
        drop(client);
        assert!(timeout(HANDSHAKE, server.next()).await?.is_err());
        Ok(())
    }

    #[tokio::test]
    async fn invalid_inbound_handshake_does_not_stop_listener() -> Result<()> {
        let a = Identity::generate()?;
        let b = Identity::generate()?;
        let c = Identity::generate()?;
        let mut listener = SessionListener::bind(
            &a,
            &b.cert,
            &[udp_loopback()],
            "Alpha".into(),
            false,
            true,
            |_, _| Some(PathKind::Lan),
        )?;
        let bound = listener.local_addrs()[0];
        // Wrong client identity C tries to dial A.
        let bad = dial_intro(
            &c,
            &a.cert,
            DialTarget {
                local_bind: "127.0.0.1:0".parse()?,
                remote: bound,
                local_name: "Rogue".into(),
                path: PathKind::Lan,
                allow_internet: false,
                can_receive: true,
            },
        )
        .await;
        assert!(bad.is_err());
        let Some(ListenerEvent::Rejected { failure, .. }) =
            timeout(HANDSHAKE, listener.next()).await?
        else {
            panic!("expected rejection event");
        };
        assert!(
            matches!(failure, TransportFailure::IdentityMismatch(_)),
            "got {failure:?}"
        );

        // Valid paired peer B still connects cleanly on the same listener!
        let attempt = dial_intro(
            &b,
            &a.cert,
            DialTarget {
                local_bind: "127.0.0.1:0".parse()?,
                remote: bound,
                local_name: "Beta".into(),
                path: PathKind::Lan,
                allow_internet: false,
                can_receive: true,
            },
        )
        .await?;
        let (client_res, server_res) = tokio::join!(attempt.select(), async {
            let Some(ListenerEvent::Selection(sel)) = listener.next().await else {
                bail!("expected valid peer selection after rogue attempt");
            };
            sel.accept().await
        });
        assert!(client_res.is_ok());
        assert!(server_res.is_ok());
        Ok(())
    }

    #[tokio::test]
    async fn detects_v2_alpn_as_incompatible_protocol() -> Result<()> {
        let a = Identity::generate()?;
        let b = Identity::generate()?;
        let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(
            WebPkiClientVerifier::builder_with_provider(
                Arc::new(roots(&b.cert)?),
                Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
            )
            .build()?,
        )
        .with_single_cert(vec![a.cert.clone().into()], a.key.clone_key())?;
        tls.alpn_protocols = vec![ALPN_V2.into()];
        let server_cfg =
            quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls)?));
        let endpoint = Endpoint::server(server_cfg, udp_loopback())?;
        let bound = endpoint.local_addr()?;
        let accept_task = tokio::spawn(async move {
            if let Some(inc) = endpoint.accept().await {
                let _ = inc.await;
            }
        });
        let res = dial_intro(
            &b,
            &a.cert,
            DialTarget {
                local_bind: "127.0.0.1:0".parse()?,
                remote: bound,
                local_name: "Beta".into(),
                path: PathKind::Lan,
                allow_internet: false,
                can_receive: true,
            },
        )
        .await;
        let Err(err) = res else {
            panic!("expected v2 rejection");
        };
        assert_eq!(
            err.downcast_ref::<TransportFailure>(),
            Some(&TransportFailure::IncompatibleProtocol)
        );
        let _ = accept_task.await;
        Ok(())
    }
}
