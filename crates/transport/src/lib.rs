mod link;
pub use link::{Link, Message};

use anyhow::{Context, Result, ensure};
use inputshare_protocol::{ALPN, Control, MAX_PACKET, decode, encode};
use quinn::{
    Connection, Endpoint, TransportConfig,
    crypto::rustls::{QuicClientConfig, QuicServerConfig},
};
use rustls::{
    RootCertStore,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
    server::WebPkiClientVerifier,
};
use sha2::{Digest, Sha256};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

const NAME: &str = "inputshare.local";
const MAX_CERT: usize = 4096;
const HANDSHAKE: Duration = Duration::from_secs(6);

pub fn fingerprint(cert: &[u8]) -> String {
    Sha256::digest(cert)
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect()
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
        tls.alpn_protocols = vec![ALPN.into()];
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
        tls.alpn_protocols = vec![ALPN.into()];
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
        .max_idle_timeout(Some(Duration::from_secs(4).try_into().unwrap()))
        .datagram_receive_buffer_size(None);
    Arc::new(cfg)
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

/// This unauthenticated exchange can only propose a public certificate.
/// Both users must compare fingerprints and pin the other certificate locally.
pub async fn pair(local: &[u8], remote: Option<SocketAddr>, bind: SocketAddr) -> Result<Vec<u8>> {
    let mut socket = if let Some(addr) = remote {
        timeout(HANDSHAKE, TcpStream::connect(addr)).await??
    } else {
        let server = TcpListener::bind(bind).await?;
        timeout(Duration::from_secs(90), server.accept()).await??.0
    };
    timeout(HANDSHAKE, async {
        socket.write_all(ALPN).await?;
        write_frame(&mut socket, local).await?;
        let mut version = vec![0; ALPN.len()];
        socket.read_exact(&mut version).await?;
        ensure!(version == ALPN, "Incompatible pairing protocol");
        let cert = read_frame(&mut socket, MAX_CERT).await?;
        ensure!(local != cert, "Cannot pair with yourself");
        roots(&cert)?;
        Ok(cert)
    })
    .await?
}

fn verify_pin(conn: &Connection, pin: &[u8]) -> Result<()> {
    let identity = conn.peer_identity().context("Missing peer identity")?;
    let chain = identity
        .downcast::<Vec<CertificateDer<'static>>>()
        .ok()
        .context("Invalid peer identity")?;
    ensure!(
        chain.len() == 1 && chain[0].as_ref() == pin,
        "Peer certificate changed"
    );
    Ok(())
}

pub async fn open(
    identity: &Identity,
    pin: &[u8],
    addr: SocketAddr,
    listen: bool,
    hello: Control,
) -> Result<(Link, Control)> {
    let (endpoint, connection) = if listen {
        let endpoint = Endpoint::server(identity.server(pin)?, addr)?;
        let incoming = timeout(Duration::from_secs(90), endpoint.accept())
            .await?
            .context("Listener closed")?;
        let conn = timeout(HANDSHAKE, incoming).await??;
        endpoint.set_server_config(None);
        (endpoint, conn)
    } else {
        let bind = if addr.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        let endpoint = Endpoint::client(bind.parse()?)?;
        let conn = timeout(
            HANDSHAKE,
            endpoint.connect_with(identity.client(pin)?, addr, NAME)?,
        )
        .await??;
        (endpoint, conn)
    };
    verify_pin(&connection, pin)?;
    timeout(HANDSHAKE, async move {
        let (mut tx, mut rx) = if listen {
            connection.accept_bi().await?
        } else {
            connection.open_bi().await?
        };
        write_frame(&mut tx, &encode(&hello)?).await?;
        let peer = decode(&read_frame(&mut rx, MAX_PACKET).await?)?;
        ensure!(
            matches!(peer, Control::Hello { .. }),
            "Missing peer greeting"
        );
        Ok((Link::new(endpoint, connection, tx, rx), peer))
    })
    .await?
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hello() -> Control {
        Control::Hello {
            name: "test".into(),
            devices: vec![],
        }
    }
    fn udp() -> SocketAddr {
        std::net::UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
    }

    #[tokio::test]
    async fn out_of_band_pins_and_mutual_tls() -> Result<()> {
        let a = Identity::generate()?;
        let b = Identity::generate()?;
        let addr = std::net::TcpListener::bind("127.0.0.1:0")?.local_addr()?;
        let (ours, theirs) =
            tokio::join!(biased; pair(&a.cert, None, addr), pair(&b.cert, Some(addr), addr));
        assert_eq!(ours?, b.cert);
        assert_eq!(theirs?, a.cert);
        let addr = udp();
        let (listener, client) = tokio::join!(biased;
            open(&a, &b.cert, addr, true, hello()),
            open(&b, &a.cert, addr, false, hello()));
        let (mut server, _) = listener?;
        let (client, _) = client?;
        client.send(Message::Control(Control::Ping(123)))?;
        assert!(matches!(
            timeout(HANDSHAKE, server.next()).await??,
            Message::Control(Control::Ping(123))
        ));
        drop(client);
        assert!(timeout(HANDSHAKE, server.next()).await?.is_err());
        Ok(())
    }

    #[tokio::test]
    async fn reject_unpaired_client_and_changed_server() -> Result<()> {
        let a = Identity::generate()?;
        let b = Identity::generate()?;
        let c = Identity::generate()?;
        for (server_pin, client_pin) in [(&c.cert, &a.cert), (&b.cert, &c.cert)] {
            let addr = udp();
            let (left, right) = tokio::join!(biased;
                open(&a, server_pin, addr, true, hello()),
                open(&b, client_pin, addr, false, hello()));
            assert!(left.is_err() && right.is_err());
        }
        Ok(())
    }
}
