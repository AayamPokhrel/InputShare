use anyhow::{Result, ensure};
use inputshare_core::{Device, Input, Layout, Route};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::borrow::Cow;

pub const ALPN: &[u8] = b"inputshare/2";
pub const PORT: u16 = 48736;
pub const MAX_PACKET: usize = 64 * 1024;

/// One bidirectional control stream. Route IDs in Request and Ready belong to
/// the recipient. Prepare, Active and Home name the sender's attachments.
#[derive(Serialize, Deserialize)]
pub enum Control {
    Hello {
        name: String,
        devices: Vec<Device>,
    },
    Offer(Device),
    Request {
        route: Route,
        forward: bool,
    },
    Prepare(Route),
    Ready(Route),
    Active(Route),
    Home(Route),
    Ping(u64),
    Pong(u64),
    Stop,
    Layout(Layout),
    CursorReady {
        revision: u64,
        ready: bool,
    },
    Cross {
        revision: u64,
        position: u16,
        routes: Vec<(Route, bool)>,
    },
    AcceptCross(bool),
    FinishCross(bool),
}

/// A reliable unidirectional stream per route revision.
#[derive(Serialize, Deserialize)]
pub struct Report {
    pub pulse: u64,
    pub route: Route,
    pub events: Vec<Input>,
}

pub fn encode(value: &impl Serialize) -> Result<Vec<u8>> {
    let bytes = postcard::to_stdvec(value)?;
    ensure!(bytes.len() <= MAX_PACKET, "packet too large");
    Ok(bytes)
}

/// Write a whole length-prefixed report in one pipe or stream write. Only
/// larger snapshots and greetings need a heap buffer.
pub fn frame<'a>(value: &impl Serialize, buffer: &'a mut [u8; 1024]) -> Result<Cow<'a, [u8]>> {
    match postcard::to_slice(value, &mut buffer[4..]) {
        Ok(bytes) => {
            let len = bytes.len();
            buffer[..4].copy_from_slice(&(len as u32).to_be_bytes());
            Ok(Cow::Borrowed(&buffer[..4 + len]))
        }
        Err(postcard::Error::SerializeBufferFull) => {
            let data = encode(value)?;
            let mut packet = Vec::with_capacity(data.len() + 4);
            packet.extend_from_slice(&(data.len() as u32).to_be_bytes());
            packet.extend_from_slice(&data);
            Ok(Cow::Owned(packet))
        }
        Err(e) => Err(e.into()),
    }
}

pub fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    ensure!(bytes.len() <= MAX_PACKET, "packet too large");
    let (value, rest) = postcard::take_from_bytes(bytes)?;
    ensure!(rest.is_empty(), "unexpected trailing bytes");
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn snapshots_and_small_packets_share_one_format() {
        for len in [1, 1020, 1024, 8192] {
            let bytes = vec![7u8; len];
            let mut buf = [0; 1024];
            let packet = frame(&bytes, &mut buf).unwrap();
            assert_eq!(
                u32::from_be_bytes(packet[..4].try_into().unwrap()) as usize,
                packet.len() - 4
            );
            assert_eq!(decode::<Vec<u8>>(&packet[4..]).unwrap(), bytes);
        }
    }
    #[test]
    fn route_encoding_and_frame_bounds() {
        let route = Route {
            id: 42,
            revision: 3,
        };
        let mut bytes = encode(&Control::Prepare(route)).unwrap();
        assert_eq!(bytes, [3, 42, 3]);
        assert!(matches!(decode(&bytes), Ok(Control::Prepare(r)) if r == route));
        bytes.push(0);
        assert!(decode::<Control>(&bytes).is_err());
        assert!(decode::<Report>(&[0; MAX_PACKET + 1]).is_err());
    }
}
