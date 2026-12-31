// Permission is hereby granted, free of charge, to any person obtaining a
// copy of this software and associated documentation files (the "Software"),
// to deal in the Software without restriction, including without limitation
// the rights to use, copy, modify, merge, publish, distribute, sublicense,
// and/or sell copies of the Software, and to permit persons to whom the
// Software is furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in
// all copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS
// OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
// FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
// DEALINGS IN THE SOFTWARE.

use crate::{
    crypto::{base64_encode, sha256::Sha256, SigningPrivateKey, SigningPublicKey},
    error::Error,
    i2cp::I2cpPayload,
    primitives::{DatagramFlags, Destination, Mapping, OfflineSignature},
    protocol::{is_valid_raw_protocol, Protocol},
    runtime::Runtime,
    sam::parser::{SamVersion, SessionKind},
};

use bytes::{BufMut, Bytes, BytesMut};
use hashbrown::HashMap;
use nom::bytes::complete::take;
use thingbuf::mpsc::Sender;

use alloc::{borrow::Cow, format, string::String, vec::Vec};
use core::marker::PhantomData;

/// Logging target for the file.
const LOG_TARGET: &str = "emissary::datagram";

/// Datagram listener.
#[derive(Debug, Clone)]
struct DatagramListener {
    /// Session kind which determines how the received payload is framed for the client.
    kind: SessionKind,

    /// I2CP protocol number. `0` means any protocol.
    protocol: u8,

    /// Local destination port. `0` means any port.
    port: u16,

    /// Client UDP port to which received datagrams are forwarded.
    udp_port: u16,

    /// Whether raw datagrams are prefixed with protocol and port information.
    header: bool,
}

/// Datagram manager.
pub struct DatagramManager<R: Runtime> {
    /// TX channel which can be used to send datagrams to clients.
    datagram_tx: Sender<(u16, Vec<u8>)>,

    /// Local destination.
    destination: Destination,

    /// Local destination SHA256 hash.
    destination_hash: [u8; 32],

    /// Listeners keyed by `(protocol, destination port)`.
    listeners: HashMap<(u8, u16), DatagramListener>,

    /// Whether the negotiated SAM version includes port information in forwarded datagrams.
    send_ports: bool,

    /// Signing key.
    signing_key: SigningPrivateKey,

    /// Marker for `Runtime`
    _runtime: PhantomData<R>,
}

impl<R: Runtime> DatagramManager<R> {
    /// Create new [`DatagramManager`].
    pub fn new(
        destination: Destination,
        datagram_tx: Sender<(u16, Vec<u8>)>,
        options: HashMap<String, String>,
        signing_key: SigningPrivateKey,
        kind: SessionKind,
        version: SamVersion,
    ) -> Self {
        let send_ports = matches!(version, SamVersion::V32 | SamVersion::V33);
        let mut manager = Self {
            destination_hash: Sha256::new().update(&*destination).finalize_new(),
            datagram_tx,
            destination,
            listeners: HashMap::new(),
            send_ports,
            signing_key,
            _runtime: Default::default(),
        };

        if !core::matches!(kind, SessionKind::Primary | SessionKind::Stream)
            && options.contains_key("PORT")
        {
            if let Ok(listener) = Self::parse_listener(kind, &options, send_ports, false) {
                manager.listeners.insert((listener.protocol, listener.port), listener);
            }
        }

        manager
    }

    /// Parse a listener from session options.
    fn parse_listener(
        kind: SessionKind,
        options: &HashMap<String, String>,
        send_ports: bool,
        sub_session: bool,
    ) -> Result<DatagramListener, ()> {
        let udp_port = options
            .get("PORT")
            .ok_or(())
            .and_then(|port| port.parse::<u16>().map_err(|_| ()))?;

        let (protocol, port) = match kind {
            SessionKind::Datagram => (
                Protocol::Datagram.as_u8(),
                if sub_session {
                    Self::parse_port(options, "LISTEN_PORT")
                        .or_else(|| Self::parse_port(options, "FROM_PORT"))
                        .unwrap_or(0)
                } else {
                    0
                },
            ),
            SessionKind::Datagram2 => (
                Protocol::Datagram2.as_u8(),
                if sub_session {
                    Self::parse_port(options, "LISTEN_PORT")
                        .or_else(|| Self::parse_port(options, "FROM_PORT"))
                        .unwrap_or(0)
                } else {
                    0
                },
            ),
            SessionKind::Anonymous => {
                let protocol = if sub_session {
                    let protocol = options
                        .get("LISTEN_PROTOCOL")
                        .or_else(|| options.get("PROTOCOL"))
                        .map(|protocol| protocol.parse::<u8>().map_err(|_| ()))
                        .transpose()?
                        .unwrap_or(Protocol::Anonymous.as_u8());

                    if !is_valid_raw_protocol(protocol) {
                        return Err(());
                    }

                    protocol
                } else {
                    0
                };

                let port = if sub_session {
                    Self::parse_port(options, "LISTEN_PORT")
                        .or_else(|| Self::parse_port(options, "FROM_PORT"))
                        .unwrap_or(0)
                } else {
                    0
                };

                (protocol, port)
            }
            _ => return Err(()),
        };

        let header = send_ports
            && options
                .get("HEADER")
                .is_some_and(|value| value.parse::<bool>().unwrap_or(false));

        Ok(DatagramListener {
            kind,
            protocol,
            port,
            udp_port,
            header,
        })
    }

    /// Parse an optional `u16` option.
    fn parse_port(options: &HashMap<String, String>, key: &str) -> Option<u16> {
        options.get(key).and_then(|port| port.parse::<u16>().ok())
    }

    /// Find the most specific listener for an incoming datagram.
    fn find_listener(&self, protocol: u8, port: u16) -> Option<&DatagramListener> {
        self.listeners
            .get(&(protocol, port))
            .or_else(|| (port != 0).then(|| self.listeners.get(&(protocol, 0))).flatten())
            .or_else(|| (protocol != 0).then(|| self.listeners.get(&(0, port))).flatten())
            .or_else(|| (protocol != 0 && port != 0).then(|| self.listeners.get(&(0, 0))).flatten())
    }

    /// Make anonymous datagram.
    #[inline]
    pub fn make_anonymous(&mut self, datagram: Vec<u8>) -> Bytes {
        Bytes::from(datagram)
    }

    /// Make repliable datagram.
    pub fn make_datagram(&mut self, datagram: Vec<u8>) -> Bytes {
        let signature = self.signing_key.sign(&datagram);

        let mut out = BytesMut::with_capacity(
            self.destination.serialized_len() + signature.len() + datagram.len(),
        );
        out.put_slice(&self.destination);
        out.put_slice(&signature);
        out.put_slice(&datagram);

        out.freeze()
    }

    /// Make repliable datagram2.
    pub fn make_datagram2(
        &mut self,
        payload: Vec<u8>,
        destination_hash: &[u8],
        options: Option<Mapping>,
    ) -> Bytes {
        // TODO datagram2: support sessions with offline_signature
        let flags = DatagramFlags::new_v2(options, false).serialize();

        let mut out = BytesMut::with_capacity(
            self.destination.serialized_len()
                + flags.len()
                + payload.len()
                + self.signing_key.signature_len(),
        );

        out.put_slice(&self.destination);

        // start of signed data
        let signed_data_start = out.len();

        out.put_slice(destination_hash);
        //TODO datagram2: write offsig data
        //out.put_slice(&self.offsig_expiration_date);
        //out.put_slice(&self.transient_key);
        //out.put_slice(&self.offline_signature);
        out.put_slice(&flags);
        out.put_slice(&payload);
        // end of signed data

        let signature = self.signing_key.sign(&out[signed_data_start..]);

        // remove destination hash from message
        out.truncate(signed_data_start);
        out.put_slice(&flags);
        out.put_slice(&payload);
        out.put_slice(&signature);

        out.freeze()
    }

    /// Handle inbound datagram.
    pub fn on_datagram(&self, payload: I2cpPayload) -> crate::Result<()> {
        let I2cpPayload {
            dst_port,
            payload,
            protocol,
            src_port,
        } = payload;

        if protocol == Protocol::Streaming.as_u8() {
            return Err(Error::InvalidState);
        }

        let Some(listener) = self.find_listener(protocol, dst_port) else {
            tracing::warn!(
                target: LOG_TARGET,
                ?protocol,
                ?dst_port,
                "no datagram listener for protocol and destination port",
            );
            return Err(Error::InvalidState);
        };

        let udp_port = listener.udp_port;

        let out = match listener.kind {
            SessionKind::Datagram => {
                let (rest, destination) =
                    Destination::parse_frame(&payload).map_err(|_| Error::InvalidData)?;
                let (rest, signature) =
                    take::<_, _, ()>(destination.verifying_key().signature_len())(rest)
                        .map_err(|_| Error::InvalidData)?;

                match destination.verifying_key() {
                    SigningPublicKey::DsaSha1(_) => return Err(Error::NotSupported),
                    verifying_key => verifying_key.verify(rest, signature)?,
                }

                let info = if self.send_ports {
                    format!(
                        "{} FROM_PORT={src_port} TO_PORT={dst_port}
",
                        base64_encode(&*destination)
                    )
                } else {
                    format!(
                        "{}
",
                        base64_encode(&*destination)
                    )
                };

                let mut out = BytesMut::with_capacity(info.len() + rest.len());
                out.put_slice(info.as_bytes());
                out.put_slice(rest);

                out.to_vec()
            }
            SessionKind::Datagram2 => {
                let (rest, destination) =
                    Destination::parse_frame(&payload).map_err(|_| Error::InvalidData)?;

                let (rest, flags) =
                    DatagramFlags::parse_frame(rest).map_err(|_| Error::InvalidData)?;

                let (_options, has_offsig) = match flags {
                    DatagramFlags::V2 {
                        options,
                        has_offsig,
                    } => (options, has_offsig),
                    _ => return Err(Error::InvalidData),
                };

                let (rest, verifying_key) = if has_offsig {
                    let (rest, offsig) =
                        OfflineSignature::parse_frame::<R>(rest, destination.verifying_key())
                            .map_err(|_| Error::InvalidData)?;

                    (rest, Cow::Owned(offsig))
                } else {
                    (rest, Cow::Borrowed(destination.verifying_key()))
                };

                // allocate enough memory to store signed data and final output.
                let signed_data = &payload[self.destination.len()
                    ..payload.len() - self.destination.len() - verifying_key.signature_len()];

                // signed data = self destination hash + datagram2 content from flags to signature
                let mut out =
                    BytesMut::with_capacity(signed_data.len() + self.destination_hash.len());

                out.put_slice(&self.destination_hash);
                out.put_slice(signed_data);

                // verify signature
                let (signature, payload) =
                    take::<_, _, ()>(rest.len() - verifying_key.signature_len())(rest)
                        .map_err(|_| Error::InvalidData)?;

                match verifying_key.as_ref() {
                    SigningPublicKey::DsaSha1(_) => return Err(Error::NotSupported),
                    verifying_key => verifying_key.verify(&out, signature)?,
                }

                out.clear();

                let info = if self.send_ports {
                    format!(
                        "{} FROM_PORT={src_port} TO_PORT={dst_port}
",
                        base64_encode(&*destination)
                    )
                } else {
                    format!(
                        "{}
",
                        base64_encode(&*destination)
                    )
                };

                out.put_slice(info.as_bytes());
                out.put_slice(payload);

                out.to_vec()
            }
            SessionKind::Anonymous => {
                let mut out = BytesMut::new();

                if listener.header {
                    let info = format!(
                        "PROTOCOL={protocol} FROM_PORT={src_port} TO_PORT={dst_port}
"
                    );
                    out.put_slice(info.as_bytes());
                }

                out.put_slice(&payload);
                out.to_vec()
            }
            _ => return Err(Error::InvalidState),
        };

        let _ = self.datagram_tx.try_send((udp_port, out));
        Ok(())
    }

    /// Attempt to add a datagram listener for a sub-session.
    ///
    /// The listener is keyed by its `(protocol, listen port)` pair. An existing listener with the
    /// same pair is rejected.
    pub fn add_listener(
        &mut self,
        kind: SessionKind,
        options: &HashMap<String, String>,
    ) -> Result<(), ()> {
        let listener = Self::parse_listener(kind, options, self.send_ports, true)?;

        if self.listeners.contains_key(&(listener.protocol, listener.port)) {
            let protocol = listener.protocol;
            let port = listener.port;
            tracing::warn!(
                target: LOG_TARGET,
                ?protocol,
                ?port,
                "listener for the specified protocol and destination port already exists",
            );
            return Err(());
        }

        self.listeners.insert((listener.protocol, listener.port), listener);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::mock::MockRuntime;
    use thingbuf::mpsc::channel;

    fn manager(
        kind: SessionKind,
        options: HashMap<String, String>,
    ) -> (
        DatagramManager<MockRuntime>,
        thingbuf::mpsc::Receiver<(u16, Vec<u8>)>,
    ) {
        let (destination, signing_key) = Destination::random();
        let (tx, rx) = channel(16);

        (
            DatagramManager::<MockRuntime>::new(
                destination,
                tx,
                options,
                signing_key,
                kind,
                SamVersion::V32,
            ),
            rx,
        )
    }

    #[test]
    fn create_datagram_session() {
        let (manager, _rx) = manager(
            SessionKind::Datagram,
            HashMap::from_iter([("PORT".to_string(), "8888".to_string())]),
        );

        let listener = manager.listeners.get(&(17, 0)).unwrap();
        assert_eq!(listener.udp_port, 8888);
        assert_eq!(listener.protocol, 17);
        assert_eq!(listener.port, 0);
    }

    #[test]
    fn create_datagram_session_ignores_from_port_for_listener() {
        let (manager, _rx) = manager(
            SessionKind::Datagram,
            HashMap::from_iter([
                ("PORT".to_string(), "1337".to_string()),
                ("FROM_PORT".to_string(), "8889".to_string()),
            ]),
        );

        let listener = manager.listeners.get(&(17, 0)).unwrap();
        assert_eq!(listener.udp_port, 1337);
    }

    #[test]
    fn create_raw_session_listens_on_any_protocol() {
        let (manager, _rx) = manager(
            SessionKind::Anonymous,
            HashMap::from_iter([
                ("PORT".to_string(), "1337".to_string()),
                ("PROTOCOL".to_string(), "222".to_string()),
            ]),
        );

        let listener = manager.listeners.get(&(0, 0)).unwrap();
        assert_eq!(listener.udp_port, 1337);
    }

    #[test]
    fn create_primary_session() {
        let (manager, _rx) = manager(SessionKind::Primary, HashMap::new());
        assert!(manager.listeners.is_empty());
    }

    #[test]
    fn receive_datagram_on_non_existent_port() {
        let (manager, _rx) = manager(SessionKind::Datagram, HashMap::new());

        match manager.on_datagram(I2cpPayload {
            dst_port: 0,
            payload: vec![1, 3, 3, 7],
            protocol: Protocol::Datagram.as_u8(),
            src_port: 0,
        }) {
            Err(Error::InvalidState) => {}
            _ => panic!("invalid result"),
        }
    }

    #[test]
    fn add_listener() {
        let (mut manager, _rx) = manager(SessionKind::Primary, HashMap::new());

        assert!(manager
            .add_listener(
                SessionKind::Datagram,
                &HashMap::from_iter([
                    ("PORT".to_string(), "2048".to_string()),
                    ("LISTEN_PORT".to_string(), "7777".to_string()),
                ]),
            )
            .is_ok());
        assert_eq!(manager.listeners.get(&(17, 7777)).unwrap().udp_port, 2048);
    }

    #[test]
    fn add_listener_with_default_port() {
        let (mut manager, _rx) = manager(SessionKind::Primary, HashMap::new());

        assert!(manager
            .add_listener(
                SessionKind::Datagram,
                &HashMap::from_iter([("PORT".to_string(), "2048".to_string())]),
            )
            .is_ok());
        assert_eq!(manager.listeners.get(&(17, 0)).unwrap().udp_port, 2048);
    }

    #[test]
    fn add_listener_invalid_port() {
        let (mut manager, _rx) = manager(SessionKind::Primary, HashMap::new());

        assert!(manager
            .add_listener(
                SessionKind::Datagram,
                &HashMap::from_iter([("PORT".to_string(), "hello, world".to_string())]),
            )
            .is_err());
    }

    #[test]
    fn add_listener_port_missing() {
        let (mut manager, _rx) = manager(SessionKind::Primary, HashMap::new());

        assert!(manager
            .add_listener(
                SessionKind::Datagram,
                &HashMap::from_iter([("FROM_PORT".to_string(), "1337".to_string())]),
            )
            .is_err());
    }

    #[test]
    fn add_listener_invalid_src_port() {
        let (mut manager, _rx) = manager(SessionKind::Primary, HashMap::new());

        assert!(manager
            .add_listener(
                SessionKind::Datagram,
                &HashMap::from_iter([
                    ("PORT".to_string(), "2048".to_string()),
                    ("FROM_PORT".to_string(), "hello, world".to_string()),
                ]),
            )
            .is_ok());
    }

    #[test]
    fn add_listener_same_pair_already_taken() {
        let (mut manager, _rx) = manager(SessionKind::Primary, HashMap::new());
        assert!(manager
            .add_listener(
                SessionKind::Datagram,
                &HashMap::from_iter([("PORT".to_string(), "1337".to_string())]),
            )
            .is_ok());

        assert!(manager
            .add_listener(
                SessionKind::Datagram,
                &HashMap::from_iter([("PORT".to_string(), "2048".to_string())]),
            )
            .is_err());
        assert_eq!(manager.listeners.get(&(17, 0)).unwrap().udp_port, 1337);
    }

    #[test]
    fn same_port_different_protocol_is_allowed() {
        let (mut manager, _rx) = manager(SessionKind::Primary, HashMap::new());

        assert!(manager
            .add_listener(
                SessionKind::Datagram,
                &HashMap::from_iter([("PORT".to_string(), "1337".to_string())]),
            )
            .is_ok());
        assert!(manager
            .add_listener(
                SessionKind::Anonymous,
                &HashMap::from_iter([
                    ("PORT".to_string(), "2048".to_string()),
                    ("LISTEN_PROTOCOL".to_string(), "18".to_string()),
                ]),
            )
            .is_ok());
        assert_eq!(manager.listeners.len(), 2);
    }

    #[test]
    fn raw_listener_prefixes_protocol_and_ports() {
        let (mut manager, rx) = manager(SessionKind::Primary, HashMap::new());
        assert!(manager
            .add_listener(
                SessionKind::Anonymous,
                &HashMap::from_iter([
                    ("PORT".to_string(), "2048".to_string()),
                    ("LISTEN_PROTOCOL".to_string(), "0".to_string()),
                    ("LISTEN_PORT".to_string(), "0".to_string()),
                    ("HEADER".to_string(), "true".to_string()),
                ]),
            )
            .is_ok());

        assert!(manager
            .on_datagram(I2cpPayload {
                dst_port: 7,
                payload: b"hello".to_vec(),
                protocol: 222,
                src_port: 5,
            })
            .is_ok());

        let (port, datagram) = rx.try_recv().unwrap();
        assert_eq!(port, 2048);
        assert_eq!(datagram, b"PROTOCOL=222 FROM_PORT=5 TO_PORT=7\nhello");
    }

    #[test]
    fn sam_3_1_datagram_omits_port_fields() {
        let (destination, signing_key) = Destination::random();
        let (tx, rx) = channel(16);
        let mut manager = DatagramManager::<MockRuntime>::new(
            destination,
            tx,
            HashMap::new(),
            signing_key,
            SessionKind::Primary,
            SamVersion::V31,
        );

        assert!(manager
            .add_listener(
                SessionKind::Anonymous,
                &HashMap::from_iter([
                    ("PORT".to_string(), "2048".to_string()),
                    ("LISTEN_PROTOCOL".to_string(), "0".to_string()),
                    ("HEADER".to_string(), "true".to_string()),
                ]),
            )
            .is_ok());
        assert!(manager
            .on_datagram(I2cpPayload {
                dst_port: 7,
                payload: b"hello".to_vec(),
                protocol: 222,
                src_port: 5,
            })
            .is_ok());

        let (_, datagram) = rx.try_recv().unwrap();
        assert_eq!(datagram, b"hello");
    }

    #[test]
    fn listener_precedence() {
        let (mut manager, _rx) = manager(SessionKind::Primary, HashMap::new());

        for (kind, protocol, port) in [
            (SessionKind::Anonymous, "18", "18"),
            (SessionKind::Datagram, "17", "17"),
            (SessionKind::Anonymous, "18", "0"),
            (SessionKind::Anonymous, "0", "17"),
            (SessionKind::Anonymous, "0", "0"),
        ] {
            let mut options = HashMap::from_iter([("PORT".to_string(), "1000".to_string())]);
            if kind == SessionKind::Anonymous {
                options.insert("LISTEN_PROTOCOL".to_string(), protocol.to_string());
            }
            options.insert("LISTEN_PORT".to_string(), port.to_string());
            assert!(manager.add_listener(kind, &options).is_ok());
        }

        fn id(listener: &DatagramListener) -> (u8, u16) {
            (listener.protocol, listener.port)
        }

        assert_eq!(id(manager.find_listener(17, 17).unwrap()), (17, 17));
        assert_eq!(id(manager.find_listener(222, 17).unwrap()), (0, 17));
        // protocol 18 matches the protocol+any-port listener before the any-protocol+port one
        assert_eq!(id(manager.find_listener(18, 17).unwrap()), (18, 0));
        assert_eq!(id(manager.find_listener(222, 99).unwrap()), (0, 0));
        assert_eq!(id(manager.find_listener(17, 18).unwrap()), (0, 0));
    }
}
