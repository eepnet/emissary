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
    crypto::{base32_decode, base64_decode, SigningPrivateKey},
    primitives::{Destination, DestinationId, Str},
    runtime::Runtime,
};

use hashbrown::HashMap;
use nom::{
    branch::alt,
    bytes::complete::{escaped, is_not, tag, take, take_while1},
    character::complete::{alpha1, alphanumeric1, char, multispace0},
    combinator::{map, opt, recognize},
    error::{make_error, ErrorKind},
    multi::{many0, many0_count},
    sequence::{delimited, pair, preceded, separated_pair, tuple},
    Err, IResult, Parser,
};
use rand::Rng;

use alloc::{
    borrow::ToOwned,
    boxed::Box,
    format,
    string::{String, ToString},
    sync::Arc,
    vec,
    vec::Vec,
};
use core::{fmt, marker::PhantomData, net::IpAddr};

/// Logging target for the file.
const LOG_TARGET: &str = "emissary::sam::parser";

/// ElGamal key length.
const ELGAMAL_KEY_LEN: usize = 256usize;

/// Parsed command.
///
/// Represent a command that had value form but isn't necessarily
/// a command that `yosemite` recognizes.
struct ParsedCommand<'a, R: Runtime> {
    /// Command
    ///
    /// Supported values: `HELLO`, `STATUS` and `STREAM`.
    command: &'a str,

    /// Original input.
    input: &'a str,

    /// Subcommand.
    ///
    /// Supported values: `REPLY` for `HELLO`, `STATUS` for `SESSION`/`STREAM`.
    subcommand: Option<&'a str>,

    /// Parsed key-value pairs.
    key_value_pairs: HashMap<&'a str, &'a str>,

    /// Marker for `Runtime.`
    _runtime: PhantomData<R>,
}

/// Session kind.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum SessionKind {
    /// Streaming.
    Stream,

    /// Repliable datagram.
    Datagram,

    /// Repliable datagram with replay prevention.
    Datagram2,

    /// Anonymous datagrams.
    Anonymous,

    /// Primary sessions.
    Primary,
}

/// Validated transport options for a SAM session or sub-session.
#[derive(Debug, PartialEq, Eq, Clone)]
pub struct SessionConfig {
    /// Session style.
    pub kind: SessionKind,

    /// Default I2CP source port for outbound traffic.
    pub from_port: u16,

    /// Default I2CP destination port for outbound traffic.
    pub to_port: u16,

    /// Default I2CP protocol number for outbound raw traffic, or the fixed style protocol.
    pub protocol: u8,

    /// Local I2CP port used for inbound traffic. `0` is a wildcard.
    pub listen_port: u16,

    /// Local I2CP protocol used for inbound raw traffic. `0` is a wildcard.
    pub listen_protocol: u8,

    /// Whether forwarded raw datagrams include a protocol/port header.
    pub header: bool,

    /// Client UDP port used for forwarded datagrams, if applicable.
    pub udp_port: Option<u16>,
}

impl SessionConfig {
    /// Parse and validate session transport options.
    pub fn from_options(
        kind: SessionKind,
        options: &HashMap<String, String>,
        sub_session: bool,
    ) -> Result<Self, ()> {
        let parse_u16 = |key: &str| -> Result<Option<u16>, ()> {
            options.get(key).map(|value| value.parse::<u16>().map_err(|_| ())).transpose()
        };
        let parse_u8 = |key: &str| -> Result<Option<u8>, ()> {
            options.get(key).map(|value| value.parse::<u8>().map_err(|_| ())).transpose()
        };
        let parse_bool = |key: &str| -> Result<Option<bool>, ()> {
            options.get(key).map(|value| value.parse::<bool>().map_err(|_| ())).transpose()
        };

        let from_port = parse_u16("FROM_PORT")?.unwrap_or(0);
        let to_port = parse_u16("TO_PORT")?.unwrap_or(0);

        if let Some(host) = options.get("HOST") {
            let valid = host.eq_ignore_ascii_case("localhost")
                || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback());

            if !valid {
                tracing::warn!(
                    target: LOG_TARGET,
                    %host,
                    "datagram forwarding target must be a loopback address",
                );
                return Err(());
            }
        }

        let udp_port = parse_u16("PORT")?;

        match kind {
            SessionKind::Stream => {
                if options.contains_key("PORT")
                    || options.contains_key("HOST")
                    || options.contains_key("PROTOCOL")
                    || options.contains_key("LISTEN_PROTOCOL")
                    || options.contains_key("HEADER")
                {
                    tracing::warn!(
                        target: LOG_TARGET,
                        "STREAM session has invalid transport options",
                    );
                    return Err(());
                }

                let listen_port = parse_u16("LISTEN_PORT")?.unwrap_or(from_port);

                if sub_session && listen_port != 0 && listen_port != from_port {
                    tracing::warn!(
                        target: LOG_TARGET,
                        ?listen_port,
                        ?from_port,
                        "STREAM LISTEN_PORT must be 0 or FROM_PORT",
                    );
                    return Err(());
                }

                Ok(Self {
                    kind,
                    from_port,
                    to_port,
                    protocol: crate::protocol::Protocol::Streaming.as_u8(),
                    listen_port,
                    listen_protocol: crate::protocol::Protocol::Streaming.as_u8(),
                    header: false,
                    udp_port: None,
                })
            }
            SessionKind::Datagram | SessionKind::Datagram2 => {
                if udp_port.is_none() {
                    tracing::warn!(
                        target: LOG_TARGET,
                        "datagram session requires PORT",
                    );
                    return Err(());
                }

                if options.contains_key("PROTOCOL")
                    || options.contains_key("LISTEN_PROTOCOL")
                    || options.contains_key("HEADER")
                {
                    tracing::warn!(
                        target: LOG_TARGET,
                        "datagram session has invalid transport options",
                    );
                    return Err(());
                }

                let protocol = if kind == SessionKind::Datagram {
                    crate::protocol::Protocol::Datagram.as_u8()
                } else {
                    crate::protocol::Protocol::Datagram2.as_u8()
                };
                let listen_port = if sub_session {
                    parse_u16("LISTEN_PORT")?.unwrap_or(from_port)
                } else {
                    0
                };

                Ok(Self {
                    kind,
                    from_port,
                    to_port,
                    protocol,
                    listen_port,
                    listen_protocol: protocol,
                    header: false,
                    udp_port,
                })
            }
            SessionKind::Anonymous => {
                if udp_port.is_none() {
                    tracing::warn!(
                        target: LOG_TARGET,
                        "RAW session requires PORT",
                    );
                    return Err(());
                }

                let protocol = parse_u8("PROTOCOL")?.unwrap_or(18);

                if matches!(protocol, 6 | 17 | 19 | 20) {
                    tracing::warn!(
                        target: LOG_TARGET,
                        ?protocol,
                        "reserved RAW outbound protocol",
                    );
                    return Err(());
                }

                let listen_protocol = if sub_session {
                    parse_u8("LISTEN_PROTOCOL")?.unwrap_or(protocol)
                } else {
                    0
                };

                if matches!(listen_protocol, 6 | 17 | 19 | 20) {
                    tracing::warn!(
                        target: LOG_TARGET,
                        ?listen_protocol,
                        "reserved RAW listen protocol",
                    );
                    return Err(());
                }

                let listen_port = if sub_session {
                    parse_u16("LISTEN_PORT")?.unwrap_or(from_port)
                } else {
                    0
                };
                let header = parse_bool("HEADER")?.unwrap_or(false);

                Ok(Self {
                    kind,
                    from_port,
                    to_port,
                    protocol,
                    listen_port,
                    listen_protocol,
                    header,
                    udp_port,
                })
            }
            SessionKind::Primary => Err(()),
        }
    }
}

/// Supported SAM versions.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord, Clone, Copy)]
pub enum SamVersion {
    /// v3.1
    V31,

    /// V3.2
    V32,

    /// V3.3
    V33,
}

impl SamVersion {
    /// Supported versions in descending order.
    const SUPPORTED: [SamVersion; 3] = [SamVersion::V33, SamVersion::V32, SamVersion::V31];

    /// Major and minor components of the version.
    fn components(self) -> [u64; 2] {
        match self {
            Self::V31 => [3, 1],
            Self::V32 => [3, 2],
            Self::V33 => [3, 3],
        }
    }

    /// Negotiate the highest supported version within the requested bounds.
    ///
    /// `min` and `max` are optional version strings from the `HELLO` command. A version string
    /// consists of one or more dot-separated numeric components and follows the same ordering as
    /// Java I2P's `VersionComparator` (e.g. `3` is lower than `3.0` and `3.0` is lower than `3.1`).
    /// Missing bounds are unbounded, while unparseable bounds result in no matching version.
    ///
    /// `server_max` is the highest version the server is currently willing to advertise.
    pub fn negotiate(
        min: Option<&str>,
        max: Option<&str>,
        server_max: SamVersion,
    ) -> Option<SamVersion> {
        let min = match min {
            Some(min) => Some(VersionBound::parse(min)?),
            None => None,
        };
        let max = match max {
            Some(max) => Some(VersionBound::parse(max)?),
            None => None,
        };

        Self::SUPPORTED
            .into_iter()
            .filter(|version| *version <= server_max)
            .find(|version| {
                min.as_ref().is_none_or(|min| min.le(*version))
                    && max.as_ref().is_none_or(|max| max.ge(*version))
            })
    }
}

impl core::str::FromStr for SamVersion {
    type Err = ();

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "3.1" => Ok(SamVersion::V31),
            "3.2" => Ok(SamVersion::V32),
            "3.3" => Ok(SamVersion::V33),
            _ => Err(()),
        }
    }
}

/// Parsed version bound with Java I2P compatible component ordering.
#[derive(Debug, PartialEq, Eq, Clone)]
struct VersionBound {
    /// Numeric version components.
    components: Vec<u64>,
}

impl VersionBound {
    /// Parse a version string into numeric components.
    fn parse(value: &str) -> Option<Self> {
        let components = value
            .split('.')
            .map(|component| {
                if component.is_empty() {
                    return None;
                }

                component.parse::<u64>().ok()
            })
            .collect::<Option<Vec<_>>>()?;

        (!components.is_empty()).then_some(Self { components })
    }

    /// Compare this bound against a supported SAM version.
    fn cmp_version(&self, version: SamVersion) -> core::cmp::Ordering {
        self.components.iter().copied().cmp(version.components().iter().copied())
    }

    /// Is this bound less than or equal to `version`?
    fn le(&self, version: SamVersion) -> bool {
        self.cmp_version(version).is_le()
    }

    /// Is this bound greater than or equal to `version`?
    fn ge(&self, version: SamVersion) -> bool {
        self.cmp_version(version).is_ge()
    }
}

impl fmt::Display for SamVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::V31 => write!(f, "3.1"),
            Self::V32 => write!(f, "3.2"),
            Self::V33 => write!(f, "3.3"),
        }
    }
}

/// Destination context.
#[derive(Clone)]
pub struct DestinationContext {
    /// Destination.
    pub destination: Destination,

    /// Private key of the destination.
    ///
    /// Not used by the SAM session but stored since it must be returned
    /// back to user in `SESSION CREATE` reply.
    pub private_key: Vec<u8>,

    /// Signing key of the destination.
    pub signing_key: Box<SigningPrivateKey>,
}

impl fmt::Debug for DestinationContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DestinationContext").finish_non_exhaustive()
    }
}

impl PartialEq for DestinationContext {
    fn eq(&self, other: &Self) -> bool {
        self.destination == other.destination
            && AsRef::<[u8]>::as_ref(&self.private_key) == AsRef::<[u8]>::as_ref(&other.private_key)
            && AsRef::<[u8]>::as_ref(&*self.signing_key)
                == AsRef::<[u8]>::as_ref(&*other.signing_key)
    }
}

impl Eq for DestinationContext {}

/// Host kind.
#[derive(Debug, Clone)]
pub enum HostKind {
    /// Destination.
    Destination {
        /// Destination.
        destination: Box<Destination>,
    },

    /// Base32-encoded host, such as udhdrtrcetjm5sxzskjyr5ztpeszydbh4dpl3pl4utgqqw2v4jna.b32.i2p.
    B32Host {
        /// Destination ID.
        destination_id: DestinationId,
    },

    /// Regular host, such as host.i2p.
    Host {
        /// Host.
        host: String,
    },
}

impl PartialEq for HostKind {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Host { host: host1 }, Self::Host { host: host2 }) => host1 == host2,
            (
                Self::B32Host {
                    destination_id: destination_id1,
                },
                Self::B32Host {
                    destination_id: destination_id2,
                },
            ) => destination_id1 == destination_id2,
            (
                Self::Destination {
                    destination: destination1,
                },
                Self::Destination {
                    destination: destination2,
                },
            ) => destination1 == destination2,
            _ => false,
        }
    }
}

impl Eq for HostKind {}

/// SAMv3 commands received from the client.
#[derive(Default, Debug, PartialEq, Eq, Clone)]
pub enum SamCommand {
    /// `HELLO VERSION` message.
    Hello {
        /// Minimum supported version, if specified.
        min: Option<String>,

        /// Maximum supported version, if specified.
        max: Option<String>,
    },

    /// `SESSION CREATE` message.
    CreateSession {
        /// Session ID.
        session_id: String,

        /// Session kind:
        session_kind: SessionKind,

        /// Destination context.
        destination: Box<DestinationContext>,

        /// Session options.
        options: HashMap<String, String>,
    },

    /// `SESSION ADD` message.
    CreateSubSession {
        /// Session ID.
        session_id: String,

        /// Session kind:
        session_kind: SessionKind,

        /// Session options.
        options: HashMap<String, String>,
    },

    /// `SESSION REMOVE` message.
    RemoveSubSession {
        /// Session ID.
        session_id: String,
    },

    /// `STREAM CONNECT` message.
    Connect {
        /// Session ID.
        session_id: String,

        /// Host where to connect to.
        host: HostKind,

        /// Session options.
        options: HashMap<String, String>,
    },

    /// `STREAM ACCEPT` message.
    Accept {
        /// Session ID.
        session_id: String,

        /// Session options.
        options: HashMap<String, String>,
    },

    /// `STREAM FORWARD` message.
    Forward {
        /// Session ID.
        session_id: String,

        /// Port where the TCP listener is listening on.
        port: u16,

        /// Session options.
        options: HashMap<String, String>,
    },

    /// `NAMING LOOKUP` message.
    NamingLookup {
        /// Hostname to lookup.
        name: String,
    },

    /// Generate destination.
    GenerateDestination,

    /// Destroy the active session.
    Quit,

    /// Ping.
    Ping(Option<String>),

    /// Dummy event
    #[default]
    Dummy,
}

impl fmt::Display for SamCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Hello { min, max } => write!(f, "SamCommand::Hello({min:?}, {max:?})"),
            Self::CreateSession { session_id, .. } => {
                write!(f, "SamCommand::CreateSession({session_id})")
            }
            Self::CreateSubSession { session_id, .. } => {
                write!(f, "SamCommand::CreateSubSession({session_id})")
            }
            Self::RemoveSubSession { session_id } => {
                write!(f, "SamCommand::RemoveSubSession({session_id})")
            }
            Self::Connect { session_id, .. } => {
                write!(f, "SamCommand::StreamConnect({session_id})")
            }
            Self::Accept { session_id, .. } => write!(f, "SamCommand::StreamAccept({session_id})"),
            Self::Forward { session_id, .. } => write!(f, "SamCommand::Forward({session_id})"),
            Self::NamingLookup { name } => write!(f, "SamCommand::NamingLookup({name})"),
            Self::GenerateDestination => write!(f, "SamCommand::GenerateDestination"),
            Self::Quit => write!(f, "SamCommand::Quit"),
            Self::Ping(_) => write!(f, "SamCommand::Ping"),
            Self::Dummy => unreachable!(),
        }
    }
}

impl<'a, R: Runtime> TryFrom<ParsedCommand<'a, R>> for SamCommand {
    type Error = ();

    fn try_from(mut parsed_cmd: ParsedCommand<'a, R>) -> Result<Self, Self::Error> {
        match (parsed_cmd.command, parsed_cmd.subcommand) {
            ("HELLO", Some("VERSION")) => Ok(Self::Hello {
                min: parsed_cmd.key_value_pairs.get("MIN").map(|value| (*value).to_string()),
                max: parsed_cmd.key_value_pairs.get("MAX").map(|value| (*value).to_string()),
            }),
            ("SESSION", Some("CREATE")) => {
                // checking that the options have valid values
                let data_for_options_check:[(&'static str, u8, u8, &'static str); 4] = [
                    ("inbound.quantity", 1, 16, "invalid inbound tunnel quantity, 16 is the maximum quantity"),
                    ("outbound.quantity", 1, 16, "invalid outbound tunnel quantity, 16 is the maximum quantity"), 
                    ("inbound.length", 1, 7, "invalid inbound tunnel length, 0-hop is not supported and 7 is the maximum length"), 
                    ("outbound.length", 1, 8, "invalid outbound tunnel length, 0-hop is not supported and 8 is the maximum length")
                ];

                for (option, min, max, error_msg) in data_for_options_check {
                    let Some(value) = parsed_cmd.key_value_pairs.get(option) else {
                        continue;
                    };

                    let Ok(value) = value.parse::<u8>() else {
                        tracing::warn!(
                            target: LOG_TARGET,
                            ?value,
                            %option,
                            "invalid tunnel configuration",
                        );
                        return Err(());
                    };

                    if value > max || value < min {
                        tracing::warn!(
                            target: LOG_TARGET,
                            ?min,
                            ?max,
                            ?value,
                            error_msg
                        );
                        return Err(());
                    }
                }

                let session_id = parsed_cmd
                    .key_value_pairs
                    .remove("ID")
                    .ok_or_else(|| {
                        tracing::warn!(
                            target: LOG_TARGET,
                            "session id missing from `SESSION CREATE`",
                        );
                    })?
                    .to_string();

                let session_kind = match parsed_cmd.key_value_pairs.remove("STYLE") {
                    Some("STREAM") => SessionKind::Stream,
                    Some("PRIMARY") | Some("MASTER") => SessionKind::Primary,
                    style @ (Some("RAW") | Some("DATAGRAM") | Some("DATAGRAM2")) => {
                        // currently only forwarded datagrams are supported
                        let _ = parsed_cmd.key_value_pairs.get("PORT").ok_or_else(|| {
                            tracing::warn!(
                                target: LOG_TARGET,
                                "only forwarded raw datagrams are supported",
                            );
                        })?;

                        // if no host was specified, default to localhost
                        if parsed_cmd.key_value_pairs.get("HOST").is_none() {
                            parsed_cmd.key_value_pairs.insert("HOST", "127.0.0.1");
                        }

                        match style {
                            Some("RAW") => SessionKind::Anonymous,
                            Some("DATAGRAM") => SessionKind::Datagram,
                            Some("DATAGRAM2") => SessionKind::Datagram2,
                            _ => unreachable!(),
                        }
                    }
                    kind => {
                        tracing::warn!(
                            target: LOG_TARGET,
                            ?kind,
                            "unsupported session kind",
                        );

                        return Err(());
                    }
                };

                if session_kind == SessionKind::Primary {
                    const FORBIDDEN: [&str; 8] = [
                        "PORT",
                        "HOST",
                        "FROM_PORT",
                        "TO_PORT",
                        "PROTOCOL",
                        "LISTEN_PORT",
                        "LISTEN_PROTOCOL",
                        "HEADER",
                    ];

                    if FORBIDDEN.iter().any(|key| parsed_cmd.key_value_pairs.contains_key(key)) {
                        tracing::warn!(
                            target: LOG_TARGET,
                            "PRIMARY session has invalid transport options",
                        );
                        return Err(());
                    }
                }

                let destination = match parsed_cmd.key_value_pairs.remove("DESTINATION") {
                    Some("TRANSIENT") => {
                        let signing_key = SigningPrivateKey::random(R::rng());
                        let destination = Destination::new::<R>(signing_key.public());

                        DestinationContext {
                            destination,
                            private_key: {
                                let mut bytes = vec![0u8; ELGAMAL_KEY_LEN];
                                R::rng().fill_bytes(&mut bytes);

                                bytes
                            },
                            signing_key: Box::new(signing_key),
                        }
                    }
                    Some(destination) => {
                        let decoded = base64_decode(destination).ok_or(())?;
                        let (rest, destination) =
                            Destination::parse_frame(&decoded).map_err(|error| {
                                tracing::warn!(
                                    target: LOG_TARGET,
                                    ?error,
                                    "failed to parse parse destination",
                                );
                            })?;

                        let (rest, private_key) = take::<_, _, ()>(
                            destination.private_key_length(),
                        )(rest)
                        .map_err(|error| {
                            tracing::warn!(
                                target: LOG_TARGET,
                                ?error,
                                "failed to parse encryption key from persistent destination",
                            );
                        })?;
                        let (_, signing_key) = take::<_, _, ()>(destination.signing_key_length())(
                            rest,
                        )
                        .map_err(|error| {
                            tracing::warn!(
                                target: LOG_TARGET,
                                ?error,
                                "failed to parse signing key from persistent destination",
                            );
                        })?;

                        // conversion is expected to succeed since the client is interacting with
                        // a local router and would only crash their own router if they provided
                        // invalid keying material
                        DestinationContext {
                            destination,
                            private_key: private_key.to_vec(),
                            signing_key: Box::new(
                                SigningPrivateKey::from_bytes(signing_key).expect("to succeed"),
                            ),
                        }
                    }
                    None => {
                        tracing::warn!(
                            target: LOG_TARGET,
                            "destination type not specified",
                        );

                        return Err(());
                    }
                };

                // parse lease set encryption type
                //
                // default to 6,4 if the user didn't specify anything
                let mut options = parsed_cmd
                    .key_value_pairs
                    .into_iter()
                    .map(|(key, value)| (key.to_string(), value.to_string()))
                    .collect::<HashMap<_, _>>();

                if session_kind != SessionKind::Primary {
                    SessionConfig::from_options(session_kind, &options, false)?;
                }

                let Some(encryption_type) = options.get("i2cp.leaseSetEncType") else {
                    options.insert("i2cp.leaseSetEncType".to_string(), "6,4".to_string());

                    tracing::info!(
                        target: LOG_TARGET,
                        "i2cp.leaseSetEncType missing, defaulting to 6,4",
                    );

                    return Ok(SamCommand::CreateSession {
                        session_id,
                        session_kind,
                        destination: Box::new(destination),
                        options,
                    });
                };

                let mut encryption_types = encryption_type
                    .split(",")
                    .filter_map(|enc_type| {
                        let encryption_type = enc_type.parse::<usize>().ok()?;

                        if !(3..=7).contains(&encryption_type) {
                            tracing::warn!(
                                target: LOG_TARGET,
                                ?encryption_type,
                                "ignoring unsupported encryption type",
                            );
                            return None;
                        }

                        Some(encryption_type)
                    })
                    .collect::<Vec<_>>();
                encryption_types.dedup();

                match encryption_types.len() {
                    0 => {
                        tracing::warn!(
                            target: LOG_TARGET,
                            %encryption_type,
                            "i2cp.leaseSetEncType did not parse into any valid encryption types, defaulting to 6,4",
                        );
                        options.insert("i2cp.leaseSetEncType".to_string(), "6,4".to_string());
                    }
                    1 => {
                        options.insert(
                            "i2cp.leaseSetEncType".to_string(),
                            format!("{}", encryption_types[0]),
                        );
                    }
                    2 => {
                        // make sure there's only one ml-kem variant
                        if encryption_types[0] != 4 && encryption_types[1] != 4 {
                            tracing::warn!(
                                target: LOG_TARGET,
                                ?encryption_types,
                                "two simultaneous ml-kem variants not supported, defaulting to 6,4",
                            );
                            options.insert("i2cp.leaseSetEncType".to_string(), "6,4".to_string());
                        } else {
                            options.insert(
                                "i2cp.leaseSetEncType".to_string(),
                                format!("{},{}", encryption_types[0], encryption_types[1]),
                            );
                        }
                    }
                    _ => {
                        tracing::warn!(
                            target: LOG_TARGET,
                            ?encryption_types,
                            "too many encryption types, trimming to first two",
                        );

                        options.insert(
                            "i2cp.leaseSetEncType".to_string(),
                            format!("{},{}", encryption_types[0], encryption_types[1]),
                        );
                    }
                }

                Ok(SamCommand::CreateSession {
                    session_id,
                    session_kind,
                    destination: Box::new(destination),
                    options,
                })
            }
            ("SESSION", Some("ADD")) => {
                let session_id = parsed_cmd
                    .key_value_pairs
                    .remove("ID")
                    .ok_or_else(|| {
                        tracing::warn!(
                            target: LOG_TARGET,
                            "session id missing from `SESSION CREATE`",
                        );
                    })?
                    .to_string();

                let session_kind = match parsed_cmd.key_value_pairs.remove("STYLE") {
                    Some("STREAM") => SessionKind::Stream,
                    Some("PRIMARY") | Some("MASTER") => {
                        tracing::warn!(
                            target: LOG_TARGET,
                            "sub-session kind cannot be `Primary`",
                        );
                        return Err(());
                    }
                    style @ (Some("RAW") | Some("DATAGRAM") | Some("DATAGRAM2")) => {
                        // currently only forwarded datagrams are supported
                        let _ = parsed_cmd.key_value_pairs.get("PORT").ok_or_else(|| {
                            tracing::warn!(
                                target: LOG_TARGET,
                                "only forwarded raw datagrams are supported",
                            );
                        })?;

                        // if no host was specified, default to localhost
                        if parsed_cmd.key_value_pairs.get("HOST").is_none() {
                            parsed_cmd.key_value_pairs.insert("HOST", "127.0.0.1");
                        }

                        match style {
                            Some("RAW") => SessionKind::Anonymous,
                            Some("DATAGRAM") => SessionKind::Datagram,
                            Some("DATAGRAM2") => SessionKind::Datagram2,
                            _ => unreachable!(),
                        }
                    }
                    kind => {
                        tracing::warn!(
                            target: LOG_TARGET,
                            ?kind,
                            "unsupported session kind",
                        );

                        return Err(());
                    }
                };

                if parsed_cmd.key_value_pairs.contains_key("DESTINATION") {
                    tracing::warn!(
                        target: LOG_TARGET,
                        "SESSION ADD may not contain DESTINATION",
                    );
                    return Err(());
                }

                let options = parsed_cmd
                    .key_value_pairs
                    .into_iter()
                    .map(|(key, value)| (key.to_string(), value.to_string()))
                    .collect::<HashMap<_, _>>();
                SessionConfig::from_options(session_kind, &options, true)?;

                Ok(SamCommand::CreateSubSession {
                    session_id,
                    session_kind,
                    options,
                })
            }
            ("SESSION", Some("REMOVE")) => {
                let session_id = parsed_cmd
                    .key_value_pairs
                    .remove("ID")
                    .ok_or_else(|| {
                        tracing::warn!(
                            target: LOG_TARGET,
                            "session id missing from `SESSION REMOVE`",
                        );
                    })?
                    .to_string();

                if !parsed_cmd.key_value_pairs.is_empty() {
                    tracing::warn!(
                        target: LOG_TARGET,
                        "SESSION REMOVE may not contain other options",
                    );
                    return Err(());
                }

                Ok(SamCommand::RemoveSubSession { session_id })
            }
            ("STREAM", Some("CONNECT")) => {
                let session_id = parsed_cmd.key_value_pairs.get("ID").ok_or_else(|| {
                    tracing::warn!(
                        target: LOG_TARGET,
                        "session id missing for `STREAM CONNECT`"
                    );
                })?;
                let destination =
                    parsed_cmd.key_value_pairs.get("DESTINATION").ok_or_else(|| {
                        tracing::warn!(
                            target: LOG_TARGET,
                            "destination missing for `STREAM CONNECT`"
                        );
                    })?;

                let host = if let Some(end) = destination.find(".b32.i2p") {
                    tracing::trace!(
                        target: LOG_TARGET,
                        %destination,
                        "stream connect for .b32.i2p address",
                    );

                    let start = if destination.starts_with("http://") {
                        7usize
                    } else if destination.starts_with("https://") {
                        8usize
                    } else {
                        0usize
                    };

                    let decoded = base32_decode(&destination[start..end]).ok_or_else(|| {
                        tracing::warn!(
                            target: LOG_TARGET,
                            ?destination,
                            "invalid .b32.i2p address",
                        );
                    })?;

                    HostKind::B32Host {
                        destination_id: DestinationId::from(&decoded),
                    }
                } else if destination.ends_with(".i2p") {
                    tracing::trace!(
                        target: LOG_TARGET,
                        %destination,
                        "stream connect for .i2p address",
                    );

                    let start = if destination.starts_with("http://") {
                        7usize
                    } else if destination.starts_with("https://") {
                        8usize
                    } else {
                        0usize
                    };

                    HostKind::Host {
                        host: destination[start..].to_string(),
                    }
                } else {
                    let decoded = base64_decode(destination).ok_or(())?;

                    HostKind::Destination {
                        destination: Box::new(Destination::parse(&decoded).map_err(|error| {
                            tracing::warn!(
                                target: LOG_TARGET,
                                ?error,
                                "invalid destination",
                            );
                        })?),
                    }
                };

                Ok(SamCommand::Connect {
                    host,
                    session_id: session_id.to_string(),
                    options: parsed_cmd
                        .key_value_pairs
                        .into_iter()
                        .map(|(key, value)| (key.to_string(), value.to_string()))
                        .collect(),
                })
            }
            ("STREAM", Some("ACCEPT")) => {
                let session_id = parsed_cmd.key_value_pairs.get("ID").ok_or_else(|| {
                    tracing::warn!(
                        target: LOG_TARGET,
                        "session id missing for `STREAM ACCEPT`"
                    );
                })?;

                Ok(SamCommand::Accept {
                    session_id: session_id.to_string(),
                    options: parsed_cmd
                        .key_value_pairs
                        .into_iter()
                        .map(|(key, value)| (key.to_string(), value.to_string()))
                        .collect(),
                })
            }
            ("STREAM", Some("FORWARD")) => {
                let session_id = parsed_cmd.key_value_pairs.get("ID").ok_or_else(|| {
                    tracing::warn!(
                        target: LOG_TARGET,
                        "session id missing for `STREAM FORWARD`"
                    );
                })?;
                let port = parsed_cmd
                    .key_value_pairs
                    .get("PORT")
                    .ok_or_else(|| {
                        tracing::warn!(
                            target: LOG_TARGET,
                            "destination missing for `STREAM FORWARD`"
                        );
                    })?
                    .parse::<u16>()
                    .map_err(|_| ())?;

                Ok(SamCommand::Forward {
                    session_id: session_id.to_string(),
                    port,
                    options: parsed_cmd
                        .key_value_pairs
                        .into_iter()
                        .map(|(key, value)| (key.to_string(), value.to_string()))
                        .collect(),
                })
            }
            ("NAMING", Some("LOOKUP")) => Ok(SamCommand::NamingLookup {
                name: parsed_cmd.key_value_pairs.get("NAME").ok_or(())?.to_string(),
            }),
            ("DEST", Some("GENERATE")) => match parsed_cmd.key_value_pairs.get("SIGNATURE_TYPE") {
                Some(signature_type) if *signature_type == "7" =>
                    Ok(SamCommand::GenerateDestination),
                Some(signature_type) => {
                    tracing::warn!(
                        target: LOG_TARGET,
                        ?signature_type,
                        "unsupported signature type",
                    );
                    Err(())
                }
                None => {
                    tracing::warn!(
                        target: LOG_TARGET,
                        "signature type not specified"
                    );
                    Err(())
                }
            },
            ("QUIT" | "EXIT" | "STOP", _) => Ok(SamCommand::Quit),
            ("PING", _) => Ok(SamCommand::Ping(
                parsed_cmd.input.strip_prefix("PING ").map(ToString::to_string),
            )),
            (command, subcommand) => {
                tracing::warn!(
                    target: LOG_TARGET,
                    %command,
                    ?subcommand,
                    "unrecognized command",
                );

                Err(())
            }
        }
    }
}

impl SamCommand {
    /// Attempt to parse `input` into `Response`.
    //
    // Non-public method returning `IResult` for cleaner error handling.
    fn parse_inner<R: Runtime>(input: &str) -> IResult<&str, Self> {
        let (rest, (command, _, subcommand, _, key_value_pairs)) = tuple((
            alt((
                tag("HELLO"),
                tag("SESSION"),
                tag("STREAM"),
                tag("NAMING"),
                tag("DEST"),
                tag("QUIT"),
                tag("EXIT"),
                tag("STOP"),
                tag("PING"),
            )),
            opt(char(' ')),
            opt(alt((
                tag("VERSION"),
                tag("CREATE"),
                tag("ADD"),
                tag("REMOVE"),
                tag("CONNECT"),
                tag("ACCEPT"),
                tag("FORWARD"),
                tag("LOOKUP"),
                tag("GENERATE"),
            ))),
            opt(char(' ')),
            opt(parse_key_value_pairs),
        ))(input)?;

        Ok((
            rest,
            SamCommand::try_from(ParsedCommand::<R> {
                command,
                subcommand,
                input,
                key_value_pairs: key_value_pairs.unwrap_or(HashMap::new()),
                _runtime: Default::default(),
            })
            .map_err(|_| Err::Error(make_error(input, ErrorKind::Fail)))?,
        ))
    }

    /// Attempt to parse `input` into `Response`.
    pub fn parse<R: Runtime>(input: &str) -> Option<Self> {
        Some(Self::parse_inner::<R>(input).ok()?.1)
    }
}

/// Anonymous/repliable datagram.
pub struct Datagram {
    /// Session ID.
    pub session_id: Arc<str>,

    /// Destination of the remote peer where the datagram should be sent.
    pub destination: Destination,

    /// Datagram.
    pub datagram: Vec<u8>,

    /// Options.
    pub options: HashMap<Str, Str>,
}

impl Datagram {
    fn parse_version(input: &str) -> IResult<&str, ()> {
        let (input, _) = tag("3.")(input)?;
        let (input, _) = take_while1(|c: char| c.is_ascii_digit())(input)?;

        Ok((input, ()))
    }

    fn parse_session_id(input: &str) -> IResult<&str, Arc<str>> {
        let (input, id) = take_while1(|c| c != ' ')(input)?;

        Ok((input, Arc::from(id)))
    }

    fn parse_destination(input: &str) -> IResult<&str, Destination> {
        let (input, dest_b64) = take_while1(|c| c != ' ')(input)?;
        let decoded = base64_decode(dest_b64)
            .ok_or_else(|| nom::Err::Error(nom::error::Error::new(input, ErrorKind::Char)))?;
        let destination = Destination::parse(&decoded).map_err(|error| {
            tracing::warn!(
                target: LOG_TARGET,
                ?error,
                "invalid destination",
            );
            nom::Err::Error(nom::error::Error::new(input, ErrorKind::Char))
        })?;

        Ok((input, destination))
    }

    /// Attempt to parse `input` into `Datagram`.
    pub fn parse(input: &[u8]) -> Option<Self> {
        let pos = input.iter().position(|&b| b == b'\n')?;
        let (info, datagram) = input.split_at(pos);
        let info = core::str::from_utf8(info).ok()?;

        let (_, (_, _, session_id, _, destination, options)) = tuple((
            Self::parse_version,
            char(' '),
            Self::parse_session_id,
            char(' '),
            Self::parse_destination,
            opt(parse_key_value_pairs),
        ))(info)
        .ok()?;

        let options: HashMap<Str, Str> = options?
            .into_iter()
            .map(|(key, value)| (Str::from(key.to_owned()), Str::from(value.to_owned())))
            .collect();

        Some(Self {
            session_id,
            destination,
            options,
            datagram: datagram[1..].to_vec(),
        })
    }
}

fn parse_key_value_pairs(input: &str) -> IResult<&str, HashMap<&str, &str>> {
    let (input, key_value_pairs) = many0(preceded(multispace0, parse_key_value))(input)?;
    Ok((input, key_value_pairs.into_iter().collect()))
}

fn parse_key_value(input: &str) -> IResult<&str, (&str, &str)> {
    separated_pair(parse_key, char('='), parse_value)(input)
}

fn parse_key(input: &str) -> IResult<&str, &str> {
    recognize(pair(
        alt((alpha1, tag("_"))),
        many0_count(alt((alphanumeric1, tag("_"), tag(".")))),
    ))
    .parse(input)
}

fn parse_value(input: &str) -> IResult<&str, &str> {
    alt((
        parse_quoted_value,
        map(take_while1(|c: char| !c.is_whitespace()), |s: &str| s),
    ))(input)
}

fn parse_quoted_value(input: &str) -> IResult<&str, &str> {
    delimited(
        char('"'),
        escaped(is_not("\\\""), '\\', alt((tag("\""), tag("\\")))),
        char('"'),
    )(input)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        crypto::base64_encode,
        runtime::{mock::MockRuntime, Runtime},
    };
    use bytes::{BufMut, BytesMut};

    #[test]
    fn parse_hello() {
        // min and max are the same
        match SamCommand::parse::<MockRuntime>("HELLO VERSION MIN=3.3 MAX=3.3") {
            Some(SamCommand::Hello {
                min: Some(min),
                max: Some(max),
            }) => {
                assert_eq!(min.as_str(), "3.3");
                assert_eq!(max.as_str(), "3.3");
            }
            response => panic!("invalid response: {response:?}"),
        }

        // no version defined
        match SamCommand::parse::<MockRuntime>("HELLO VERSION") {
            Some(SamCommand::Hello {
                min: None,
                max: None,
            }) => {}
            response => panic!("invalid response: {response:?}"),
        }

        // malformed version bounds are preserved so negotiation can reject them
        match SamCommand::parse::<MockRuntime>("HELLO VERSION MIN=invalid MAX=3.3") {
            Some(SamCommand::Hello {
                min: Some(min),
                max: Some(max),
            }) => {
                assert_eq!(min.as_str(), "invalid");
                assert_eq!(max.as_str(), "3.3");
            }
            response => panic!("invalid response: {response:?}"),
        }

        // invalid subcommand
        assert!(SamCommand::parse::<MockRuntime>("HELLO REPLY").is_none());
    }

    #[test]
    fn negotiate_hello_version() {
        for (min, max, expected) in [
            (None, None, Some(SamVersion::V32)),
            (None, Some("3.3"), Some(SamVersion::V32)),
            (Some("3.1"), None, Some(SamVersion::V32)),
            (Some("3.2"), Some("3.2"), Some(SamVersion::V32)),
            (Some("3.1"), Some("3.1"), Some(SamVersion::V31)),
            (Some("3.3"), None, None),
            (Some("3.3"), Some("3.3"), None),
            (None, Some("3.1"), Some(SamVersion::V31)),
            (None, Some("3.2"), Some(SamVersion::V32)),
            (Some("3"), Some("3"), None),
            (Some("3"), Some("3.1"), Some(SamVersion::V31)),
            (Some("3.0"), Some("3.1"), Some(SamVersion::V31)),
            (Some("3.0"), Some("3.0"), None),
            (Some("3.2"), Some("3.1"), None),
            (Some("3.3"), Some("3.2"), None),
            (Some("invalid"), None, None),
            (None, Some("invalid"), None),
            (Some("3.1.0"), Some("3.1.1"), None),
            (Some("3.1.0"), Some("3.2"), Some(SamVersion::V32)),
            (Some("3.2.0"), Some("3.2.1"), None),
        ] {
            assert_eq!(
                SamVersion::negotiate(min, max, SamVersion::V32),
                expected,
                "min={min:?} max={max:?}",
            );
        }

        assert_eq!(
            SamVersion::negotiate(None, None, SamVersion::V33),
            Some(SamVersion::V33)
        );
    }

    #[test]
    fn unrecognized_command() {
        assert!(SamCommand::parse::<MockRuntime>("TEST COMMAND KEY=VALUE").is_none());
    }

    #[test]
    fn parse_session_create_stream() {
        // transient
        match SamCommand::parse::<MockRuntime>(
            "SESSION CREATE STYLE=STREAM ID=test DESTINATION=TRANSIENT i2cp.leaseSetEncType=4,0",
        ) {
            Some(SamCommand::CreateSession {
                session_id,
                session_kind: SessionKind::Stream,
                options,
                ..
            }) => {
                assert_eq!(session_id.as_str(), "test");
                assert_eq!(options.get("i2cp.leaseSetEncType"), Some(&"4".to_string()));
            }
            response => panic!("invalid response: {response:?}"),
        }

        // persistent
        let privkey = {
            let signing_key = SigningPrivateKey::random(MockRuntime::rng());
            let destination = Destination::new::<MockRuntime>(signing_key.public());

            let mut out = BytesMut::with_capacity(destination.serialized_len() + 2 * 32);
            out.put_slice(&destination.serialize());
            out.put_slice(&[0u8; 256]);
            out.put_slice(signing_key.as_ref());

            base64_encode(out)
        };

        match SamCommand::parse::<MockRuntime>(&format!(
            "SESSION CREATE STYLE=STREAM ID=test DESTINATION={privkey} i2cp.leaseSetEncType=4,0"
        )) {
            Some(SamCommand::CreateSession {
                session_id,
                session_kind: SessionKind::Stream,
                options,
                ..
            }) => {
                assert_eq!(session_id.as_str(), "test");
                assert_eq!(options.get("i2cp.leaseSetEncType"), Some(&"4".to_string()));
            }
            response => panic!("invalid response: {response:?}"),
        }

        // invalid destination
        assert!(SamCommand::parse::<MockRuntime>(
            "SESSION CREATE STYLE=DATAGRAM ID=test DESTINATION=BASE64_DESTINATION i2cp.leaseSetEncType=4,0",
        )
        .is_none());

        // session id missing
        assert!(SamCommand::parse::<MockRuntime>(
            "SESSION CREATE STYLE=DATAGRAM DESTINATION=TRANSIENT i2cp.leaseSetEncType=4,0",
        )
        .is_none());
    }

    #[test]
    fn reject_invalid_outbound_tunnel_quantity() {
        let test_cases = ["0", "17", "abc", "-1", "1.1"];
        for invalid_out_qty in test_cases {
            let invalid_cmd = ParsedCommand::<MockRuntime> {
                command: "SESSION",
                input: "",
                subcommand: Some("CREATE"),
                key_value_pairs: HashMap::from([
                    ("STYLE", "STREAM"),
                    ("ID", "test"),
                    ("DESTINATION", "TRANSIENT"),
                    ("outbound.quantity", invalid_out_qty),
                ]),
                _runtime: Default::default(),
            };

            match SamCommand::try_from(invalid_cmd) {
                Ok(_) => panic!(
                    "Failed to reject the invalid outbound tunnel quantity {invalid_out_qty:?}",
                ),
                Err(_) => {}
            }
        }
    }

    #[test]
    fn reject_invalid_inbound_tunnel_length() {
        let test_cases = ["0", "8", "abc", "-1", "1.1"];
        for invalid_in_len in test_cases {
            let invalid_cmd = ParsedCommand::<MockRuntime> {
                command: "SESSION",
                input: "",
                subcommand: Some("CREATE"),
                key_value_pairs: HashMap::from([
                    ("STYLE", "STREAM"),
                    ("ID", "test"),
                    ("DESTINATION", "TRANSIENT"),
                    ("inbound.length", invalid_in_len),
                ]),
                _runtime: Default::default(),
            };

            match SamCommand::try_from(invalid_cmd) {
                Ok(_) => {
                    panic!("Failed to reject the invalid inbound tunnel length {invalid_in_len:?}",)
                }
                Err(_) => {}
            }
        }
    }

    #[test]
    fn reject_invalid_outbound_tunnel_length() {
        let test_cases = ["0", "9", "abc", "-1", "1.1"];
        for invalid_out_len in test_cases {
            let invalid_cmd = ParsedCommand::<MockRuntime> {
                command: "SESSION",
                input: "",
                subcommand: Some("CREATE"),
                key_value_pairs: HashMap::from([
                    ("STYLE", "STREAM"),
                    ("ID", "test"),
                    ("DESTINATION", "TRANSIENT"),
                    ("outbound.length", invalid_out_len),
                ]),
                _runtime: Default::default(),
            };

            match SamCommand::try_from(invalid_cmd) {
                Ok(_) => panic!(
                    "Failed to reject the invalid outbound tunnel length {invalid_out_len:?}"
                ),
                Err(_) => {}
            }
        }
    }

    #[test]
    fn parse_stream_connect() {
        let destination = {
            let signing_key = SigningPrivateKey::random(MockRuntime::rng());
            base64_encode(Destination::new::<MockRuntime>(signing_key.public()).serialize())
        };

        match SamCommand::parse::<MockRuntime>(&format!(
            "STREAM CONNECT ID=MM9z52ZwnTTPwfeD DESTINATION={destination} SILENT=false"
        )) {
            Some(SamCommand::Connect {
                session_id,
                options,
                host: HostKind::Destination { .. },
            }) => {
                assert_eq!(session_id.as_str(), "MM9z52ZwnTTPwfeD");
                assert_eq!(options.get("SILENT"), Some(&"false".to_string()));
            }
            response => panic!("invalid response: {response:?}"),
        }

        // base32-encoded hostname
        match SamCommand::parse::<MockRuntime>(
            "STREAM CONNECT \
            ID=MM9z52ZwnTTPwfeD \
            DESTINATION=udhdrtrcetjm5sxzskjyr5ztpeszydbh4dpl3pl4utgqqw2v4jna.b32.i2p \
            SILENT=false",
        ) {
            Some(SamCommand::Connect {
                session_id,
                options,
                host: HostKind::B32Host { destination_id },
            }) => {
                assert_eq!(session_id.as_str(), "MM9z52ZwnTTPwfeD");
                assert_eq!(options.get("SILENT"), Some(&"false".to_string()));
                assert_eq!(
                    destination_id,
                    DestinationId::from(
                        &base32_decode("udhdrtrcetjm5sxzskjyr5ztpeszydbh4dpl3pl4utgqqw2v4jna")
                            .unwrap()
                    )
                );
            }
            response => panic!("invalid response: {response:?}"),
        }

        // base32-encoded hostname
        match SamCommand::parse::<MockRuntime>(
            "STREAM CONNECT \
            ID=MM9z52ZwnTTPwfeD \
            DESTINATION=http://udhdrtrcetjm5sxzskjyr5ztpeszydbh4dpl3pl4utgqqw2v4jna.b32.i2p \
            SILENT=false",
        ) {
            Some(SamCommand::Connect {
                session_id,
                options,
                host: HostKind::B32Host { destination_id },
            }) => {
                assert_eq!(session_id.as_str(), "MM9z52ZwnTTPwfeD");
                assert_eq!(options.get("SILENT"), Some(&"false".to_string()));
                assert_eq!(
                    destination_id,
                    DestinationId::from(
                        &base32_decode("udhdrtrcetjm5sxzskjyr5ztpeszydbh4dpl3pl4utgqqw2v4jna")
                            .unwrap()
                    )
                );
            }
            response => panic!("invalid response: {response:?}"),
        }

        // base32-encoded hostname
        match SamCommand::parse::<MockRuntime>(
            "STREAM CONNECT \
            ID=MM9z52ZwnTTPwfeD \
            DESTINATION=https://udhdrtrcetjm5sxzskjyr5ztpeszydbh4dpl3pl4utgqqw2v4jna.b32.i2p \
            SILENT=false",
        ) {
            Some(SamCommand::Connect {
                session_id,
                options,
                host: HostKind::B32Host { destination_id },
            }) => {
                assert_eq!(session_id.as_str(), "MM9z52ZwnTTPwfeD");
                assert_eq!(options.get("SILENT"), Some(&"false".to_string()));
                assert_eq!(
                    destination_id,
                    DestinationId::from(
                        &base32_decode("udhdrtrcetjm5sxzskjyr5ztpeszydbh4dpl3pl4utgqqw2v4jna")
                            .unwrap()
                    )
                );
            }
            response => panic!("invalid response: {response:?}"),
        }

        // regular hostname
        match SamCommand::parse::<MockRuntime>(
            "STREAM CONNECT \
            ID=MM9z52ZwnTTPwfeD \
            DESTINATION=host.i2p \
            SILENT=false",
        ) {
            Some(SamCommand::Connect {
                session_id,
                options,
                host: HostKind::Host { host },
            }) => {
                assert_eq!(session_id.as_str(), "MM9z52ZwnTTPwfeD");
                assert_eq!(options.get("SILENT"), Some(&"false".to_string()));
                assert_eq!(host.as_str(), "host.i2p");
            }
            response => panic!("invalid response: {response:?}"),
        }

        // regular hostname
        match SamCommand::parse::<MockRuntime>(
            "STREAM CONNECT \
            ID=MM9z52ZwnTTPwfeD \
            DESTINATION=http://host.i2p \
            SILENT=false",
        ) {
            Some(SamCommand::Connect {
                session_id,
                options,
                host: HostKind::Host { host },
            }) => {
                assert_eq!(session_id.as_str(), "MM9z52ZwnTTPwfeD");
                assert_eq!(options.get("SILENT"), Some(&"false".to_string()));
                assert_eq!(host.as_str(), "host.i2p");
            }
            response => panic!("invalid response: {response:?}"),
        }

        // regular hostname
        match SamCommand::parse::<MockRuntime>(
            "STREAM CONNECT \
            ID=MM9z52ZwnTTPwfeD \
            DESTINATION=https://host.i2p \
            SILENT=false",
        ) {
            Some(SamCommand::Connect {
                session_id,
                options,
                host: HostKind::Host { host },
            }) => {
                assert_eq!(session_id.as_str(), "MM9z52ZwnTTPwfeD");
                assert_eq!(options.get("SILENT"), Some(&"false".to_string()));
                assert_eq!(host.as_str(), "host.i2p");
            }
            response => panic!("invalid response: {response:?}"),
        }

        // invalid subcommand
        assert!(SamCommand::parse::<MockRuntime>(
            "STREAM CREATE ID=MM9z52ZwnTTPwfeD  DESTINATION=host.i2p SILENT=false",
        )
        .is_none());

        // session id missing
        assert!(SamCommand::parse::<MockRuntime>(
            "STREAM CONNECT DESTINATION=host.i2p SILENT=false",
        )
        .is_none());

        // non-transient destination
        assert!(SamCommand::parse::<MockRuntime>(
            "STREAM CONNECT ID=MM9z52ZwnTTPwfeD SILENT=false",
        )
        .is_none());
    }

    #[test]
    fn parse_stream_accept() {
        match SamCommand::parse::<MockRuntime>("STREAM ACCEPT ID=MM9z52ZwnTTPwfeD SILENT=false") {
            Some(SamCommand::Accept {
                session_id,
                options,
            }) => {
                assert_eq!(session_id.as_str(), "MM9z52ZwnTTPwfeD");
                assert_eq!(options.get("SILENT"), Some(&"false".to_string()));
            }
            response => panic!("invalid response: {response:?}"),
        }

        // session id missing
        assert!(SamCommand::parse::<MockRuntime>("STREAM ACCEPT SILENT=false").is_none());
    }

    #[test]
    fn parse_stream_forward() {
        match SamCommand::parse::<MockRuntime>(
            "STREAM FORWARD ID=MM9z52ZwnTTPwfeD PORT=8888 SILENT=false",
        ) {
            Some(SamCommand::Forward {
                session_id,
                port,
                options,
            }) => {
                assert_eq!(session_id.as_str(), "MM9z52ZwnTTPwfeD");
                assert_eq!(port, 8888);
                assert_eq!(options.get("SILENT"), Some(&"false".to_string()));
            }
            response => panic!("invalid response: {response:?}"),
        }

        // session id missing
        assert!(
            SamCommand::parse::<MockRuntime>("STREAM FORWARD PORT=8888 SILENT=false").is_none()
        );

        // port missing
        assert!(SamCommand::parse::<MockRuntime>(
            "STREAM FORWARD ID=MM9z52ZwnTTPwfeD SILENT=false"
        )
        .is_none());
    }

    #[test]
    fn parse_naming_lookup() {
        match SamCommand::parse::<MockRuntime>("NAMING LOOKUP NAME=host.i2p") {
            Some(SamCommand::NamingLookup { name }) => {
                assert_eq!(name.as_str(), "host.i2p");
            }
            response => panic!("invalid response: {response:?}"),
        }

        // subcommand missing
        assert!(SamCommand::parse::<MockRuntime>("NAMING").is_none());

        // invalid subcommand
        assert!(SamCommand::parse::<MockRuntime>("NAMING GENERATE").is_none());

        // name missing
        assert!(SamCommand::parse::<MockRuntime>("NAMING LOOKUP").is_none());
    }

    #[test]
    fn parse_dest_generate() {
        match SamCommand::parse::<MockRuntime>("DEST GENERATE SIGNATURE_TYPE=7") {
            Some(SamCommand::GenerateDestination) => {}
            response => panic!("invalid response: {response:?}"),
        }

        // invalid signature type
        assert!(SamCommand::parse::<MockRuntime>("DEST GENERATE SIGNATURE_TYPE=1337").is_none());

        // signature type missing
        assert!(SamCommand::parse::<MockRuntime>("DEST GENERATE").is_none());

        // subcommand missing
        assert!(SamCommand::parse::<MockRuntime>("DEST").is_none());

        // invalid subcommand
        assert!(SamCommand::parse::<MockRuntime>("DEST LOOKUP").is_none());
    }

    #[test]
    fn parse_repliable_datagram() {
        {
            let command = "SESSION CREATE \
                        STYLE=DATAGRAM \
                        ID=test \
                        PORT=8888 \
                        HOST=127.2.2.2 \
                        DESTINATION=TRANSIENT \
                        SIGNATURE_TYPE=7 \
                        i2cp.leaseSetEncType=4\n";

            match SamCommand::parse::<MockRuntime>(command) {
                Some(SamCommand::CreateSession {
                    session_id,
                    session_kind: SessionKind::Datagram,
                    options,
                    ..
                }) => {
                    assert_eq!(session_id, "test");
                    assert_eq!(options.get("HOST"), Some(&"127.2.2.2".to_string()));
                }
                response => panic!("invalid response: {response:?}"),
            }
        }

        {
            let command = "SESSION CREATE \
                        STYLE=DATAGRAM2 \
                        ID=test \
                        PORT=8888 \
                        HOST=127.2.2.2 \
                        DESTINATION=TRANSIENT \
                        SIGNATURE_TYPE=7 \
                        i2cp.leaseSetEncType=4\n";

            match SamCommand::parse::<MockRuntime>(command) {
                Some(SamCommand::CreateSession {
                    session_id,
                    session_kind: SessionKind::Datagram2,
                    options,
                    ..
                }) => {
                    assert_eq!(session_id, "test");
                    assert_eq!(options.get("HOST"), Some(&"127.2.2.2".to_string()));
                }
                response => panic!("invalid response: {response:?}"),
            }
        }

        // no host specified, defaults to 127.0.0.1
        {
            let command = "SESSION CREATE \
                        STYLE=DATAGRAM \
                        ID=test \
                        PORT=8888 \
                        DESTINATION=TRANSIENT \
                        SIGNATURE_TYPE=7 \
                        i2cp.leaseSetEncType=4\n";

            match SamCommand::parse::<MockRuntime>(command) {
                Some(SamCommand::CreateSession {
                    session_id,
                    session_kind: SessionKind::Datagram,
                    options,
                    ..
                }) => {
                    assert_eq!(session_id, "test");
                    assert_eq!(options.get("HOST"), Some(&"127.0.0.1".to_string()));
                }
                response => panic!("invalid response: {response:?}"),
            }
        }

        // no port specified, currently not supported
        {
            let command = "SESSION CREATE \
                        STYLE=DATAGRAM \
                        ID=test \
                        DESTINATION=TRANSIENT \
                        SIGNATURE_TYPE=7 \
                        i2cp.leaseSetEncType=4\n";

            assert!(SamCommand::parse::<MockRuntime>(command).is_none());
        }

        // session with persistent destination
        {
            let privkey = {
                let signing_key = SigningPrivateKey::random(MockRuntime::rng());
                let destination = Destination::new::<MockRuntime>(signing_key.public());

                let mut out = BytesMut::with_capacity(destination.serialized_len() + 2 * 32);
                out.put_slice(&destination.serialize());
                out.put_slice(&[0u8; 256]);
                out.put_slice(signing_key.as_ref());

                base64_encode(out)
            };

            let command = format!(
                "SESSION CREATE \
                        STYLE=DATAGRAM \
                        ID=test \
                        PORT=8888 \
                        DESTINATION={privkey} \
                        SIGNATURE_TYPE=7 \
                        i2cp.leaseSetEncType=4\n"
            );

            match SamCommand::parse::<MockRuntime>(&command) {
                Some(SamCommand::CreateSession {
                    session_id,
                    session_kind: SessionKind::Datagram,
                    options,
                    ..
                }) => {
                    assert_eq!(session_id.as_str(), "test");
                    assert_eq!(options.get("i2cp.leaseSetEncType"), Some(&"4".to_string()));
                }
                response => panic!("invalid response: {response:?}"),
            }
        }

        // invalid destination
        assert!(SamCommand::parse::<MockRuntime>(
            "SESSION CREATE STYLE=DATAGRAM PORT=8888 ID=test DESTINATION=BASE64_DESTINATION i2cp.leaseSetEncType=4,0",
        )
        .is_none());

        // session id missing
        assert!(SamCommand::parse::<MockRuntime>(
            "SESSION CREATE STYLE=DATAGRAM PORT=8888 DESTINATION=TRANSIENT i2cp.leaseSetEncType=4,0",
        )
        .is_none());
    }

    #[test]
    fn parse_anonymous_datagram() {
        {
            let command = "SESSION CREATE \
                        STYLE=RAW \
                        ID=test \
                        PORT=8888 \
                        HOST=127.2.2.2 \
                        DESTINATION=TRANSIENT \
                        SIGNATURE_TYPE=7 \
                        i2cp.leaseSetEncType=4\n";

            match SamCommand::parse::<MockRuntime>(command) {
                Some(SamCommand::CreateSession {
                    session_id,
                    session_kind: SessionKind::Anonymous,
                    options,
                    ..
                }) => {
                    assert_eq!(session_id, "test");
                    assert_eq!(options.get("HOST"), Some(&"127.2.2.2".to_string()));
                }
                response => panic!("invalid response: {response:?}"),
            }
        }

        // no host specified, defaults to 127.0.0.1
        {
            let command = "SESSION CREATE \
                        STYLE=RAW \
                        ID=test \
                        PORT=8888 \
                        DESTINATION=TRANSIENT \
                        SIGNATURE_TYPE=7 \
                        i2cp.leaseSetEncType=4\n";

            match SamCommand::parse::<MockRuntime>(command) {
                Some(SamCommand::CreateSession {
                    session_id,
                    session_kind: SessionKind::Anonymous,
                    options,
                    ..
                }) => {
                    assert_eq!(session_id, "test");
                    assert_eq!(options.get("HOST"), Some(&"127.0.0.1".to_string()));
                }
                response => panic!("invalid response: {response:?}"),
            }
        }

        // no port specified, currently not supported
        {
            let command = "SESSION CREATE \
                        STYLE=RAW \
                        ID=test \
                        DESTINATION=TRANSIENT \
                        SIGNATURE_TYPE=7 \
                        i2cp.leaseSetEncType=4\n";

            assert!(SamCommand::parse::<MockRuntime>(command).is_none());
        }

        // session with persistent destination
        {
            let privkey = {
                let signing_key = SigningPrivateKey::random(MockRuntime::rng());
                let destination = Destination::new::<MockRuntime>(signing_key.public());

                let mut out = BytesMut::with_capacity(destination.serialized_len() + 2 * 32);
                out.put_slice(&destination.serialize());
                out.put_slice(&[0u8; 256]);
                out.put_slice(signing_key.as_ref());

                base64_encode(out)
            };

            let command = format!(
                "SESSION CREATE \
                        STYLE=RAW \
                        ID=test \
                        PORT=8888 \
                        DESTINATION={privkey} \
                        SIGNATURE_TYPE=7 \
                        i2cp.leaseSetEncType=4\n"
            );

            match SamCommand::parse::<MockRuntime>(&command) {
                Some(SamCommand::CreateSession {
                    session_id,
                    session_kind: SessionKind::Anonymous,
                    options,
                    ..
                }) => {
                    assert_eq!(session_id.as_str(), "test");
                    assert_eq!(options.get("i2cp.leaseSetEncType"), Some(&"4".to_string()));
                }
                response => panic!("invalid response: {response:?}"),
            }
        }

        // invalid destination
        assert!(SamCommand::parse::<MockRuntime>(
            "SESSION CREATE STYLE=RAW PORT=8888 ID=test DESTINATION=BASE64_DESTINATION i2cp.leaseSetEncType=4,0",
        )
        .is_none());

        // session id missing
        assert!(SamCommand::parse::<MockRuntime>(
            "SESSION CREATE STYLE=RAW PORT=8888 DESTINATION=TRANSIENT i2cp.leaseSetEncType=4,0",
        )
        .is_none());
    }

    #[test]
    fn parse_datagram_basic() {
        let destination = {
            let rng = MockRuntime::rng();
            let signing_key = SigningPrivateKey::random(rng);
            Destination::new::<MockRuntime>(signing_key.public())
        };
        let serialized = {
            let mut out = BytesMut::with_capacity(destination.serialized_len());
            out.put_slice(&destination.serialize());
            base64_encode(out)
        };

        let mut datagram = format!("3.0 test {serialized}\n").as_bytes().to_vec();
        datagram.extend_from_slice(b"hello, world");

        match Datagram::parse(&datagram) {
            Some(Datagram {
                session_id,
                datagram,
                options,
                ..
            }) => {
                assert_eq!(*session_id, *"test");
                assert_eq!(datagram, b"hello, world");
                assert!(options.is_empty());
            }
            _ => panic!("invalid datagram"),
        }
    }

    #[test]
    fn parse_datagram_with_all_options() {
        let destination = {
            let rng = MockRuntime::rng();
            let signing_key = SigningPrivateKey::random(rng);
            Destination::new::<MockRuntime>(signing_key.public())
        };
        let serialized = {
            let mut out = BytesMut::with_capacity(destination.serialized_len());
            out.put_slice(&destination.serialize());
            base64_encode(out)
        };

        let mut datagram = format!(
            "3.0 test {serialized} FROM_PORT=1234 TO_PORT=5678 PROTOCOL=17 \
            SEND_TAGS=2 TAG_THRESHOLD=3 EXPIRES=3600 SEND_LEASESET=true\n"
        )
        .as_bytes()
        .to_vec();
        datagram.extend_from_slice(b"hello with options");

        match Datagram::parse(&datagram) {
            Some(Datagram {
                session_id,
                datagram,
                options,
                ..
            }) => {
                assert_eq!(*session_id, *"test");
                assert_eq!(datagram, b"hello with options");
                assert_eq!(
                    options.get::<Str>(&"FROM_PORT".into()),
                    Some(&Str::from("1234"))
                );
                assert_eq!(
                    options.get::<Str>(&"TO_PORT".into()),
                    Some(&Str::from("5678"))
                );
                assert_eq!(
                    options.get::<Str>(&"PROTOCOL".into()),
                    Some(&Str::from("17"))
                );
                assert_eq!(
                    options.get::<Str>(&"SEND_TAGS".into()),
                    Some(&Str::from("2"))
                );
                assert_eq!(
                    options.get::<Str>(&"TAG_THRESHOLD".into()),
                    Some(&Str::from("3"))
                );
                assert_eq!(
                    options.get::<Str>(&"EXPIRES".into()),
                    Some(&Str::from("3600"))
                );
                assert_eq!(
                    options.get::<Str>(&"SEND_LEASESET".into()),
                    Some(&Str::from("true"))
                );
            }
            _ => panic!("invalid datagram"),
        }
    }

    #[test]
    fn parse_datagram_with_port_options() {
        let destination = {
            let rng = MockRuntime::rng();
            let signing_key = SigningPrivateKey::random(rng);
            Destination::new::<MockRuntime>(signing_key.public())
        };
        let serialized = {
            let mut out = BytesMut::with_capacity(destination.serialized_len());
            out.put_slice(&destination.serialize());
            base64_encode(out)
        };

        let mut datagram = format!("3.0 test {serialized} FROM_PORT=1234 TO_PORT=5678\n")
            .as_bytes()
            .to_vec();
        datagram.extend_from_slice(b"hello with ports");

        match Datagram::parse(&datagram) {
            Some(Datagram {
                session_id,
                datagram,
                options,
                ..
            }) => {
                assert_eq!(*session_id, *"test");
                assert_eq!(datagram, b"hello with ports");
                assert_eq!(
                    options.get::<Str>(&"FROM_PORT".into()),
                    Some(&Str::from("1234"))
                );
                assert_eq!(
                    options.get::<Str>(&"TO_PORT".into()),
                    Some(&Str::from("5678"))
                );
            }
            _ => panic!("invalid datagram"),
        }
    }

    #[test]
    fn parse_datagram_real_destination() {
        let datagram = "3.0 12OzbmMqo3bdv3w8 Mja~hsQgYVQblsiubtnLHkZ8ULQP1RyVUnZChevHgZEyNr-Gx\
        CBhVBuWyK5u2cseRnxQtA~VHJVSdkKF68eBkTI2v4bEIGFUG5bIrm7Zyx5GfFC0D9UclVJ2QoXrx4GRMja~hsQ\
        gYVQblsiubtnLHkZ8ULQP1RyVUnZChevHgZEyNr-GxCBhVBuWyK5u2cseRnxQtA~VHJVSdkKF68eBkTI2v4bEI\
        GFUG5bIrm7Zyx5GfFC0D9UclVJ2QoXrx4GRMja~hsQgYVQblsiubtnLHkZ8ULQP1RyVUnZChevHgZEyNr-GxCB\
        hVBuWyK5u2cseRnxQtA~VHJVSdkKF68eBkTI2v4bEIGFUG5bIrm7Zyx5GfFC0D9UclVJ2QoXrx4GRMja~hsQgY\
        VQblsiubtnLHkZ8ULQP1RyVUnZChevHgZEyNr-GxCBhVBuWyK5u2cseRnxQtA~VHJVSdkKF68eBkQL4ggEoB~o\
        SzcMX2fuc~MDG6lmUbi6G9sfRnscl9uh4BQAEAAcAAA==\nhello, world 1"
            .as_bytes()
            .to_vec();

        match Datagram::parse(&datagram) {
            Some(Datagram {
                session_id,
                datagram,
                options,
                ..
            }) => {
                assert_eq!(*session_id, *"12OzbmMqo3bdv3w8");
                assert_eq!(datagram, b"hello, world 1");
                assert!(options.is_empty());
            }
            _ => panic!("invalid datagram"),
        }
    }

    #[test]
    fn parse_primary_session() {
        // transient
        match SamCommand::parse::<MockRuntime>(
            "SESSION CREATE STYLE=PRIMARY ID=test DESTINATION=TRANSIENT i2cp.leaseSetEncType=4,0",
        ) {
            Some(SamCommand::CreateSession {
                session_id,
                session_kind: SessionKind::Primary,
                options,
                ..
            }) => {
                assert_eq!(session_id.as_str(), "test");
                assert_eq!(options.get("i2cp.leaseSetEncType"), Some(&"4".to_string()));
            }
            response => panic!("invalid response: {response:?}"),
        }
    }

    #[test]
    fn parse_master_session() {
        // transient
        match SamCommand::parse::<MockRuntime>(
            "SESSION CREATE STYLE=MASTER ID=test DESTINATION=TRANSIENT i2cp.leaseSetEncType=4,0",
        ) {
            Some(SamCommand::CreateSession {
                session_id,
                session_kind: SessionKind::Primary,
                options,
                ..
            }) => {
                assert_eq!(session_id.as_str(), "test");
                assert_eq!(options.get("i2cp.leaseSetEncType"), Some(&"4".to_string()));
            }
            response => panic!("invalid response: {response:?}"),
        }
    }

    #[test]
    fn parse_sub_session_stream() {
        match SamCommand::parse::<MockRuntime>("SESSION ADD STYLE=STREAM ID=stream-sub-session") {
            Some(SamCommand::CreateSubSession {
                session_id,
                session_kind: SessionKind::Stream,
                ..
            }) => {
                assert_eq!(session_id, "stream-sub-session");
            }
            response => panic!("invalid response: {response:?}"),
        }
    }

    #[test]
    fn parse_sub_session_repliable() {
        match SamCommand::parse::<MockRuntime>(
            "SESSION ADD STYLE=DATAGRAM ID=repliable-sub-session PORT=8888",
        ) {
            Some(SamCommand::CreateSubSession {
                session_id,
                session_kind: SessionKind::Datagram,
                ..
            }) => {
                assert_eq!(session_id, "repliable-sub-session");
            }
            response => panic!("invalid response: {response:?}"),
        }
    }

    #[test]
    fn parse_sub_session_anonymous() {
        match SamCommand::parse::<MockRuntime>(
            "SESSION ADD STYLE=RAW ID=anonymous-sub-session PORT=9999",
        ) {
            Some(SamCommand::CreateSubSession {
                session_id,
                session_kind: SessionKind::Anonymous,
                ..
            }) => {
                assert_eq!(session_id, "anonymous-sub-session");
            }
            response => panic!("invalid response: {response:?}"),
        }
    }

    #[test]
    fn parse_sub_session_session_kind_primary() {
        assert!(
            SamCommand::parse::<MockRuntime>("SESSION ADD STYLE=PRIMARY ID=sub-session").is_none()
        );
    }

    #[test]
    fn parse_sub_session_id_missing() {
        assert!(SamCommand::parse::<MockRuntime>("SESSION ADD STYLE=STREAM").is_none());
    }

    #[test]
    fn parse_elgamal_destination() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/test-vectors/elgamal.b64");
        let test = std::fs::read_to_string(path).unwrap();
        let decoded = base64_decode(&test).unwrap();
        let (rest, destination) = Destination::parse_frame(&decoded).unwrap();

        let (rest, _private_key) =
            take::<_, _, ()>(destination.private_key_length())(rest).unwrap();
        let (_, signing_key) = take::<_, _, ()>(destination.signing_key_length())(rest).unwrap();
        let sk = SigningPrivateKey::from_bytes(signing_key).unwrap();

        assert_eq!(sk.public(), destination.verifying_key().clone());
    }

    #[test]
    fn parse_quit_command() {
        match SamCommand::parse::<MockRuntime>("QUIT") {
            Some(SamCommand::Quit) => {}
            _ => panic!("invalid command"),
        }

        match SamCommand::parse::<MockRuntime>("EXIT") {
            Some(SamCommand::Quit) => {}
            _ => panic!("invalid command"),
        }

        match SamCommand::parse::<MockRuntime>("STOP") {
            Some(SamCommand::Quit) => {}
            _ => panic!("invalid command"),
        }
    }

    #[test]
    fn parse_session_create_with_encryption_type() {
        // no preference specified
        match SamCommand::parse::<MockRuntime>(
            "SESSION CREATE STYLE=STREAM ID=test DESTINATION=TRANSIENT",
        ) {
            Some(SamCommand::CreateSession { options, .. }) => {
                assert_eq!(
                    options.get("i2cp.leaseSetEncType"),
                    Some(&"6,4".to_string())
                );
            }
            response => panic!("invalid response: {response:?}"),
        }

        // 0 not recognized as valid encryption type
        match SamCommand::parse::<MockRuntime>(
            "SESSION CREATE STYLE=STREAM ID=test DESTINATION=TRANSIENT i2cp.leaseSetEncType=4,0",
        ) {
            Some(SamCommand::CreateSession { options, .. }) => {
                assert_eq!(options.get("i2cp.leaseSetEncType"), Some(&"4".to_string()));
            }
            response => panic!("invalid response: {response:?}"),
        }

        // 0,0 not recognized as valid encryption type
        match SamCommand::parse::<MockRuntime>(
            "SESSION CREATE STYLE=STREAM ID=test DESTINATION=TRANSIENT i2cp.leaseSetEncType=0,0",
        ) {
            Some(SamCommand::CreateSession { options, .. }) => {
                assert_eq!(
                    options.get("i2cp.leaseSetEncType"),
                    Some(&"6,4".to_string())
                );
            }
            response => panic!("invalid response: {response:?}"),
        }

        // encryption types are deduped correctly
        match SamCommand::parse::<MockRuntime>(
            "SESSION CREATE STYLE=STREAM ID=test DESTINATION=TRANSIENT i2cp.leaseSetEncType=4,4",
        ) {
            Some(SamCommand::CreateSession { options, .. }) => {
                assert_eq!(options.get("i2cp.leaseSetEncType"), Some(&"4".to_string()));
            }
            response => panic!("invalid response: {response:?}"),
        }

        // too many encryption types
        match SamCommand::parse::<MockRuntime>(
            "SESSION CREATE STYLE=STREAM ID=test DESTINATION=TRANSIENT i2cp.leaseSetEncType=4,5,6,7",
        ) {
            Some(SamCommand::CreateSession { options, .. }) => {
                assert_eq!(
                    options.get("i2cp.leaseSetEncType"),
                    Some(&"4,5".to_string())
                );
            }
            response => panic!("invalid response: {response:?}"),
        }

        // two ml-kem encryption types
        match SamCommand::parse::<MockRuntime>(
            "SESSION CREATE STYLE=STREAM ID=test DESTINATION=TRANSIENT i2cp.leaseSetEncType=5,6",
        ) {
            Some(SamCommand::CreateSession { options, .. }) => {
                assert_eq!(
                    options.get("i2cp.leaseSetEncType"),
                    Some(&"6,4".to_string())
                );
            }
            response => panic!("invalid response: {response:?}"),
        }

        // invalid encrytion types
        match SamCommand::parse::<MockRuntime>(
            "SESSION CREATE STYLE=STREAM ID=test DESTINATION=TRANSIENT i2cp.leaseSetEncType=hello,world",
        ) {
            Some(SamCommand::CreateSession { options, .. }) => {
                assert_eq!(options.get("i2cp.leaseSetEncType"), Some(&"6,4".to_string()));
            }
            response => panic!("invalid response: {response:?}"),
        }
    }
}
