#![forbid(unsafe_code)]
// Bytes off the wire are a Party's: arithmetic on them is checked, and every
// index into them is a `get`. A test indexes the bytes it built itself.
#![cfg_attr(
    not(test),
    warn(clippy::arithmetic_side_effects, clippy::indexing_slicing)
)]

//! Streams that cross the air as wireless M-Bus telegrams, the records
//! and the meter of wired M-Bus under the frame of EN 13757-4.
//!
//! Wireless M-Bus is the meter on the wall talking to the concentrator in
//! the street: 868 MHz in Europe, a meter transmitting on its own in mode
//! T or S, or asked and answering in mode C. What is here is the link
//! layer — a length, a control field, the meter's manufacturer and address,
//! the control information, a CRC on every block — over the same records
//! and the same meter as [`m_bus`](m_bus): a Stream as variable-length
//! records over as many telegrams as it takes, written by `SND_UD` and
//! acknowledged, read back by `REQ_UD2` and `RSP_UD`, or taken as the
//! meter sends it unasked in `SND_NR`. There is no ceiling.
//!
//! The air is a [`Line`], the boundary wired M-Bus has for its wire. A
//! deployment's is a receiver stick on a serial port, [`Receiver`], which
//! speaks the host controller interface of IMST's Wireless M-Bus Gateway
//! firmware, the iU891A-XL's and the iU893A-XL's (`hci.rs`), over the port
//! the serial technology opens: a Location's address is the port, and
//! every Location on a node naming it shares the one stick, each taking its
//! own meter's telegrams (`heard.rs`). The other is a loopback radio with a
//! meter listening, so a concentrator and a meter round-trip in process
//! with no antenna, which is what [`WirelessMBusTransport::loopback`]
//! stands up (ADR-0051), as wireless-hart is to hart; and a stick in
//! process with that meter on its air, [`stick::Stick`], answers a host as
//! the firmware does, the far end a node reaches through a pseudo-terminal
//! where no stick is plugged in.
//!
//! **What a meter sends unasked is at-most-once** ([`AT_MOST_ONCE`]):
//! `SND_NR` has no reply. **What a receive reads by `REQ_UD2` consumes
//! nothing** — the meter keeps holding it — so its verdict has nothing to
//! tell the meter, whichever it is, and a cycle that did not complete loses
//! nothing.
//!
//! The origin URI names the air and the meter:
//! `wmbus://<air>/<manufacturer>-<ident>`, the air a stick's port or
//! `loopback`.
//!
//! **Built with its `declaration` feature alone** the crate is
//! [`declaration`].

#[cfg(feature = "declaration")]
pub mod declaration;
#[cfg(feature = "default")]
pub mod frame;
#[cfg(feature = "default")]
pub mod hci;
#[cfg(feature = "default")]
mod heard;
#[cfg(feature = "default")]
pub mod loopback;
#[cfg(feature = "default")]
pub mod receiver;
#[cfg(feature = "default")]
pub mod stick;
#[cfg(feature = "default")]
mod unasked;

#[cfg(feature = "default")]
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
#[cfg(feature = "default")]
use std::time::Duration;

#[cfg(feature = "default")]
use context::property::M_BUS_IDENTIFICATION_NUMBER;
#[cfg(feature = "default")]
use m_bus::record::{self, CI_DATA_SEND, CI_VARIABLE_SHORT};
#[cfg(feature = "default")]
use transport::error::{Result, protocol_error};
#[cfg(feature = "default")]
use transport::turned;
#[cfg(feature = "default")]
use transport::{Acknowledgement, Arrived, Configured, Directions, Sharing, Taken, Transport};
#[cfg(feature = "default")]
use xcore::{
    lock::Locked,
    settings::{Read, Settings},
};

/// Why a Stream a meter sends unasked cannot be acknowledged after the
/// receive cycle.
#[cfg(feature = "default")]
pub const AT_MOST_ONCE: &str = "a wireless M-Bus meter sends SND_NR unasked and waits for no \
                                reply: the telegram is off the air as it is heard";

#[cfg(feature = "declaration")]
pub use declaration::TIMEOUT;
#[cfg(feature = "default")]
pub use frame::{Frame, MAX_DATA};
#[cfg(feature = "default")]
pub use hci::Mode;
#[cfg(feature = "default")]
pub use m_bus::{Identity, Meter};
#[cfg(feature = "default")]
pub use receiver::Receiver;
#[cfg(feature = "default")]
use transport::line::Line;

#[cfg(feature = "default")]
use crate::frame::{ACK, REQ_UD2, RSP_UD, SND_NKE, SND_UD};
#[cfg(feature = "default")]
use crate::unasked::Unasked;

/// The room a meter's telegram leaves for records: the frame's data less
/// the short header.
#[cfg(feature = "default")]
pub const ANSWER_ROOM: usize = MAX_DATA - 4;

/// The other device's side of the air: a concentrator, a gateway, a
/// hand-held reader.
#[cfg(feature = "default")]
#[derive(Clone)]
pub struct WirelessMBusTransport {
    air: Arc<dyn Line>,
    address: [u8; 8],
    timeout: Duration,
    /// What meters send unasked, being put together.
    unasked: Arc<Mutex<Unasked>>,
    /// Whether a read stopped before its last telegram: the meter is where
    /// that read left it, so the next begins by initializing it.
    cut: Arc<AtomicBool>,
}

/// The device by its air's name, the meter it talks to and its wait; the
/// air, which has no `Debug` of its own, left out.
#[cfg(feature = "default")]
impl std::fmt::Debug for WirelessMBusTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WirelessMBusTransport")
            .field("air", &self.air.name())
            .field("address", &self.address)
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "default")]
impl WirelessMBusTransport {
    /// A device on `air`, talking to the meter at link `address`.
    #[must_use]
    pub fn new(air: Arc<dyn Line>, address: [u8; 8]) -> Self {
        Self {
            air,
            address,
            timeout: TIMEOUT,
            unasked: Arc::default(),
            cut: Arc::default(),
        }
    }

    /// `wmbus://<air>/<manufacturer>-<ident>`.
    #[must_use]
    pub fn origin(&self, address: [u8; 8]) -> String {
        format!("wmbus://{}/{}", self.air.name(), frame::Label(address))
    }

    /// Transmit `control` with `ci` and `data` to the meter, and take its
    /// answer.
    ///
    /// # Errors
    /// No answer in time, or an answer that is no frame.
    pub fn exchange(&self, control: u8, ci: u8, data: Vec<u8>) -> Result<Frame> {
        let frame = Frame {
            control,
            address: self.address,
            ci,
            data,
        };
        self.air.transmit(&frame.encode()?)?;
        let answer = self.air.receive(self.timeout)?.ok_or_else(|| {
            let quiet = transport::TransportError::retryable("the meter did not answer");
            turned::ran_out(quiet)
        })?;
        Frame::decode(&answer)
    }

    /// `SND_NKE`: initialize the meter.
    ///
    /// # Errors
    /// No acknowledgement.
    pub fn initialize(&self) -> Result<()> {
        acknowledged(&self.exchange(SND_NKE, CI_DATA_SEND, Vec::new())?)
    }

    /// Write `bytes` to the meter, a telegram of records at a time, each
    /// acknowledged.
    ///
    /// # Errors
    /// A telegram not acknowledged.
    pub fn write_stream(&self, bytes: &[u8]) -> Result<()> {
        for data in record::pack(bytes, MAX_DATA)? {
            acknowledged(&self.exchange(SND_UD, CI_DATA_SEND, data)?)?;
        }
        Ok(())
    }

    /// Read the Stream the meter holds, whole, a telegram of records at a
    /// time. The meter keeps holding it.
    ///
    /// # Errors
    /// An answer that is not the meter's data, or records that are no
    /// Stream.
    pub fn read_stream(&self) -> Result<Taken> {
        if self.cut.swap(true, Ordering::Relaxed) {
            self.initialize()?;
        }
        let mut bytes = Vec::new();
        loop {
            let answer = self.exchange(REQ_UD2, CI_DATA_SEND, Vec::new())?;
            if !record::unpack(records(&answer, RSP_UD)?, &mut bytes)? {
                self.cut.store(false, Ordering::Relaxed);
                return Ok(Taken::new(self.origin(answer.address), bytes)
                    .observing(M_BUS_IDENTIFICATION_NUMBER, frame::label(answer.address)));
            }
        }
    }

    /// Take what a meter sends unasked, whole: the `SND_NR` telegrams of
    /// one Stream, as many as it takes, or `None` when the air is quiet.
    ///
    /// # Errors
    /// A frame that is not a meter's transmission, records that are no
    /// Stream, or a Stream a telegram of which never came.
    pub fn listen(&self) -> Result<Option<Taken>> {
        loop {
            let Some(heard) = self.air.receive(self.timeout)? else {
                turned::frame(self.unasked.locked().quiet())?;
                return Ok(None);
            };
            let frame = turned::frame(Frame::decode(&heard))?;
            let whole = turned::frame(self.unasked.locked().take(&frame))?;
            if let Some(bytes) = whole {
                return Ok(Some(
                    Taken::new(self.unsolicited(frame.address), bytes)
                        .observing(M_BUS_IDENTIFICATION_NUMBER, frame::label(frame.address)),
                ));
            }
        }
    }

    /// The origin of what the meter at `address` sent unasked.
    fn unsolicited(&self, address: [u8; 8]) -> String {
        let mut origin = self.origin(address);
        origin.push_str("?unsolicited=true");
        origin
    }
}

/// The records of a meter's frame, past its short header, if it is `control`.
#[cfg(feature = "default")]
fn records(frame: &Frame, control: u8) -> Result<&[u8]> {
    if frame.control != control || frame.ci != CI_VARIABLE_SHORT {
        return Err(protocol_error(format!(
            "control {:#04x} with information {:#04x} is not the meter's data",
            frame.control, frame.ci
        )));
    }
    let [_access, _status, _, _, body @ ..] = frame.data.as_slice() else {
        return Err(protocol_error("a frame cut short inside its short header"));
    };
    Ok(body)
}

#[cfg(feature = "default")]
fn acknowledged(answer: &Frame) -> Result<()> {
    (answer.control == ACK).ok_or_else(|| {
        protocol_error(format!(
            "control {:#04x} where an acknowledgement was due",
            answer.control
        ))
    })
}

#[cfg(feature = "default")]
impl Transport for WirelessMBusTransport {
    fn name(&self) -> &'static str {
        "wireless-m-bus"
    }

    fn directions(&self) -> Directions {
        Directions::BOTH
    }

    fn arrivals(&self) -> transport::Arrivals {
        transport::Arrivals::Ordered("a poll reads again what is not yet told")
    }

    fn waiting(&self) -> transport::Waiting {
        transport::Waiting::Waits("the air is heard until its timeout, then the meter is read")
    }

    /// What the meter sends unasked if it has; the Stream it holds
    /// otherwise. Each arrives whole. Sent unasked, `SND_NR` has no reply:
    /// acceptance is at-most-once ([`AT_MOST_ONCE`]). Read by `REQ_UD2`, the
    /// verdict has nothing to tell the meter, whichever it is: the read
    /// consumes nothing, so a cycle that did not complete loses nothing —
    /// the next read finds the Stream again.
    fn receive_up_to(&self, _most: usize) -> Result<Vec<Arrived>> {
        let (taken, acknowledgement) = match self.listen()? {
            Some(heard) => (heard, Acknowledgement::at_most_once(AT_MOST_ONCE)),
            None => (self.read_stream()?, Acknowledgement::unconsumed()),
        };
        Ok(vec![
            Arrived::whole(taken.origin_uri, taken.bytes, acknowledgement)
                .observing_all(taken.observed),
        ])
    }

    fn sending(&self) -> transport::Sending {
        transport::Sending::Gathered("one wM-Bus telegram carries the whole body")
    }

    fn taking(&self) -> transport::Taking {
        transport::Taking::Whole("one wM-Bus telegram carries the whole body")
    }

    /// Write to the meter this device is configured for.
    fn send_from(&self, _target: &str, outgoing: transport::Outgoing<'_>) -> Result<()> {
        let bytes: &[u8] = &outgoing.gather()?;
        self.write_stream(bytes)
    }
}

#[cfg(feature = "default")]
impl Configured for WirelessMBusTransport {
    const SETTINGS: &'static Settings = declaration::SETTINGS;
    const SCHEMES: &'static [&'static str] = declaration::SCHEMES;

    fn timeout_kept(&mut self) -> Option<&mut dyn transport::configured::TimeoutKept> {
        Some(&mut self.timeout)
    }

    /// The air on what the Locations of the node share: a stick's port
    /// takes the one port its stick has on the node, and what the node's
    /// Locations on it heard; the loopback radio stays as it is.
    fn shared_by(mut self, sharing: &Arc<dyn Sharing>) -> Self {
        if let Some(air) = self.air.shared_on(sharing) {
            self.air = air;
        }
        self
    }

    /// A Location's address is the serial port its receiver stick is on,
    /// `/dev/ttyUSB0` or `COM3`, or `loopback`, a meter on an in-process
    /// radio.
    fn configured(address: &str, settings: &Read) -> Result<Self> {
        let manufacturer = settings
            .text("manufacturer")
            .as_bytes()
            .as_array::<3>()
            .copied()
            .filter(|letters| letters.iter().all(u8::is_ascii_uppercase))
            .ok_or_else(|| protocol_error("a manufacturer that is not three capital letters"))?;
        let byte = |name| {
            u8::try_from(settings.integer(name))
                .map_err(|error| protocol_error(format!("a {name} over 255: {error}")))
        };
        let identity = Identity {
            ident: u32::try_from(settings.integer("ident"))
                .map_err(|error| protocol_error(format!("an ident over eight digits: {error}")))?,
            manufacturer,
            version: byte("version")?,
            medium: byte("medium")?,
        };
        let link = identity.link_address();
        let air: Arc<dyn Line> = match address {
            "loopback" => Arc::new(loopback::LoopbackRadio::new(Meter::new(identity))),
            port => {
                let power = i8::try_from(settings.integer("power")).map_err(|error| {
                    protocol_error(format!("a power outside a byte's range: {error}"))
                })?;
                let mode = Mode::named(settings.text("mode"))?;
                Arc::new(Receiver::on(port, link, mode, power))
            }
        };
        Ok(Self::new(air, link))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::loopback::LoopbackRadio;
    use std::assert_matches;
    use xcore::settings::{Applies, Given, given};

    #[test]
    fn wireless_m_bus_declares_its_settings_and_reads_through_them() {
        WirelessMBusTransport::SETTINGS.assert_sound();
        let mut settings = vec![
            given("manufacturer", "ABC"),
            ("ident".to_string(), Given::Integer(1)),
            ("version".to_string(), Given::Integer(0)),
            ("medium".to_string(), Given::Integer(3)),
        ];
        let built =
            WirelessMBusTransport::open("loopback", Applies::Send, &settings).expect("built");
        assert_eq!(built.address, identity().link_address());
        assert_eq!(built.timeout, TIMEOUT);
        settings[0] = given("manufacturer", "abc");
        assert_matches!(
            WirelessMBusTransport::open("loopback", Applies::Send, &settings),
            Err(_)
        );
        let Err(refused) =
            WirelessMBusTransport::open("loopback", Applies::Receive, &settings[..2])
        else {
            panic!("version and medium are required");
        };
        assert!(refused.message.contains("medium"), "{}", refused.message);
    }

    /// Any other address is the serial port a receiver stick is on, its
    /// mode and power the Location's or the declaration's.
    #[test]
    fn a_location_on_a_port_reaches_a_receiver_stick_on_it() {
        let mut settings = vec![
            given("manufacturer", "ABC"),
            ("ident".to_string(), Given::Integer(1)),
            ("version".to_string(), Given::Integer(0)),
            ("medium".to_string(), Given::Integer(3)),
        ];
        let built =
            WirelessMBusTransport::open("wmbus://COM3", Applies::Send, &settings).expect("built");
        assert_eq!(built.air.name(), "COM3");
        assert_eq!(built.origin(built.address), "wmbus://COM3/ABC-00000001");
        let read = WirelessMBusTransport::SETTINGS
            .read(Applies::Send, &settings)
            .expect("read");
        assert_eq!((read.text("mode"), read.integer("power")), ("t", 10));
        settings.push(given("mode", "x"));
        assert_matches!(
            WirelessMBusTransport::open("COM3", Applies::Send, &settings),
            Err(_),
            "no mode"
        );
        settings.pop();
        settings.push(("power".to_string(), Given::Integer(14)));
        assert_matches!(
            WirelessMBusTransport::open("COM3", Applies::Send, &settings),
            Err(_),
            "too loud"
        );
    }

    fn identity() -> Identity {
        Identity {
            ident: 1,
            manufacturer: *b"ABC",
            version: 0,
            medium: 3,
        }
    }

    #[test]
    fn a_device_names_itself_and_the_meter_it_talks_to() {
        let device = WirelessMBusTransport::new(
            Arc::new(LoopbackRadio::new(Meter::new(identity()))),
            identity().link_address(),
        );
        assert_eq!(device.name(), "wireless-m-bus");
        assert!(device.claims().is_none());
        assert!(device.directions().receives() && device.directions().sends());
        assert_eq!(
            device.origin(device.address),
            "wmbus://loopback/ABC-00000001"
        );
        assert_matches!(device.listen().expect("quiet"), None);
    }

    #[test]
    fn a_frame_that_is_not_the_meters_data_is_refused() {
        let frame = Frame {
            control: ACK,
            address: identity().link_address(),
            ci: CI_VARIABLE_SHORT,
            data: vec![1, 0, 0, 0],
        };
        acknowledged(&frame).expect("an acknowledgement");
        assert_matches!(
            records(&frame, RSP_UD),
            Err(_),
            "an acknowledgement is no data"
        );
        let data = Frame {
            control: RSP_UD,
            ci: CI_DATA_SEND,
            ..frame
        };
        assert_matches!(records(&data, RSP_UD), Err(_), "no short header");
        assert_matches!(acknowledged(&data), Err(_), "data is no acknowledgement");
    }
}
