# xmip-core-transport-wireless-m-bus

Wireless M-Bus (Meter-Bus, EN 13757-4) transport: the link layer frame of
length, control, manufacturer, address and control information, with a CRC
(cyclic redundancy check) per block, carrying the same records and the same
meter as wired M-Bus. A Send Location writes each Message to its meter as
records in `SND_UD` telegrams, each acknowledged; a Receive Location takes
what the meter sends unasked (`SND_NR`), or, where nothing came within its
`timeout`, reads the Stream the meter holds by `REQ_UD2`. A technology of
[xmip-core-transport](https://github.com/xmip-io/xmip-core-transport).

## The air

A Location's address is the air its meter is on. `loopback` is a meter on an
in-process radio (`LoopbackRadio`). Any other address is the serial port a
USB receiver stick is on, `/dev/ttyUSB0` or `COM3`, opened by the serial
technology as every serial port is; the transport speaks to the stick
through `Receiver`, a `Line` like the loopback radio, so everything above the
air is the same for both. `xmip-service` links it on every platform.

An arrival's origin names the air and the meter,
`wmbus://<air>/<manufacturer>-<ident>`, with `?unsolicited=true` for what
the meter sent unasked.

## The receiver stick

**The stick is IMST's iU891A-XL or iU893A-XL**, and its protocol is the host
controller interface of IMST's Wireless M-Bus Gateway firmware: IMST,
*Wireless M-Bus Gateway Firmware — Host Controller Interface Protocol*,
version 2.4, 2026-06-03, document 4000/40140/0178,
[wireless-solutions.de](https://wireless-solutions.de/data/assets/uploads/WM_Bus_Gateway_HCI_Protocol_Specification_V2_4.pdf).

Why this one, as found on 2026-11-27:

- **What is used.** [wmbusmeters](https://github.com/wmbusmeters/wmbusmeters),
  the widely used open-source reader, lists the receivers it drives: IMST's
  iM871A and iU891A, Amber's (now Würth Elektronik's) AMB8465 and AMB3665,
  the CUL family, Radiocrafts' RC1180, and an RTL-SDR (software-defined
  radio) through rtl_wmbus or rtl_433. The RTL-SDR ones are a radio the host
  decodes itself, with no host protocol and no serial port to speak to.
- **The iM871A is discontinued.** IMST's
  [end-of-life notice](https://wireless-solutions.de/data/assets/uploads/iM871A_iM871A_usb_EoL_Notification_2.pdf)
  names the iU891A-XL and the iU893A-XL its successors.
- **The successors' protocol is one public document, current and complete.**
  It is downloaded without registering; it gives the framing (SLIP, the
  Serial Line Internet Protocol, RFC 1055), the check (CRC-16/IBM-SDLC),
  every message, and the bytes of a ping, which this crate's tests hold. It
  is IMST's WiMOD format, shared with its other products.
- **The AMB8465's is two documents.** Würth's manual of the stick (the
  Metis-I USB radio stick, formerly AMB8465-M) leaves its command set to the
  manual of the module inside it, which could not be downloaded unattended.

What the transport does with the stick:

- **At the first use of its port**, and again after a use failed, as a stick
  unplugged and plugged in again forgets it: the active configuration is read,
  its link mode set to the Location's `mode`, every heard telegram handed to
  the host and the address filter taken off, and it is written back, the
  LED, the calibration and the rest as they were. It is kept in RAM, not
  the stick's default configuration.
- **`mode` is the meter's**, `s`, `t` or `c`: the stick listens in S, or in
  C and T at once, and sends to the meter in format A, in S's Manchester for
  S and T and at 50 kbit/s for C, what EN 13757-4 gives the other device in
  each mode's bidirectional form
  ([Radiocrafts' overview](https://radiocrafts.com/?p=8544)). **`power`** is
  what it sends at: the specification lists the range of one module, -1 to
  +13 dBm, and of the sticks none yet.
- **A frame goes out plain** in one send request (Send WM-Bus Message,
  `31h`), the stick putting on its length and CRCs, the port held until the
  stick's response, which comes within a second as the specification has
  it; a response that does not come is worth asking again, and a status
  that refuses is said in the specification's words. **A telegram comes in**
  as the stick's event (`20h`), CRCs checked and stripped by the stick, and
  the transport reads it as the air carries it. Every other event is let
  go.
- **One stick, every Location of a node on it.** The node's Locations naming
  the port share its one port, as serial's do, and what the stick heard:
  each Location takes its own meter's telegrams, the one whose receive reads
  the port keeps the others' for their Locations and tells them at once,
  and one receive reads the port at a time while the others wait, holding
  nothing. A meter's last 16 telegrams are kept for its Location; a
  telegram heard from it before a request to it is no answer and is let go;
  a meter no Location listens for is let go, unless a Location listens at
  the broadcast address.

The specification's table of message identifiers gives Send WM-Bus Message
as the radio modules' alone, where its own section names the iU891A-XL too;
this crate goes by the section.

**No stick was plugged in** (the owner, 2026-11-27, on transports that need
hardware: *let's do your best for now. I'm not going to buy all that
hardware*). `stick::Stick` stands in for one: a meter on its air, it answers
each message as the firmware does. This crate's tests drive a Location
through it on a port in process on every platform, and on Unix on a
pseudo-terminal pair; the root's service test drives a node's Send Location
through it on a pseudo-terminal pair, which Windows has none of.

## Acknowledgement

What a meter sends unasked, `SND_NR`, is at-most-once: the meter waits for no
reply, and the telegram is off the air as it is heard. What a receive reads
by `REQ_UD2` consumes nothing at the meter, which keeps holding it, so the
verdict has nothing to tell the meter, whichever it is: a receive cycle that
did not complete loses nothing, and the next read finds it again, from its
beginning (`SND_NKE`) where the read before was cut.

Each Stream arrives whole or not at all. Each meter's unasked telegrams are
gathered apart (`unasked.rs`). A Stream over one telegram comes in the numbered
fragments of EN 13757-7, the authentication and fragmentation layer (control
information `90h`): one heard again is taken once, and a Stream with any fragment
lost, the first and the last among them, is refused and audited. A telegram that
names no fragment is a Stream alone; where its records say more follow (`1Fh`),
that Stream is refused, since whether its first telegram was lost cannot be told.
A meter sends 255 fragments at most, some 60,000 bytes. Its message authentication
code is passed over, never checked.

## Security

- **The wire.** On the air in the clear both ways: a telegram goes out
  unencrypted (`31h`) and no key is set on the stick (`src/hci.rs`); the
  serial line to the stick is the host's. A receive hands the identity gates
  the meter's identification number from its link address, which nothing
  proves.
- **What it presents.** Nothing; naming a `secret` refuses the Location as
  the node starts.
- **Not spoken yet.** EN 13757-7's security modes 5 and 7 (AES-128),
  neither by this crate nor through the stick's own device list and keys
  (open problem 278).

## Not built yet

- Sending under the stick's own address (`39h`).
- The stick's scan mode.
- The stick's firmware update, and its reset over USB.

## The declaration

`src/declaration.rs` declares the settings and the scheme `wmbus`, which
`Configured` reads; the crate builds with its `declaration` feature alone,
as the capability's guide says:
[The declaration](https://github.com/xmip-io/xmip-core-transport/blob/main/doc/adding-a-transport.md#the-declaration).
`TIMEOUT`, the default wait for a meter, is declared there too.

| setting | side | default | what it sets |
| --- | --- | --- | --- |
| `manufacturer` | both | required | the meter maker's three-letter code |
| `ident` | both | required | the meter's eight-digit identification number |
| `version` | both | required | the version byte of the meter's link address |
| `medium` | both | required | the meter's device type by EN 13757-3, 7 for water |
| `mode` | both | `t` | the EN 13757-4 mode the stick listens and answers in |
| `power` | both | 10 dBm | the stick's transmit power, -1 to +13 dBm |
| `timeout` | both | 1 second | the wait for a meter's answer |

## Verification

The included workflow is manual-only and calls the versioned shared workflow at
`xmip-io/.github@v1`.
