//! The link layer of wireless M-Bus, EN 13757-4 frame format A: a length,
//! a control field, the meter's manufacturer and address, the control
//! information, and a CRC over every block.
//!
//! The first block is ten bytes — the length, the control field, two
//! bytes of manufacturer and six of address — and its CRC; every block
//! after is sixteen bytes and its CRC, the last as long as what is left.
//! The length counts everything from the control field to the end of the
//! user data and none of the CRCs, so a frame carries at most 245 bytes
//! past its control information. The CRC is CRC-16/EN-13757, codec's.
//!
//! A receiver stick checks the CRCs on the air and strips them, and puts
//! them on what it sends, so its host hands it and is handed the frame
//! plain ([`Frame::plain`]): the same fields, the same length, no CRC.

use std::fmt;

use codec::crc::CRC_16_EN_13757;
use transport::error::{Result, protocol_error};

/// The meter sends, expecting no reply.
pub const SND_NR: u8 = 0x44;
/// The meter acknowledges.
pub const ACK: u8 = 0x00;
/// The other device initializes the meter.
pub const SND_NKE: u8 = 0x40;
/// The other device sends user data to the meter.
pub const SND_UD: u8 = 0x53;
/// The other device asks for class 2 data.
pub const REQ_UD2: u8 = 0x5b;
/// The meter answers with its data.
pub const RSP_UD: u8 = 0x08;

/// The most user data a frame carries past its control information: the
/// length byte less control, manufacturer, address and control information.
pub const MAX_DATA: usize = 245;
/// The address every meter listens at.
pub const BROADCAST: [u8; 8] = [0xff; 8];
/// A block past the first.
const BLOCK: usize = 16;

/// One frame on the air.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    pub control: u8,
    /// Manufacturer and address, as [`m_bus::Identity::link_address`]
    /// lays them out.
    pub address: [u8; 8],
    /// The control information: what the user data is.
    pub ci: u8,
    pub data: Vec<u8>,
}

impl Frame {
    /// The bytes on the air, a CRC after every block.
    ///
    /// # Errors
    /// More than [`MAX_DATA`] bytes of data.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut out = vec![self.length()?, self.control];
        out.extend_from_slice(&self.address);
        let first = CRC_16_EN_13757.checksum(&out).to_be_bytes();
        out.extend_from_slice(&first);
        let mut rest = vec![self.ci];
        rest.extend_from_slice(&self.data);
        for block in rest.chunks(BLOCK) {
            out.extend_from_slice(block);
            out.extend_from_slice(&CRC_16_EN_13757.checksum(block).to_be_bytes());
        }
        Ok(out)
    }

    /// The frame `bytes` carry, every CRC checked.
    ///
    /// # Errors
    /// Too short for its first block, a length that does not match, or a
    /// CRC that does not.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let short = || protocol_error("a frame shorter than its first block");
        let (first, rest) = bytes.split_first_chunk::<10>().ok_or_else(short)?;
        let (sum, mut rest) = rest.split_first_chunk::<2>().ok_or_else(short)?;
        checked(first, *sum)?;
        let [length, control, address @ ..] = first;
        // The length counts the first block's nine bytes past itself, then
        // the control information and the data.
        let wanted = usize::from(*length)
            .checked_sub(9)
            .filter(|wanted| *wanted > 0)
            .ok_or_else(|| protocol_error("a length shorter than the first block"))?;
        let mut body = Vec::with_capacity(wanted);
        while let Some(left) = wanted.checked_sub(body.len()).filter(|left| *left > 0) {
            let cut = || protocol_error("a frame cut short inside a block");
            let (block, after) = rest.split_at_checked(left.min(BLOCK)).ok_or_else(cut)?;
            let (sum, after) = after.split_first_chunk::<2>().ok_or_else(cut)?;
            checked(block, *sum)?;
            body.extend_from_slice(block);
            rest = after;
        }
        if !rest.is_empty() {
            return Err(protocol_error("bytes after the last block"));
        }
        let Some((ci, data)) = body.split_first() else {
            return Err(protocol_error("a frame with no control information"));
        };
        Ok(Self {
            control: *control,
            address: *address,
            ci: *ci,
            data: data.to_vec(),
        })
    }

    /// The frame as a receiver hands its host what it heard and takes from
    /// it what to send: the length, the control field, the address, the
    /// control information and the data, and none of the blocks' CRCs.
    ///
    /// # Errors
    /// More than [`MAX_DATA`] bytes of data.
    pub fn plain(&self) -> Result<Vec<u8>> {
        let mut plain = vec![self.length()?, self.control];
        plain.extend_from_slice(&self.address);
        plain.push(self.ci);
        plain.extend_from_slice(&self.data);
        Ok(plain)
    }

    /// The frame `bytes` carry plain, as [`Frame::plain`] writes it.
    ///
    /// # Errors
    /// Too short for its header, or a length that is not what follows it.
    pub fn from_plain(bytes: &[u8]) -> Result<Self> {
        let Some((&length, rest)) = bytes.split_first() else {
            return Err(protocol_error("a plain frame with no length"));
        };
        let refused = || {
            protocol_error(format!(
                "a plain frame's length of {length} over {} bytes",
                rest.len()
            ))
        };
        if usize::from(length) != rest.len() {
            return Err(refused());
        }
        let ([control, address @ .., ci], data) =
            rest.split_first_chunk::<10>().ok_or_else(refused)?;
        Ok(Self {
            control: *control,
            address: *address,
            ci: *ci,
            data: data.to_vec(),
        })
    }

    /// The length field: everything from the control field to the end of
    /// the data, no CRC — control, manufacturer, address and control
    /// information, then the data.
    fn length(&self) -> Result<u8> {
        self.data
            .len()
            .checked_add(10)
            .and_then(|counted| u8::try_from(counted).ok())
            .ok_or_else(|| {
                protocol_error(format!(
                    "{} bytes of user data is over a wireless frame's {MAX_DATA}",
                    self.data.len()
                ))
            })
    }
}

/// Whether a block's two CRC bytes, `sum`, check over its `data`.
fn checked(data: &[u8], sum: [u8; 2]) -> Result<()> {
    if CRC_16_EN_13757.checksum(data).to_be_bytes() != sum {
        return Err(protocol_error("a block whose CRC does not check"));
    }
    Ok(())
}

/// `<manufacturer>-<ident>` for a link address, as a Location names the
/// meter: the three letters unpacked from five bits each, the eight
/// digits unpacked from BCD.
#[must_use]
pub fn label(address: [u8; 8]) -> String {
    Label(address).to_string()
}

/// A link address shown as its meter's [`label`], written where it is
/// shown.
#[derive(Clone, Copy, Debug)]
pub struct Label(pub [u8; 8]);

impl fmt::Display for Label {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [m0, m1, ident @ .., _, _] = self.0;
        let code = u16::from_le_bytes([m0, m1]);
        // Five bits, so the low byte holds them whole, and the letter is 64
        // above them.
        let letter = |shift: u16| char::from(((code >> shift) & 0x1f).to_le_bytes()[0] | 0x40);
        // The BCD, its last byte first, as hexadecimal digits are its digits.
        let digits = u32::from_le_bytes(ident);
        write!(f, "{}{}{}-{digits:08x}", letter(10), letter(5), letter(0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::assert_matches;

    const ADDRESS: [u8; 8] = [0xb0, 0x61, 0x78, 0x56, 0x34, 0x12, 1, 7];

    #[test]
    fn a_frame_encodes_with_a_crc_a_block_and_decodes_back() {
        let frame = Frame {
            control: SND_NR,
            address: ADDRESS,
            ci: 0x7a,
            data: (0..40).collect(),
        };
        let bytes = frame.encode().expect("encode");
        assert_eq!(bytes[0], 50, "the length counts no CRC");
        assert_eq!(
            bytes.len(),
            12 + 18 + 18 + 11,
            "three blocks past the first"
        );
        assert_eq!(Frame::decode(&bytes).expect("decode"), frame);
        let empty = Frame {
            control: ACK,
            address: ADDRESS,
            ci: 0x7a,
            data: vec![],
        };
        let bytes = empty.encode().expect("encode");
        assert_eq!(bytes.len(), 12 + 3);
        assert_eq!(Frame::decode(&bytes).expect("decode"), empty);
        let full = Frame {
            control: SND_UD,
            address: BROADCAST,
            ci: 0x51,
            data: vec![9; MAX_DATA],
        };
        assert_eq!(
            Frame::decode(&full.encode().expect("encode")).expect("decode"),
            full
        );
        assert_matches!(
            Frame {
                data: vec![9; MAX_DATA + 1],
                ..full
            }
            .encode(),
            Err(_)
        );
    }

    #[test]
    fn a_frame_whose_blocks_do_not_check_is_refused() {
        let frame = Frame {
            control: RSP_UD,
            address: ADDRESS,
            ci: 0x7a,
            data: vec![1, 2, 3],
        };
        let good = frame.encode().expect("encode");
        let mut first_block = good.clone();
        first_block[3] ^= 0x01;
        assert_matches!(Frame::decode(&first_block), Err(_), "the first CRC");
        let mut second_block = good.clone();
        second_block[14] ^= 0x01;
        assert_matches!(Frame::decode(&second_block), Err(_), "the second CRC");
        assert_matches!(Frame::decode(&good[..12]), Err(_), "cut short");
        let mut trailing = good.clone();
        trailing.push(0);
        assert_matches!(
            Frame::decode(&trailing),
            Err(_),
            "bytes after the last block"
        );
        assert_matches!(Frame::decode(&[0; 5]), Err(_), "shorter than a block");
        let mut short_length = good;
        short_length[0] = 9;
        assert_matches!(
            Frame::decode(&short_length),
            Err(_),
            "the CRC catches the length"
        );
    }

    /// What a receiver hands its host is the frame plain: its length, its
    /// fields and no CRC, read back as the frame the air carried.
    #[test]
    fn a_frame_plain_carries_its_length_and_fields_and_no_crc() {
        let frame = Frame {
            control: RSP_UD,
            address: ADDRESS,
            ci: 0x7a,
            data: (0..40).collect(),
        };
        let plain = frame.plain().expect("plain");
        assert_eq!(plain.len(), 51, "a length byte and the fifty it counts");
        assert_eq!(
            plain[0],
            frame.encode().expect("encode")[0],
            "the same length"
        );
        assert_eq!(
            &plain[1..11],
            [RSP_UD, 0xb0, 0x61, 0x78, 0x56, 0x34, 0x12, 1, 7, 0x7a]
        );
        assert_eq!(Frame::from_plain(&plain).expect("read back"), frame);
        assert_matches!(
            Frame::from_plain(&plain[..50]),
            Err(_),
            "a length longer than the frame"
        );
        assert_matches!(Frame::from_plain(&[0]), Err(_), "no header");
        assert_matches!(Frame::from_plain(&[]), Err(_), "nothing");
    }

    #[test]
    fn a_link_address_reads_back_as_the_meter_label() {
        assert_eq!(label(ADDRESS), "XMP-12345678");
        assert_eq!(label([0x41, 0x04, 0x01, 0, 0, 0, 0, 0]), "ABA-00000001");
    }
}
