//! What meters send unasked, put together: each meter's `SND_NR` telegrams
//! gathered under its own link address, one Stream at a time.
//!
//! **A telegram is a Stream alone, or a numbered fragment of one.** A Stream
//! over one telegram comes under the authentication and fragmentation layer
//! of EN 13757-7 ([`AFL`]): each telegram says which fragment it is, counted
//! from one, and whether more come, and the message they carry says how long
//! it is. So any one that is missing is told, the first as well as the last.
//! A telegram whose records say more follow in the next (`1F`) and that names
//! no fragment says neither, so nothing of such a Stream is handed on.
//!
//! No message authentication code is checked: what the layer carries of one
//! is passed over, as the records' encryption is not spoken (open problem
//! 278).

use std::collections::BTreeMap;

use m_bus::record::{self, CI_VARIABLE_SHORT};
use transport::error::{Result, protocol_error};

use crate::frame::{Frame, SND_NR};
use crate::records;

/// Control information: a telegram that opens with the authentication and
/// fragmentation layer.
pub(crate) const AFL: u8 = 0x90;
/// In the layer's fragmentation control field: more fragments follow.
const MORE_FRAGMENTS: u16 = 0x4000;
/// In it: the message's length is given, the layer's last field.
const LENGTH_GIVEN: u16 = 0x1000;
/// In it: which fragment this is, from one; zero for a message whole.
const FRAGMENT: u16 = 0x00ff;

/// Each meter's Stream being gathered.
#[derive(Debug, Default)]
pub(crate) struct Unasked {
    by_meter: BTreeMap<[u8; 8], Gathering>,
    /// Whether a Stream was let go for one of its fragments since the air
    /// was last quiet.
    lost: bool,
}

/// One meter's Stream so far.
#[derive(Debug, Default)]
struct Gathering {
    /// Its last telegram, which a repeater may send again.
    last: Option<Frame>,
    /// What the fragments that came carry.
    under_way: Option<UnderWay>,
    /// Whether the telegram before said more follow and named no fragment:
    /// the next is the rest of it.
    unnumbered: bool,
}

/// A message whose fragments are arriving.
#[derive(Debug)]
struct UnderWay {
    /// The fragment that came last.
    fragment: u16,
    /// How long the message says it is, where it does.
    length: Option<usize>,
    /// The control information and what it says, as far as they came.
    message: Vec<u8>,
}

/// One telegram's part of a message.
struct Part<'a> {
    fragment: u16,
    more: bool,
    length: Option<usize>,
    bytes: &'a [u8],
}

impl Unasked {
    /// One telegram taken: its meter's Stream when this completes it. The
    /// same telegram heard again, a repeater's, is taken once.
    ///
    /// # Errors
    /// A telegram that is not a meter's transmission or whose records are no
    /// Stream, a fragment that is not the one due, or a telegram that says
    /// more follow and names no fragment: no part of that Stream is ever
    /// handed on.
    pub(crate) fn take(&mut self, telegram: &Frame) -> Result<Option<Vec<u8>>> {
        let gathering = self.by_meter.entry(telegram.address).or_default();
        if gathering.last.as_ref() == Some(telegram) {
            return Ok(None);
        }
        gathering.last = Some(telegram.clone());
        let due = gathering.under_way.take();
        if telegram.control != SND_NR || telegram.ci != AFL {
            self.lost |= due.is_some();
            return gathering.alone(telegram);
        }
        gathering.unnumbered = false;
        let part = opened(&telegram.data)?;
        let mut message = match part.fragment {
            0 | 1 => {
                self.lost |= due.is_some();
                UnderWay {
                    fragment: part.fragment,
                    length: part.length,
                    message: Vec::new(),
                }
            }
            next => due
                .filter(|due| due.fragment.checked_add(1) == Some(next))
                .ok_or_else(|| {
                    protocol_error(format!(
                        "fragment {next} of a Stream is not the one due: one was lost, and the \
                         Stream is not whole"
                    ))
                })?,
        };
        message.fragment = part.fragment;
        message.message.extend_from_slice(part.bytes);
        if part.more {
            gathering.under_way = Some(message);
            return Ok(None);
        }
        message.whole(telegram).map(Some)
    }

    /// The air went quiet: what is still being gathered never comes whole.
    ///
    /// # Errors
    /// A Stream some of whose telegrams came and others did not.
    pub(crate) fn quiet(&mut self) -> Result<()> {
        let was = std::mem::take(self);
        let short = was.lost || was.by_meter.values().any(|kept| kept.under_way.is_some());
        (!short).ok_or_else(|| protocol_error("a telegram of a Stream never came: it is not whole"))
    }
}

impl Gathering {
    /// The Stream of a `telegram` that names no fragment: it is whole, or
    /// one no telegram of which says where it belongs.
    fn alone(&mut self, telegram: &Frame) -> Result<Option<Vec<u8>>> {
        let mut bytes = Vec::new();
        let more = record::unpack(records(telegram, SND_NR)?, &mut bytes)?;
        let rest = std::mem::replace(&mut self.unnumbered, more);
        if more && !rest {
            return Err(protocol_error(
                "a meter's telegram says more follow and names no fragment (EN 13757-7): \
                 whether one was lost cannot be told, so the Stream is not taken",
            ));
        }
        Ok((!more && !rest).then_some(bytes))
    }
}

impl UnderWay {
    /// The Stream the message carries, its last fragment come, as `telegram`
    /// of the same meter without the layer would carry it.
    fn whole(self, telegram: &Frame) -> Result<Vec<u8>> {
        if self.length.is_some_and(|said| said != self.message.len()) {
            return Err(protocol_error(format!(
                "a Stream's fragments hold {} bytes and not the length they say",
                self.message.len()
            )));
        }
        let Some((&CI_VARIABLE_SHORT, data)) = self.message.split_first() else {
            return Err(protocol_error(
                "a fragmented message that is no meter's data",
            ));
        };
        let joined = Frame {
            ci: CI_VARIABLE_SHORT,
            data: data.to_vec(),
            ..*telegram
        };
        let mut bytes = Vec::new();
        if record::unpack(records(&joined, SND_NR)?, &mut bytes)? {
            return Err(protocol_error(
                "a message whole in its fragments says more follow",
            ));
        }
        Ok(bytes)
    }
}

/// What a telegram under the layer carries: its length, the fragmentation
/// control field, the fields that names, the message's length last of them,
/// then the message's part.
fn opened(data: &[u8]) -> Result<Part<'_>> {
    let cut = || protocol_error("a telegram cut short inside its fragmentation layer");
    let (&length, rest) = data.split_first().ok_or_else(cut)?;
    let (layer, bytes) = rest.split_at_checked(usize::from(length)).ok_or_else(cut)?;
    let (control, fields) = layer.split_first_chunk::<2>().ok_or_else(cut)?;
    let control = u16::from_le_bytes(*control);
    let length = if control & LENGTH_GIVEN == 0 {
        None
    } else {
        let said = fields.last_chunk::<2>().ok_or_else(cut)?;
        Some(usize::from(u16::from_le_bytes(*said)))
    };
    let (fragment, more) = (control & FRAGMENT, control & MORE_FRAGMENTS != 0);
    if more && fragment == 0 {
        return Err(protocol_error(
            "a telegram says more fragments follow and not which it is",
        ));
    }
    Ok(Part {
        fragment,
        more,
        length,
        bytes,
    })
}

/// The data of the telegrams that carry `message`, a control information
/// and what follows it, as fragments of at most `room` bytes: a meter's
/// side, which the tests stand up.
#[cfg(test)]
pub(crate) fn fragments(message: &[u8], room: usize) -> Vec<Vec<u8>> {
    let parts: Vec<&[u8]> = message.chunks(room - 5).collect();
    let total = u16::try_from(message.len()).expect("a length in two bytes");
    let last = parts.len();
    let cut = |(at, part): (usize, &&[u8])| {
        let number = u16::from(u8::try_from(at + 1).expect("255 fragments at most"));
        let more = if at + 1 < last { MORE_FRAGMENTS } else { 0 };
        let first = at == 0;
        let control = number | more | if first { LENGTH_GIVEN } else { 0 };
        let mut data = vec![if first { 4 } else { 2 }];
        data.extend_from_slice(&control.to_le_bytes());
        if first {
            data.extend_from_slice(&total.to_le_bytes());
        }
        data.extend_from_slice(part);
        data
    };
    parts.iter().enumerate().map(cut).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::assert_matches;

    /// The telegrams the Stream `bytes` takes from the meter at `address`,
    /// the first under access number `access`.
    fn telegrams(address: u8, access: u8, bytes: &[u8]) -> Vec<Frame> {
        let body = record::pack(bytes, usize::MAX).expect("pack").remove(0);
        let message = [&[CI_VARIABLE_SHORT, access, 0, 0, 0][..], &body].concat();
        let framed = |data| Frame {
            control: SND_NR,
            address: [address; 8],
            ci: AFL,
            data,
        };
        fragments(&message, 25).into_iter().map(framed).collect()
    }

    /// One telegram under no fragmentation layer, its records `body`.
    fn plain(access: u8, body: &[u8]) -> Frame {
        Frame {
            control: SND_NR,
            address: [1; 8],
            ci: CI_VARIABLE_SHORT,
            data: [&[access, 0, 0, 0][..], body].concat(),
        }
    }

    #[test]
    fn two_meters_streams_are_gathered_apart_and_a_repeat_is_taken_once() {
        let (one, two) = (telegrams(1, 7, &[1; 25]), telegrams(2, 7, &[2; 25]));
        let mut unasked = Unasked::default();
        assert_eq!((one.len(), two.len()), (2, 2));
        assert_matches!(unasked.take(&one[0]), Ok(None));
        assert_matches!(unasked.take(&two[0]), Ok(None));
        assert_matches!(unasked.take(&one[0]), Ok(None));
        let whole = unasked.take(&one[1]).expect("the last");
        assert_eq!(whole.as_deref(), Some(&[1; 25][..]));
        let again = unasked.take(&one[1]);
        assert_matches!(again, Ok(None), "its last heard again is no Stream");
        let whole = unasked.take(&two[1]).expect("the last");
        assert_eq!(whole.as_deref(), Some(&[2; 25][..]));
        unasked.quiet().expect("nothing is gathered");
    }

    #[test]
    fn a_stream_with_any_telegram_lost_is_never_handed_on() {
        let stream = telegrams(1, 1, &[3; 60]);
        assert_eq!(stream.len(), 4);
        for lost in 0..stream.len() {
            let mut unasked = Unasked::default();
            let heard = stream.iter().enumerate().filter(|(at, _)| *at != lost);
            let mut refused = 0;
            for (_, telegram) in heard {
                match unasked.take(telegram) {
                    Ok(whole) => assert_matches!(whole, None, "{lost} lost"),
                    Err(_) => refused += 1,
                }
            }
            let said = refused > 0 || unasked.quiet().is_err();
            assert!(said, "{lost} lost goes unsaid");
            unasked.quiet().expect("said once");
        }
    }

    #[test]
    fn a_stream_begun_over_another_is_whole_and_the_other_told_of() {
        let (cut, next) = (telegrams(1, 1, &[3; 60]), telegrams(1, 2, &[4; 25]));
        let mut unasked = Unasked::default();
        assert_matches!(unasked.take(&cut[0]), Ok(None));
        assert_matches!(unasked.take(&next[0]), Ok(None));
        let whole = unasked.take(&next[1]).expect("the last");
        assert_eq!(whole.as_deref(), Some(&[4; 25][..]));
        assert_matches!(unasked.quiet(), Err(_), "the first never came whole");
    }

    #[test]
    fn a_telegram_that_names_no_fragment_is_a_stream_alone_or_refused() {
        let alone = record::pack(&[5; 10], 200).expect("pack").remove(0);
        let mut unasked = Unasked::default();
        let whole = unasked.take(&plain(1, &alone)).expect("whole");
        assert_eq!(whole.as_deref(), Some(&[5; 10][..]));
        let long = record::pack(&[6; 60], 25).expect("pack");
        assert_matches!(unasked.take(&plain(2, &long[0])), Err(_), "more follow");
        for (access, body) in (3..).zip(&long[1..]) {
            assert_matches!(unasked.take(&plain(access, body)), Ok(None), "the rest");
        }
        let whole = unasked.take(&plain(9, &alone)).expect("another");
        assert_eq!(whole.as_deref(), Some(&[5; 10][..]));
    }

    #[test]
    fn a_fragmentation_layer_that_does_not_hold_is_refused() {
        let good = telegrams(1, 1, &[3; 10]).remove(0);
        let with = |change: &dyn Fn(&mut Vec<u8>)| {
            let mut bad = good.clone();
            change(&mut bad.data);
            Unasked::default().take(&bad)
        };
        assert_matches!(with(&|_| ()), Ok(Some(_)), "unchanged");
        assert_matches!(with(&|data| data.truncate(2)), Err(_), "cut");
        assert_matches!(with(&|data| data[0] = 200), Err(_), "over its telegram");
        assert_matches!(with(&|data| data[3] += 1), Err(_), "another length");
        assert_matches!(with(&|data| data[5] = 0x72), Err(_), "other data");
        assert_matches!(with(&|data| data[1] = 0), Ok(Some(_)), "not fragmented");
        assert_matches!(with(&|data| data[0] = 1), Err(_), "no control field");
    }
}
