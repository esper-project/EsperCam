//! ISO BMFF FourCC (four-character code) representation.

use std::fmt;

/// 4-byte FourCC identifier for an ISO BMFF box type.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FourCc(pub [u8; 4]);

impl FourCc {
    pub const FTYP: FourCc = FourCc(*b"ftyp");
    pub const MOOV: FourCc = FourCc(*b"moov");
    pub const MOOF: FourCc = FourCc(*b"moof");
    pub const MDAT: FourCc = FourCc(*b"mdat");
    pub const UUID: FourCc = FourCc(*b"uuid");
    pub const FREE: FourCc = FourCc(*b"free");
    pub const SKIP: FourCc = FourCc(*b"skip");
    pub const STYP: FourCc = FourCc(*b"styp");
    pub const SIDX: FourCc = FourCc(*b"sidx");
    pub const TRAK: FourCc = FourCc(*b"trak");
    pub const TRAF: FourCc = FourCc(*b"traf");
    pub const MDIA: FourCc = FourCc(*b"mdia");
    pub const MINF: FourCc = FourCc(*b"minf");
    pub const STBL: FourCc = FourCc(*b"stbl");
    pub const MVHD: FourCc = FourCc(*b"mvhd");
    pub const TKHD: FourCc = FourCc(*b"tkhd");
    pub const TFHD: FourCc = FourCc(*b"tfhd");
    pub const TRUN: FourCc = FourCc(*b"trun");
    pub const MFHD: FourCc = FourCc(*b"mfhd");
    pub const TFDT: FourCc = FourCc(*b"tfdt");
    pub const JUMB: FourCc = FourCc(*b"jumb");
    pub const JUMD: FourCc = FourCc(*b"jumd");
    pub const CBOR: FourCc = FourCc(*b"cbor");

    #[inline]
    pub const fn new(bytes: [u8; 4]) -> Self {
        FourCc(bytes)
    }

    #[inline]
    pub const fn as_bytes(&self) -> &[u8; 4] {
        &self.0
    }
}

impl From<[u8; 4]> for FourCc {
    #[inline]
    fn from(bytes: [u8; 4]) -> Self {
        FourCc(bytes)
    }
}

impl From<&[u8; 4]> for FourCc {
    #[inline]
    fn from(bytes: &[u8; 4]) -> Self {
        FourCc(*bytes)
    }
}

impl AsRef<[u8]> for FourCc {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for FourCc {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "FourCc({})", self)
    }
}

impl fmt::Display for FourCc {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0.iter().all(|&b| b.is_ascii_graphic() || b == b' ') {
            let s = std::str::from_utf8(&self.0).unwrap_or("????");
            write!(f, "{}", s)
        } else {
            write!(
                f,
                "0x{:02x}{:02x}{:02x}{:02x}",
                self.0[0], self.0[1], self.0[2], self.0[3]
            )
        }
    }
}
