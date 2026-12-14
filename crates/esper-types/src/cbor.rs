//! Deterministic CBOR validator and serialization helpers matching RFC 8949 §4.2.1.

use crate::error::{CborError, TypesError};
use minicbor::decode::Decoder;
use minicbor::encode::Encoder;
use minicbor::{Decode, Encode};

/// Maximum permitted CBOR container nesting depth (arrays, maps, and tags).
pub const MAX_CBOR_DEPTH: usize = 64;

/// Validates that a byte slice contains a single, valid, deterministic CBOR item
/// according to RFC 8949 §4.2.1:
/// - Integers and lengths are encoded in their shortest possible form.
/// - Indefinite-length strings, byte strings, arrays, and maps are rejected.
/// - Map keys are strictly sorted in bytewise lexicographic order and unique.
/// - Text strings are valid UTF-8.
/// - Container nesting depth does not exceed `MAX_CBOR_DEPTH`.
/// - No trailing bytes after the root item.
pub fn validate_strict_cbor(bytes: &[u8]) -> Result<(), CborError> {
    if bytes.is_empty() {
        return Err(CborError::UnexpectedEof(0));
    }
    let mut validator = StrictValidator {
        data: bytes,
        offset: 0,
    };
    validator.validate_item(0)?;
    if validator.offset != bytes.len() {
        return Err(CborError::TrailingBytes {
            consumed: validator.offset,
            total: bytes.len(),
        });
    }
    Ok(())
}

struct StrictValidator<'a> {
    data: &'a [u8],
    offset: usize,
}

impl<'a> StrictValidator<'a> {
    fn validate_item(&mut self, depth: usize) -> Result<(), CborError> {
        if depth >= MAX_CBOR_DEPTH {
            return Err(CborError::MaxDepthExceeded {
                max_depth: MAX_CBOR_DEPTH,
                offset: self.offset,
            });
        }
        let (major, val) = self.read_header()?;
        match major {
            0 | 1 => {
                // Integer (unsigned or negative). Value already validated.
                Ok(())
            }
            2 => {
                // Byte string of length `val`
                let len = usize::try_from(val)
                    .map_err(|_| CborError::DecodeError("bstr length overflow".into()))?;
                let end = self
                    .offset
                    .checked_add(len)
                    .ok_or(CborError::UnexpectedEof(self.offset))?;
                if end > self.data.len() {
                    return Err(CborError::UnexpectedEof(self.offset));
                }
                self.offset = end;
                Ok(())
            }
            3 => {
                // Text string of length `val`
                let len = usize::try_from(val)
                    .map_err(|_| CborError::DecodeError("tstr length overflow".into()))?;
                let end = self
                    .offset
                    .checked_add(len)
                    .ok_or(CborError::UnexpectedEof(self.offset))?;
                if end > self.data.len() {
                    return Err(CborError::UnexpectedEof(self.offset));
                }
                let s_bytes = &self.data[self.offset..end];
                core::str::from_utf8(s_bytes)
                    .map_err(|e| CborError::DecodeError(format!("Invalid UTF-8 in tstr: {e}")))?;
                self.offset = end;
                Ok(())
            }
            4 => {
                // Array of `val` items
                let len = usize::try_from(val)
                    .map_err(|_| CborError::DecodeError("array length overflow".into()))?;
                for _ in 0..len {
                    self.validate_item(depth + 1)?;
                }
                Ok(())
            }
            5 => {
                // Map of `val` pairs
                let len = usize::try_from(val)
                    .map_err(|_| CborError::DecodeError("map length overflow".into()))?;
                let mut prev_key: Option<&[u8]> = None;
                for _ in 0..len {
                    let key_start = self.offset;
                    self.validate_item(depth + 1)?;
                    let key_end = self.offset;
                    let curr_key = &self.data[key_start..key_end];

                    if let Some(prev) = prev_key {
                        match curr_key.cmp(prev) {
                            core::cmp::Ordering::Less => {
                                return Err(CborError::UnsortedKeys { offset: key_start });
                            }
                            core::cmp::Ordering::Equal => {
                                return Err(CborError::DuplicateKey { offset: key_start });
                            }
                            core::cmp::Ordering::Greater => {}
                        }
                    }
                    prev_key = Some(curr_key);

                    // Validate value item
                    self.validate_item(depth + 1)?;
                }
                Ok(())
            }
            6 => {
                // Tagged item: tag number `val`, followed by 1 item
                self.validate_item(depth + 1)
            }
            7 => {
                // Floats and simple values already consumed in read_header
                Ok(())
            }
            _ => unreachable!(),
        }
    }

    fn read_header(&mut self) -> Result<(u8, u64), CborError> {
        if self.offset >= self.data.len() {
            return Err(CborError::UnexpectedEof(self.offset));
        }

        let start_offset = self.offset;
        let b = self.data[self.offset];
        self.offset += 1;

        let major = b >> 5;
        let info = b & 0x1f;

        let val = match info {
            0..=23 => u64::from(info),
            24 => {
                if self.offset >= self.data.len() {
                    return Err(CborError::UnexpectedEof(self.offset));
                }
                let v = u64::from(self.data[self.offset]);
                self.offset += 1;
                if v < 24 {
                    return Err(CborError::NonCanonicalInteger {
                        offset: start_offset,
                        info,
                        value: v,
                    });
                }
                if major == 7 && v < 32 {
                    // Simple value 0..31 encoded in 1 byte is non-canonical (0..23 directly in initial byte, 24..31 reserved)
                    return Err(CborError::NonCanonicalInteger {
                        offset: start_offset,
                        info,
                        value: v,
                    });
                }
                v
            }
            25 => {
                if self.offset + 2 > self.data.len() {
                    return Err(CborError::UnexpectedEof(self.offset));
                }
                let bytes = [self.data[self.offset], self.data[self.offset + 1]];
                self.offset += 2;
                let v = u64::from(u16::from_be_bytes(bytes));
                if major == 7 {
                    let hbits = v as u16;
                    if (hbits & 0x7c00) == 0x7c00 && (hbits & 0x03ff) != 0 && hbits != 0x7e00 {
                        return Err(CborError::NonCanonicalFloat {
                            offset: start_offset,
                            info,
                        });
                    }
                } else if v < 256 {
                    return Err(CborError::NonCanonicalInteger {
                        offset: start_offset,
                        info,
                        value: v,
                    });
                }
                v
            }
            26 => {
                if self.offset + 4 > self.data.len() {
                    return Err(CborError::UnexpectedEof(self.offset));
                }
                let mut bytes = [0u8; 4];
                bytes.copy_from_slice(&self.data[self.offset..self.offset + 4]);
                self.offset += 4;
                let bits = u32::from_be_bytes(bytes);
                if major == 7 {
                    let f = f32::from_bits(bits);
                    if f.is_nan() || f32_fits_in_f16(bits) {
                        return Err(CborError::NonCanonicalFloat {
                            offset: start_offset,
                            info,
                        });
                    }
                } else if u64::from(bits) < 65536 {
                    return Err(CborError::NonCanonicalInteger {
                        offset: start_offset,
                        info,
                        value: u64::from(bits),
                    });
                }
                u64::from(bits)
            }
            27 => {
                if self.offset + 8 > self.data.len() {
                    return Err(CborError::UnexpectedEof(self.offset));
                }
                let mut bytes = [0u8; 8];
                bytes.copy_from_slice(&self.data[self.offset..self.offset + 8]);
                self.offset += 8;
                let v = u64::from_be_bytes(bytes);
                if major == 7 {
                    let f = f64::from_bits(v);
                    if f.is_nan() || (f as f32 as f64).to_bits() == v {
                        return Err(CborError::NonCanonicalFloat {
                            offset: start_offset,
                            info,
                        });
                    }
                } else if v < 4294967296 {
                    return Err(CborError::NonCanonicalInteger {
                        offset: start_offset,
                        info,
                        value: v,
                    });
                }
                v
            }
            28..=30 => {
                return Err(CborError::ReservedAdditionalInfo {
                    offset: start_offset,
                    info,
                });
            }
            31 => {
                if major == 7 {
                    return Err(CborError::UnexpectedBreak(start_offset));
                } else {
                    return Err(CborError::IndefiniteLengthForbidden(start_offset));
                }
            }
            _ => unreachable!(),
        };

        Ok((major, val))
    }
}

/// Returns `true` if `bits` (IEEE-754 binary32, non-NaN) can be losslessly represented as binary16 (`f16`).
fn f32_fits_in_f16(bits: u32) -> bool {
    let exp = (bits >> 23) & 0xFF;
    let frac = bits & 0x7F_FFFF;

    if exp == 0 {
        // Signed zero fits in f16; subnormal f32 values are smaller than min f16 subnormal (2^-24).
        return frac == 0;
    }
    if exp == 0xFF {
        // Infinity fits in f16 (NaNs are handled separately as non-canonical unless f16 0x7e00).
        return frac == 0;
    }

    let unbiased_exp = (exp as i32) - 127;
    if (-14..=15).contains(&unbiased_exp) {
        // Normal f16 has 10-bit significand; bottom 13 bits of f32's 23-bit significand must be zero.
        (frac & 0x1FFF) == 0
    } else if (-24..=-15).contains(&unbiased_exp) {
        // Subnormal f16 has value ((1<<23 | frac) >> shift) * 2^-24 where shift = -1 - unbiased_exp (14..=23).
        let shift = (-1 - unbiased_exp) as u32;
        let mask = (1u32 << shift) - 1;
        (frac & mask) == 0
    } else {
        false
    }
}

/// Helper trait for types that support deterministic CBOR serialization and strict decoding.
pub trait CanonicalCbor: Sized {
    fn to_cbor(&self) -> Result<Vec<u8>, TypesError>;
    fn from_cbor_strict(bytes: &[u8]) -> Result<Self, TypesError>;
}

impl<T> CanonicalCbor for T
where
    T: Encode<()> + for<'a> Decode<'a, ()>,
{
    fn to_cbor(&self) -> Result<Vec<u8>, TypesError> {
        let mut buf = Vec::new();
        let mut encoder = Encoder::new(&mut buf);
        self.encode(&mut encoder, &mut ())
            .map_err(|e| TypesError::Cbor(CborError::DecodeError(e.to_string())))?;
        Ok(buf)
    }

    fn from_cbor_strict(bytes: &[u8]) -> Result<Self, TypesError> {
        validate_strict_cbor(bytes)?;
        let mut decoder = Decoder::new(bytes);
        let val = Self::decode(&mut decoder, &mut ())
            .map_err(|e| TypesError::MinicborDecode(e.to_string()))?;
        if decoder.position() != bytes.len() {
            return Err(TypesError::Cbor(CborError::TrailingBytes {
                consumed: decoder.position(),
                total: bytes.len(),
            }));
        }
        Ok(val)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_valid_deterministic_cbor() {
        // Integer 5
        assert!(validate_strict_cbor(&[0x05]).is_ok());

        // Integer 24
        assert!(validate_strict_cbor(&[0x18, 0x18]).is_ok());

        // Byte string
        assert!(validate_strict_cbor(&[0x44, 1, 2, 3, 4]).is_ok());

        // Array [1, 2, 3]
        assert!(validate_strict_cbor(&[0x83, 0x01, 0x02, 0x03]).is_ok());

        // Map { 0 => 1, 1 => 2 }
        assert!(validate_strict_cbor(&[0xa2, 0x00, 0x01, 0x01, 0x02]).is_ok());
    }

    #[test]
    fn test_reject_non_canonical_integers() {
        // 5 encoded as 0x18 0x05 (non-canonical: < 24)
        assert!(matches!(
            validate_strict_cbor(&[0x18, 0x05]),
            Err(CborError::NonCanonicalInteger { value: 5, .. })
        ));

        // 25 encoded as 0x19 0x00 0x19 (non-canonical: < 256)
        assert!(matches!(
            validate_strict_cbor(&[0x19, 0x00, 0x19]),
            Err(CborError::NonCanonicalInteger { value: 25, .. })
        ));

        // 300 encoded as 0x1a 0x00 0x00 0x01 0x2c (non-canonical: < 65536)
        assert!(matches!(
            validate_strict_cbor(&[0x1a, 0x00, 0x00, 0x01, 0x2c]),
            Err(CborError::NonCanonicalInteger { value: 300, .. })
        ));

        // 100000 encoded as 0x1b 0x00 0x00 0x00 0x00 0x00 0x01 0x86 0xa0 (non-canonical: < 4294967296)
        assert!(matches!(
            validate_strict_cbor(&[0x1b, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x86, 0xa0]),
            Err(CborError::NonCanonicalInteger { value: 100000, .. })
        ));
    }

    #[test]
    fn test_reject_indefinite_lengths() {
        // Indefinite array: 0x9f, 0x01, 0xff
        assert!(matches!(
            validate_strict_cbor(&[0x9f, 0x01, 0xff]),
            Err(CborError::IndefiniteLengthForbidden(_))
        ));

        // Indefinite map: 0xbf, 0x01, 0x02, 0xff
        assert!(matches!(
            validate_strict_cbor(&[0xbf, 0x01, 0x02, 0xff]),
            Err(CborError::IndefiniteLengthForbidden(_))
        ));

        // Indefinite text string: 0x7f, 0x61, 0x61, 0xff
        assert!(matches!(
            validate_strict_cbor(&[0x7f, 0x61, 0x61, 0xff]),
            Err(CborError::IndefiniteLengthForbidden(_))
        ));
    }

    #[test]
    fn test_reject_unsorted_and_duplicate_keys() {
        // Map { 1 => 2, 0 => 1 } (unsorted: key 1 before key 0)
        assert!(matches!(
            validate_strict_cbor(&[0xa2, 0x01, 0x02, 0x00, 0x01]),
            Err(CborError::UnsortedKeys { .. })
        ));

        // Map { 0 => 1, 0 => 2 } (duplicate key 0)
        assert!(matches!(
            validate_strict_cbor(&[0xa2, 0x00, 0x01, 0x00, 0x02]),
            Err(CborError::DuplicateKey { .. })
        ));
    }

    #[test]
    fn test_reject_trailing_bytes() {
        // Integer 5 followed by extra byte 0x01
        assert!(matches!(
            validate_strict_cbor(&[0x05, 0x01]),
            Err(CborError::TrailingBytes {
                consumed: 1,
                total: 2
            })
        ));
    }

    #[test]
    fn test_reject_deeply_nested_cbor_without_stack_overflow() {
        // 50,000 nested single-element arrays wrapping 0x00 (reproduces stack overflow if unbounded)
        let mut deep_arrays = vec![0x81u8; 50_000];
        deep_arrays.push(0x00);
        assert!(matches!(
            validate_strict_cbor(&deep_arrays),
            Err(CborError::MaxDepthExceeded {
                max_depth: MAX_CBOR_DEPTH,
                offset: MAX_CBOR_DEPTH,
            })
        ));

        // Exact boundary: MAX_CBOR_DEPTH - 1 nested arrays wrapping scalar 0x00 (depths 0..=63) is valid.
        let mut boundary_ok = vec![0x81u8; MAX_CBOR_DEPTH - 1];
        boundary_ok.push(0x00);
        assert!(validate_strict_cbor(&boundary_ok).is_ok());

        // MAX_CBOR_DEPTH nested arrays wrapping scalar 0x00 reaches depth 64 and must fail closed.
        let mut boundary_err = vec![0x81u8; MAX_CBOR_DEPTH];
        boundary_err.push(0x00);
        assert!(matches!(
            validate_strict_cbor(&boundary_err),
            Err(CborError::MaxDepthExceeded {
                max_depth: MAX_CBOR_DEPTH,
                ..
            })
        ));

        // Deeply nested maps: 0xa1 0x00 repeated MAX_CBOR_DEPTH times, then 0x00
        let mut deep_maps = Vec::with_capacity(MAX_CBOR_DEPTH * 2 + 1);
        for _ in 0..MAX_CBOR_DEPTH {
            deep_maps.push(0xa1);
            deep_maps.push(0x00);
        }
        deep_maps.push(0x00);
        assert!(matches!(
            validate_strict_cbor(&deep_maps),
            Err(CborError::MaxDepthExceeded {
                max_depth: MAX_CBOR_DEPTH,
                ..
            })
        ));

        // Deeply nested tags: 0xc0 repeated MAX_CBOR_DEPTH times, then 0x00
        let mut deep_tags = vec![0xc0u8; MAX_CBOR_DEPTH];
        deep_tags.push(0x00);
        assert!(matches!(
            validate_strict_cbor(&deep_tags),
            Err(CborError::MaxDepthExceeded {
                max_depth: MAX_CBOR_DEPTH,
                ..
            })
        ));
    }

    fn f16_to_f32_bits(h: u16) -> u32 {
        let sign = u32::from(h & 0x8000) << 16;
        let exp = u32::from((h >> 10) & 0x1f);
        let frac = u32::from(h & 0x03ff);
        if exp == 0 {
            if frac == 0 {
                sign
            } else {
                let mut e = -14i32;
                let mut f = frac;
                while (f & 0x0400) == 0 {
                    f <<= 1;
                    e -= 1;
                }
                f &= 0x03ff;
                let exp32 = u32::try_from(e + 127).unwrap();
                sign | (exp32 << 23) | (f << 13)
            }
        } else if exp == 0x1f {
            sign | 0x7f80_0000 | (frac << 13)
        } else {
            let exp32 = exp + 112; // exp - 15 + 127
            sign | (exp32 << 23) | (frac << 13)
        }
    }

    #[test]
    fn test_validate_strict_cbor_deterministic_floats() {
        // Canonical f16: +0.0 (0x0000), -0.0 (0x8000), 1.5 (0x3e00), +Inf (0x7c00), canonical NaN (0x7e00)
        for h in [0x0000u16, 0x8000, 0x3e00, 0x7c00, 0xfc00, 0x7e00, 0x0001] {
            let mut item = vec![0xf9u8];
            item.extend_from_slice(&h.to_be_bytes());
            assert!(
                validate_strict_cbor(&item).is_ok(),
                "f16 0x{h:04x} should be canonical"
            );
        }

        // Non-canonical f16 NaN (e.g., quiet with payload or negative NaN) must fail
        for bad_h in [0x7e01u16, 0xfe00, 0x7c01] {
            let mut item = vec![0xf9u8];
            item.extend_from_slice(&bad_h.to_be_bytes());
            assert!(matches!(
                validate_strict_cbor(&item),
                Err(CborError::NonCanonicalFloat { info: 25, .. })
            ));
        }

        // Every valid non-NaN f16 promoted to f32 must be rejected as non-canonical
        for h in 0u16..=u16::MAX {
            if (h & 0x7c00) == 0x7c00 && (h & 0x03ff) != 0 {
                continue;
            }
            let f32_bits = f16_to_f32_bits(h);
            assert!(f32_fits_in_f16(f32_bits), "failed for f16=0x{h:04x}");
        }

        // Non-canonical f32 encodings of 0.0, 1.5, +Inf, and NaN
        for val in [0.0f32, -0.0, 1.5, f32::INFINITY, f32::NAN] {
            let mut item = vec![0xfau8];
            item.extend_from_slice(&val.to_bits().to_be_bytes());
            assert!(matches!(
                validate_strict_cbor(&item),
                Err(CborError::NonCanonicalFloat { info: 26, .. })
            ));
        }

        // Canonical f32 (cannot fit in f16): 100000.0
        let mut item_f32 = vec![0xfau8];
        item_f32.extend_from_slice(&100_000.0f32.to_bits().to_be_bytes());
        assert!(validate_strict_cbor(&item_f32).is_ok());

        // Non-canonical f64 encodings of 1.5, 100000.0, +Inf, NaN
        for val in [0.0f64, 1.5, 100_000.0, f64::INFINITY, f64::NAN] {
            let mut item = vec![0xfbu8];
            item.extend_from_slice(&val.to_bits().to_be_bytes());
            assert!(matches!(
                validate_strict_cbor(&item),
                Err(CborError::NonCanonicalFloat { info: 27, .. })
            ));
        }

        // Canonical f64 (cannot fit losslessly in f32): 1.1
        let mut item_f64 = vec![0xfbu8];
        item_f64.extend_from_slice(&1.1f64.to_bits().to_be_bytes());
        assert!(validate_strict_cbor(&item_f64).is_ok());
    }
}
