//! Layer 1 Leaf 0 Physical Telemetry wire format (`schema_ver = 1`, `<= 128` bytes).
//!
//! Strictly follows RFC 8949 Section 4.2 Common Deterministic Encoding (CDE):
//! definite-length containers, smallest integer representations, ascending integer
//! keys, zero floats, and `<= 128` bytes total serialized size.
//!
//! Supports telemetry-blind segments (`ext_id = 0`, used by video captures),
//! Rear Stage 3 holistic stereo + `6x4` tile map (`ext_id = 1`),
//! Front TrueDepth + `6x4` tile map (`ext_id = 2`), and graceful forward
//! compatibility for unknown future `ext_id >= 3` and higher extension map keys.

use crate::cbor::{validate_strict_cbor, CanonicalCbor};
use crate::error::TypesError;
use minicbor::decode::Decoder;
use minicbor::encode::{Encoder, Write};
use minicbor::{Decode, Encode};

/// Normative Leaf 0 schema version (`1`).
pub const LEAF0_SCHEMA_VER: u8 = 1;

/// Maximum serialized byte size of Leaf 0 under RFC 8949 CDE.
pub const LEAF0_MAX_BYTES: usize = 128;

/// `ext_id` values for Leaf 0 key `4`.
pub const EXT_ID_NONE: u8 = 0;
pub const EXT_ID_REAR_V1: u8 = 1;
pub const EXT_ID_FRONT_V1: u8 = 2;

/// `lens_pair_id` values in `flags` bits `6..=8` when `facing == Rear`.
pub const LENS_PAIR_UW_W: u8 = 0;
pub const LENS_PAIR_W_UW: u8 = 1;
pub const LENS_PAIR_TELE_W: u8 = 2;
pub const LENS_PAIR_NONE: u8 = 7;

/// Spatial tile grid dimensions (`6 cols x 4 rows = 24 tiles`).
pub const TILE_COLS: usize = 6;
pub const TILE_ROWS: usize = 4;
pub const TILE_COUNT: usize = TILE_COLS * TILE_ROWS;

/// Explicit 3-bit capture status enum (`0..=6`) for Layer 1 hardware and signal gates.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[repr(u8)]
pub enum CaptureStatus {
    /// `0`: Sensor operated inside all physical preconditions; raw fields valid.
    Valid = 0,
    /// `1`: Required second lens or TrueDepth module absent on device.
    UnavailableHardware = 1,
    /// `2`: User mode blocks co-capture.
    UnsupportedCaptureMode = 2,
    /// `3`: Dropped frame or zero-filled driver buffer.
    SensorBlockedOrDropped = 3,
    /// `4`: Pair timestamp skew (`> 5 ms` Rear / `> 10 ms` Front) exceeded hard bound.
    ClockSkewExceeded = 4,
    /// `5`: Insufficient matches/quads/tiles, `< 70%` orthogonal inliers, or `< 25%` valid TrueDepth pixels.
    UnobservableLowSignal = 5,
    /// `6`: `shadowGdc == false`, invalid intrinsics, or TrueDepth `isDepthDataFiltered == true`.
    CalibrationViolation = 6,
}

impl CaptureStatus {
    pub fn from_u8(code: u8) -> Result<Self, TypesError> {
        match code {
            0 => Ok(Self::Valid),
            1 => Ok(Self::UnavailableHardware),
            2 => Ok(Self::UnsupportedCaptureMode),
            3 => Ok(Self::SensorBlockedOrDropped),
            4 => Ok(Self::ClockSkewExceeded),
            5 => Ok(Self::UnobservableLowSignal),
            6 => Ok(Self::CalibrationViolation),
            _ => Err(TypesError::InvalidField(format!(
                "invalid CaptureStatus code {code} (must be 0..=6)"
            ))),
        }
    }

    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Valid => "VALID",
            Self::UnavailableHardware => "UNAVAILABLE_HARDWARE",
            Self::UnsupportedCaptureMode => "UNSUPPORTED_CAPTURE_MODE",
            Self::SensorBlockedOrDropped => "SENSOR_BLOCKED_OR_DROPPED",
            Self::ClockSkewExceeded => "CLOCK_SKEW_EXCEEDED",
            Self::UnobservableLowSignal => "UNOBSERVABLE_LOW_SIGNAL",
            Self::CalibrationViolation => "CALIBRATION_VIOLATION",
        }
    }
}

/// Camera facing bit (`bit 0` of `flags`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[repr(u8)]
pub enum CameraFacing {
    Rear = 0,
    Front = 1,
}

impl CameraFacing {
    pub const fn from_bit(bits: u16) -> Self {
        if (bits & 1) == 0 {
            Self::Rear
        } else {
            Self::Front
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Rear => "REAR",
            Self::Front => "FRONT",
        }
    }
}

/// Two-bit per-tile planarity classification for the signed `6x4` grid.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, Hash, Default, serde::Serialize, serde::Deserialize,
)]
#[repr(u8)]
pub enum TileState {
    #[default]
    Unobservable = 0,
    Planar = 1,
    DepthStep = 2,
    Reserved = 3,
}

impl TileState {
    pub const fn from_bits(bits: u8) -> Self {
        match bits & 0x03 {
            0 => Self::Unobservable,
            1 => Self::Planar,
            2 => Self::DepthStep,
            _ => Self::Reserved,
        }
    }

    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Compact 6-byte packed `6x4` spatial planarity map (`24` tiles × `2` bits LSB-first).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
pub struct TileMap6x4(pub [u8; 6]);

impl TileMap6x4 {
    pub fn pack(tiles: &[TileState; TILE_COUNT]) -> Self {
        let mut out = [0u8; 6];
        for (idx, &st) in tiles.iter().enumerate() {
            out[idx / 4] |= (st.as_u8() & 0x03) << ((idx % 4) * 2);
        }
        Self(out)
    }

    pub fn unpack(&self) -> [TileState; TILE_COUNT] {
        let mut out = [TileState::Unobservable; TILE_COUNT];
        for (idx, slot) in out.iter_mut().enumerate() {
            let bits = (self.0[idx / 4] >> ((idx % 4) * 2)) & 0x03;
            *slot = TileState::from_bits(bits);
        }
        out
    }

    pub fn to_codes(&self) -> [u8; TILE_COUNT] {
        self.unpack().map(TileState::as_u8)
    }

    /// Returns `(planar_count, depth_step_count, unobservable_count)`.
    pub fn counts(&self) -> (u8, u8, u8) {
        let mut planar = 0u8;
        let mut step = 0u8;
        let mut unobs = 0u8;
        for st in self.unpack() {
            match st {
                TileState::Planar => planar += 1,
                TileState::DepthStep => step += 1,
                TileState::Unobservable | TileState::Reserved => unobs += 1,
            }
        }
        (planar, step, unobs)
    }
}

/// Unpacked Leaf 0 `flags` field (`u16`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Leaf0Flags {
    pub facing: CameraFacing,
    pub capture_status: CaptureStatus,
    /// Rear: `wide_lut_applied`; Front: `td_accuracy_abs`.
    pub flag_bit4: bool,
    /// Rear: `ultrawide_gdc_on`; Front: `td_quality_high`.
    pub flag_bit5: bool,
    /// Rear: `lens_pair_id` (`0, 1, 2, or 7`); Front/Blind: `0`.
    pub lens_pair_id: u8,
}

impl Default for Leaf0Flags {
    fn default() -> Self {
        Self {
            facing: CameraFacing::Rear,
            capture_status: CaptureStatus::Valid,
            flag_bit4: false,
            flag_bit5: false,
            lens_pair_id: LENS_PAIR_UW_W,
        }
    }
}

impl Leaf0Flags {
    pub fn pack(&self) -> Result<u16, TypesError> {
        if self.facing == CameraFacing::Rear
            && !matches!(
                self.lens_pair_id,
                LENS_PAIR_UW_W | LENS_PAIR_W_UW | LENS_PAIR_TELE_W | LENS_PAIR_NONE
            )
        {
            return Err(TypesError::InvalidField(format!(
                "invalid rear lens_pair_id {} (expected 0, 1, 2, or 7)",
                self.lens_pair_id
            )));
        }
        let bits = (self.facing as u16)
            | ((self.capture_status.as_u8() as u16) << 1)
            | ((self.flag_bit4 as u16) << 4)
            | ((self.flag_bit5 as u16) << 5)
            | (((self.lens_pair_id & 0x07) as u16) << 6);
        Ok(bits)
    }

    pub fn unpack(bits: u16) -> Result<Self, TypesError> {
        let facing = CameraFacing::from_bit(bits);
        let capture_status = CaptureStatus::from_u8(((bits >> 1) & 0x07) as u8)?;
        let flag_bit4 = ((bits >> 4) & 0x01) != 0;
        let flag_bit5 = ((bits >> 5) & 0x01) != 0;
        let lens_pair_id = ((bits >> 6) & 0x07) as u8;
        if facing == CameraFacing::Rear
            && !matches!(
                lens_pair_id,
                LENS_PAIR_UW_W | LENS_PAIR_W_UW | LENS_PAIR_TELE_W | LENS_PAIR_NONE
            )
        {
            return Err(TypesError::InvalidField(format!(
                "invalid rear lens_pair_id {lens_pair_id} (expected 0, 1, 2, or 7)"
            )));
        }
        // Bits 9..15 are reserved for forward compatibility and intentionally ignored on decode.
        Ok(Self {
            facing,
            capture_status,
            flag_bit4,
            flag_bit5,
            lens_pair_id,
        })
    }

    pub const fn wide_lut_applied(&self) -> bool {
        self.flag_bit4
    }

    pub const fn ultrawide_gdc_on(&self) -> bool {
        self.flag_bit5
    }

    pub const fn td_accuracy_abs(&self) -> bool {
        self.flag_bit4
    }

    pub const fn td_quality_high(&self) -> bool {
        self.flag_bit5
    }
}

/// Integer-keyed Rear holistic stereo extension map (`ext_id = 1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
pub struct RearExtV1 {
    /// Key 0: Primary optical zoom * 10 (`5=0.5x, 10=1.0x, 20=2.0x`).
    pub zoom_d10: u8,
    /// Key 1: Bidirectional Stage 3 ZNCC matches evaluated.
    pub n_matches: u16,
    /// Key 2: Orthogonal-inlier percentage (`0..=100`).
    pub epi_ok_pct: u8,
    /// Key 3: Unbiased orthogonal MAD noise floor (`urad`).
    pub sigma_perp_urad: u16,
    /// Key 4: Decision threshold `2.25 * max(sigma_perp, floor)` (`urad`).
    pub tau_epi_urad: u16,
    /// Key 5: Global non-planar fraction in basis points (`0..=10000`).
    pub p_nonplanar_bp: u16,
    /// Key 6: Center-8-tile non-planar fraction in basis points (`0..=10000`).
    pub center_p_nonplanar_bp: u16,
    /// Key 7: Compact 6-byte `6x4` spatial tile map.
    pub tile_map_6x4: TileMap6x4,
}

impl RearExtV1 {
    pub fn validate(&self) -> Result<(), TypesError> {
        if self.epi_ok_pct > 100 {
            return Err(TypesError::InvalidField(format!(
                "epi_ok_pct {} exceeds 100",
                self.epi_ok_pct
            )));
        }
        if self.p_nonplanar_bp > 10_000 {
            return Err(TypesError::InvalidField(format!(
                "p_nonplanar_bp {} exceeds 10000",
                self.p_nonplanar_bp
            )));
        }
        if self.center_p_nonplanar_bp > 10_000 {
            return Err(TypesError::InvalidField(format!(
                "center_p_nonplanar_bp {} exceeds 10000",
                self.center_p_nonplanar_bp
            )));
        }
        Ok(())
    }
}

impl<C> Encode<C> for RearExtV1 {
    fn encode<W: Write>(
        &self,
        e: &mut Encoder<W>,
        _ctx: &mut C,
    ) -> Result<(), minicbor::encode::Error<W::Error>> {
        self.validate()
            .map_err(|err| minicbor::encode::Error::message(err.to_string()))?;
        e.map(8)?;
        e.u8(0)?.u8(self.zoom_d10)?;
        e.u8(1)?.u16(self.n_matches)?;
        e.u8(2)?.u8(self.epi_ok_pct)?;
        e.u8(3)?.u16(self.sigma_perp_urad)?;
        e.u8(4)?.u16(self.tau_epi_urad)?;
        e.u8(5)?.u16(self.p_nonplanar_bp)?;
        e.u8(6)?.u16(self.center_p_nonplanar_bp)?;
        e.u8(7)?.bytes(&self.tile_map_6x4.0)?;
        Ok(())
    }
}

impl<'b, C> Decode<'b, C> for RearExtV1 {
    fn decode(d: &mut Decoder<'b>, _ctx: &mut C) -> Result<Self, minicbor::decode::Error> {
        let len = d
            .map()?
            .ok_or_else(|| minicbor::decode::Error::message("indefinite map forbidden"))?;
        let mut zoom_d10 = None;
        let mut n_matches = None;
        let mut epi_ok_pct = None;
        let mut sigma_perp_urad = None;
        let mut tau_epi_urad = None;
        let mut p_nonplanar_bp = None;
        let mut center_p_nonplanar_bp = None;
        let mut tile_map = None;
        let mut prev_key: Option<u64> = None;

        for _ in 0..len {
            let key = d.u64()?;
            if let Some(pk) = prev_key {
                if key <= pk {
                    return Err(minicbor::decode::Error::message(
                        "rear_ext_v1 map keys must be strictly ascending",
                    ));
                }
            }
            prev_key = Some(key);
            match key {
                0 => zoom_d10 = Some(d.u8()?),
                1 => n_matches = Some(d.u16()?),
                2 => epi_ok_pct = Some(d.u8()?),
                3 => sigma_perp_urad = Some(d.u16()?),
                4 => tau_epi_urad = Some(d.u16()?),
                5 => p_nonplanar_bp = Some(d.u16()?),
                6 => center_p_nonplanar_bp = Some(d.u16()?),
                7 => {
                    let b = d.bytes()?;
                    let arr: [u8; 6] = b.try_into().map_err(|_| {
                        minicbor::decode::Error::message("tile_map_6x4 must be exactly 6 bytes")
                    })?;
                    tile_map = Some(TileMap6x4(arr));
                }
                _ => d.skip()?, // Forward-compatible unknown higher keys
            }
        }

        let val = Self {
            zoom_d10: zoom_d10.ok_or_else(|| minicbor::decode::Error::missing_value(0))?,
            n_matches: n_matches.ok_or_else(|| minicbor::decode::Error::missing_value(1))?,
            epi_ok_pct: epi_ok_pct.ok_or_else(|| minicbor::decode::Error::missing_value(2))?,
            sigma_perp_urad: sigma_perp_urad
                .ok_or_else(|| minicbor::decode::Error::missing_value(3))?,
            tau_epi_urad: tau_epi_urad.ok_or_else(|| minicbor::decode::Error::missing_value(4))?,
            p_nonplanar_bp: p_nonplanar_bp
                .ok_or_else(|| minicbor::decode::Error::missing_value(5))?,
            center_p_nonplanar_bp: center_p_nonplanar_bp
                .ok_or_else(|| minicbor::decode::Error::missing_value(6))?,
            tile_map_6x4: tile_map.ok_or_else(|| minicbor::decode::Error::missing_value(7))?,
        };
        val.validate()
            .map_err(|err| minicbor::decode::Error::message(err.to_string()))?;
        Ok(val)
    }
}

/// Integer-keyed Front TrueDepth extension map (`ext_id = 2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
pub struct FrontExtV1 {
    /// Key 0: Finite unfiltered TrueDepth pixels in `[150 mm, 3500 mm]` (`0..=100`).
    pub td_valid_pct: u8,
    /// Key 1: Median valid surface depth (`mm`).
    pub td_median_mm: u16,
    /// Key 2: Self-calibrating plane tolerance `tau_mm` in `0.1 mm` units.
    pub tau_mm_x10: u16,
    /// Key 3: Global non-planar fraction in basis points (`0..=10000`).
    pub p_nonplanar_bp: u16,
    /// Key 4: Center-8-tile non-planar fraction in basis points (`0..=10000`).
    pub center_p_nonplanar_bp: u16,
    /// Key 5: Compact 6-byte `6x4` spatial tile map.
    pub tile_map_6x4: TileMap6x4,
}

impl FrontExtV1 {
    pub fn validate(&self) -> Result<(), TypesError> {
        if self.td_valid_pct > 100 {
            return Err(TypesError::InvalidField(format!(
                "td_valid_pct {} exceeds 100",
                self.td_valid_pct
            )));
        }
        if self.p_nonplanar_bp > 10_000 {
            return Err(TypesError::InvalidField(format!(
                "p_nonplanar_bp {} exceeds 10000",
                self.p_nonplanar_bp
            )));
        }
        if self.center_p_nonplanar_bp > 10_000 {
            return Err(TypesError::InvalidField(format!(
                "center_p_nonplanar_bp {} exceeds 10000",
                self.center_p_nonplanar_bp
            )));
        }
        Ok(())
    }
}

impl<C> Encode<C> for FrontExtV1 {
    fn encode<W: Write>(
        &self,
        e: &mut Encoder<W>,
        _ctx: &mut C,
    ) -> Result<(), minicbor::encode::Error<W::Error>> {
        self.validate()
            .map_err(|err| minicbor::encode::Error::message(err.to_string()))?;
        e.map(6)?;
        e.u8(0)?.u8(self.td_valid_pct)?;
        e.u8(1)?.u16(self.td_median_mm)?;
        e.u8(2)?.u16(self.tau_mm_x10)?;
        e.u8(3)?.u16(self.p_nonplanar_bp)?;
        e.u8(4)?.u16(self.center_p_nonplanar_bp)?;
        e.u8(5)?.bytes(&self.tile_map_6x4.0)?;
        Ok(())
    }
}

impl<'b, C> Decode<'b, C> for FrontExtV1 {
    fn decode(d: &mut Decoder<'b>, _ctx: &mut C) -> Result<Self, minicbor::decode::Error> {
        let len = d
            .map()?
            .ok_or_else(|| minicbor::decode::Error::message("indefinite map forbidden"))?;
        let mut td_valid_pct = None;
        let mut td_median_mm = None;
        let mut tau_mm_x10 = None;
        let mut p_nonplanar_bp = None;
        let mut center_p_nonplanar_bp = None;
        let mut tile_map = None;
        let mut prev_key: Option<u64> = None;

        for _ in 0..len {
            let key = d.u64()?;
            if let Some(pk) = prev_key {
                if key <= pk {
                    return Err(minicbor::decode::Error::message(
                        "front_ext_v1 map keys must be strictly ascending",
                    ));
                }
            }
            prev_key = Some(key);
            match key {
                0 => td_valid_pct = Some(d.u8()?),
                1 => td_median_mm = Some(d.u16()?),
                2 => tau_mm_x10 = Some(d.u16()?),
                3 => p_nonplanar_bp = Some(d.u16()?),
                4 => center_p_nonplanar_bp = Some(d.u16()?),
                5 => {
                    let b = d.bytes()?;
                    let arr: [u8; 6] = b.try_into().map_err(|_| {
                        minicbor::decode::Error::message("tile_map_6x4 must be exactly 6 bytes")
                    })?;
                    tile_map = Some(TileMap6x4(arr));
                }
                _ => d.skip()?, // Forward-compatible unknown higher keys
            }
        }

        let val = Self {
            td_valid_pct: td_valid_pct.ok_or_else(|| minicbor::decode::Error::missing_value(0))?,
            td_median_mm: td_median_mm.ok_or_else(|| minicbor::decode::Error::missing_value(1))?,
            tau_mm_x10: tau_mm_x10.ok_or_else(|| minicbor::decode::Error::missing_value(2))?,
            p_nonplanar_bp: p_nonplanar_bp
                .ok_or_else(|| minicbor::decode::Error::missing_value(3))?,
            center_p_nonplanar_bp: center_p_nonplanar_bp
                .ok_or_else(|| minicbor::decode::Error::missing_value(4))?,
            tile_map_6x4: tile_map.ok_or_else(|| minicbor::decode::Error::missing_value(5))?,
        };
        val.validate()
            .map_err(|err| minicbor::decode::Error::message(err.to_string()))?;
        Ok(val)
    }
}

/// Decoded extension variant for [`Leaf0Payload`].
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Leaf0Extension {
    None,
    Rear(RearExtV1),
    Front(FrontExtV1),
    /// Reserved future extension id (`3..=255`).
    Unknown {
        ext_id: u8,
        raw: Vec<u8>,
    },
}

/// Layer 1 Leaf 0 Physical Telemetry CBOR payload (`schema_ver = 1`, keys `0..=5`, `<= 128` bytes).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Leaf0Payload {
    /// Key 0: `schema_ver` (`1`).
    pub schema_ver: u8,
    /// Key 1: `capture_us` (monotonic host clock, microseconds).
    pub capture_us: u64,
    /// Key 2: `max_skew_us` (worst-case pair/IMU skew, saturated at `65535`).
    pub max_skew_us: u16,
    /// Key 3: `flags` (packed facing, capture_status, capability flags, lens_pair_id).
    pub flags: u16,
    /// Key 4: `ext_id` (`0 = NONE`, `1 = REAR_V1`, `2 = FRONT_V1`, `3..=255` = future).
    pub ext_id: u8,
    /// Key 5: `ext_payload` (deterministic CBOR extension map bytes).
    pub ext_payload: Vec<u8>,
}

impl Default for Leaf0Payload {
    fn default() -> Self {
        Self::telemetry_blind(0)
    }
}

impl Leaf0Payload {
    /// Telemetry-blind Leaf 0 payload (`ext_id = 0`, used by video captures and unavailable telemetry).
    pub fn telemetry_blind(capture_us: u64) -> Self {
        Self {
            schema_ver: LEAF0_SCHEMA_VER,
            capture_us,
            max_skew_us: 0,
            flags: 0,
            ext_id: EXT_ID_NONE,
            ext_payload: Vec::new(),
        }
    }

    pub fn from_rear(
        capture_us: u64,
        max_skew_us: u16,
        flags: Leaf0Flags,
        ext: RearExtV1,
    ) -> Result<Self, TypesError> {
        if flags.facing != CameraFacing::Rear {
            return Err(TypesError::InvalidField(
                "from_rear requires facing == Rear".to_string(),
            ));
        }
        let packed = flags.pack()?;
        ext.validate()?;
        let ext_payload = ext.to_cbor()?;
        let payload = Self {
            schema_ver: LEAF0_SCHEMA_VER,
            capture_us,
            max_skew_us,
            flags: packed,
            ext_id: EXT_ID_REAR_V1,
            ext_payload,
        };
        payload.validate()?;
        Ok(payload)
    }

    pub fn from_front(
        capture_us: u64,
        max_skew_us: u16,
        flags: Leaf0Flags,
        ext: FrontExtV1,
    ) -> Result<Self, TypesError> {
        if flags.facing != CameraFacing::Front {
            return Err(TypesError::InvalidField(
                "from_front requires facing == Front".to_string(),
            ));
        }
        let packed = flags.pack()?;
        ext.validate()?;
        let ext_payload = ext.to_cbor()?;
        let payload = Self {
            schema_ver: LEAF0_SCHEMA_VER,
            capture_us,
            max_skew_us,
            flags: packed,
            ext_id: EXT_ID_FRONT_V1,
            ext_payload,
        };
        payload.validate()?;
        Ok(payload)
    }

    pub fn facing(&self) -> CameraFacing {
        CameraFacing::from_bit(self.flags)
    }

    pub fn decode_flags(&self) -> Result<Leaf0Flags, TypesError> {
        Leaf0Flags::unpack(self.flags)
    }

    pub fn decode_extension(&self) -> Result<Leaf0Extension, TypesError> {
        match (self.ext_id, self.facing()) {
            (EXT_ID_NONE, _) => {
                if !self.ext_payload.is_empty() {
                    return Err(TypesError::InvalidField(
                        "ext_payload must be empty when ext_id == 0".to_string(),
                    ));
                }
                Ok(Leaf0Extension::None)
            }
            (EXT_ID_REAR_V1, CameraFacing::Rear) => {
                validate_strict_cbor(&self.ext_payload)?;
                let ext = RearExtV1::from_cbor_strict(&self.ext_payload)?;
                Ok(Leaf0Extension::Rear(ext))
            }
            (EXT_ID_FRONT_V1, CameraFacing::Front) => {
                validate_strict_cbor(&self.ext_payload)?;
                let ext = FrontExtV1::from_cbor_strict(&self.ext_payload)?;
                Ok(Leaf0Extension::Front(ext))
            }
            (EXT_ID_REAR_V1, CameraFacing::Front) => Err(TypesError::InvalidField(
                "ext_id 1 (REAR_V1) requires facing == REAR (bit 0 == 0)".to_string(),
            )),
            (EXT_ID_FRONT_V1, CameraFacing::Rear) => Err(TypesError::InvalidField(
                "ext_id 2 (FRONT_V1) requires facing == FRONT (bit 0 == 1)".to_string(),
            )),
            (other, _) => Ok(Leaf0Extension::Unknown {
                ext_id: other,
                raw: self.ext_payload.clone(),
            }),
        }
    }

    /// Strict validation of all Leaf 0 fields, flags, extension CBOR, and 128-byte ceiling.
    pub fn validate(&self) -> Result<(), TypesError> {
        if self.schema_ver != LEAF0_SCHEMA_VER {
            return Err(TypesError::InvalidField(format!(
                "schema_ver must be {}, got {}",
                LEAF0_SCHEMA_VER, self.schema_ver
            )));
        }
        let _ = self.decode_flags()?;
        let _ = self.decode_extension()?;
        let encoded_len = self.encoded_len()?;
        if encoded_len > LEAF0_MAX_BYTES {
            return Err(TypesError::InvalidField(format!(
                "serialized Leaf 0 length {encoded_len} exceeds max {LEAF0_MAX_BYTES} bytes"
            )));
        }
        Ok(())
    }

    /// Computes exact deterministic CBOR length without exposing invalid encoding.
    pub fn encoded_len(&self) -> Result<usize, TypesError> {
        let mut buf = Vec::with_capacity(LEAF0_MAX_BYTES);
        let mut e = Encoder::new(&mut buf);
        e.map(6)
            .and_then(|e| {
                e.u8(0)?.u8(self.schema_ver)?;
                e.u8(1)?.u64(self.capture_us)?;
                e.u8(2)?.u16(self.max_skew_us)?;
                e.u8(3)?.u16(self.flags)?;
                e.u8(4)?.u8(self.ext_id)?;
                e.u8(5)?.bytes(&self.ext_payload)?;
                Ok(())
            })
            .map_err(|err| TypesError::InvalidField(err.to_string()))?;
        Ok(buf.len())
    }

    /// Strictly decodes and validates a Leaf 0 CBOR byte slice (`<= 128` bytes, RFC 8949 CDE).
    pub fn from_cbor_strict_leaf0(bytes: &[u8]) -> Result<Self, TypesError> {
        if bytes.len() > LEAF0_MAX_BYTES {
            return Err(TypesError::InvalidField(format!(
                "Leaf 0 payload length {} exceeds max {} bytes",
                bytes.len(),
                LEAF0_MAX_BYTES
            )));
        }
        validate_strict_cbor(bytes)?;
        let payload = Self::from_cbor_strict(bytes)?;
        payload.validate()?;
        Ok(payload)
    }
}

impl<C> Encode<C> for Leaf0Payload {
    fn encode<W: Write>(
        &self,
        e: &mut Encoder<W>,
        _ctx: &mut C,
    ) -> Result<(), minicbor::encode::Error<W::Error>> {
        self.validate()
            .map_err(|err| minicbor::encode::Error::message(err.to_string()))?;
        e.map(6)?;
        e.u8(0)?.u8(self.schema_ver)?;
        e.u8(1)?.u64(self.capture_us)?;
        e.u8(2)?.u16(self.max_skew_us)?;
        e.u8(3)?.u16(self.flags)?;
        e.u8(4)?.u8(self.ext_id)?;
        e.u8(5)?.bytes(&self.ext_payload)?;
        Ok(())
    }
}

impl<'b, C> Decode<'b, C> for Leaf0Payload {
    fn decode(d: &mut Decoder<'b>, _ctx: &mut C) -> Result<Self, minicbor::decode::Error> {
        let len = d
            .map()?
            .ok_or_else(|| minicbor::decode::Error::message("indefinite map forbidden"))?;

        let mut schema_ver = None;
        let mut capture_us = None;
        let mut max_skew_us = None;
        let mut flags = None;
        let mut ext_id = None;
        let mut ext_payload = None;
        let mut prev_key: Option<u64> = None;

        for _ in 0..len {
            let key = d.u64()?;
            if let Some(pk) = prev_key {
                if key <= pk {
                    return Err(minicbor::decode::Error::message(
                        "leaf0 map keys must be strictly ascending",
                    ));
                }
            }
            prev_key = Some(key);
            match key {
                0 => schema_ver = Some(d.u8()?),
                1 => capture_us = Some(d.u64()?),
                2 => max_skew_us = Some(d.u16()?),
                3 => flags = Some(d.u16()?),
                4 => ext_id = Some(d.u8()?),
                5 => ext_payload = Some(d.bytes()?.to_vec()),
                _ => d.skip()?, // Forward-compatible unknown higher keys
            }
        }

        let payload = Self {
            schema_ver: schema_ver.ok_or_else(|| minicbor::decode::Error::missing_value(0))?,
            capture_us: capture_us.ok_or_else(|| minicbor::decode::Error::missing_value(1))?,
            max_skew_us: max_skew_us.ok_or_else(|| minicbor::decode::Error::missing_value(2))?,
            flags: flags.ok_or_else(|| minicbor::decode::Error::missing_value(3))?,
            ext_id: ext_id.ok_or_else(|| minicbor::decode::Error::missing_value(4))?,
            ext_payload: ext_payload.ok_or_else(|| minicbor::decode::Error::missing_value(5))?,
        };
        payload
            .validate()
            .map_err(|err| minicbor::decode::Error::message(err.to_string()))?;
        Ok(payload)
    }
}
