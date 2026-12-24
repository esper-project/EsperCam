use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum HardwareTrustRoot {
    #[serde(rename = "APPLE_SEP_ATTESTED")]
    AppleSepAttested,
    #[serde(rename = "APPLE_SEP_DEV_ATTESTED")]
    AppleSepDevAttested,
    #[serde(rename = "ANDROID_STRONGBOX_ATTESTED")]
    AndroidStrongboxAttested,
    #[serde(rename = "ANDROID_TEE_ATTESTED")]
    AndroidTeeAttested,
    #[serde(rename = "DEDICATED_TPM_ATTESTED")]
    DedicatedTpmAttested,
    #[serde(rename = "SOFTWARE_MOCK_ROOT")]
    SoftwareMockRoot,
    #[serde(rename = "UNKNOWN_UNTRUSTED")]
    UnknownUntrusted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum IdentityMode {
    #[serde(rename = "DEVICE_CERT_VERIFIED")]
    DeviceCertVerified,
    #[serde(rename = "BLIND_HARDWARE_BATCH_VERIFIED")]
    BlindHardwareBatchVerified,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PqProtection {
    #[serde(rename = "HARDWARE")]
    Hardware,
    #[serde(rename = "SOFTWARE")]
    Software,
    #[serde(rename = "NONE")]
    None,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimeBoundsReport {
    pub t_min: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub t_min_iso: Option<String>,
    pub t_min_source: String,
    pub t_max: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub t_max_iso: Option<String>,
    pub t_max_source: Option<String>,
    pub verified_offline: bool,
    pub tsa_pq_protected: bool,
}

#[derive(Debug, Clone)]
pub struct TrustVerification {
    pub hardware_trust_root: HardwareTrustRoot,
    pub identity_mode: IdentityMode,
    pub pq_protection: PqProtection,
}
