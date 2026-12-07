use thiserror::Error;

#[derive(Debug, Error)]
pub enum ManifestError {
    #[error("Types/CBOR error: {0}")]
    Types(#[from] esper_types::TypesError),

    #[error("BMFF error: {0}")]
    Bmff(#[from] esper_bmff::BmffError),

    #[error("JUMBF error: {0}")]
    Jumbf(#[from] esper_jumbf::JumbfError),

    #[error("Missing manifest in MP4 container")]
    MissingManifest,

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Invalid manifest: {0}")]
    InvalidManifest(String),
}
