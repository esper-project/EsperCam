#![forbid(unsafe_code)]

mod generator;

use clap::{Parser, Subcommand};
use esper_attest::TrustStore;
use esper_bmff::Fmp4Index;
use esper_manifest::extract_manifest_from_fmp4;
use esper_verify::{verify_session_with_trust_store, AuthenticityStatus};
use generator::generate_conformance_vectors;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser, Debug)]
#[command(
    name = "esper",
    author = env!("CARGO_PKG_AUTHORS"),
    version = env!("CARGO_PKG_VERSION"),
    about = "EsperCam CLI"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Verify an Esper-attested media file (.mp4 or .jpg)
    Verify {
        /// Path to the media file (.mp4, .jpg, etc.)
        file: PathBuf,

        /// Output the verification report as strict JSON
        #[arg(long)]
        json: bool,

        /// Allow software mock test roots (for conformance tests and development)
        #[arg(long)]
        allow_test_roots: bool,

        /// Additional trusted TSA root CA certificate path (DER or PEM; repeatable)
        #[arg(long = "tsa-root")]
        tsa_roots: Vec<PathBuf>,

        /// Additional allowed Apple App Attest App ID (`<TeamID>.<BundleID>`; repeatable)
        #[arg(long = "app-id")]
        app_ids: Vec<String>,
    },

    /// Conformance vector generator
    Vectors {
        #[command(subcommand)]
        subcommand: VectorsSubcommand,
    },

    /// Dump structural metadata from an Esper media file
    Dump {
        /// Path to the media file
        file: PathBuf,
    },

    /// Redact spatial tiles in a signed JPEG photo (.mp4 video/audio redaction is a deferred placeholder)
    Redact {
        /// Path to input media file (.jpg supported; .mp4 video redaction is not yet implemented)
        input: PathBuf,

        /// Path to output redacted media file
        #[arg(long, short)]
        output: PathBuf,

        /// 1-based segment index (defaults to 1; reserved for future video support)
        #[arg(long, default_value = "1")]
        segment: u32,

        /// 1-based tile numbers to wipe in JPEG photos (1..=64, e.g. --tiles 1,2,3)
        #[arg(long, value_delimiter = ',')]
        tiles: Vec<u8>,

        /// 0-based audio slice indices (0..19; reserved for future video support)
        #[arg(long, value_delimiter = ',')]
        audio_slices: Vec<u8>,

        /// Apply 8-pixel guard band (reserved for future video support)
        #[arg(long)]
        guard_band: bool,
    },
}

#[derive(Subcommand, Debug)]
enum VectorsSubcommand {
    /// Generate synthetic golden fMP4 session and >= 20 negative tamper vectors
    Gen {
        /// Output directory for conformance vectors
        #[arg(long, default_value = "test-vectors/v1")]
        out_dir: PathBuf,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();

    match cli.command {
        Commands::Verify {
            file,
            json,
            allow_test_roots,
            tsa_roots,
            app_ids,
        } => {
            let data = match fs::read(&file) {
                Ok(bytes) => bytes,
                Err(e) => {
                    eprintln!("Error reading file {}: {}", file.display(), e);
                    return ExitCode::FAILURE;
                }
            };

            let mut trust_store = TrustStore::new(allow_test_roots);
            for app_id in &app_ids {
                trust_store = trust_store.with_allowed_app_id(app_id);
            }
            for root_path in &tsa_roots {
                let root_bytes = match fs::read(root_path) {
                    Ok(bytes) => bytes,
                    Err(e) => {
                        eprintln!("Error reading TSA root {}: {}", root_path.display(), e);
                        return ExitCode::FAILURE;
                    }
                };
                trust_store = match trust_store.with_extra_tsa_root_bytes(&root_bytes) {
                    Ok(store) => store,
                    Err(e) => {
                        eprintln!(
                            "Invalid TSA root certificate {}: {}",
                            root_path.display(),
                            e
                        );
                        return ExitCode::FAILURE;
                    }
                };
            }

            let report = verify_session_with_trust_store(&data, &trust_store, None);

            if json {
                let json_output = serde_json::to_string_pretty(&report)
                    .unwrap_or_else(|e| serde_json::json!({ "error": e.to_string() }).to_string());
                println!("{}", json_output);
            } else {
                println!("=== Esper Verification Report ===");
                println!("Specification Version: {}", report.spec_version);
                println!("Authenticity Status:   {:?}", report.authenticity_status);
                println!("Hardware Trust Root:   {:?}", report.hardware_trust_root);
                println!("Identity Mode:         {:?}", report.identity_mode);
                println!("Crypto Suite:          {}", report.crypto_suite);
                println!("Post-Quantum Level:    {:?}", report.pq_protection);
                println!("Session Completeness:  {:?}", report.completeness);
                if let Some(dur) = report.duration_seconds {
                    println!("Duration:              {:.2}s", dur);
                }
                if let Some(count) = report.segment_count {
                    println!("Segments Verified:     {}", count);
                }
                if let Some(ckpts) = report.checkpoints_verified {
                    println!("Hardware Checkpoints:  {}", ckpts);
                }
                println!(
                    "Time Bounds (T_min):   {} ({})",
                    report
                        .time_bounds
                        .t_min_iso
                        .as_deref()
                        .unwrap_or("unavailable"),
                    report.time_bounds.t_min_source
                );
                if let Some(t_max_iso) = &report.time_bounds.t_max_iso {
                    println!(
                        "Time Bounds (T_max):   {} ({})",
                        t_max_iso,
                        report
                            .time_bounds
                            .t_max_source
                            .as_deref()
                            .unwrap_or("RFC3161")
                    );
                } else {
                    println!(
                        "Time Bounds (T_max):   none ({})",
                        report
                            .time_bounds
                            .t_max_source
                            .as_deref()
                            .unwrap_or("unattached")
                    );
                }
                println!(
                    "Time Verified Offline: {}",
                    report.time_bounds.verified_offline
                );
                println!(
                    "TSA Post-Quantum:      {}",
                    report.time_bounds.tsa_pq_protected
                );
                if let Some(tel) = &report.telemetry_evaluation {
                    println!("Telemetry Rule Set:    {}", tel.rule_set_id);
                    println!("Physical Verdict:      {}", tel.overall_verdict);
                }
                println!("Physical Summary:      {}", report.physical_context_summary);
                if let Some(reason) = &report.failure_reason {
                    println!("Failure Reason:        {}", reason);
                }
            }

            match report.authenticity_status {
                AuthenticityStatus::VerifiedExact
                | AuthenticityStatus::VerifiedRedactedExact
                | AuthenticityStatus::VerifiedIncomplete => ExitCode::SUCCESS,
                AuthenticityStatus::TamperedInvalid
                | AuthenticityStatus::UnverifiableNoManifest
                | AuthenticityStatus::VerifiedSocialReencode => ExitCode::FAILURE,
            }
        }

        Commands::Vectors { subcommand } => match subcommand {
            VectorsSubcommand::Gen { out_dir } => {
                println!(
                    "Generating Esper v1 conformance test vectors in {}...",
                    out_dir.display()
                );
                match generate_conformance_vectors(&out_dir) {
                    Ok(tamper_count) => {
                        println!(
                            "SUCCESS: Generated golden_session.mp4 and {} tamper variants.",
                            tamper_count
                        );
                        ExitCode::SUCCESS
                    }
                    Err(e) => {
                        eprintln!("Error generating vectors: {}", e);
                        ExitCode::FAILURE
                    }
                }
            }
        },

        Commands::Dump { file } => {
            let data = match fs::read(&file) {
                Ok(bytes) => bytes,
                Err(e) => {
                    eprintln!("Error reading file {}: {}", file.display(), e);
                    return ExitCode::FAILURE;
                }
            };

            if data.starts_with(&[0xFF, 0xD8]) {
                println!("=== JPEG Marker Stream ===");
                match esper_jpeg::parse_marker_stream(&data) {
                    Ok(markers) => {
                        println!("Markers found: {}", markers.len());
                        for seg in &markers {
                            println!(
                                "  Marker 0x{:02X}: offset {} (length {} bytes)",
                                seg.marker, seg.offset, seg.length
                            );
                        }
                    }
                    Err(e) => println!("Failed to parse JPEG markers: {e}"),
                }

                println!("\n=== Esper Manifest ===");
                let jumbf_res = esper_jpeg::extract_app11_jumbf(&data)
                    .map_err(|e| e.to_string())
                    .and_then(|jumbf| {
                        esper_jumbf::extract_jumbf_manifest(&jumbf).map_err(|e| e.to_string())
                    })
                    .and_then(|cbor| {
                        esper_manifest::deserialize_manifest(&cbor).map_err(|e| e.to_string())
                    });

                match jumbf_res {
                    Ok(manifest) => {
                        println!("Spec Version:     0x{:02x}", manifest.spec_version);
                        println!("Session ID:       {}", hex::encode(manifest.session_id));
                        println!("Anchor Profile:   {}", manifest.session_anchor.profile_id);
                        println!(
                            "Crypto Suite:     0x{:04x}",
                            manifest.session_anchor.crypto_suite_id
                        );
                        println!("Chain Records:    {}", manifest.chain_records.len());
                        println!("Disclosures:      {}", manifest.segment_disclosures.len());
                        println!(
                            "Redacted Leaves:  {}",
                            manifest
                                .redacted_leaves
                                .as_ref()
                                .map(|l| l.len())
                                .unwrap_or(0)
                        );
                        println!(
                            "T_min Token Type: {} ({} bytes)",
                            manifest.session_anchor.t_min_token_type,
                            manifest.session_anchor.t_min_time_token.len()
                        );
                        println!(
                            "T_max Receipt:    {}",
                            manifest
                                .t_max_receipt
                                .as_ref()
                                .map(|r| format!("present ({} bytes)", r.receipt_bytes.len()))
                                .unwrap_or_else(|| "none".to_string())
                        );
                        print_signer_cert_summary(&manifest.session_anchor);
                    }
                    Err(e) => println!("No valid manifest: {}", e),
                }

                return ExitCode::SUCCESS;
            }

            println!("=== ISO BMFF Fragment Index ===");
            match Fmp4Index::parse(&data) {
                Ok(index) => {
                    println!(
                        "Init segment: offset {}..{}",
                        index.init_segment_range.start, index.init_segment_range.end
                    );
                    println!("Fragments:    {}", index.segment_count());
                    for (i, segment) in index.segments.iter().enumerate() {
                        println!(
                            "  Fragment {i}: offset {}..{} ({} bytes)",
                            segment.segment_range.start,
                            segment.segment_range.end,
                            segment.segment_range.len()
                        );
                    }
                }
                Err(e) => println!("Not an fMP4 or failed to parse index: {}", e),
            }

            println!("\n=== Esper Manifest ===");
            match extract_manifest_from_fmp4(&data) {
                Ok(manifest) => {
                    println!("Spec Version:     0x{:02x}", manifest.spec_version);
                    println!("Session ID:       {}", hex::encode(manifest.session_id));
                    println!("Anchor Profile:   {}", manifest.session_anchor.profile_id);
                    println!(
                        "Crypto Suite:     0x{:04x}",
                        manifest.session_anchor.crypto_suite_id
                    );
                    println!("Chain Records:    {}", manifest.chain_records.len());
                    println!("Disclosures:      {}", manifest.segment_disclosures.len());
                    println!(
                        "Redacted Leaves:  {}",
                        manifest
                            .redacted_leaves
                            .as_ref()
                            .map(|l| l.len())
                            .unwrap_or(0)
                    );
                    println!(
                        "T_min Token Type: {} ({} bytes)",
                        manifest.session_anchor.t_min_token_type,
                        manifest.session_anchor.t_min_time_token.len()
                    );
                    println!(
                        "T_max Receipt:    {}",
                        manifest
                            .t_max_receipt
                            .as_ref()
                            .map(|r| format!("present ({} bytes)", r.receipt_bytes.len()))
                            .unwrap_or_else(|| "none".to_string())
                    );
                    print_signer_cert_summary(&manifest.session_anchor);
                }
                Err(e) => println!("No valid manifest: {}", e),
            }

            ExitCode::SUCCESS
        }
        Commands::Redact {
            input,
            output,
            segment,
            tiles,
            audio_slices,
            guard_band,
        } => {
            let data = match fs::read(&input) {
                Ok(bytes) => bytes,
                Err(e) => {
                    eprintln!("Error reading input file {}: {}", input.display(), e);
                    return ExitCode::FAILURE;
                }
            };

            let mut plan = esper_redact::RedactionPlan::new(segment);
            for t in tiles {
                match esper_redact::TileId::from_tile_number(t) {
                    Ok(tile_id) => plan.blurred_tiles.push(tile_id),
                    Err(e) => {
                        eprintln!("Invalid tile index {t}: {e}");
                        return ExitCode::FAILURE;
                    }
                }
            }
            plan.muted_audio_slices = audio_slices;
            plan.apply_8px_guard_band = guard_band;

            if let Err(e) = plan.validate() {
                eprintln!("Invalid redaction plan: {e}");
                return ExitCode::FAILURE;
            }

            let (redacted_bytes, _manifest) =
                match esper_redact::apply_redaction(&data, &plan, None) {
                    Ok(res) => res,
                    Err(e) => {
                        eprintln!("Redaction failed: {e}");
                        return ExitCode::FAILURE;
                    }
                };

            if let Err(e) = fs::write(&output, redacted_bytes) {
                eprintln!("Error writing output file {}: {}", output.display(), e);
                return ExitCode::FAILURE;
            }

            println!(
                "Successfully redacted {} -> {}",
                input.display(),
                output.display()
            );
            ExitCode::SUCCESS
        }
    }
}

fn print_signer_cert_summary(anchor: &esper_types::L2SessionAnchor) {
    println!(
        "Signer Cert Type: {} ({} bytes)",
        anchor.signer_certificate_type,
        anchor.signer_certificate.len()
    );
    if anchor.signer_certificate_type == esper_types::SIGNER_CERT_APP_ATTEST
        && !anchor.signer_certificate.starts_with(b"ESPER-MOCK")
        && !anchor.signer_certificate.starts_with(b"MOCK")
    {
        match esper_attest::AppAttestEnvelope::parse(&anchor.signer_certificate) {
            Ok(env) => {
                println!("App Attest fmt:   {}", env.fmt);
                println!("App Attest x5c:   {} certificate(s)", env.x5c.len());
                if let Ok(auth) = esper_attest::ParsedAuthData::parse(&env.auth_data) {
                    let aaguid_env = if auth.is_prod() {
                        "PRODUCTION"
                    } else if auth.is_dev() {
                        "DEVELOPMENT"
                    } else {
                        "UNKNOWN"
                    };
                    println!("App Attest env:   {aaguid_env}");
                    println!("App Attest rpIdH: {}", hex::encode(auth.rp_id_hash));
                    println!("App Attest count: {}", auth.sign_count);
                }
                if let Some(leaf_der) = env.x5c.first() {
                    if let Ok((nb, na)) = esper_attest::x509::parse_cert_validity_iso(leaf_der) {
                        println!("credCert valid:   {nb} .. {na}");
                    }
                }
            }
            Err(e) => println!("App Attest parse: {e}"),
        }
    }
}
