import SwiftUI

/// Simple user-facing guide to Esper, the Seal, and sharing.
public struct EsperInfoSheet: View {
    @Binding public var isDeveloperMode: Bool
    public let attestationStatusLabel: String
    public let onReenrollAppAttest: (() -> Void)?
    public let onDismiss: () -> Void

    public init(
        isDeveloperMode: Binding<Bool> = .constant(false),
        attestationStatusLabel: String = "Unknown",
        onReenrollAppAttest: (() -> Void)? = nil,
        onDismiss: @escaping () -> Void
    ) {
        self._isDeveloperMode = isDeveloperMode
        self.attestationStatusLabel = attestationStatusLabel
        self.onReenrollAppAttest = onReenrollAppAttest
        self.onDismiss = onDismiss
    }

    public var body: some View {
        NavigationStack {
            ScrollView {
                VStack(spacing: 22) {
                    Image(systemName: "checkmark.seal.fill")
                        .font(.system(size: 56))
                        .foregroundStyle(.green)

                    VStack(spacing: 6) {
                        Text("About Esper")
                            .font(.title2)
                            .bold()
                        Text("Cryptographic Camera Authenticity")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                    }

                    VStack(alignment: .leading, spacing: 16) {
                        InfoGuideRow(
                            icon: "camera.aperture",
                            color: .green,
                            title: "What is Esper?",
                            description: "Esper signs photos and videos inside your iPhone's Secure Enclave at capture time, pairing pixel digests with live IMU and multi-camera or TrueDepth geometry on photos."
                        )

                        Divider()

                        InfoGuideRow(
                            icon: "checkmark.shield.fill",
                            color: .blue,
                            title: "The Esper Seal",
                            description: "A green seal means Layer 2 cryptographic signing passed. In Photo Mode, Layer 1 reports 3D_VERIFIED (non-planar 3D depth steps), PLANAR_CONSISTENT (consistent with a flat surface or distant scene), or INCONCLUSIVE. Video Mode is telemetry-blind (TELEMETRY_ABSENT)."
                        )

                        Divider()

                        InfoGuideRow(
                            icon: "eye.slash.fill",
                            color: .purple,
                            title: "Redact Without Losing Proof",
                            description: "In Redact Mode, you can blur or erase 8×8 tiles and mute or beep 50 ms audio slices while keeping the Esper seal intact. Standard trim/crop saves a new copy without the seal."
                        )

                        Divider()

                        InfoGuideRow(
                            icon: "square.and.arrow.up",
                            color: .orange,
                            title: "Sharing & Verification",
                            description: "Captures are saved to your Esper album in Photos. Share via AirDrop, Files, or Messages (original file) to preserve the Esper manifest, or tap Import / Verify on the viewfinder to inspect any file."
                        )

                        Divider()

                        InfoGuideRow(
                            icon: "cpu.fill",
                            color: .teal,
                            title: "Hardware Attestation",
                            description: attestationStatusLabel
                        )

                        if isDeveloperMode, let onReenrollAppAttest {
                            Button(action: onReenrollAppAttest) {
                                Label("Re-enroll App Attest", systemImage: "arrow.triangle.2.circlepath")
                                    .font(.subheadline.weight(.medium))
                            }
                            .buttonStyle(.bordered)
                        }

                        Divider()

                        Toggle(isOn: $isDeveloperMode) {
                            VStack(alignment: .leading, spacing: 2) {
                                Text("Developer Telemetry Mode")
                                    .font(.headline)
                                Text("Shows Layer 1 (`esper-l1-v1`) Leaf 0 size (`<= 128 B`), Rear epipolar / Front TrueDepth metrics, `p_3D`, and the signed `6x4` spatial tile map.")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                        }
                        .tint(.green)
                    }
                    .padding()
                    .background(Color(.secondarySystemBackground))
                    .cornerRadius(16)
                }
                .padding()
            }
            .navigationTitle("Esper Guide")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button("Done", action: onDismiss)
                        .fontWeight(.semibold)
                }
            }
        }
    }
}

private struct InfoGuideRow: View {
    let icon: String
    let color: Color
    let title: String
    let description: String

    var body: some View {
        HStack(alignment: .top, spacing: 14) {
            Image(systemName: icon)
                .font(.title3)
                .foregroundColor(color)
                .frame(width: 28)

            VStack(alignment: .leading, spacing: 4) {
                Text(title)
                    .font(.headline)
                Text(description)
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }
        }
    }
}
