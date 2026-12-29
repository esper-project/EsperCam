import SwiftUI
#if canImport(UIKit)
import UIKit
#endif

/// Compact 3-card floating overlay used for both one-time first-launch onboarding
/// and the on-demand top-right info guide.
public struct EsperGuideCardOverlay: View {
    public let isOnboarding: Bool
    public let showDeveloperFooter: Bool
    public let attestationStatusLabel: String
    public let onReenrollAppAttest: (() -> Void)?
    public let onDismiss: () -> Void

    @State private var currentPage: Int = 0
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    private let pageCount = 3

    public init(
        isOnboarding: Bool,
        showDeveloperFooter: Bool = false,
        attestationStatusLabel: String = "Unknown",
        onReenrollAppAttest: (() -> Void)? = nil,
        onDismiss: @escaping () -> Void
    ) {
        self.isOnboarding = isOnboarding
        self.showDeveloperFooter = showDeveloperFooter
        self.attestationStatusLabel = attestationStatusLabel
        self.onReenrollAppAttest = onReenrollAppAttest
        self.onDismiss = onDismiss
    }

    public var body: some View {
        ZStack {
            Color.black.opacity(0.62)
                .ignoresSafeArea()
                .contentShape(Rectangle())
                .onTapGesture {
                    onDismiss()
                }
                .accessibilityLabel("Dismiss guide")

            VStack(spacing: 12) {
                cardContainer

                if showDeveloperFooter {
                    developerFooterPill
                }
            }
            .padding(.horizontal, 24)
        }
        .preferredColorScheme(.dark)
    }

    private var cardContainer: some View {
        VStack(spacing: 18) {
            TabView(selection: $currentPage) {
                GuideCardPage(
                    title: "Prove It’s Real",
                    bodyText: "Every photo and video gets a tamper-proof seal the moment you take it.",
                    footnote: "Photos also check 3D depth to help rule out screens."
                ) {
                    ProveRealHero()
                }
                .tag(0)

                GuideCardPage(
                    title: "Hide Details, Keep Proof",
                    bodyText: "Hide faces, text, or private areas in photos later — your Esper seal stays intact.",
                    footnote: nil
                ) {
                    RedactHero()
                }
                .tag(1)

                GuideCardPage(
                    title: "Share & Check Any File",
                    bodyText: "Share from Esper to keep your seal intact.",
                    footnote: "Got a ZIP? Tap Share → Esper (or Upload) to verify it."
                ) {
                    ShareVerifyHero()
                }
                .tag(2)
            }
            .tabViewStyle(.page(indexDisplayMode: .never))
            .frame(height: 292)

            pageIndicator

            primaryButton
        }
        .padding(.horizontal, 22)
        .padding(.top, 26)
        .padding(.bottom, 22)
        .frame(maxWidth: 344)
        .background {
            RoundedRectangle(cornerRadius: 28, style: .continuous)
                .fill(.ultraThinMaterial)
                .overlay(
                    RoundedRectangle(cornerRadius: 28, style: .continuous)
                        .fill(Color(white: 0.08).opacity(0.72))
                )
        }
        .overlay(
            RoundedRectangle(cornerRadius: 28, style: .continuous)
                .strokeBorder(Color.white.opacity(0.14), lineWidth: 1)
        )
        .overlay(alignment: .topTrailing) {
            Button(action: onDismiss) {
                Image(systemName: "xmark")
                    .font(.system(size: 13, weight: .bold))
                    .foregroundColor(.white.opacity(0.78))
                    .frame(width: 30, height: 30)
                    .background(Color.white.opacity(0.12), in: Circle())
            }
            .buttonStyle(.plain)
            .padding(16)
            .accessibilityLabel("Close")
        }
        .shadow(color: .black.opacity(0.45), radius: 28, x: 0, y: 12)
    }

    private var pageIndicator: some View {
        HStack(spacing: 7) {
            ForEach(0..<pageCount, id: \.self) { index in
                Capsule()
                    .fill(index == currentPage ? Color.white : Color.white.opacity(0.28))
                    .frame(width: index == currentPage ? 20 : 7, height: 7)
            }
        }
        .animation(
            reduceMotion ? .none : .spring(response: 0.28, dampingFraction: 0.82),
            value: currentPage
        )
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("Card \(currentPage + 1) of \(pageCount)")
    }

    private var primaryButton: some View {
        let isLastPage = currentPage >= pageCount - 1
        let title = isLastPage ? (isOnboarding ? "Start Shooting" : "Done") : "Next"
        return Button {
            if isLastPage {
                onDismiss()
            } else {
                #if os(iOS)
                let generator = UISelectionFeedbackGenerator()
                generator.selectionChanged()
                #endif
                if reduceMotion {
                    currentPage += 1
                } else {
                    withAnimation(.spring(response: 0.30, dampingFraction: 0.84)) {
                        currentPage += 1
                    }
                }
            }
        } label: {
            Text(title)
                .font(.headline)
                .foregroundColor(.black)
                .frame(maxWidth: .infinity)
                .frame(height: 48)
                .background(isLastPage ? Color.green : Color.white, in: Capsule())
        }
        .buttonStyle(.plain)
        .animation(reduceMotion ? .none : .easeInOut(duration: 0.18), value: isLastPage)
    }

    private var developerFooterPill: some View {
        HStack(spacing: 8) {
            Image(systemName: "cpu")
                .font(.caption.weight(.semibold))
                .foregroundColor(.teal)

            Text("Attestation: \(attestationStatusLabel)")
                .font(.caption.weight(.medium))
                .foregroundColor(.white.opacity(0.85))
                .lineLimit(1)
                .minimumScaleFactor(0.8)

            Spacer(minLength: 4)

            if let onReenrollAppAttest {
                Button("Re-enroll", action: onReenrollAppAttest)
                    .font(.caption.weight(.semibold))
                    .foregroundColor(.green)
                    .buttonStyle(.plain)
            }
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
        .frame(maxWidth: 344)
        .background {
            RoundedRectangle(cornerRadius: 16, style: .continuous)
                .fill(.ultraThinMaterial)
                .overlay(
                    RoundedRectangle(cornerRadius: 16, style: .continuous)
                        .fill(Color(white: 0.08).opacity(0.76))
                )
        }
        .overlay(
            RoundedRectangle(cornerRadius: 16, style: .continuous)
                .strokeBorder(Color.white.opacity(0.12), lineWidth: 1)
        )
    }
}

// MARK: - Card Page Layout

private struct GuideCardPage<Hero: View>: View {
    let title: String
    let bodyText: String
    let footnote: String?
    @ViewBuilder let hero: () -> Hero

    var body: some View {
        VStack(spacing: 14) {
            hero()
                .frame(height: 132)

            Text(title)
                .font(.title3.bold())
                .foregroundColor(.white)
                .multilineTextAlignment(.center)

            VStack(spacing: 8) {
                Text(bodyText)
                    .font(.subheadline)
                    .foregroundColor(.white.opacity(0.84))
                    .multilineTextAlignment(.center)
                    .fixedSize(horizontal: false, vertical: true)

                if let footnote {
                    Text(footnote)
                        .font(.caption.weight(.medium))
                        .foregroundColor(.white.opacity(0.62))
                        .multilineTextAlignment(.center)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            .padding(.horizontal, 6)

            Spacer(minLength: 0)
        }
        .padding(.top, 8)
    }
}

// MARK: - Hero Illustrations (Pure SwiftUI)

private struct ProveRealHero: View {
    var body: some View {
        ZStack {
            Circle()
                .fill(
                    RadialGradient(
                        colors: [Color.green.opacity(0.32), Color.clear],
                        center: .center,
                        startRadius: 8,
                        endRadius: 68
                    )
                )
                .frame(width: 136, height: 136)

            Circle()
                .stroke(Color.green.opacity(0.18), lineWidth: 1)
                .frame(width: 112, height: 112)

            Circle()
                .stroke(Color.green.opacity(0.28), lineWidth: 1)
                .frame(width: 86, height: 86)

            RoundedRectangle(cornerRadius: 20, style: .continuous)
                .strokeBorder(Color.white.opacity(0.22), lineWidth: 1.5)
                .background(
                    RoundedRectangle(cornerRadius: 20, style: .continuous)
                        .fill(Color.white.opacity(0.05))
                )
                .frame(width: 96, height: 96)

            Image(systemName: "checkmark.seal.fill")
                .font(.system(size: 48, weight: .semibold))
                .symbolRenderingMode(.palette)
                .foregroundStyle(Color.white, Color.green)
                .shadow(color: Color.green.opacity(0.35), radius: 12)
        }
    }
}

private struct RedactHero: View {
    var body: some View {
        ZStack {
            Circle()
                .fill(
                    RadialGradient(
                        colors: [Color.purple.opacity(0.26), Color.green.opacity(0.12), Color.clear],
                        center: .center,
                        startRadius: 8,
                        endRadius: 72
                    )
                )
                .frame(width: 144, height: 144)

            ZStack {
                RoundedRectangle(cornerRadius: 18, style: .continuous)
                    .fill(Color.white.opacity(0.08))
                    .overlay(
                        RoundedRectangle(cornerRadius: 18, style: .continuous)
                            .strokeBorder(Color.white.opacity(0.18), lineWidth: 1.25)
                    )
                    .frame(width: 116, height: 88)

                HStack(spacing: 10) {
                    Image(systemName: "person.fill")
                        .font(.system(size: 30))
                        .foregroundColor(.white.opacity(0.28))

                    RoundedRectangle(cornerRadius: 10, style: .continuous)
                        .fill(Color.purple.opacity(0.28))
                        .overlay(
                            RoundedRectangle(cornerRadius: 10, style: .continuous)
                                .strokeBorder(Color.purple.opacity(0.55), lineWidth: 1)
                        )
                        .frame(width: 44, height: 44)
                        .overlay {
                            Image(systemName: "eye.slash.fill")
                                .font(.system(size: 18, weight: .semibold))
                                .foregroundColor(.white)
                        }
                }
            }
            .overlay(alignment: .bottomTrailing) {
                Image(systemName: "checkmark.seal.fill")
                    .font(.system(size: 30, weight: .semibold))
                    .symbolRenderingMode(.palette)
                    .foregroundStyle(Color.white, Color.green)
                    .background(Circle().fill(Color(white: 0.08)).padding(3))
                    .offset(x: 12, y: 12)
            }
        }
    }
}

private struct ShareVerifyHero: View {
    var body: some View {
        ZStack {
            Circle()
                .fill(
                    RadialGradient(
                        colors: [Color.blue.opacity(0.24), Color.green.opacity(0.14), Color.clear],
                        center: .center,
                        startRadius: 8,
                        endRadius: 72
                    )
                )
                .frame(width: 144, height: 144)

            HStack(spacing: 8) {
                heroMiniTile(label: "ZIP") {
                    Image(systemName: "doc.zipper")
                        .font(.system(size: 21, weight: .semibold))
                        .foregroundColor(.orange)
                }

                Image(systemName: "arrow.right")
                    .font(.caption.weight(.bold))
                    .foregroundColor(.white.opacity(0.45))

                heroMiniTile(label: "Share") {
                    Image(systemName: "square.and.arrow.up")
                        .font(.system(size: 21, weight: .semibold))
                        .foregroundColor(.blue)
                }

                Image(systemName: "arrow.right")
                    .font(.caption.weight(.bold))
                    .foregroundColor(.white.opacity(0.45))

                heroMiniTile(label: "Esper") {
                    Image(systemName: "checkmark.seal.fill")
                        .font(.system(size: 22, weight: .semibold))
                        .symbolRenderingMode(.palette)
                        .foregroundStyle(Color.white, Color.green)
                }
            }
        }
    }

    private func heroMiniTile<Icon: View>(label: String, @ViewBuilder icon: () -> Icon) -> some View {
        VStack(spacing: 5) {
            icon()
            Text(label)
                .font(.caption2.weight(.semibold))
                .foregroundColor(.white.opacity(0.82))
        }
        .frame(width: 58, height: 62)
        .background(
            RoundedRectangle(cornerRadius: 15, style: .continuous)
                .fill(Color.white.opacity(0.08))
        )
        .overlay(
            RoundedRectangle(cornerRadius: 15, style: .continuous)
                .strokeBorder(Color.white.opacity(0.18), lineWidth: 1.25)
        )
    }
}
