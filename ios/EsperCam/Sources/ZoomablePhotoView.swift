import SwiftUI
import UIKit

/// Native UIKit pinch-to-zoom (`1×–5×`), double-tap-to-zoom, single-tap chrome toggle,
/// pixel-locked 8×8 redaction tile overlay, and downward-only drag-to-dismiss scroll view.
public struct ZoomablePhotoScrollView: UIViewRepresentable {
    public let image: UIImage
    public let redactedTiles: Set<Int>
    public let showRedactionOverlay: Bool
    public let isActive: Bool
    public let onSingleTap: () -> Void
    public let onZoomChanged: (CGFloat) -> Void
    public let onDismissDragChanged: (CGSize) -> Void
    public let onDismissDragEnded: (CGSize, CGFloat) -> Void

    public init(
        image: UIImage,
        redactedTiles: Set<Int> = [],
        showRedactionOverlay: Bool = false,
        isActive: Bool = true,
        onSingleTap: @escaping () -> Void = {},
        onZoomChanged: @escaping (CGFloat) -> Void = { _ in },
        onDismissDragChanged: @escaping (CGSize) -> Void = { _ in },
        onDismissDragEnded: @escaping (CGSize, CGFloat) -> Void = { _, _ in }
    ) {
        self.image = image
        self.redactedTiles = redactedTiles
        self.showRedactionOverlay = showRedactionOverlay
        self.isActive = isActive
        self.onSingleTap = onSingleTap
        self.onZoomChanged = onZoomChanged
        self.onDismissDragChanged = onDismissDragChanged
        self.onDismissDragEnded = onDismissDragEnded
    }

    public func makeCoordinator() -> Coordinator {
        Coordinator(parent: self)
    }

    public func makeUIView(context: Context) -> ZoomContainerScrollView {
        let scrollView = ZoomContainerScrollView()
        scrollView.delegate = context.coordinator
        scrollView.minimumZoomScale = 1.0
        scrollView.maximumZoomScale = 5.0
        scrollView.bouncesZoom = true
        scrollView.showsHorizontalScrollIndicator = false
        scrollView.showsVerticalScrollIndicator = false
        scrollView.contentInsetAdjustmentBehavior = .never
        scrollView.backgroundColor = .clear
        scrollView.alwaysBounceVertical = false
        scrollView.alwaysBounceHorizontal = false

        let doubleTap = UITapGestureRecognizer(target: context.coordinator, action: #selector(Coordinator.handleDoubleTap(_:)))
        doubleTap.numberOfTapsRequired = 2
        scrollView.addGestureRecognizer(doubleTap)

        let singleTap = UITapGestureRecognizer(target: context.coordinator, action: #selector(Coordinator.handleSingleTap(_:)))
        singleTap.numberOfTapsRequired = 1
        singleTap.require(toFail: doubleTap)
        scrollView.addGestureRecognizer(singleTap)

        let dismissPan = UIPanGestureRecognizer(target: context.coordinator, action: #selector(Coordinator.handleDismissPan(_:)))
        dismissPan.maximumNumberOfTouches = 1
        dismissPan.delegate = context.coordinator
        scrollView.addGestureRecognizer(dismissPan)
        context.coordinator.dismissPan = dismissPan
        context.coordinator.scrollView = scrollView

        scrollView.updateContent(
            image: image,
            redactedTiles: redactedTiles,
            showRedactionOverlay: showRedactionOverlay
        )
        return scrollView
    }

    public func updateUIView(_ uiView: ZoomContainerScrollView, context: Context) {
        context.coordinator.parent = self
        uiView.updateContent(
            image: image,
            redactedTiles: redactedTiles,
            showRedactionOverlay: showRedactionOverlay
        )
        if !isActive && uiView.zoomScale > 1.001 {
            uiView.setZoomScale(1.0, animated: false)
            context.coordinator.lastReportedZoom = 1.0
        }
    }

    public final class Coordinator: NSObject, UIScrollViewDelegate, UIGestureRecognizerDelegate {
        var parent: ZoomablePhotoScrollView
        weak var scrollView: ZoomContainerScrollView?
        weak var dismissPan: UIPanGestureRecognizer?
        var lastReportedZoom: CGFloat = 1.0

        init(parent: ZoomablePhotoScrollView) {
            self.parent = parent
        }

        public func viewForZooming(in scrollView: UIScrollView) -> UIView? {
            (scrollView as? ZoomContainerScrollView)?.containerView
        }

        public func scrollViewDidZoom(_ scrollView: UIScrollView) {
            guard let zoomView = scrollView as? ZoomContainerScrollView else { return }
            zoomView.centerContainer()
            let scale = scrollView.zoomScale
            if abs(scale - lastReportedZoom) > 0.01 {
                lastReportedZoom = scale
                parent.onZoomChanged(scale)
            }
        }

        @objc func handleSingleTap(_ gesture: UITapGestureRecognizer) {
            guard gesture.state == .ended else { return }
            parent.onSingleTap()
        }

        @objc func handleDoubleTap(_ gesture: UITapGestureRecognizer) {
            guard let scrollView else { return }
            if scrollView.zoomScale > 1.02 {
                scrollView.setZoomScale(1.0, animated: true)
            } else {
                let targetScale: CGFloat = 2.5
                let pointInContainer = gesture.location(in: scrollView.containerView)
                let rectWidth = scrollView.bounds.width / targetScale
                let rectHeight = scrollView.bounds.height / targetScale
                let zoomRect = CGRect(
                    x: pointInContainer.x - rectWidth / 2.0,
                    y: pointInContainer.y - rectHeight / 2.0,
                    width: rectWidth,
                    height: rectHeight
                )
                scrollView.zoom(to: zoomRect, animated: true)
            }
        }

        @objc func handleDismissPan(_ gesture: UIPanGestureRecognizer) {
            guard let view = gesture.view else { return }
            let translation = gesture.translation(in: view)
            let velocity = gesture.velocity(in: view)

            switch gesture.state {
            case .began, .changed:
                parent.onDismissDragChanged(CGSize(width: translation.x, height: translation.y))
            case .ended, .cancelled, .failed:
                parent.onDismissDragEnded(
                    CGSize(width: translation.x, height: translation.y),
                    velocity.y
                )
            default:
                break
            }
        }

        public func gestureRecognizerShouldBegin(_ gestureRecognizer: UIGestureRecognizer) -> Bool {
            guard gestureRecognizer === dismissPan,
                  let pan = gestureRecognizer as? UIPanGestureRecognizer,
                  let scrollView else {
                return true
            }
            guard scrollView.zoomScale <= 1.01 else { return false }
            let velocity = pan.velocity(in: scrollView)
            return velocity.y > 0 && abs(velocity.y) > abs(velocity.x) * 1.15
        }

        public func gestureRecognizer(
            _ gestureRecognizer: UIGestureRecognizer,
            shouldRecognizeSimultaneouslyWith otherGestureRecognizer: UIGestureRecognizer
        ) -> Bool {
            if gestureRecognizer === dismissPan || otherGestureRecognizer === dismissPan {
                return false
            }
            return false
        }
    }
}

public final class ZoomContainerScrollView: UIScrollView {
    let containerView = UIView()
    private let imageView = UIImageView()
    private let redactionOverlay = RedactionTileOverlayUIView()

    private var currentImage: UIImage?
    private var lastLayoutSize: CGSize = .zero

    override init(frame: CGRect) {
        super.init(frame: frame)
        containerView.backgroundColor = .clear
        imageView.contentMode = .scaleAspectFit
        imageView.backgroundColor = .clear
        redactionOverlay.backgroundColor = .clear
        redactionOverlay.isUserInteractionEnabled = false

        containerView.addSubview(imageView)
        containerView.addSubview(redactionOverlay)
        addSubview(containerView)
    }

    required init?(coder: NSCoder) {
        fatalError("init(coder:) has not been implemented")
    }

    func updateContent(image: UIImage, redactedTiles: Set<Int>, showRedactionOverlay: Bool) {
        let imageChanged = (image !== currentImage)
        if imageChanged {
            currentImage = image
            imageView.image = image
            if zoomScale > 1.001 {
                setZoomScale(1.0, animated: false)
            }
            lastLayoutSize = .zero
            setNeedsLayout()
        }
        redactionOverlay.isHidden = !showRedactionOverlay || redactedTiles.isEmpty
        if redactionOverlay.redactedTiles != redactedTiles {
            redactionOverlay.redactedTiles = redactedTiles
            redactionOverlay.setNeedsDisplay()
        }
    }

    public override func layoutSubviews() {
        super.layoutSubviews()
        guard bounds.width > 1, bounds.height > 1 else { return }

        if bounds.size != lastLayoutSize {
            lastLayoutSize = bounds.size
            let savedScale = zoomScale
            if savedScale > 1.001 {
                setZoomScale(1.0, animated: false)
            }
            let fitSize = aspectFitSize(for: currentImage?.size ?? bounds.size, in: bounds.size)
            containerView.frame = CGRect(origin: .zero, size: fitSize)
            imageView.frame = containerView.bounds
            redactionOverlay.frame = containerView.bounds
            contentSize = fitSize
        }
        centerContainer()
    }

    func centerContainer() {
        let offsetX = max(0, (bounds.width - contentSize.width) * 0.5)
        let offsetY = max(0, (bounds.height - contentSize.height) * 0.5)
        containerView.center = CGPoint(
            x: contentSize.width * 0.5 + offsetX,
            y: contentSize.height * 0.5 + offsetY
        )
    }

    private func aspectFitSize(for imageSize: CGSize, in boundsSize: CGSize) -> CGSize {
        guard imageSize.width > 0, imageSize.height > 0 else { return boundsSize }
        let scale = min(boundsSize.width / imageSize.width, boundsSize.height / imageSize.height)
        return CGSize(width: imageSize.width * scale, height: imageSize.height * scale)
    }
}

/// CoreGraphics 8×8 redaction tile overlay rendered inside the zoomed container view
/// so tile outlines stay pixel-locked to DCT block boundaries at every zoom level.
final class RedactionTileOverlayUIView: UIView {
    var redactedTiles: Set<Int> = []

    override func draw(_ rect: CGRect) {
        guard !redactedTiles.isEmpty, let ctx = UIGraphicsGetCurrentContext() else { return }
        let tileW = bounds.width / 8.0
        let tileH = bounds.height / 8.0
        let fillColor = UIColor.systemPurple.withAlphaComponent(0.28).cgColor
        let strokeColor = UIColor.systemPurple.withAlphaComponent(0.85).cgColor

        for idx in redactedTiles where (0..<64).contains(idx) {
            let row = idx / 8
            let col = idx % 8
            let tileRect = CGRect(
                x: CGFloat(col) * tileW,
                y: CGFloat(row) * tileH,
                width: tileW,
                height: tileH
            )
            ctx.setFillColor(fillColor)
            ctx.fill(tileRect)
            ctx.setStrokeColor(strokeColor)
            ctx.setLineWidth(1.0)
            ctx.stroke(tileRect.insetBy(dx: 0.5, dy: 0.5))
        }
    }
}

/// Non-hit-blocking helper that installs a downward-only dismiss pan gesture onto its host superview,
/// keeping `AVPlayerViewController` taps and the bottom 84 pt playback scrubber responsive.
public struct VideoDismissPanInstaller: UIViewRepresentable {
    public let onDismissDragChanged: (CGSize) -> Void
    public let onDismissDragEnded: (CGSize, CGFloat) -> Void

    public init(
        onDismissDragChanged: @escaping (CGSize) -> Void,
        onDismissDragEnded: @escaping (CGSize, CGFloat) -> Void
    ) {
        self.onDismissDragChanged = onDismissDragChanged
        self.onDismissDragEnded = onDismissDragEnded
    }

    public func makeCoordinator() -> Coordinator {
        Coordinator(parent: self)
    }

    public func makeUIView(context: Context) -> PanProbeView {
        let view = PanProbeView()
        view.isUserInteractionEnabled = false
        view.backgroundColor = .clear
        view.onAttached = { [weak coordinator = context.coordinator] hostView in
            coordinator?.install(on: hostView)
        }
        view.onDetached = { [weak coordinator = context.coordinator] in
            coordinator?.uninstall()
        }
        return view
    }

    public func updateUIView(_ uiView: PanProbeView, context: Context) {
        context.coordinator.parent = self
    }

    public static func dismantleUIView(_ uiView: PanProbeView, coordinator: Coordinator) {
        coordinator.uninstall()
    }

    public final class PanProbeView: UIView {
        var onAttached: ((UIView) -> Void)?
        var onDetached: (() -> Void)?

        public override func didMoveToWindow() {
            super.didMoveToWindow()
            if window != nil, let host = superview {
                onAttached?(host)
            } else {
                onDetached?()
            }
        }
    }

    public final class Coordinator: NSObject, UIGestureRecognizerDelegate {
        var parent: VideoDismissPanInstaller
        private weak var hostView: UIView?
        private var panGesture: UIPanGestureRecognizer?

        init(parent: VideoDismissPanInstaller) {
            self.parent = parent
        }

        func install(on view: UIView) {
            if hostView === view && panGesture != nil { return }
            uninstall()
            let pan = UIPanGestureRecognizer(target: self, action: #selector(handlePan(_:)))
            pan.cancelsTouchesInView = false
            pan.maximumNumberOfTouches = 1
            pan.delegate = self
            view.addGestureRecognizer(pan)
            hostView = view
            panGesture = pan
        }

        func uninstall() {
            if let pan = panGesture, let host = hostView {
                host.removeGestureRecognizer(pan)
            }
            panGesture = nil
            hostView = nil
        }

        @objc private func handlePan(_ gesture: UIPanGestureRecognizer) {
            guard let view = gesture.view else { return }
            let translation = gesture.translation(in: view)
            let velocity = gesture.velocity(in: view)
            switch gesture.state {
            case .began, .changed:
                parent.onDismissDragChanged(CGSize(width: translation.x, height: translation.y))
            case .ended, .cancelled, .failed:
                parent.onDismissDragEnded(
                    CGSize(width: translation.x, height: translation.y),
                    velocity.y
                )
            default:
                break
            }
        }

        public func gestureRecognizerShouldBegin(_ gestureRecognizer: UIGestureRecognizer) -> Bool {
            guard let pan = gestureRecognizer as? UIPanGestureRecognizer,
                  let view = pan.view else {
                return false
            }
            let location = pan.location(in: view)
            // Leave the bottom 84 pt playback scrubber & transport controls untouched.
            guard location.y < view.bounds.height - 84 else { return false }
            let velocity = pan.velocity(in: view)
            return velocity.y > 0 && abs(velocity.y) > abs(velocity.x) * 1.25
        }

        public func gestureRecognizer(
            _ gestureRecognizer: UIGestureRecognizer,
            shouldRecognizeSimultaneouslyWith otherGestureRecognizer: UIGestureRecognizer
        ) -> Bool {
            false
        }
    }
}

/// Non-hit-blocking left-edge screen pan installer (`UIScreenEdgePanGestureRecognizer`)
/// for native iOS swipe-right-to-exit behavior on the gallery grid without interfering
/// with cell taps, vertical scrolling, multi-select mode, or enlarged photo paging.
public struct LeftEdgeDismissPanInstaller: UIViewRepresentable {
    public let isEnabled: Bool
    public let onDragChanged: (CGFloat) -> Void
    public let onDragEnded: (CGFloat, CGFloat) -> Void

    public init(
        isEnabled: Bool,
        onDragChanged: @escaping (CGFloat) -> Void,
        onDragEnded: @escaping (CGFloat, CGFloat) -> Void
    ) {
        self.isEnabled = isEnabled
        self.onDragChanged = onDragChanged
        self.onDragEnded = onDragEnded
    }

    public func makeCoordinator() -> Coordinator {
        Coordinator(parent: self)
    }

    public func makeUIView(context: Context) -> EdgePanProbeView {
        let view = EdgePanProbeView()
        view.isUserInteractionEnabled = false
        view.backgroundColor = .clear
        view.onAttached = { [weak coordinator = context.coordinator] hostView in
            coordinator?.install(on: hostView)
        }
        view.onDetached = { [weak coordinator = context.coordinator] in
            coordinator?.uninstall()
        }
        return view
    }

    public func updateUIView(_ uiView: EdgePanProbeView, context: Context) {
        context.coordinator.parent = self
        context.coordinator.setEnabled(isEnabled)
    }

    public static func dismantleUIView(_ uiView: EdgePanProbeView, coordinator: Coordinator) {
        coordinator.uninstall()
    }

    public final class EdgePanProbeView: UIView {
        var onAttached: ((UIView) -> Void)?
        var onDetached: (() -> Void)?

        private func enclosingHostView() -> UIView? {
            var responder: UIResponder? = self
            while let next = responder?.next {
                if let vc = next as? UIViewController {
                    return vc.view
                }
                responder = next
            }
            return window ?? superview
        }

        public override func didMoveToWindow() {
            super.didMoveToWindow()
            if window != nil, let host = enclosingHostView() {
                onAttached?(host)
            } else {
                onDetached?()
            }
        }
    }

    public final class Coordinator: NSObject, UIGestureRecognizerDelegate {
        var parent: LeftEdgeDismissPanInstaller
        private weak var hostView: UIView?
        private var edgePan: UIScreenEdgePanGestureRecognizer?

        init(parent: LeftEdgeDismissPanInstaller) {
            self.parent = parent
        }

        func install(on view: UIView) {
            if hostView === view && edgePan != nil { return }
            uninstall()
            let pan = UIScreenEdgePanGestureRecognizer(target: self, action: #selector(handleEdgePan(_:)))
            pan.edges = .left
            pan.cancelsTouchesInView = true
            pan.isEnabled = parent.isEnabled
            pan.delegate = self
            view.addGestureRecognizer(pan)
            hostView = view
            edgePan = pan
        }

        func setEnabled(_ enabled: Bool) {
            edgePan?.isEnabled = enabled
        }

        func uninstall() {
            if let pan = edgePan, let host = hostView {
                host.removeGestureRecognizer(pan)
            }
            edgePan = nil
            hostView = nil
        }

        @objc private func handleEdgePan(_ gesture: UIScreenEdgePanGestureRecognizer) {
            guard let view = gesture.view else { return }
            let tx = max(0, gesture.translation(in: view).x)
            let vx = gesture.velocity(in: view).x
            switch gesture.state {
            case .began, .changed:
                parent.onDragChanged(tx)
            case .ended, .cancelled, .failed:
                parent.onDragEnded(tx, vx)
            default:
                break
            }
        }

        public func gestureRecognizerShouldBegin(_ gestureRecognizer: UIGestureRecognizer) -> Bool {
            guard parent.isEnabled,
                  let pan = gestureRecognizer as? UIScreenEdgePanGestureRecognizer,
                  let view = pan.view else {
                return false
            }
            let velocity = pan.velocity(in: view)
            return velocity.x > 0 && abs(velocity.x) >= abs(velocity.y)
        }

        public func gestureRecognizer(
            _ gestureRecognizer: UIGestureRecognizer,
            shouldBeRequiredToFailBy otherGestureRecognizer: UIGestureRecognizer
        ) -> Bool {
            gestureRecognizer === edgePan && parent.isEnabled
        }

        public func gestureRecognizer(
            _ gestureRecognizer: UIGestureRecognizer,
            shouldRecognizeSimultaneouslyWith otherGestureRecognizer: UIGestureRecognizer
        ) -> Bool {
            false
        }
    }
}
