//! WebAssembly bindings exposing EsperCam offline verification and JPEG redaction.

pub mod core;

#[cfg(target_arch = "wasm32")]
mod wasm_exports {
    use crate::core;
    use wasm_bindgen::prelude::*;

    /// Verifies an `.mp4` or `.jpg` media file offline and returns a JSON `VerificationReport`.
    #[wasm_bindgen]
    pub fn verify_media_json(bytes: &[u8], allow_test_roots: bool) -> String {
        core::verify_media_json(bytes, allow_test_roots)
    }

    /// Losslessly wipes 1-based tiles (`1..=64`) in a signed JPEG photo and returns the redacted `.jpg` bytes.
    #[wasm_bindgen]
    pub fn redact_jpeg_tiles_wasm(bytes: &[u8], tiles: &[u8]) -> Result<Vec<u8>, JsValue> {
        core::redact_jpeg_tiles_bytes(bytes, tiles).map_err(|e| JsValue::from_str(&e))
    }

    /// Returns JSON metadata for the exact MCU-aligned 8x8 tile grid (`width`, `height`, `tiles`).
    #[wasm_bindgen]
    pub fn jpeg_tile_grid_json(bytes: &[u8]) -> Result<String, JsValue> {
        let grid = core::compute_jpeg_tile_grid(bytes).map_err(|e| JsValue::from_str(&e))?;
        serde_json::to_string(&grid).map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// Maps normalized `[0.0, 1.0]` rectangle coordinates to a JSON array of 1-based tiles (`1..=64`).
    #[wasm_bindgen]
    pub fn box_to_tiles_json(jpeg_bytes: &[u8], x0: f64, y0: f64, x1: f64, y1: f64) -> String {
        let tiles = core::normalized_box_to_tiles(jpeg_bytes, x0, y0, x1, y1);
        serde_json::to_string(&tiles).unwrap_or_else(|_| "[]".to_string())
    }
}
