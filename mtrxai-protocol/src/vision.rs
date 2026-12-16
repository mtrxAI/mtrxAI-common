//! Camera vision wire types (object detection, OCR, image questions) shared by the peer API,
//! the mobile app and paired peers.
//!
//! Coordinates are always normalized to `0.0..=1.0` relative to the image that was sent, so a
//! client can draw results without knowing the model's input resolution.

use serde::{Deserialize, Serialize};

/// Capability advertised by a peer whose detection engine is available.
pub const CAP_VISION_DETECT: &str = "vision.detect";
/// Capability advertised by a peer whose OCR engine is available.
pub const CAP_VISION_OCR: &str = "vision.ocr";

/// Largest accepted image (base64 characters) on a local API call.
pub const MAX_IMAGE_B64: usize = 2 * 1024 * 1024;
/// Largest image (base64 characters) forwarded to a paired peer: the device link carries one
/// JSON request of at most 1 MiB, envelope included.
pub const MAX_REMOTE_IMAGE_B64: usize = 700 * 1024;

/// `POST /api/client/vision/detect`
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DetectRequest {
    /// Base64 image, raw or as a `data:` URL.
    pub image_b64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mime: Option<String>,
    /// Minimum confidence, `0.0..=1.0` (engine default when absent).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub score_threshold: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_detections: Option<usize>,
    /// Only keep these labels (case-insensitive); all labels when absent or empty.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub classes: Option<Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Detection {
    pub label: String,
    pub score: f32,
    /// `[x, y, w, h]`, normalized; `x, y` is the top-left corner.
    #[serde(rename = "box")]
    pub bbox: [f32; 4],
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct DetectResponse {
    pub detections: Vec<Detection>,
    /// Size in pixels of the image that was analysed.
    pub width: u32,
    pub height: u32,
    pub model: String,
    /// `local`, `peer:<name> (...)` or `endpoint`.
    pub source: String,
    pub elapsed_ms: u64,
}

/// `POST /api/client/vision/ocr`
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct OcrRequest {
    pub image_b64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mime: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct OcrLine {
    pub text: String,
    pub score: f32,
    /// Four corners (clockwise from top-left), normalized.
    pub polygon: Vec<[f32; 2]>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct OcrResponse {
    /// Lines in reading order (top to bottom, then left to right).
    pub lines: Vec<OcrLine>,
    /// All lines joined with `\n`.
    pub text: String,
    pub model: String,
    pub source: String,
    pub elapsed_ms: u64,
}

/// What to do with an image region the user tapped.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum AnalyzeMode {
    /// Text recognition only.
    Ocr,
    /// Vision-language model on the image only.
    Llm,
    /// OCR, then the vision-language model gets the image and the recognized text.
    #[default]
    OcrLlm,
    /// OCR, then a text model gets only the recognized text (works without a vision model).
    OcrTextLlm,
}

impl AnalyzeMode {
    pub fn needs_ocr(self) -> bool {
        matches!(
            self,
            AnalyzeMode::Ocr | AnalyzeMode::OcrLlm | AnalyzeMode::OcrTextLlm
        )
    }
    pub fn needs_llm(self) -> bool {
        !matches!(self, AnalyzeMode::Ocr)
    }
    /// The LLM must accept images.
    pub fn needs_vision_llm(self) -> bool {
        matches!(self, AnalyzeMode::Llm | AnalyzeMode::OcrLlm)
    }
}

/// `POST /api/client/vision/analyze`
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AnalyzeRequest {
    pub image_b64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mime: Option<String>,
    #[serde(default)]
    pub mode: AnalyzeMode,
    /// The user's question; a default "describe / explain" prompt when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt: Option<String>,
    /// Detector label of the tapped region, used as context in the prompt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// Chat model to use; the peer picks one when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct AnalyzeResponse {
    pub mode: AnalyzeMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ocr: Option<OcrResponse>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answer: Option<String>,
    /// Chat model that produced `answer`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    pub source: String,
    pub elapsed_ms: u64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn detection_box_field_name() {
        let d = Detection {
            label: "cup".into(),
            score: 0.9,
            bbox: [0.1, 0.2, 0.3, 0.4],
        };
        let v = serde_json::to_value(&d).unwrap();
        assert_eq!(v["box"], json!([0.1f32, 0.2f32, 0.3f32, 0.4f32]));
        assert_eq!(serde_json::from_value::<Detection>(v).unwrap(), d);
    }

    #[test]
    fn analyze_mode_wire_names_and_default() {
        let r: AnalyzeRequest = serde_json::from_value(json!({"image_b64": "x"})).unwrap();
        assert_eq!(r.mode, AnalyzeMode::OcrLlm);
        for (m, s) in [
            (AnalyzeMode::Ocr, "ocr"),
            (AnalyzeMode::Llm, "llm"),
            (AnalyzeMode::OcrLlm, "ocr_llm"),
            (AnalyzeMode::OcrTextLlm, "ocr_text_llm"),
        ] {
            assert_eq!(serde_json::to_value(m).unwrap(), json!(s));
        }
        assert!(AnalyzeMode::OcrTextLlm.needs_ocr() && !AnalyzeMode::OcrTextLlm.needs_vision_llm());
        assert!(!AnalyzeMode::Ocr.needs_llm());
    }

    #[test]
    fn optional_fields_are_omitted() {
        let r = DetectRequest {
            image_b64: "x".into(),
            mime: None,
            score_threshold: None,
            max_detections: None,
            classes: None,
        };
        assert_eq!(serde_json::to_value(&r).unwrap(), json!({"image_b64": "x"}));
    }
}
