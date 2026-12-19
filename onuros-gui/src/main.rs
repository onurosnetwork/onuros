#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::borrow::Cow;
use tao::{
    event::{Event, WindowEvent},
    event_loop::{ControlFlow, EventLoop},
    window::WindowBuilder,
};
use wry::WebViewBuilder;

// Onuros Wormhole Native Shielded Wallet v1.9.0 (Embedded Post-Quantum MAYO-3 Engine)
const WALLET_HTML: &str = include_str!("../public/index.html");

#[derive(serde::Deserialize)]
struct SignRequest {
    seed_hex: String,
    digest_hex: String,
}


fn handle_sign(body: &[u8]) -> Result<Vec<u8>, String> {
    let req: SignRequest = serde_json::from_slice(body).map_err(|e| format!("Invalid JSON: {e}"))?;
    let seed_bytes = hex::decode(&req.seed_hex).map_err(|e| format!("Invalid seed hex: {e}"))?;
    if seed_bytes.len() != 32 {
        return Err("Seed must be exactly 32 bytes".to_string());
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&seed_bytes);

    let digest_bytes = hex::decode(&req.digest_hex).map_err(|e| format!("Invalid digest hex: {e}"))?;
    if digest_bytes.len() != 32 {
        return Err("Digest must be exactly 32 bytes".to_string());
    }
    let mut digest = [0u8; 32];
    digest.copy_from_slice(&digest_bytes);

    let mut hasher = blake3::Hasher::new();
    hasher.update(b"ONRS_ACCOUNT_KEYPAIR_V1");
    hasher.update(&seed);
    let derived_seed = *hasher.finalize().as_bytes();

    let keypair = mayo_core::MayoKeyPair::from_seed(&derived_seed)
        .map_err(|e| format!("Mayo keygen error: {e}"))?;
    let mut rng = rand::rng();
    let signature = keypair
        .secret_key
        .sign_with_rng(&mut rng, &digest)
        .map_err(|e| format!("Mayo signing error: {e}"))?;

    let resp = serde_json::json!({
        "status": "success",
        "public_key_hex": hex::encode(keypair.public_key.as_bytes()),
        "signature_hex": hex::encode(signature.as_bytes()),
        "address": keypair.public_key.address().to_string(),
    });

    serde_json::to_vec(&resp).map_err(|e| format!("Serialization error: {e}"))
}


fn main() -> Result<(), Box<dyn std::error::Error>> {
    let event_loop = EventLoop::new();
    let window = WindowBuilder::new()
        .with_title("Onuros Wormhole — Post-Quantum Shielded Wallet & Telemetry Workbench")
        .with_inner_size(tao::dpi::LogicalSize::new(1220.0, 820.0))
        .with_min_inner_size(tao::dpi::LogicalSize::new(950.0, 650.0))
        .build(&event_loop)?;

    let _webview = WebViewBuilder::new()
        .with_custom_protocol("wormhole".into(), |_webview, req| {
            let path = req.uri().path();
            if path == "/sign" {
                match handle_sign(req.body()) {
                    Ok(json_bytes) => wry::http::Response::builder()
                        .header("Content-Type", "application/json")
                        .header("Access-Control-Allow-Origin", "*")
                        .header("Access-Control-Allow-Methods", "POST, OPTIONS")
                        .header("Access-Control-Allow-Headers", "*")
                        .body(Cow::Owned(json_bytes))
                        .unwrap(),
                    Err(e) => {
                        let err_json = serde_json::json!({ "status": "error", "error": e });
                        wry::http::Response::builder()
                            .status(400)
                            .header("Content-Type", "application/json")
                            .header("Access-Control-Allow-Origin", "*")
                            .body(Cow::Owned(serde_json::to_vec(&err_json).unwrap()))
                            .unwrap()
                    }
                }
            } else if path == "/create-transfer" {
                let err_json = serde_json::json!({
                    "status": "unavailable",
                    "error": "Private transaction creation is disabled until the complete proof and consensus validation pipeline is implemented."
                });
                wry::http::Response::builder()
                    .status(503)
                    .header("Content-Type", "application/json")
                    .body(Cow::Owned(serde_json::to_vec(&err_json).unwrap()))
                    .unwrap()
            } else {
                wry::http::Response::builder()
                    .header("Content-Type", "text/html; charset=utf-8")
                    .header("Access-Control-Allow-Origin", "*")
                    .body(Cow::Borrowed(WALLET_HTML.as_bytes()))
                    .unwrap()
            }
        })
        .with_url("wormhole://localhost")
        .with_devtools(cfg!(debug_assertions))
        .build(&window)?;

    event_loop.run(move |event, _, control_flow| {
        *control_flow = ControlFlow::Wait;

        if let Event::WindowEvent {
            event: WindowEvent::CloseRequested,
            ..
        } = event
        {
            *control_flow = ControlFlow::Exit;
        }
    });
}

