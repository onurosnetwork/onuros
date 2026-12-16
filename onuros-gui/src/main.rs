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

#[derive(serde::Deserialize)]
struct CreateTransferParams {
    seed_hex: String,
    input_value: u64,
    input_blinding_hex: String,
    spending_secret_hex: String,
    recipient_address: String,
    amount: u64,
    fee: u64,
    anchor_hex: String,
    merkle_leaf_index: u64,
    merkle_siblings_hex: Vec<String>,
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

fn handle_create_transfer(body: &[u8]) -> Result<Vec<u8>, String> {
    let params: CreateTransferParams =
        serde_json::from_slice(body).map_err(|e| format!("Invalid JSON: {e}"))?;

    let seed_bytes = hex::decode(&params.seed_hex).map_err(|e| format!("Invalid seed hex: {e}"))?;
    if seed_bytes.len() != 32 {
        return Err("Seed must be exactly 32 bytes".to_string());
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&seed_bytes);

    let mut hasher = blake3::Hasher::new();
    hasher.update(b"ONRS_ACCOUNT_KEYPAIR_V1");
    hasher.update(&seed);
    let derived_seed = *hasher.finalize().as_bytes();
    let keypair = mayo_core::MayoKeyPair::from_seed(&derived_seed)
        .map_err(|e| format!("Mayo keygen error: {e}"))?;

    let in_blinding_b = hex::decode(&params.input_blinding_hex)
        .map_err(|e| format!("Invalid in blinding: {e}"))?;
    let in_secret_b = hex::decode(&params.spending_secret_hex)
        .map_err(|e| format!("Invalid in secret: {e}"))?;
    if in_blinding_b.len() != 32 || in_secret_b.len() != 32 {
        return Err("Input blinding and spending secret must each be exactly 32 bytes".to_string());
    }
    let mut in_blinding = [0u8; 32];
    in_blinding.copy_from_slice(&in_blinding_b);
    let mut spending_secret = [0u8; 32];
    spending_secret.copy_from_slice(&in_secret_b);

    let input_note =
        onuros_protocol::Note::new(keypair.public_key.address(), params.input_value, in_blinding);

    let recip_hex = if params.recipient_address.starts_with("ONRS_") && params.recipient_address.len() == 69 {
        &params.recipient_address[5..]
    } else {
        &params.recipient_address
    };
    let recip_bytes = hex::decode(recip_hex).map_err(|e| format!("Invalid recipient hex: {e}"))?;
    if recip_bytes.len() != 32 {
        return Err("Recipient address must be exactly 32 bytes".to_string());
    }
    let mut recip_arr = [0u8; 32];
    recip_arr.copy_from_slice(&recip_bytes);
    let recip_addr = mayo_core::MayoAddress(recip_arr);

    let mut rng = rand::rng();
    let mut out_blinding = [0u8; 32];
    rand::fill(&mut out_blinding);
    let output_note = onuros_protocol::Note::new(recip_addr, params.amount, out_blinding);

    let anchor_b = hex::decode(&params.anchor_hex).map_err(|e| format!("Invalid anchor hex: {e}"))?;
    if anchor_b.len() != 32 {
        return Err("Anchor must be exactly 32 bytes".to_string());
    }
    if params.merkle_siblings_hex.len() != onuros_protocol::MERKLE_DEPTH {
        return Err(format!("Merkle proof must contain exactly {} siblings", onuros_protocol::MERKLE_DEPTH));
    }
    let mut anchor = [0u8; 32];
    anchor.copy_from_slice(&anchor_b);

    let mut siblings = [[0u8; 32]; onuros_protocol::MERKLE_DEPTH];
    for (i, sib_hex) in params
        .merkle_siblings_hex
        .iter()
        .enumerate()
        .take(onuros_protocol::MERKLE_DEPTH)
    {
        let b = hex::decode(sib_hex).map_err(|e| format!("Invalid sibling hex: {e}"))?;
        if b.len() != 32 {
            return Err("Each Merkle sibling must be exactly 32 bytes".to_string());
        }
        siblings[i].copy_from_slice(&b);
    }
    let merkle_proof = onuros_protocol::MerkleProof {
        leaf_index: params.merkle_leaf_index,
        siblings,
    };

    if params.fee < onuros_protocol::MINIMUM_TX_FEE {
        return Err("Transaction fee below mandatory network minimum".to_string());
    }
    let tx = onuros_protocol::WormholeTransaction::create(
        &keypair,
        spending_secret,
        input_note,
        merkle_proof,
        anchor,
        output_note,
        params.fee,
        &mut rng,
    )
    .map_err(|e| format!("Transaction creation error: {e}"))?;

    let tx_submit_req = serde_json::json!({
        "public_inputs_hex": hex::encode(tx.public_inputs.to_bytes()),
        "sender_public_key_hex": hex::encode(tx.sender_public_key.as_bytes()),
        "signature_hex": hex::encode(tx.signature.as_bytes()),
        "input_value": params.input_value,
        "input_blinding_hex": params.input_blinding_hex,
        "spending_secret_hex": params.spending_secret_hex,
        "output_owner": hex::encode(recip_addr.0),
        "output_value": params.amount,
        "output_blinding_hex": hex::encode(out_blinding),
        "merkle_leaf_index": params.merkle_leaf_index,
        "merkle_siblings_hex": params.merkle_siblings_hex,
    });

    let result = serde_json::json!({
        "status": "success",
        "tx_submit_request": tx_submit_req,
        "tx_hash": hex::encode(tx.public_inputs.signing_digest()),
        "output_commitment": hex::encode(tx.public_inputs.output_commitment),
        "nullifier": hex::encode(tx.public_inputs.nullifier),
    });

    serde_json::to_vec(&result).map_err(|e| format!("Serialization error: {e}"))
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
                match handle_create_transfer(req.body()) {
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

