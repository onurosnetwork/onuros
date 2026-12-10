#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::borrow::Cow;
use tao::{
    event::{Event, WindowEvent},
    event_loop::{ControlFlow, EventLoop},
    window::WindowBuilder,
};
use wry::WebViewBuilder;

// Onuros Wormhole Native Shielded Wallet v1.7.0 (Live Mining & Faucet Connected)
const WALLET_HTML: &str = include_str!("../public/index.html");

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let event_loop = EventLoop::new();
    let window = WindowBuilder::new()
        .with_title("Onuros Wormhole — Post-Quantum Shielded Wallet & Telemetry Workbench")
        .with_inner_size(tao::dpi::LogicalSize::new(1220.0, 820.0))
        .with_min_inner_size(tao::dpi::LogicalSize::new(950.0, 650.0))
        .build(&event_loop)?;

    let _webview = WebViewBuilder::new()
        .with_custom_protocol("wormhole".into(), |_webview, _req| {
            wry::http::Response::builder()
                .header("Content-Type", "text/html; charset=utf-8")
                .header("Access-Control-Allow-Origin", "*")
                .body(Cow::Borrowed(WALLET_HTML.as_bytes()))
                .unwrap()
        })
        .with_url("wormhole://localhost")
        .with_devtools(true)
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
