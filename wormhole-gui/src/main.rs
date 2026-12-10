#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use tao::{
    event::{Event, WindowEvent},
    event_loop::{ControlFlow, EventLoop},
    window::WindowBuilder,
};
use wry::WebViewBuilder;

// Onuros Wormhole Native Shielded Wallet v1.5.0 (Pure JS Crypto Suite - Zero Subtle Dependency)
const WALLET_HTML: &str = include_str!("../public/index.html");

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let event_loop = EventLoop::new();
    let window = WindowBuilder::new()
        .with_title("Onuros Wormhole — Post-Quantum Shielded Wallet & Telemetry Workbench")
        .with_inner_size(tao::dpi::LogicalSize::new(1220.0, 820.0))
        .with_min_inner_size(tao::dpi::LogicalSize::new(950.0, 650.0))
        .build(&event_loop)?;

    let _webview = WebViewBuilder::new()
        .with_html(WALLET_HTML)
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
