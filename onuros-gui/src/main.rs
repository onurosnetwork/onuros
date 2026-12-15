#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::borrow::Cow;
use tao::{
    event::{Event, WindowEvent},
    event_loop::{ControlFlow, EventLoop},
    window::WindowBuilder,
};
use wry::WebViewBuilder;

const WALLET_HTML: &str = include_str!("../public/index.html");

fn unavailable_response() -> wry::http::Response<Cow<'static, [u8]>> {
    wry::http::Response::builder()
        .status(503)
        .header("Content-Type", "application/json")
        .header("Cache-Control", "no-store")
        .body(Cow::Borrowed(
            br#"{"status":"unavailable","error":"Wallet signing and transfer operations are disabled until a production-verified wallet pipeline is available"}"#,
        ))
        .unwrap()
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let event_loop = EventLoop::new();
    let window = WindowBuilder::new()
        .with_title("Onuros GUI — Disabled Prototype")
        .with_inner_size(tao::dpi::LogicalSize::new(1220.0, 820.0))
        .with_min_inner_size(tao::dpi::LogicalSize::new(950.0, 650.0))
        .build(&event_loop)?;

    let _webview = WebViewBuilder::new()
        .with_custom_protocol("wormhole".into(), |_webview, req| {
            let path = req.uri().path();
            if path == "/sign" || path == "/create-transfer" {
                return unavailable_response();
            }

            if req.method() != wry::http::Method::GET {
                return wry::http::Response::builder()
                    .status(405)
                    .header("Cache-Control", "no-store")
                    .body(Cow::Borrowed(b"Method not allowed"))
                    .unwrap();
            }

            wry::http::Response::builder()
                .header("Content-Type", "text/html; charset=utf-8")
                .header("Cache-Control", "no-store")
                .body(Cow::Borrowed(WALLET_HTML.as_bytes()))
                .unwrap()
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
