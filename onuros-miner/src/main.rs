use reqwest::Client;
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct MiningWorkResponse {
    pub job_id: String,
    pub height: u64,
    pub target_bits: u32,
    pub header_blob_hex: String,
    pub expected_reward: u64,
    pub coinbase_blinding_hex: String,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct MiningSubmitRequest {
    pub job_id: String,
    pub nonce: u64,
    pub miner_address: String,
    pub coinbase_blinding_hex: String,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct MiningSubmitResponse {
    pub status: String,
    pub block_hash: String,
}

pub fn bits_to_target(bits: u32) -> [u8; 32] {
    let exponent = (bits >> 24) as usize;
    let mantissa = bits & 0x007f_ffff;
    if (bits & 0x0080_0000) != 0 || mantissa == 0 || exponent == 0 || exponent > 32 {
        return [0; 32];
    }

    let mut target = [0u8; 32];
    if exponent <= 3 {
        let val = mantissa >> (8 * (3 - exponent));
        target[31] = (val & 0xFF) as u8;
        target[30] = ((val >> 8) & 0xFF) as u8;
        target[29] = ((val >> 16) & 0xFF) as u8;
    } else {
        let offset = 32 - exponent;
        target[offset] = ((mantissa >> 16) & 0xFF) as u8;
        if offset + 1 < 32 {
            target[offset + 1] = ((mantissa >> 8) & 0xFF) as u8;
        }
        if offset + 2 < 32 {
            target[offset + 2] = (mantissa & 0xFF) as u8;
        }
    }

    if target_to_bits(&target) != bits {
        return [0; 32];
    }
    target
}

fn target_to_bits(target: &[u8; 32]) -> u32 {
    let first_nonzero = target.iter().position(|byte| *byte != 0);
    let Some(first_nonzero) = first_nonzero else {
        return 0;
    };

    let exponent = (32 - first_nonzero) as u32;
    let mut mantissa = (target[first_nonzero] as u32) << 16;
    if first_nonzero + 1 < 32 {
        mantissa |= (target[first_nonzero + 1] as u32) << 8;
    }
    if first_nonzero + 2 < 32 {
        mantissa |= target[first_nonzero + 2] as u32;
    }

    if mantissa & 0x0080_0000 != 0 {
        mantissa >>= 8;
        (exponent + 1) << 24 | mantissa
    } else {
        exponent << 24 | mantissa
    }
}

fn is_valid_compact_target(bits: u32) -> bool {
    let target = bits_to_target(bits);
    target != [0; 32] && target_to_bits(&target) == bits
}

fn compute_hash(header: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"ONRS_BLOCK_HEADER_V1");
    hasher.update(header);
    *hasher.finalize().as_bytes()
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("================================================================================");
    println!("             ONUROS WORMHOLE MULTI-THREADED PoW MINER v1.0                      ");
    println!("================================================================================");

    let mut args = std::env::args().skip(1);
    let mut node_url = "http://127.0.0.1:8545".to_string();
    let mut miner_address = "".to_string();
    let mut threads = num_cpus::get();
    let mut use_gpu = false;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--node" => node_url = args.next().expect("Missing --node value"),
            "--address" => miner_address = args.next().expect("Missing --address value"),
            "--threads" => threads = args.next().expect("Missing --threads value").parse()?,
            "--gpu" => use_gpu = true,
            _ => {}
        }
    }

    if threads == 0 || threads > 256 {
        return Err("--threads must be between 1 and 256".into());
    }
    if use_gpu {
        return Err("GPU mining is not implemented; omit --gpu and use CPU threads".into());
    }

    // Interactive fallback when double-clicked without CLI arguments
    if miner_address.is_empty() {
        println!("No command-line arguments provided. Interactive Launch Mode:\n");

        let default_addr = "ONRS_d2216f22ea54e20fc0b88012475444d10a77c07dbe9af47383a9633f7e72060d";
        let default_node = "https://explorer.onuros.com";

        println!("Node RPC Target: [Default: {}]", default_node);
        print!("Enter Node URL (press Enter for default): ");
        let _ = std::io::Write::flush(&mut std::io::stdout());
        let mut input_node = String::new();
        let _ = std::io::stdin().read_line(&mut input_node);
        let input_node = input_node.trim();
        node_url = if !input_node.is_empty() {
            input_node.to_string()
        } else {
            default_node.to_string()
        };

        println!("\nMiner Payout Address: [Default: {}...]", &default_addr[0..16]);
        print!("Enter ONRS Address (press Enter for default): ");
        let _ = std::io::Write::flush(&mut std::io::stdout());
        let mut input_addr = String::new();
        let _ = std::io::stdin().read_line(&mut input_addr);
        let input_addr = input_addr.trim();
        miner_address = if !input_addr.is_empty() {
            input_addr.to_string()
        } else {
            default_addr.to_string()
        };

        println!();
    }

    if miner_address.is_empty() || !miner_address.starts_with("ONRS_") {
        eprintln!("Error: Valid MAYO-3 miner address required (ONRS_...).");
        eprintln!("Press Enter to exit...");
        let mut buf = String::new();
        let _ = std::io::stdin().read_line(&mut buf);
        std::process::exit(1);
    }

    let engine_mode = "Multi-threaded CPU";
    let active_workers = threads;

    println!(" Node RPC Target: {}", node_url);
    println!(" Payout Address:  {}...", &miner_address[0..16]);
    println!(" Compute Engine:  {}", engine_mode);
    println!(" Worker Threads:  {}", active_workers);
    println!("================================================================================\n");

    let client = Client::builder().timeout(Duration::from_secs(3)).build()?;
    let hashes_computed = Arc::new(AtomicU64::new(0));

    // Telemetry task
    let hashes_ref = hashes_computed.clone();
    tokio::spawn(async move {
        let mut last_hashes = 0;
        let mut last_time = Instant::now();
        loop {
            tokio::time::sleep(Duration::from_secs(2)).await;
            let current_hashes = hashes_ref.load(Ordering::Relaxed);
            let elapsed = last_time.elapsed().as_secs_f64();
            let rate = (current_hashes - last_hashes) as f64 / elapsed;
            let mhs = rate / 1_000_000.0;
            if mhs > 0.0 {
                println!("[Telemetry] Hashrate: {:.2} MH/s | Total Hashes: {}", mhs, current_hashes);
            }
            last_hashes = current_hashes;
            last_time = Instant::now();
        }
    });

    let mut current_job_id = "".to_string();

    loop {
        // Fetch work
        let work_url = format!("{}/v1/mining/work?address={}", node_url, miner_address);
        let work_res = match client.get(&work_url).send().await {
            Ok(res) => res,
            Err(_) => {
                tokio::time::sleep(Duration::from_secs(2)).await;
                continue;
            }
        };

        if !work_res.status().is_success() {
            tokio::time::sleep(Duration::from_secs(2)).await;
            continue;
        }

        let work: MiningWorkResponse = match work_res.json().await {
            Ok(w) => w,
            Err(_) => continue,
        };

        if work.job_id == current_job_id {
            tokio::time::sleep(Duration::from_millis(500)).await;
            continue;
        }

        current_job_id = work.job_id.clone();
        println!("\n[*] New Job Received! Height: {} | Job ID: {} | Reward: {} ONRS", work.height, work.job_id, work.expected_reward / 100_000_000);

        if !is_valid_compact_target(work.target_bits) {
            eprintln!("[!] Node returned a non-canonical or invalid compact target; refusing the job.");
            tokio::time::sleep(Duration::from_secs(2)).await;
            continue;
        }
        let target = bits_to_target(work.target_bits);
        let header_blob = hex::decode(&work.header_blob_hex)?;
        if header_blob.len() != 160 {
            eprintln!("[!] Invalid mining header length: expected 160 bytes.");
            tokio::time::sleep(Duration::from_secs(2)).await;
            continue;
        }
        
        let found_nonce = Arc::new(AtomicU64::new(0));
        let job_active = Arc::new(AtomicBool::new(true));

        let mut workers = vec![];
        for t_idx in 0..active_workers {
            let mut header = header_blob.clone();
            let target = target.clone();
            let hashes = hashes_computed.clone();
            let active = job_active.clone();
            let found = found_nonce.clone();

            workers.push(std::thread::spawn(move || {
                let start_nonce = (t_idx as u64) * (u64::MAX / active_workers as u64);
                let end_nonce = start_nonce + (u64::MAX / active_workers as u64);
                let mut nonce = start_nonce;
                let mut local_hashes = 0;

                while nonce < end_nonce && active.load(Ordering::Relaxed) {
                    header[152..160].copy_from_slice(&nonce.to_le_bytes());
                    let hash = compute_hash(&header);

                    if hash <= target {
                        found.store(nonce, Ordering::Relaxed);
                        active.store(false, Ordering::Relaxed);
                        break;
                    }

                    nonce += 1;
                    local_hashes += 1;
                    if local_hashes % 100_000 == 0 {
                        hashes.fetch_add(100_000, Ordering::Relaxed);
                    }
                }
            }));
        }

        // Wait for solution or job timeout (5s)
        let mut time_spent = 0;
        let mut solved_nonce = 0;
        while time_spent < 50 { // 5s timeout
            tokio::time::sleep(Duration::from_millis(100)).await;
            time_spent += 1;
            
            let n = found_nonce.load(Ordering::Relaxed);
            if n != 0 {
                solved_nonce = n;
                break;
            }
        }

        job_active.store(false, Ordering::Relaxed);

        if solved_nonce != 0 {
            println!("    [!] Valid nonce found! Nonce: {}", solved_nonce);
            let req = MiningSubmitRequest {
                job_id: work.job_id.clone(),
                nonce: solved_nonce,
                miner_address: miner_address.clone(),
                coinbase_blinding_hex: work.coinbase_blinding_hex.clone(),
            };

            let submit_url = format!("{}/v1/mining/submit", node_url);
            match client.post(&submit_url).json(&req).send().await {
                Ok(res) => {
                    if res.status().is_success() {
                        if let Ok(json) = res.json::<MiningSubmitResponse>().await {
                            println!("    [+] Block Accepted! Hash: {}", json.block_hash);
                        } else {
                            println!("    [+] Block Accepted!");
                        }
                    } else {
                        let text = res.text().await.unwrap_or_default();
                        println!("    [-] Block Rejected: {}", text);
                    }
                }
                Err(e) => println!("    [-] Failed to submit: {}", e),
            }
        } else {
            // Check for new job immediately
        }
    }
}