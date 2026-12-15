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

pub fn bits_to_target(bits: u32) -> Result<[u8; 32], String> {
    let exponent = (bits >> 24) as usize;
    let sign_bit_set = (bits & 0x0080_0000) != 0;
    let mantissa = bits & 0x007f_ffff;

    if sign_bit_set {
        return Err("negative compact PoW targets are invalid".into());
    }
    if mantissa == 0 || exponent == 0 || exponent > 32 {
        return Err("compact PoW target is zero or out of range".into());
    }

    let mut target = [0u8; 32];
    if exponent <= 3 {
        let shift = 8 * (3 - exponent);
        let value = mantissa >> shift;
        target[29] = ((value >> 16) & 0xff) as u8;
        target[30] = ((value >> 8) & 0xff) as u8;
        target[31] = (value & 0xff) as u8;
    } else {
        let offset = 32 - exponent;
        target[offset] = ((mantissa >> 16) & 0xff) as u8;
        target[offset + 1] = ((mantissa >> 8) & 0xff) as u8;
        target[offset + 2] = (mantissa & 0xff) as u8;
    }

    if target.iter().all(|byte| *byte == 0) {
        return Err("compact PoW target decodes to zero".into());
    }
    Ok(target)
}

fn validate_miner_address(address: &str) -> Result<(), String> {
    let payload = address
        .strip_prefix("ONRS_")
        .ok_or_else(|| "payout address must start with ONRS_".to_string())?;
    if payload.len() != 64 || !payload.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(
            "payout address must contain exactly 64 hexadecimal characters after ONRS_".into(),
        );
    }
    Ok(())
}

fn validate_node_url(raw: &str) -> Result<String, String> {
    let url = url::Url::parse(raw).map_err(|_| "invalid node URL".to_string())?;
    let loopback = match url.host() {
        Some(url::Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
        Some(url::Host::Ipv4(address)) => address.is_loopback(),
        Some(url::Host::Ipv6(address)) => address.is_loopback(),
        None => false,
    };
    if url.scheme() != "https" && !(url.scheme() == "http" && loopback) {
        return Err("remote mining nodes must use HTTPS; HTTP is allowed only for loopback".into());
    }
    if !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err("node URL must not contain credentials, query, or fragment".into());
    }
    Ok(url.as_str().trim_end_matches('/').to_string())
}

fn validate_work(work: &MiningWorkResponse) -> Result<([u8; 32], Vec<u8>), String> {
    if work.job_id.is_empty()
        || work.job_id.len() > 128
        || !work.job_id.bytes().all(|b| b.is_ascii_graphic())
    {
        return Err("invalid mining job identifier".into());
    }
    if work.height == 0
        || work.header_blob_hex.len() != 320
        || work.coinbase_blinding_hex.len() != 64
    {
        return Err("malformed mining work payload".into());
    }
    let header =
        hex::decode(&work.header_blob_hex).map_err(|_| "invalid header hex".to_string())?;
    if header.len() != 160 {
        return Err("mining header must be exactly 160 bytes".into());
    }
    let header_height = u64::from_le_bytes(
        header[32..40]
            .try_into()
            .map_err(|_| "invalid height bytes")?,
    );
    let header_target = u32::from_le_bytes(
        header[148..152]
            .try_into()
            .map_err(|_| "invalid target bytes")?,
    );
    if header_height != work.height || header_target != work.target_bits {
        return Err("mining response metadata does not match the encoded block header".into());
    }
    let blinding = hex::decode(&work.coinbase_blinding_hex)
        .map_err(|_| "invalid coinbase blinding hex".to_string())?;
    if blinding.len() != 32 {
        return Err("coinbase blinding must be exactly 32 bytes".into());
    }
    let target = bits_to_target(work.target_bits)?;
    Ok((target, header))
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

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--node" => node_url = args.next().expect("Missing --node value"),
            "--address" => miner_address = args.next().expect("Missing --address value"),
            "--threads" => threads = args.next().expect("Missing --threads value").parse()?,
            "--gpu" => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Unsupported,
                    "GPU mining is not implemented; use CPU threads",
                )
                .into())
            }
            _ => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("unknown argument: {}", arg),
                )
                .into())
            }
        }
    }

    // Interactive fallback when double-clicked without CLI arguments
    if miner_address.is_empty() {
        println!("No command-line arguments provided. Interactive Launch Mode:\n");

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

        println!("\nMiner Payout Address (required; no default address is used):");
        print!("Enter ONRS Address (press Enter for default): ");
        let _ = std::io::Write::flush(&mut std::io::stdout());
        let mut input_addr = String::new();
        let _ = std::io::stdin().read_line(&mut input_addr);
        let input_addr = input_addr.trim();
        miner_address = input_addr.to_string();

        println!();
    }

    validate_miner_address(&miner_address)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    node_url = validate_node_url(&node_url)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    if !(1..=256).contains(&threads) {
        return Err("--threads must be between 1 and 256".into());
    }

    let engine_mode = "Multi-threaded CPU BLAKE3";
    let active_workers = threads;

    println!(" Node RPC Target: {}", node_url);
    println!(" Payout Address:  {}...", &miner_address[0..16]);
    println!(" Compute Engine:  {}", engine_mode);
    println!(" Worker Threads:  {}", active_workers);
    println!("================================================================================\n");

    let client = Client::builder()
        .timeout(Duration::from_secs(3))
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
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
                println!(
                    "[Telemetry] Hashrate: {:.2} MH/s | Total Hashes: {}",
                    mhs, current_hashes
                );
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
        println!(
            "\n[*] New Job Received! Height: {} | Job ID: {} | Reward: {} ONRS",
            work.height,
            work.job_id,
            work.expected_reward / 100_000_000
        );

        let (target, header_blob) = match validate_work(&work) {
            Ok(validated) => validated,
            Err(error) => {
                eprintln!("[!] Rejected malformed mining work: {}", error);
                continue;
            }
        };

        let found_nonce = Arc::new(AtomicU64::new(0));
        let nonce_found = Arc::new(AtomicBool::new(false));
        let job_active = Arc::new(AtomicBool::new(true));

        let mut workers = vec![];
        for t_idx in 0..active_workers {
            let mut header = header_blob.clone();
            let target = target.clone();
            let hashes = hashes_computed.clone();
            let active = job_active.clone();
            let found = found_nonce.clone();
            let found_flag = nonce_found.clone();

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
                        found_flag.store(true, Ordering::Release);
                        active.store(false, Ordering::Release);
                        break;
                    }

                    nonce += 1;
                    local_hashes += 1;
                    if local_hashes % 100_000 == 0 {
                        hashes.fetch_add(100_000, Ordering::Relaxed);
                    }
                }
                let remainder = local_hashes % 100_000;
                if remainder > 0 {
                    hashes.fetch_add(remainder, Ordering::Relaxed);
                }
            }));
        }

        // Wait for solution or job timeout (5s)
        let mut time_spent = 0;
        let mut solved_nonce = 0;
        while time_spent < 50 {
            // 5s timeout
            tokio::time::sleep(Duration::from_millis(100)).await;
            time_spent += 1;

            if nonce_found.load(Ordering::Acquire) {
                solved_nonce = found_nonce.load(Ordering::Relaxed);
                break;
            }
        }

        job_active.store(false, Ordering::Release);
        for worker in workers {
            let _ = worker.join();
        }

        if nonce_found.load(Ordering::Acquire) {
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
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compact_target_rejects_invalid_values() {
        assert!(bits_to_target(0x1d80ffff).is_err(), "negative target");
        assert!(bits_to_target(0x2100ffff).is_err(), "exponent overflow");
        assert!(bits_to_target(0x1d000000).is_err(), "zero mantissa");
        assert!(bits_to_target(0x00000001).is_err(), "zero exponent");
    }

    #[test]
    fn compact_target_decodes_big_endian_target() {
        let target = bits_to_target(0x1d00ffff).expect("valid compact target");
        assert_eq!(&target[3..6], &[0x00, 0xff, 0xff]);
        assert!(target[0..3].iter().all(|b| *b == 0));
    }

    #[test]
    fn miner_address_and_node_url_are_restricted() {
        assert!(validate_miner_address(&format!("ONRS_{}", "ab".repeat(32))).is_ok());
        assert!(validate_miner_address("ONRS_bad").is_err());
        assert!(validate_node_url("https://explorer.onuros.com").is_ok());
        assert!(validate_node_url("http://127.0.0.1:8545").is_ok());
        assert!(validate_node_url("http://example.com").is_err());
        assert!(validate_node_url("https://user:pass@example.com").is_err());
    }

    #[test]
    fn mining_work_must_match_encoded_header() {
        let mut header = vec![0u8; 160];
        header[32..40].copy_from_slice(&42u64.to_le_bytes());
        header[148..152].copy_from_slice(&0x1d00ffffu32.to_le_bytes());
        let work = MiningWorkResponse {
            job_id: "job-42".into(),
            height: 42,
            target_bits: 0x1d00ffff,
            header_blob_hex: hex::encode(header),
            expected_reward: 50_00000000,
            coinbase_blinding_hex: "11".repeat(32),
        };
        assert!(validate_work(&work).is_ok());

        let mut malformed = work.clone();
        malformed.height = 43;
        assert!(validate_work(&malformed).is_err());
    }
}
