//! Wormhole CLI: Hardened Terminal Interface with Private Stdin Password & RPC Client

use std::env;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
#[cfg(unix)]
use std::process::{Command, Stdio};
use std::net::TcpStream;
use std::path::Path;
use onuros_storage::WormholeStore;
use onuros_wallet::{EncryptedVault, MasterSeed, PaymentReceipt, WalletAccount};
use zeroize::Zeroize;

fn print_usage() {
    println!("\n================================================================================");
    println!("          WORMHOLE POST-QUANTUM SHIELDED CLI WALLET (MAYO-3)");
    println!("================================================================================");
    println!("Commands:");
    println!("  new-vault <vault.json>                   Create an encrypted vault (password entered privately)");
    println!("  address <vault.json>                     Display your public MAYO-3 account address");
    println!("  balance <vault.json> <db_path>           Query spendable balance from local storage");
    println!("  history <vault.json> <db_path>           Display note history and unspent/spent status");
    println!("  receipt-export <receipt.json>            Format and display a selective payment receipt");
    println!("  receipt-verify <receipt.json> <recip_hex> <db_path>  Cryptographically verify a payment receipt");
    println!("  checkpoint-sync [daemon_url]             Fast light-client sync against verified checkpoint");
    println!("  rpc-tip [daemon_url]                     Query canonical chain tip via RPC (default: http://127.0.0.1:8545)");
    println!("  rpc-balance <daemon_url> <address>       Query address note synchronization via RPC daemon");
    println!("================================================================================\n");
}

/// Reads the password from stdin without terminal echo on Unix. Passwords
/// are never accepted in argv or environment variables, where other processes
/// or shell history could expose them.
fn resolve_password() -> String {
    print!("Enter wallet password: ");
    let _ = io::stdout().flush();

    #[cfg(unix)]
    let echo_disabled = Command::new("stty")
        .arg("-echo")
        .stdin(Stdio::inherit())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|status| status.success())
        .unwrap_or(false);

    let mut input = String::new();
    let read_result = io::stdin().read_line(&mut input);

    #[cfg(unix)]
    if echo_disabled {
        let _ = Command::new("stty")
            .arg("echo")
            .stdin(Stdio::inherit())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        println!();
    }

    read_result.expect("failed to read password from stdin");
    let password = input.trim_end_matches(&['\r', '\n'][..]).to_string();
    input.zeroize();
    password
}

/// Creates a new vault file exclusively with owner-only permissions on Unix.
fn write_vault_file(path: &Path, json: &str) -> io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(json.as_bytes())?;
    file.sync_all()
}

/// Lightweight HTTP GET client for daemon RPC.
fn rpc_get(url: &str) -> Result<String, String> {
    let (host, port, path) = parse_url(url)?;
    let mut stream = TcpStream::connect(format!("{}:{}", host, port))
        .map_err(|e| format!("Connection to daemon failed: {e}"))?;

    let request = format!(
        "GET {} HTTP/1.1\r\nHost: {}:{}\r\nConnection: close\r\n\r\n",
        path, host, port
    );
    stream.write_all(request.as_bytes()).map_err(|e| e.to_string())?;

    let mut response = String::new();
    stream.read_to_string(&mut response).map_err(|e| e.to_string())?;

    extract_http_body(&response)
}

/// Lightweight HTTP POST client for daemon RPC.
fn rpc_post(url: &str, json_body: &str) -> Result<String, String> {
    let (host, port, path) = parse_url(url)?;
    let mut stream = TcpStream::connect(format!("{}:{}", host, port))
        .map_err(|e| format!("Connection to daemon failed: {e}"))?;

    let request = format!(
        "POST {} HTTP/1.1\r\nHost: {}:{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        path, host, port, json_body.len(), json_body
    );
    stream.write_all(request.as_bytes()).map_err(|e| e.to_string())?;

    let mut response = String::new();
    stream.read_to_string(&mut response).map_err(|e| e.to_string())?;

    extract_http_body(&response)
}

fn parse_url(url: &str) -> Result<(String, u16, String), String> {
    let stripped = url.strip_prefix("http://").unwrap_or(url);
    let mut parts = stripped.splitn(2, '/');
    let host_port = parts.next().unwrap_or("127.0.0.1:8545");
    let path = format!("/{}", parts.next().unwrap_or(""));

    let mut hp = host_port.split(':');
    let host = hp.next().unwrap_or("127.0.0.1").to_string();
    let port = hp.next().and_then(|p| p.parse().ok()).unwrap_or(8545);

    Ok((host, port, path))
}

fn extract_http_body(response: &str) -> Result<String, String> {
    if let Some(pos) = response.find("\r\n\r\n") {
        Ok(response[pos + 4..].to_string())
    } else {
        Ok(response.to_string())
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        print_usage();
        return;
    }

    let mut rng = rand::rng();

    match args[1].as_str() {
        "new-vault" => {
            if args.len() < 3 {
                println!("Error: Missing vault_path");
                return;
            }
            if args.len() > 3 {
                eprintln!("Do not pass wallet passwords as command-line arguments; enter them at the prompt.");
                return;
            }
            let path = &args[2];
            let mut password = resolve_password();

            let seed = MasterSeed::generate(&mut rng);
            let vault_result = EncryptedVault::encrypt(&seed, &password, &mut rng);
            password.zeroize();
            let vault = vault_result.expect("failed to encrypt vault");
            let json = vault.to_json().expect("failed to serialize vault");

            write_vault_file(Path::new(path), &json).expect("failed to create private vault file; it may already exist");

            let account = WalletAccount::from_seed(seed).expect("failed to derive account");
            println!("New encrypted vault created successfully at '{}'", path);
            println!("MAYO-3 Address: {}", account.address());
        }

        "address" => {
            if args.len() < 3 {
                println!("Error: Missing vault_path");
                return;
            }
            if args.len() > 3 {
                eprintln!("Do not pass wallet passwords as command-line arguments; enter them at the prompt.");
                return;
            }
            let path = &args[2];

            let json = fs::read_to_string(path).expect("failed to read vault file");
            let vault = EncryptedVault::from_json(&json).expect("failed to parse vault");
            let mut password = resolve_password();
            let seed_result = vault.decrypt(&password);
            password.zeroize();
            let seed = seed_result.expect("incorrect password");
            let account = WalletAccount::from_seed(seed).expect("failed to derive account");

            println!("MAYO-3 Address:      {}", account.address());
            println!("Raw Public Key Hex:  {}", hex::encode(account.public_key().as_bytes()));
        }

        "balance" => {
            if args.len() < 4 {
                println!("Error: Missing vault_path or db_path");
                return;
            }
            // No authenticated wallet note-discovery/import path exists yet.
            // Do not construct an empty WalletState and misreport zero funds.
            println!("Wallet balance unavailable: authenticated note discovery is not implemented.");
        }

        "history" => {
            if args.len() < 4 {
                println!("Usage: wormhole-cli history <vault.json> <db_path>");
                return;
            }
            // No authenticated wallet note-discovery/import path exists yet.
            println!("Wallet history unavailable: authenticated note discovery is not implemented.");
        }

        "receipt-export" => {
            if args.len() < 3 {
                println!("Usage: wormhole-cli receipt-export <receipt.json>");
                return;
            }
            let receipt_path = &args[2];
            let json = fs::read_to_string(receipt_path).expect("failed to read receipt file");
            let receipt = PaymentReceipt::from_json(&json).expect("failed to parse receipt");
            println!("\n=== SELECTIVE DISCLOSURE PAYMENT RECEIPT ===");
            println!("{}", receipt.to_json().unwrap());
        }

        "receipt-verify" => {
            if args.len() < 5 {
                println!("Usage: wormhole-cli receipt-verify <receipt.json> <recipient_addr_hex> <db_path>");
                return;
            }
            let receipt_path = &args[2];
            let recip_hex = &args[3];
            let db_path = &args[4];

            let json = fs::read_to_string(receipt_path).expect("failed to read receipt file");
            let receipt = PaymentReceipt::from_json(&json).expect("failed to parse receipt");

            let recip_bytes = hex::decode(recip_hex).expect("invalid recipient hex");
            if recip_bytes.len() != 32 {
                println!("Error: Recipient address must be 32 bytes");
                return;
            }
            let mut recip_arr = [0u8; 32];
            recip_arr.copy_from_slice(&recip_bytes);
            let recip_addr = mayo_core::MayoAddress(recip_arr);

            let store = WormholeStore::open(Path::new(db_path)).expect("failed to open database");
            match receipt.verify_against_store(recip_addr, &store) {
                Ok(true) => {
                    println!("Receipt Verified: Payment of {} ONRS to {} confirmed on-chain!", receipt.amount, receipt.recipient);
                }
                Ok(false) => {
                    println!("Receipt Invalid: Commitment not found or parameters do not match.");
                }
                Err(e) => {
                    println!("Receipt Verification Error: {}", e);
                }
            }
        }

        "checkpoint-sync" => {
            let daemon_url = args.get(2).map(|s| s.as_str()).unwrap_or("http://127.0.0.1:8545");
            let tip_url = format!("{}/v1/chain/tip", daemon_url.trim_end_matches('/'));
            println!("Connecting to {} for light-client checkpoint verification...", daemon_url);
            match rpc_get(&tip_url) {
                Ok(resp) => {
                    println!("Unverified daemon tip response: {}", resp);
                    println!("No checkpoint proof was fetched or cryptographically verified. This response must not be treated as verified light-client state.");
                }
                Err(e) => println!("Checkpoint sync failed: {}", e),
            }
        }

        "rpc-tip" => {
            let daemon_url = args.get(2).map(|s| s.as_str()).unwrap_or("http://127.0.0.1:8545");
            let endpoint = format!("{}/v1/chain/tip", daemon_url.trim_end_matches('/'));
            match rpc_get(&endpoint) {
                Ok(resp) => println!("Chain Tip: {}", resp),
                Err(e) => println!("RPC error: {}", e),
            }
        }

        "rpc-balance" => {
            if args.len() < 4 {
                println!("Usage: wormhole-cli rpc-balance <daemon_url> <address>");
                return;
            }
            let daemon_url = &args[2];
            let address = &args[3];
            let endpoint = format!("{}/v1/wallet/notes/scan", daemon_url.trim_end_matches('/'));
            let body = format!("{{\"address\":\"{}\"}}", address);
            match rpc_post(&endpoint, &body) {
                Ok(resp) => {
                    println!("Daemon note-index response (not a verified wallet balance): {}", resp);
                    println!("The current endpoint does not perform authenticated full-wallet note discovery.");
                },
                Err(e) => println!("RPC error: {}", e),
            }
        }

        _ => {
            print_usage();
        }
    }
}


#[cfg(test)]
mod vault_file_tests {
    use super::*;

    #[test]
    fn vault_file_creation_is_exclusive_and_private() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("wallet.json");
        write_vault_file(&path, r#"{"version":1}"#).expect("create vault");

        let second_write = write_vault_file(&path, r#"{"version":2}"#)
            .expect_err("existing vault must never be overwritten");
        assert_eq!(second_write.kind(), io::ErrorKind::AlreadyExists);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).expect("vault metadata").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }
}

