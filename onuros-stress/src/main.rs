//! Disabled synthetic stress harness.
//!
//! The previous implementation repeatedly called the faucet endpoint with random
//! addresses and counted HTTP 2xx responses as accepted transactions. It did not
//! create signed transactions, exercise the mempool, or measure chain throughput.

fn main() {
    eprintln!(
        "Onuros stress testing is disabled: the previous harness measured faucet HTTP responses, not signed transaction throughput. A real signed workload and verified node metrics are required."
    );
    std::process::exit(2);
}

#[cfg(test)]
mod tests {
    #[test]
    fn synthetic_faucet_harness_is_not_reported_as_throughput() {
        let source = include_str!("main.rs");
        assert!(source.contains("measured faucet HTTP responses"));
        let server = include_str!("../../onuros-daemon/src/server.rs");
        assert!(!server.contains(".route(\"/v1/faucet/claim\""));
        assert!(!source.contains("100% MAYO-3 signatures"));
    }
}
