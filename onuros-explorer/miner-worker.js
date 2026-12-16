// Browser mining is disabled until the node exposes a validated production
// template protocol and the WASM miner is rebuilt from reviewed source.
self.postMessage({
  type: 'ERROR',
  message: 'Browser mining is disabled: no production block-template and proof-verification pipeline is available.'
});
