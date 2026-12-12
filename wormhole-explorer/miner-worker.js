// Dedicated WebWorker for high-performance in-browser mining using WASM
let wasmInstance = null;
let isMining = false;

function hexToBytes(hex) {
    const bytes = [];
    for (let c = 0; c < hex.length; c += 2) {
        bytes.push(parseInt(hex.substr(c, 2), 16));
    }
    return bytes;
}

const importObject = new Proxy({}, {
    get: () => new Proxy({}, {
        get: () => () => 0
    })
});

async function loadWasm() {
    if (wasmInstance) return wasmInstance;
    try {
        const res = await fetch('/wormhole_wasm.wasm');
        const bytes = await res.arrayBuffer();
        const wasmModule = await WebAssembly.instantiate(bytes, importObject);
        wasmInstance = wasmModule.instance;
        return wasmInstance;
    } catch (e) {
        console.error("WASM load error in worker:", e);
        throw e;
    }
}

self.onmessage = async (e) => {
    const data = e.data;
    if (data.command === 'START') {
        isMining = true;
        
        const wasm = await loadWasm();
        const headerHex = data.job.header_blob_hex;
        const targetBits = data.job.target_bits;
        
        if (!headerHex || headerHex.length !== 320) { // 160 bytes
            return;
        }

        const headerBytes = hexToBytes(headerHex);
        
        // Allocate 160 bytes in WASM memory
        const ptr = wasm.exports.alloc_memory(160);
        const mem = new Uint8Array(wasm.exports.memory.buffer, ptr, 160);
        mem.set(headerBytes);
        
        let startNonce = BigInt(Math.floor(Math.random() * 4294967296)) * 4294967296n; // Random 64-bit start
        const chunkIterations = 100000; // Hash 100k times before yielding to event loop
        
        let hashesDone = 0;

        const mineLoop = () => {
            if (!isMining) {
                wasm.exports.free_memory(ptr, 160);
                return;
            }

            // Execute highly-optimized C/Rust BLAKE3 hashing loop natively inside WebAssembly
            const winningNonce = wasm.exports.mine_pow_chunk(ptr, targetBits, startNonce, chunkIterations);
            hashesDone += chunkIterations;

            if (winningNonce !== 0n && winningNonce !== 0) {
                // We found a block!
                self.postMessage({
                    type: 'FOUND',
                    nonce: winningNonce.toString(),
                    hashesDone: hashesDone,
                    job_id: data.job.job_id
                });
                wasm.exports.free_memory(ptr, 160);
                isMining = false; // Wait for next job
                return;
            }

            startNonce += BigInt(chunkIterations);

            // Report progress every 500k hashes
            if (hashesDone % 500000 === 0) {
                self.postMessage({ type: 'PROGRESS', hashesDone: hashesDone });
                hashesDone = 0; // Reset counter for next interval
            }

            // Yield to browser event loop to prevent freezing the worker
            setTimeout(mineLoop, 0);
        };

        mineLoop();

    } else if (data.command === 'STOP') {
        isMining = false;
    }
};
