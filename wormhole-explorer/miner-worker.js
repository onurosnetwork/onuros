// Dedicated WebWorker for high-performance in-browser mini-pool mining using WASM
let wasmInstance = null;
let isMining = false;
let activeJobId = 0;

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
        activeJobId++;
        const currentJobId = activeJobId;
        
        const wasm = await loadWasm();
        const headerHex = data.job.header_blob_hex;
        
        // Use Mini-Pool share difficulty target (~16x easier than block target)
        // This ensures the browser finds shares every 1-3 seconds and earns rewards!
        const shareTargetBits = data.share_target_bits || 0x1f1fffff;
        
        if (!headerHex || headerHex.length !== 320) {
            return;
        }

        const headerBytes = hexToBytes(headerHex);
        
        // Allocate 160 bytes in WASM heap
        const ptr = wasm.exports.alloc_memory(160);
        const mem = new Uint8Array(wasm.exports.memory.buffer, ptr, 160);
        mem.set(headerBytes);
        
        let startNonce = BigInt(Math.floor(Math.random() * 4294967296)) * 4294967296n;
        const chunkIterations = 50000; // 50k hashes per chunk (~4ms in WASM)

        const mineLoop = () => {
            if (!isMining || currentJobId !== activeJobId) {
                wasm.exports.free_memory(ptr, 160);
                return;
            }

            // Execute ultra-fast BLAKE3 hashing loop inside WebAssembly
            const winningNonce = wasm.exports.mine_pow_chunk(ptr, shareTargetBits, startNonce, chunkIterations);
            
            // Post real-time hashrate telemetry every chunk
            self.postMessage({ type: 'PROGRESS', hashesDone: chunkIterations });

            if (winningNonce !== 0n && winningNonce !== 0) {
                // Share or block found!
                self.postMessage({
                    type: 'SHARE_FOUND',
                    nonce: winningNonce.toString(),
                    job_id: data.job.job_id
                });
                // Continue from next nonce to find more shares
                startNonce = winningNonce + 1n;
            } else {
                startNonce += BigInt(chunkIterations);
            }

            // Yield briefly to event loop
            setTimeout(mineLoop, 0);
        };

        mineLoop();

    } else if (data.command === 'STOP') {
        isMining = false;
        activeJobId++;
    }
};
