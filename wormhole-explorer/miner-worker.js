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

function createWasmImportObject() {
    const makeModuleProxy = () => new Proxy({}, {
        get: (target, prop) => {
            if (prop === '__wbindgen_throw') {
                return (ptr, len) => { throw new Error('WASM Exception'); };
            }
            return () => 0;
        }
    });

    return new Proxy({}, {
        get: (target, moduleName) => makeModuleProxy()
    });
}

async function loadWasm() {
    if (wasmInstance) return wasmInstance;
    const importObject = createWasmImportObject();
    try {
        const res = await fetch('/wormhole_wasm.wasm?v=3');
        const bytes = await res.arrayBuffer();
        const wasmModule = await WebAssembly.instantiate(bytes, importObject);
        wasmInstance = wasmModule.instance;
        return wasmInstance;
    } catch (e) {
        self.postMessage({ type: 'ERROR', message: 'WASM Load Error: ' + (e.message || e) });
        throw e;
    }
}

self.onmessage = async (e) => {
    const data = e.data;
    if (data.command === 'START') {
        isMining = true;
        activeJobId++;
        const currentJobId = activeJobId;

        self.postMessage({ type: 'STATUS', message: 'Loading WASM BLAKE3 Engine...' });
        
        let wasm;
        try {
            wasm = await loadWasm();
        } catch (err) {
            return;
        }

        const headerHex = data.job.header_blob_hex;
        const shareTargetBits = data.share_target_bits || 0x1f1fffff;
        
        if (!headerHex || headerHex.length !== 320) {
            self.postMessage({ type: 'ERROR', message: 'Invalid 160-byte block header template' });
            return;
        }

        const headerBytes = hexToBytes(headerHex);
        
        // Allocate 160 bytes in WASM heap
        const ptr = wasm.exports.alloc_memory(160);
        const mem = new Uint8Array(wasm.exports.memory.buffer, ptr, 160);
        mem.set(headerBytes);
        
        let startNonce = BigInt(Math.floor(Math.random() * 4294967296)) * 4294967296n;
        const chunkIterations = 100000; // 100k hashes per chunk (~8ms)

        self.postMessage({ type: 'STATUS', message: 'Hashing Active' });

        const mineLoop = () => {
            if (!isMining || currentJobId !== activeJobId) {
                wasm.exports.free_memory(ptr, 160);
                return;
            }

            try {
                // Execute ultra-fast BLAKE3 hashing loop inside WebAssembly
                const winningNonce = wasm.exports.mine_pow_chunk(ptr, shareTargetBits, startNonce, chunkIterations);
                
                // Post real-time hashrate telemetry on every chunk
                self.postMessage({ type: 'PROGRESS', hashesDone: chunkIterations });

                if (winningNonce !== 0n && winningNonce !== 0) {
                    // Share or block found!
                    self.postMessage({
                        type: 'SHARE_FOUND',
                        nonce: winningNonce.toString(),
                        job_id: data.job.job_id
                    });
                    startNonce = winningNonce + 1n;
                } else {
                    startNonce += BigInt(chunkIterations);
                }

                // Immediate yield to worker event loop
                setTimeout(mineLoop, 0);
            } catch (loopErr) {
                self.postMessage({ type: 'ERROR', message: 'Mining Loop Error: ' + loopErr.message });
                wasm.exports.free_memory(ptr, 160);
            }
        };

        mineLoop();

    } else if (data.command === 'STOP') {
        isMining = false;
        activeJobId++;
        self.postMessage({ type: 'STATUS', message: 'Miner Stopped' });
    }
};
