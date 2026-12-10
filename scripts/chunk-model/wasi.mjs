// A WASI host for the chunk model's runs: node wasi.mjs MODULE.wasm [ARG...]
//
// Runs one wasm32-wasip1 module (belay.wasm, or drive.wasm built from drive.c) under
// Node's node:wasi, as a black box: argv[0] is the module's name, the environment is
// this process's, stdin/stdout/stderr are this process's, and the exit code is the
// module's (proc_exit) or 1 on a trap.
//
// Preopens, as test/expect/platform-wasi.md WA-H1 asks of a host and WA-S1 allows:
//   /                    at the host's /  (guest paths are the host's: the model's
//                         paths and the binary's output name the same files)
//   $BELAY_STATE_DIR     at itself, when it names a directory (the state's)
//   $TMPDIR              at itself, when set and a directory; else /tmp, when it is
//                         one (WA-S7: prune --dry-run's temporary directory)
// Nothing here was taken from test/wasi/ or src/: it is written from the WASI
// preview 1 interface as node:wasi exposes it (Node 24).
import { readFileSync, statSync } from 'node:fs';
import { basename } from 'node:path';
import { WASI } from 'node:wasi';

const [mod, ...args] = process.argv.slice(2);
if (!mod) {
    process.stderr.write('usage: node wasi.mjs MODULE.wasm [ARG...]\n');
    process.exit(2);
}
const isDir = (p) => { try { return statSync(p).isDirectory(); } catch { return false; } };
const preopens = { '/': '/' };
const state = process.env.BELAY_STATE_DIR;
if (state && state.startsWith('/') && isDir(state)) preopens[state] = state;
const tmp = process.env.TMPDIR;
if (tmp && tmp.startsWith('/') && isDir(tmp)) preopens[tmp] = tmp;
else if (isDir('/tmp')) preopens['/tmp'] = '/tmp';

const wasi = new WASI({
    version: 'preview1',
    args: [basename(mod, '.wasm'), ...args],
    env: { ...process.env },
    preopens,
    returnOnExit: true,
});
let code;
try {
    const module = await WebAssembly.compile(readFileSync(mod));
    const instance = await WebAssembly.instantiate(module, wasi.getImportObject());
    code = wasi.start(instance);
} catch (e) {
    process.stderr.write(`wasi.mjs: ${mod}: ${e && e.message ? e.message : e}\n`);
    code = 1;
}
process.exitCode = code ?? 0;
