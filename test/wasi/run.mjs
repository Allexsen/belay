// Runs belay.wasm under node:wasi (test/expect/platform-wasi.md).
//
//   node run.mjs [--wasm FILE] [--dir GUEST=HOST]... [--env K=V]... [--mem FILE]
//                [--zero-times] [--trace FILE] [--swap-on-open HOST=TARGET] [--stop-on-open NAME] -- ARGS...
//
// --dir      a preopened directory: HOST seen by belay at GUEST
// --env      an environment variable for belay (none is passed otherwise)
// --mem      write the module's memory size in bytes at exit (WA-S6)
// --zero-times  a host with no file clock: every atim, mtim, ctim reported 0 (WA-H3)
// --trace    append every fd_sync, fd_close, path_open (with its oflags and the fd it gave)
//            and path_filestat_get, one a line
// --swap-on-open HOST=TARGET  at the first path_open of a path ending in HOST's name, HOST
//            is replaced by a link to TARGET, just before the host opens it (WA-H4)
// --stop-on-open NAME  at the first path_open of a path ending in /NAME, the host ends the
//            instance there (a trap: the call throws), as a page stopping it would (WA-C7)
// The exit code is belay's, or 1 when the instance was ended.
import { WASI } from 'node:wasi';
import fs from 'node:fs';

const argv = process.argv.slice(2);
let wasm = new URL('../../build/wasm/belay.wasm', import.meta.url);
const preopens = {}, env = {};
let mem = null, zeroTimes = false, trace = null, swap = null, stop = null;
let i = 0;
for (; i < argv.length; i++) {
  const a = argv[i];
  if (a === '--') { i++; break; }
  if (a === '--wasm') wasm = argv[++i];
  else if (a === '--dir') { const v = argv[++i], k = v.indexOf('='); preopens[v.slice(0, k)] = v.slice(k + 1); }
  else if (a === '--env') { const v = argv[++i], k = v.indexOf('='); env[v.slice(0, k)] = v.slice(k + 1); }
  else if (a === '--mem') mem = argv[++i];
  else if (a === '--zero-times') zeroTimes = true;
  else if (a === '--trace') trace = argv[++i];
  else if (a === '--swap-on-open') { const v = argv[++i], k = v.indexOf('='); swap = [v.slice(0, k), v.slice(k + 1)]; }
  else if (a === '--stop-on-open') stop = '/' + argv[++i];
  else { process.stderr.write(`run.mjs: unknown option ${a}\n`); process.exit(2); }
}
const wasi = new WASI({ version: 'preview1', args: ['belay', ...argv.slice(i)], env, preopens, returnOnExit: true });
const imports = wasi.getImportObject();
const p1 = imports.wasi_snapshot_preview1;
let instance = null;
const FILESTAT_TIMES = [40, 48, 56];          // atim, mtim, ctim in a preview 1 filestat
const zero = (buf) => {
  const v = new DataView(instance.exports.memory.buffer);
  for (const off of FILESTAT_TIMES) v.setBigUint64(buf + off, 0n, true);
};
if (zeroTimes) {
  const fd = p1.fd_filestat_get, path = p1.path_filestat_get;
  p1.fd_filestat_get = (f, buf) => { const r = fd(f, buf); if (r === 0) zero(buf); return r; };
  p1.path_filestat_get = (f, fl, pp, pl, buf) => { const r = path(f, fl, pp, pl, buf); if (r === 0) zero(buf); return r; };
}
if (swap) {
  const name = '/' + swap[0].split('/').pop(), open = p1.path_open;
  p1.path_open = (dfd, dfl, pp, pl, ...rest) => {
    const path = Buffer.from(instance.exports.memory.buffer, pp, pl).toString();
    if (swap && ('/' + path).endsWith(name)) {
      fs.unlinkSync(swap[0]);
      fs.symlinkSync(swap[1], swap[0]);
      swap = null;
    }
    return open(dfd, dfl, pp, pl, ...rest);
  };
}
if (stop) {
  const open = p1.path_open;
  p1.path_open = (dfd, dfl, pp, pl, ...rest) => {
    const path = '/' + Buffer.from(instance.exports.memory.buffer, pp, pl).toString();
    if (path.endsWith(stop)) throw new Error(`run.mjs: the host ended the instance at ${path}`);
    return open(dfd, dfl, pp, pl, ...rest);
  };
}
if (trace) {
  const log = (s) => fs.appendFileSync(trace, s + '\n');
  const str = (p, l) => Buffer.from(instance.exports.memory.buffer, p, l).toString();
  const u32 = (p) => new DataView(instance.exports.memory.buffer).getUint32(p, true);
  const { path_open, path_filestat_get, fd_sync, fd_close } = p1;
  p1.path_open = (dfd, dfl, pp, pl, ofl, rb, ri, fdfl, out) => {
    const name = str(pp, pl), r = path_open(dfd, dfl, pp, pl, ofl, rb, ri, fdfl, out);
    log(`path_open ${dfd} ${ofl} ${name} -> ${r === 0 ? u32(out) : 'errno ' + r}`);
    return r;
  };
  p1.path_filestat_get = (f, fl, pp, pl, buf) => { log(`path_filestat_get ${f} ${str(pp, pl)}`); return path_filestat_get(f, fl, pp, pl, buf); };
  p1.fd_sync = (f) => { log(`fd_sync ${f}`); return fd_sync(f); };
  p1.fd_close = (f) => { log(`fd_close ${f}`); return fd_close(f); };
}
const module = await WebAssembly.compile(fs.readFileSync(wasm));
instance = await WebAssembly.instantiate(module, imports);
const rc = wasi.start(instance);
if (mem) fs.writeFileSync(mem, String(instance.exports.memory.buffer.byteLength) + '\n');
process.exitCode = rc;
