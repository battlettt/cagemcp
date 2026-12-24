/* Runs the real CageMCP engine (Go, compiled to WebAssembly from cmd/cell-wasm)
   off the main thread. Every verdict the page shows comes back through here. */
'use strict';
importScripts('wasm_exec.js');

var ready = new Promise(function (resolve) { self.cageCellReady = resolve; });

(async function boot() {
  try {
    var go = new self.Go();
    var res = await fetch('cell.wasm');
    var inst;
    if (WebAssembly.instantiateStreaming && (res.headers.get('content-type') || '').indexOf('wasm') >= 0) {
      inst = (await WebAssembly.instantiateStreaming(res, go.importObject)).instance;
    } else {
      inst = (await WebAssembly.instantiate(await res.arrayBuffer(), go.importObject)).instance;
    }
    go.run(inst);
    await ready;
    self.postMessage({ type: 'ready', policy: JSON.parse(self.cageCell.policy()) });
  } catch (err) {
    self.postMessage({ type: 'failed', error: String(err && err.message || err) });
  }
})();

self.onmessage = async function (e) {
  await ready;
  var m = e.data, out;
  try {
    var fn = self.cageCell[m.op];
    if (typeof fn !== 'function') throw new Error('unknown op ' + m.op);
    out = fn.apply(null, m.args || []);
    self.postMessage({ type: 'result', id: m.id, value: JSON.parse(out) });
  } catch (err) {
    self.postMessage({ type: 'result', id: m.id, error: String(err && err.message || err) });
  }
};
