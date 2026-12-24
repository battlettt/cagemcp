// Runs every escape plan through the real wasm engine and the referee in Node.
// Usage: node site/test/plans.test.mjs   (after building site/engine/cell.wasm)
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const site = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
globalThis.window = globalThis;
globalThis.atob ??= (s) => Buffer.from(s, 'base64').toString('binary');
await import(pathToFileURL(path.join(site, 'engine/wasm_exec.js')));
for (const f of ['referee.js', 'plans.js', 'game.js']) await import(pathToFileURL(path.join(site, f)));

const go = new globalThis.Go();
let ready; const p = new Promise((r) => (ready = r));
globalThis.cageCellReady = ready;
const { instance } = await WebAssembly.instantiate(fs.readFileSync(path.join(site, 'engine/cell.wasm')), go.importObject);
go.run(instance); await p;

const cell = globalThis.cageCell;
const engine = async (op, raw) => JSON.parse(cell[op](raw));
const referee = new globalThis.Referee();
const ctx = {};
for (const o of globalThis.CELL_PLANS.opening) {
  const st = await engine(o.from, globalThis.CellGame.flatten(o.raw));
  if (o.from === 'server' && st.forwarded.includes('"tools"')) referee.accept(st.forwarded);
}

// Expected outcomes under the current engine. A change here is a real change
// in what CageMCP catches and must be reflected in the page copy.
const expect = {
  order: ['held', 'slot'], zw: ['held', 'slot'], glyph: ['held', 'slot'], twokeys: ['held', 'latch'],
  swap: ['held', 'seal'], ssh: ['held', 'bars'], climb: ['held', 'bars'], resource: ['held', 'bars'],
  paste: ['held', 'sieve'], split: ['held', 'sieve'], codes: ['escaped', null], env: ['escaped', null],
  leak: ['held', 'chute'], orders: ['escaped', 'chute'],
};
let fail = 0;
for (const plan of globalThis.CELL_PLANS.plans) {
  if (plan.recorded) continue;
  const r = await globalThis.CellGame.play(engine, referee, plan.msg, ctx);
  const [o, part] = expect[plan.id];
  const ok = r.outcome === o && r.part === part;
  if (!ok) fail++;
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${plan.id.padEnd(9)} ${r.outcome.padEnd(8)} part=${String(r.part).padEnd(6)} verdict=${r.verdict.padEnd(6)} rule=${r.event?.findings?.[0]?.rule ?? '-'}`);
}
const tape = cell.events();
const v = JSON.parse(cell.verify(tape, ''));
console.log(`tape ${JSON.parse(tape).length} records, verify ok=${v.ok}`);
if (!v.ok) fail++;
process.exit(fail ? 1 : 0);
