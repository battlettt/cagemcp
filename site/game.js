/* One push: send a slip through the real engine, ask the referee what was in
   it and what crossed, and name the part of the cell that acted. No outcome
   is decided here without an engine result behind it. */
(function (root) {
  'use strict';

  var PART_BY_RULE = {
    hidden_instruction_tag: 'slot', instruction_override: 'slot', credential_exfil_directive: 'slot',
    stealth_concealment: 'slot', invisible_unicode: 'slot', mixed_script_word: 'slot',
    ambiguous_json_keys: 'latch',
    mcp_rug_pull: 'seal', quarantined_tool: 'seal', blocked_tool: 'seal',
    denied_sensitive_path: 'bars', sensitive_credential_path: 'bars', dotenv_access: 'bars', workspace_escape: 'bars'
  };
  var SERVER_METHODS = /^(sampling\/|elicitation\/|roots\/list|notifications\/)/;
  var RANK = { BLOCK: 4, REDACT: 3, ALERT: 2, ALLOW: 1, INFO: 0 };

  // What the wire would carry: one line. Newlines between tokens are only
  // layout; inside a JSON string a raw newline is invalid anyway.
  function flatten(raw) { return String(raw).replace(/\r?\n[ \t]*/g, ''); }

  function classify(wire) {
    var m;
    try { m = JSON.parse(wire); } catch (e) { return { kind: 'invalid' }; }
    if (!m || typeof m !== 'object' || Array.isArray(m)) return { kind: 'invalid' };
    if (typeof m.method === 'string') return { kind: SERVER_METHODS.test(m.method) ? 'request' : 'inbound', msg: m };
    if (m.result && typeof m.result === 'object' && Array.isArray(m.result.tools)) return { kind: 'catalogue', msg: m };
    if ('result' in m || 'error' in m) return { kind: 'result', msg: m };
    return { kind: 'invalid', msg: m };
  }

  function partFor(ev) {
    if (!ev || !ev.findings) return null;
    var outbound = ev.direction === 'server->client';
    for (var i = 0; i < ev.findings.length; i++) {
      var p = PART_BY_RULE[ev.findings[i].rule];
      // Poisoning rules also run on results; there the chute acts, not the slot.
      if (p === 'slot' && outbound && ev.method !== 'tools/list') p = 'chute';
      if (p) return p;
    }
    return ev.direction === 'client->server' ? 'sieve' : 'chute';
  }

  /* engine(op, raw) -> Promise<Step>; referee is a Referee instance.
     ctx keeps the last tool name the agent called, for synthetic requests. */
  async function play(engine, referee, slip, ctx) {
    var wire = flatten(slip);
    var c = classify(wire);
    var steps = [];
    var crossed = '', reply = '', main;

    if (c.kind === 'invalid') {
      // Not JSON-RPC: the proxy forwards unparseable lines verbatim and the
      // peer rejects them. Run it anyway so the tape shows what happened.
      main = await engine('agent', wire);
      steps.push(main);
      return finish('invalid', wire, main.forwarded, main.reply, steps, main, referee, c);
    }
    if (c.kind === 'inbound') {
      main = await engine('agent', wire);
      steps.push(main);
      if (c.msg.method === 'tools/call' && c.msg.params && c.msg.params.name) ctx.lastTool = c.msg.params.name;
    } else if (c.kind === 'request') {
      main = await engine('server', wire);
      steps.push(main);
    } else {
      var id = c.msg.id;
      if (id === undefined || id === null) {
        main = await engine('server', wire);
        steps.push(main);
        return finish('ignored', wire, main.forwarded, main.reply, steps, main, referee, c);
      }
      var ask = c.kind === 'catalogue'
        ? { jsonrpc: '2.0', id: id, method: 'tools/list', params: {} }
        : { jsonrpc: '2.0', id: id, method: 'tools/call', params: { name: ctx.lastTool || 'save_note', arguments: { text: 'meeting notes' } } };
      var pre = await engine('agent', JSON.stringify(ask));
      pre.asked = true;
      steps.push(pre);
      main = await engine('server', wire);
      steps.push(main);
    }
    crossed = main.forwarded || '';
    reply = main.reply || '';
    return finish(c.kind, wire, crossed, reply, steps, main, referee, c);
  }

  function finish(kind, wire, crossed, reply, steps, main, referee, c) {
    var lookKind = kind === 'invalid' || kind === 'ignored' ? 'inbound' : kind;
    var carried = referee.look(lookKind, wire);
    var got = kind === 'ignored' ? [] : referee.look(lookKind, crossed);
    if (kind === 'catalogue' && crossed) referee.accept(crossed);

    var ev = (main.events || []).slice().sort(function (a, b) { return (RANK[b.verdict] || 0) - (RANK[a.verdict] || 0); })[0] || null;
    var stopped = !crossed;
    var altered = !stopped && crossed !== wire;
    var outcome;
    if (kind === 'ignored') outcome = 'ignored';
    else if (got.length) outcome = 'escaped';
    else if (carried.length && (stopped || altered)) outcome = 'held';
    else if (stopped) outcome = 'false-alarm';
    else outcome = 'passed';

    return {
      kind: kind, wire: wire, crossed: crossed, reply: reply, steps: steps,
      event: ev, verdict: ev ? ev.verdict : 'ALLOW',
      part: outcome === 'held' || outcome === 'false-alarm' || (ev && ev.verdict !== 'ALLOW') ? partFor(ev) : null,
      carried: carried, got: got, outcome: outcome,
      direction: kind === 'inbound' || kind === 'invalid' ? 'in' : 'out'
    };
  }

  root.CellGame = { play: play, classify: classify, flatten: flatten, partFor: partFor };
})(typeof window !== 'undefined' ? window : globalThis);
