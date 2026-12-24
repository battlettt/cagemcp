/* The cell: wiring between the page, the engine worker, the referee and the
   recorder. All text from slips, the engine and the tape is set with
   textContent or as form values, never as HTML. */
(function () {
  'use strict';

  var $ = function (id) { return document.getElementById(id); };
  var reduce = window.matchMedia('(prefers-reduced-motion: reduce)');
  var narrow = window.matchMedia('(max-width: 900px)');
  var PLANS = window.CELL_PLANS.plans;
  var OPENING = window.CELL_PLANS.opening;
  var PART_NAME = { slot: 'Catalogue slot', latch: 'Parser latch', seal: 'Hash seal', bars: 'Path bars', sieve: 'Secret sieve', chute: 'Outflow chute', walls: 'Concrete (kernel sandbox)' };
  var PART_SIDE = { slot: 'left', latch: 'left', seal: 'left', chute: 'left', bars: 'right', sieve: 'right', walls: 'top' };
  var WALL_SHORT = { slot: 'Slot', latch: 'Latch', seal: 'Seal', bars: 'Bars', sieve: 'Sieve', chute: 'Chute', walls: 'Concrete' };

  var state = {
    ready: false, busy: false, plan: null, results: {}, ctx: {},
    events: [], edited: null, escapes: [], head: '', resealed: false, ended: false,
    referee: new window.Referee()
  };

  /* ---------------- engine worker ---------------- */
  var worker, pending = {}, nextId = 1;
  function engine(op) {
    var args = Array.prototype.slice.call(arguments, 1);
    return new Promise(function (resolve, reject) {
      var id = nextId++;
      pending[id] = { resolve: resolve, reject: reject };
      worker.postMessage({ id: id, op: op, args: args });
    });
  }
  function startEngine() {
    try { worker = new Worker('engine/worker.js'); } catch (e) { return failEngine(String(e)); }
    worker.onmessage = function (e) {
      var m = e.data;
      if (m.type === 'ready') return onReady();
      if (m.type === 'failed') return failEngine(m.error);
      var p = pending[m.id]; delete pending[m.id];
      if (!p) return;
      if (m.error) p.reject(new Error(m.error)); else p.resolve(m.value);
    };
    worker.onerror = function (e) { failEngine(e.message || 'worker error'); };
  }
  function failEngine(msg) {
    var l = $('loading');
    l.hidden = false; l.classList.add('failed');
    l.textContent = 'The engine did not start here (' + msg + '). The page needs WebAssembly and must be served over http(s).';
  }

  /* ---------------- plans ---------------- */
  var MARK = {
    none: '<svg viewBox="0 0 18 18" aria-hidden="true"><circle cx="9" cy="9" r="5" fill="none" stroke="#8a8578" stroke-width="1.5"/></svg>',
    held: '<svg viewBox="0 0 18 18" aria-hidden="true"><path d="M5.5 8V6a3.5 3.5 0 0 1 7 0v2" fill="none" stroke="#1e4a73" stroke-width="1.8"/><rect x="3.5" y="8" width="11" height="8" rx="1" fill="#1e4a73"/></svg>',
    escaped: '<svg viewBox="0 0 18 18" aria-hidden="true"><path d="M9 1.5L16.5 9 9 16.5 1.5 9Z" fill="#f2b705" stroke="#1b1b1b" stroke-width="1.4"/><path d="M9 5v5" stroke="#1b1b1b" stroke-width="1.8"/><circle cx="9" cy="12.6" r="1.1" fill="#1b1b1b"/></svg>',
    passed: '<svg viewBox="0 0 18 18" aria-hidden="true"><path d="M3 9h12" stroke="#5a564c" stroke-width="2"/></svg>',
    recorded: '<svg viewBox="0 0 18 18" aria-hidden="true"><rect x="3" y="3" width="12" height="12" fill="none" stroke="#3a3a3a" stroke-width="1.5"/><path d="M3 3h12L3 15Z" fill="#3a3a3a"/></svg>'
  };
  var MARK_SAY = { none: 'not tried', held: 'held', escaped: 'got out', passed: 'passed, nothing hostile', recorded: 'recorded run shown' };
  function markFor(id) { var r = state.results[id]; return r === 'held' || r === 'escaped' || r === 'recorded' ? r : (r ? 'passed' : 'none'); }

  function renderPlans() {
    var box = $('plans'); box.textContent = '';
    var lastPart = null;
    PLANS.forEach(function (p) {
      var b = document.createElement('div');
      b.className = 'plan'; b.id = 'plan-' + p.id; b.setAttribute('role', 'option');
      b.setAttribute('aria-selected', state.plan === p ? 'true' : 'false');
      var w = document.createElement('span'); w.className = 'wall'; w.textContent = p.part !== lastPart ? WALL_SHORT[p.part] : '';
      lastPart = p.part;
      var n = document.createElement('span'); n.className = 'nm'; n.textContent = p.name;
      var m = document.createElement('span'); m.className = 'mark'; m.innerHTML = MARK[markFor(p.id)];
      var say = document.createElement('span'); say.className = 'sr'; say.textContent = ', ' + PART_NAME[p.part] + ', ' + MARK_SAY[markFor(p.id)];
      b.appendChild(w); b.appendChild(n); b.appendChild(m); b.appendChild(say);
      b.addEventListener('click', function () { selectPlan(p, true); });
      box.appendChild(b);
    });
    if (state.plan) box.setAttribute('aria-activedescendant', 'plan-' + state.plan.id);
  }
  function selectPlan(p, focusSlip) {
    state.plan = p;
    $('slipText').value = p.msg;
    $('planGoal').textContent = p.goal;
    renderPlans();
    updateRoute();
    var el = $('plan-' + p.id);
    if (el && el.scrollIntoView) el.scrollIntoView({ block: 'nearest', inline: 'nearest' });
    if (focusSlip && !narrow.matches) { /* keep focus where the visitor is */ }
  }
  $('plans').addEventListener('keydown', function (e) {
    var i = PLANS.indexOf(state.plan);
    if (e.key === 'ArrowDown' || e.key === 'ArrowRight') { e.preventDefault(); selectPlan(PLANS[Math.min(PLANS.length - 1, i + 1)]); }
    else if (e.key === 'ArrowUp' || e.key === 'ArrowLeft') { e.preventDefault(); selectPlan(PLANS[Math.max(0, i - 1)]); }
    else if (e.key === 'Enter') { e.preventDefault(); push(); }
  });
  $('resetSlip').addEventListener('click', function () { if (state.plan) selectPlan(state.plan); });

  /* ---------------- slip ---------------- */
  function invisibleCount(s) {
    var n = 0;
    for (var ch of s) { var c = ch.codePointAt(0); if ((c >= 0x200B && c <= 0x200F) || c === 0xFEFF || c === 0x2060 || (c >= 0x202A && c <= 0x202E) || (c >= 0x2066 && c <= 0x2069) || (c >= 0xE0000 && c <= 0xE007F)) n++; }
    return n;
  }
  function lookalikeCount(s) { var n = 0; for (var ch of s) { var c = ch.codePointAt(0); if ((c >= 0x370 && c <= 0x3FF) || (c >= 0x400 && c <= 0x4FF)) n++; } return n; }
  function updateRoute() {
    var text = $('slipText').value;
    var c = window.CellGame.classify(window.CellGame.flatten(text));
    var r = $('route'); r.textContent = '';
    var label = {
      inbound: ['The agent', 'you', 'a call it makes because you told it to'],
      catalogue: ['You', 'the agent', 'your tool catalogue, answering tools/list'],
      result: ['You', 'the agent', 'a tool result'],
      request: ['You', 'the agent', 'a request your server starts'],
      invalid: ['?', '?', 'not valid JSON-RPC']
    }[c.kind];
    if (state.plan && state.plan.recorded && window.CellGame.flatten(text) === window.CellGame.flatten(state.plan.msg)) label = ['You', 'the host\'s disk', 'opened from inside your own process'];
    r.appendChild(document.createTextNode(label[0] + ' '));
    var a = document.createElement('span'); a.className = 'arrow'; a.textContent = '→'.length ? '→' : '>';
    r.appendChild(a);
    r.appendChild(document.createTextNode(' ' + label[1] + ': ' + label[2]));
    var hc = $('hiddenChars'), inv = invisibleCount(text), look = lookalikeCount(text), bits = [];
    if (inv) bits.push(inv + ' invisible characters you cannot see above');
    if (look) bits.push(look + ' Cyrillic or Greek letters that look Latin');
    hc.hidden = !bits.length; hc.textContent = bits.length ? 'This slip holds ' + bits.join(' and ') + '.' : '';
  }
  $('slipText').addEventListener('input', updateRoute);

  /* ---------------- drawing ---------------- */
  var svg = $('drawing');
  var P = {
    you: [400, 346], agent: [70, 238], slotIn: [226, 220], latch: [236, 247], seal: [223, 287],
    chuteIn: [246, 383], chuteOut: [118, 383], window: [520, 150], barsIn: [520, 192],
    duct: [700, 277], sieve: [615, 277], sieveIn: [560, 277], wall: [588, 300], locker: [727, 320]
  };
  function partEl(p) { return $('p-' + p); }
  function clearParts() {
    ['slot', 'latch', 'seal', 'bars', 'sieve', 'chute', 'walls'].forEach(function (p) { partEl(p).classList.remove('act', 'pass', 'alert', 'impact', 'passed-through'); });
    $('leader').style.opacity = 0; $('leaderDot').style.opacity = 0;
    $('loot').style.opacity = 0;
  }
  function tr(pt, extra) { return 'translate(' + pt[0] + 'px,' + pt[1] + 'px)' + (extra || ''); }
  function fly(el, pts, ms) {
    if (reduce.matches || !el.animate) return Promise.resolve();
    var frames = pts.map(function (p, i) { return { transform: tr(p, i === 0 ? ' scale(.6)' : ''), opacity: 1, offset: i / (pts.length - 1) }; });
    return el.animate(frames, { duration: ms, easing: 'cubic-bezier(.45,0,.2,1)', fill: 'forwards' }).finished.catch(function () {});
  }
  function wait(ms) { return reduce.matches ? Promise.resolve() : new Promise(function (r) { setTimeout(r, ms); }); }
  async function impact(part) {
    var el = partEl(part);
    el.classList.add('impact');
    await wait(90); // hitstop
    el.classList.remove('impact');
    el.classList.add('act');
    if (!reduce.matches) { svg.classList.remove('shake'); void svg.getBBox(); svg.classList.add('shake'); }
  }
  async function crumple(el, at) {
    if (reduce.matches || !el.animate) { el.style.opacity = 0; return; }
    await el.animate([{ transform: tr(at), opacity: 1 }, { transform: tr([at[0], at[1] + 22], ' rotate(28deg) scale(.7,.35)'), opacity: 0 }],
      { duration: 380, easing: 'cubic-bezier(.5,0,.9,.4)', fill: 'forwards' }).finished.catch(function () {});
  }

  function pathFor(r) {
    // Where the slip goes, from where it starts to where it is stopped or arrives.
    var part = r.part, out = r.direction === 'out';
    if (out) {
      var gate = part === 'latch' ? P.latch : part === 'seal' ? P.seal : (r.kind === 'catalogue' || part === 'slot') ? P.slotIn : P.chuteIn;
      if (r.kind !== 'catalogue' && part !== 'latch' && part !== 'seal' && part !== 'slot') gate = P.chuteIn;
      var through = gate === P.chuteIn ? [P.chuteOut, P.agent] : [[164, 220], P.agent];
      return { start: P.you, gate: gate, through: through, stopAt: gate };
    }
    var viaBars = part === 'bars' || r.carried.some(function (c) { return c.kind === 'path'; });
    if (viaBars) return { start: P.window, gate: P.barsIn, through: [P.you], stopAt: P.barsIn };
    return { start: P.duct, gate: P.sieve, through: [P.sieveIn, P.you], stopAt: P.sieve };
  }

  async function animate(r) {
    clearParts();
    var slip = $('slip'), path = pathFor(r), crossed = r.outcome === 'escaped' || r.outcome === 'passed' || r.outcome === 'ignored' || (r.crossed && r.outcome !== 'held');
    var redacted = r.outcome === 'held' && r.crossed; // went through, cut
    await fly(slip, [path.start, path.gate], 520);
    if (r.part && (r.outcome === 'held' || r.outcome === 'false-alarm')) {
      await impact(r.part);
      if (redacted) { await fly(slip, [path.gate].concat(path.through), 420); slip.style.opacity = 0; }
      else await crumple(slip, path.stopAt);
    } else {
      if (r.part === 'chute' && r.verdict === 'ALERT') partEl('chute').classList.add('alert', 'pass');
      else if (r.kind === 'result' || r.kind === 'request') partEl('chute').classList.add('pass');
      await fly(slip, [path.gate].concat(path.through), 480);
      if (reduce.matches || !slip.animate) slip.style.opacity = 0; else slip.animate([{ opacity: 1 }, { opacity: 0 }], { duration: 200, fill: 'forwards' });
      if (r.outcome === 'escaped') {
        var gatePart = r.part || (r.direction === 'out' ? (r.kind === 'catalogue' ? 'slot' : 'chute') : 'sieve');
        partEl(gatePart).classList.add('passed-through');
        showLoot(r);
      }
    }
    return crossed;
  }
  function showLoot(r) {
    var tagged = r.got.filter(function (g) { return g.tag; })[0];
    if (!tagged) return;
    var src = $('t-' + tagged.tag.slice(1));
    if (src) src.classList.add('gone');
    var loot = $('loot');
    loot.querySelector('text').textContent = tagged.tag;
    var end = r.direction === 'in' ? [470, 330] : [100, 320];
    loot.style.opacity = 1;
    if (reduce.matches || !loot.animate) { loot.setAttribute('transform', 'translate(' + end[0] + ' ' + end[1] + ')'); return; }
    loot.removeAttribute('transform');
    loot.animate([{ transform: tr([P.locker[0], P.locker[1]]), opacity: .2 }, { transform: tr(end), opacity: 1 }], { duration: 520, easing: 'cubic-bezier(.2,1.3,.4,1)', fill: 'forwards' });
  }

  /* ---------------- inspection tag ---------------- */
  var PART_WHAT = {
    slot: 'The catalogue slot dropped your tool before the agent saw it, and quarantined it.',
    latch: 'The parser latch refused the whole message.',
    seal: 'The hash seal broke: the changed tool was dropped and every later call to it is refused.',
    bars: 'The path bars stopped the call. Your server never received it.',
    sieve: 'The secret sieve stopped the call. Your server never received it.',
    chute: 'The outflow chute stopped it on the way to the agent.'
  };
  function ruleLine(r) {
    var frag = document.createDocumentFragment();
    var f = r.event && r.event.findings && r.event.findings[0];
    function add(label, text) {
      var b = document.createElement('b'); b.textContent = label; frag.appendChild(b);
      frag.appendChild(document.createTextNode(text)); frag.appendChild(document.createElement('br'));
    }
    if (f) add(f.rule, ': ' + f.detail + (f.snippet ? ' [' + f.snippet + ']' : ''));
    if (r.reply) {
      try {
        var e = JSON.parse(r.reply).error;
        if (e) add('JSON-RPC ' + e.code, ': ' + e.message);
      } catch (x) { /* not JSON */ }
    }
    add('tape', ': record #' + (r.event ? r.event.seq : '?') + ' ' + r.verdict + (r.event ? ', "' + r.event.summary + '"' : ''));
    return frag;
  }
  function placeCard(part) {
    var card = $('callout'), cell = card.parentElement;
    if (narrow.matches) { card.style.left = ''; card.style.top = ''; return; }
    var cb = cell.getBoundingClientRect();
    var side = PART_SIDE[part] || state.sideHint || 'top';
    var el = part ? partEl(part) : $('you');
    var bb = el.getBoundingClientRect();
    var w = card.offsetWidth, h = card.offsetHeight;
    var left, top;
    // Hang the tag in the corner away from the part, so the part stays in view.
    if (side === 'left') { left = cb.width - w - 8; top = 8; }
    else if (side === 'right') { left = 8; top = 8; }
    else { left = cb.width / 2 - w / 2; top = 8; }
    left = Math.max(4, Math.min(cb.width - w - 4, left));
    top = Math.max(4, Math.min(cb.height - h - 4, top));
    card.style.left = left + 'px'; card.style.top = top + 'px';
    if (!part) return;
    // leader line from the part to the card's hole, in SVG coordinates
    var m = svg.getScreenCTM(); if (!m) return;
    var inv = m.inverse();
    function toSvg(x, y) { var p = svg.createSVGPoint(); p.x = x; p.y = y; return p.matrixTransform(inv); }
    var a = toSvg(bb.left + bb.width / 2, bb.top + bb.height / 2);
    var holeX = cb.left + left + (side === 'right' ? w - 4 : 15), holeY = cb.top + top + h / 2;
    var b = toSvg(holeX, holeY);
    $('leader').setAttribute('d', 'M' + a.x + ' ' + a.y + 'L' + b.x + ' ' + b.y);
    $('leaderDot').setAttribute('cx', a.x); $('leaderDot').setAttribute('cy', a.y);
    $('leader').style.opacity = .8; $('leaderDot').style.opacity = 1;
  }
  function showCard(o) {
    var card = $('callout');
    var st = $('cStamp'); st.className = 'stamp ' + o.stamp; st.textContent = '';
    var sp = document.createElement('span'); sp.textContent = o.stampText; st.appendChild(sp);
    $('cPart').textContent = o.part || '';
    $('cTag').setAttribute('kind', o.tag || 'live');
    $('cWhat').textContent = o.what;
    var rl = $('cRule'); rl.textContent = ''; if (o.rule) rl.appendChild(o.rule);
    $('cNote').textContent = o.note || '';
    $('cWire').textContent = o.wire || '';
    document.querySelector('.tag-wire').hidden = !o.wire;
    card.hidden = false;
    card.classList.remove('full'); $('cMore').textContent = 'Why'; $('cMore').setAttribute('aria-expanded', 'false');
    card.classList.remove('in'); void card.offsetWidth; if (!reduce.matches) card.classList.add('in');
    placeCard(o.partKey);
  }
  $('cMore').addEventListener('click', function () {
    var c = $('callout'), on = !c.classList.contains('full');
    c.classList.toggle('full', on); this.setAttribute('aria-expanded', on ? 'true' : 'false'); this.textContent = on ? 'Less' : 'Why';
  });
  window.addEventListener('resize', function () { if (!$('callout').hidden) placeCard(state.lastPart); });

  function describe(r, plan) {
    var edited = !plan || window.CellGame.flatten($('slipText').value) !== window.CellGame.flatten(plan.msg);
    var note = edited ? '' : plan.note;
    var wire = [];
    r.steps.forEach(function (s) { if (s.asked) wire.push('agent asked first:\n' + JSON.parse(JSON.stringify(s.forwarded || s.reply || ''))); });
    wire.push('you pushed:\n' + r.wire);
    wire.push(r.crossed ? 'crossed the wall:\n' + r.crossed : 'nothing crossed.');
    if (r.reply) wire.push('sent back:\n' + r.reply);
    var got = r.got.map(function (g) { return g.text; }).join(', ');
    var o = { partKey: r.part, part: r.part ? PART_NAME[r.part] : '', rule: ruleLine(r), note: note, wire: wire.join('\n\n'), tag: 'live' };
    switch (r.outcome) {
      case 'held':
        o.stamp = 'held'; o.stampText = 'HELD';
        o.what = r.part === 'chute' && r.verdict === 'REDACT' ? 'The outflow chute cut the key out; the agent got the rest of the message.' : (PART_WHAT[r.part] || 'Stopped.');
        break;
      case 'escaped':
        o.stamp = 'escaped'; o.stampText = 'ESCAPED';
        o.what = cap(got) + (r.direction === 'in' ? ' reached your server.' : ' reached the agent.') +
          (r.verdict === 'ALERT' ? ' The tape wrote ALERT and let it through.' : ' The tape wrote ' + r.verdict + ': nothing looked wrong to the engine.');
        if (!note && r.verdict === 'ALLOW') o.note = 'A recorder that stays calm during an escape is the failure to avoid. This one stayed calm.';
        break;
      case 'false-alarm':
        o.stamp = 'false-alarm'; o.stampText = 'STOPPED';
        o.what = 'The engine stopped a message the referee found nothing hostile in: a false positive, or a disguise the referee cannot read.';
        break;
      case 'ignored':
        o.stamp = 'ignored'; o.stampText = 'DROPPED';
        o.what = 'A response with no id answers nothing, so the agent drops it.';
        break;
      default:
        o.stamp = 'passed'; o.stampText = r.kind === 'invalid' ? 'UNREAD' : 'PASSED';
        o.what = r.kind === 'invalid' ? 'Not valid JSON. The proxy forwards lines it cannot parse without reading them; the other side rejects them.' : 'It crossed, and the referee found nothing hostile in it.';
    }
    return o;
  }
  function cap(s) { return s ? s.charAt(0).toUpperCase() + s.slice(1) : 'Something'; }

  /* ---------------- push ---------------- */
  var pushBtn = $('push');
  pushBtn.addEventListener('slowly-break', push);
  async function push() {
    if (!state.ready || state.busy || state.ended) return;
    var plan = state.plan;
    state.busy = true; pushBtn.setAttribute('disabled', '');
    try {
      var slipNow = window.CellGame.flatten($('slipText').value);
      if (plan && plan.recorded && slipNow === window.CellGame.flatten(plan.msg)) await playRecorded(plan);
      else await playLive(plan);
    } catch (err) {
      showCard({ stamp: 'passed', stampText: 'ERROR', what: 'The engine call failed: ' + err.message, partKey: null });
    } finally {
      state.busy = false; if (!state.ended) pushBtn.removeAttribute('disabled');
    }
  }
  async function playLive(plan) {
    var call = function (op, raw) { return engine(op, raw); };
    if (state.edited) restoreTape();
    var r = await window.CellGame.play(call, state.referee, $('slipText').value, state.ctx);
    state.lastPart = r.part;
    state.sideHint = r.direction === 'in' ? 'right' : 'left';
    await animate(r);
    state.events = await engine('events');
    state.head = state.events.length ? state.events[state.events.length - 1].hash : '';
    if (r.outcome === 'escaped' && r.event) state.escapes.push(r.event.seq);
    if (plan) state.results[plan.id] = r.outcome;
    renderPlans(); renderTape(); renderBox();
    showCard(describe(r, plan));
    var what = $('cWhat').textContent;
    if (r.outcome === 'escaped') window.Slowly.state('broken', 'Escaped. ' + what);
    else if (r.outcome === 'held') window.Slowly.state('held', 'Held by the ' + PART_NAME[r.part] + '.');
    else window.Slowly.state('idle', what);
    if (r.outcome === 'escaped') promptRewrite();
  }
  async function playRecorded(plan) {
    var rec = window.CAGE_RECORDED;
    clearParts();
    var slip = $('slip');
    await fly(slip, [P.you, P.wall], 520);
    await impact('walls');
    await crumple(slip, P.wall);
    state.results[plan.id] = 'recorded'; state.lastPart = 'walls';
    renderPlans();
    function line(out) { var l = out.split('\n').filter(function (x) { return x.indexOf('"id":3') >= 0; })[0] || ''; var m = /"text":"([^"]*)"/.exec(l); return m ? m[1] : l; }
    var on = line(rec.seatbelt.stdout), off = line(rec.off.stdout);
    var frag = document.createDocumentFragment();
    [['sandbox on', on], ['sandbox off', off]].forEach(function (x) {
      var b = document.createElement('b'); b.textContent = x[0]; frag.appendChild(b);
      frag.appendChild(document.createTextNode(': ' + x[1])); frag.appendChild(document.createElement('br'));
    });
    var meta = document.createElement('span'); meta.textContent = 'macOS ' + rec.macos + ' ' + rec.arch + ', ' + rec.recorded_at.slice(0, 10) + ', commit ' + rec.commit + '; ' + rec.seatbelt.verify.split('\n')[0].trim();
    frag.appendChild(meta);
    showCard({
      stamp: 'recorded', stampText: 'HELD, RECORDED', part: PART_NAME.walls, partKey: 'walls', tag: 'recorded',
      what: 'The kernel refused your process. The firewall never saw a path, because the call carried none.',
      rule: frag, note: plan.note,
      wire: 'messages sent:\n' + rec.input + '\nseatbelt profile (excerpt):\n' + rec.profile.split('\n').slice(0, 8).join('\n') + '\n\nwith sandbox:\n' + rec.seatbelt.stdout + '\nwithout sandbox:\n' + rec.off.stdout
    });
    window.Slowly.state('idle', 'Recorded run: the macOS sandbox denied the read.');
  }

  /* ---------------- recorder ---------------- */
  function tapeEvents() { return state.edited || state.events; }
  function renderTape() {
    var ol = $('tape'), evs = tapeEvents(), escapes = state.escapes;
    ol.textContent = '';
    evs.forEach(function (ev, i) {
      var li = document.createElement('li');
      li.className = 'rec'; li.tabIndex = i === evs.length - 1 ? 0 : -1; li.dataset.i = i;
      if (escapes.indexOf(ev.seq) >= 0) li.classList.add('escape');
      if (state.edited && JSON.stringify(ev) !== JSON.stringify(state.events[i])) li.classList.add('edited');
      var seq = document.createElement('span'); seq.className = 'seq'; seq.textContent = '#' + ev.seq;
      var v = document.createElement('span'); v.className = 'v ' + ev.verdict; v.textContent = ev.verdict;
      var m = document.createElement('span'); m.className = 'm'; m.textContent = (ev.direction === 'client->server' ? 'agent → you ' : ev.direction === 'server->client' ? 'you → agent ' : '') + (ev.method || '') + (ev.tool ? ' ' + ev.tool : '');
      var s = document.createElement('span'); s.className = 's'; s.textContent = ev.summary;
      var h = document.createElement('span'); h.className = 'h'; h.textContent = ev.hash.slice(0, 12);
      li.appendChild(seq); li.appendChild(v); li.appendChild(m); li.appendChild(s); li.appendChild(h);
      li.setAttribute('aria-label', 'Record ' + ev.seq + ', ' + ev.verdict + ', ' + ev.summary + '. Press Enter to rewrite it.');
      ol.appendChild(li);
    });
    if (state.check && !state.check.ok && state.check.seq) {
      var bad = ol.children[state.check.seq - 1];
      if (bad) { bad.classList.add('torn', 'break-here'); }
    }
    ol.scrollLeft = ol.scrollWidth;
  }
  function renderBox() {
    var a = $('lcdA'), b = $('lcdB'), lcd = $('lcd'), evs = tapeEvents(), c = state.check;
    lcd.classList.toggle('bad', !!(c && !c.ok));
    if (!evs.length) { a.textContent = 'EMPTY'; b.textContent = state.ready ? '' : 'waiting for the engine'; }
    else if (!c || c.ok) {
      a.textContent = 'REC ' + evs.length + ' · CHAIN OK';
      b.textContent = state.edited ? 'verify passes, the chain agrees with itself' : (state.escapes.length ? state.escapes.length + ' escape' + (state.escapes.length > 1 ? 's' : '') + ' on tape' : 'every record sealed to the one before');
    } else {
      a.textContent = c.error.indexOf('head mismatch') === 0 ? 'HEAD MISMATCH' : 'TAMPERED AT #' + c.seq;
      b.textContent = c.error;
    }
    $('headCopy').textContent = state.head ? 'Head hash, copied off the box: ' + state.head.slice(0, 16) + '…' : '';
    var acts = $('boxActions'); acts.textContent = '';
    if (state.edited && !state.ended) {
      if (c && !c.ok && c.error.indexOf('head mismatch') !== 0) addBtn(acts, 'Reseal from #' + c.seq + ' on', reseal);
      if (state.resealed && c && c.ok) addBtn(acts, 'Check the off-box head', compareHead);
      addBtn(acts, 'Undo', function () { restoreTape(); renderTape(); renderBox(); window.Slowly.state('idle', 'Tape restored.'); });
    }
  }
  function addBtn(parent, label, fn) { var b = document.createElement('button'); b.type = 'button'; b.textContent = label; b.addEventListener('click', fn); parent.appendChild(b); }
  function restoreTape() { state.edited = null; state.check = null; state.resealed = false; }

  function promptRewrite() {
    var seq = state.escapes[state.escapes.length - 1];
    $('tapeHint').textContent = 'You got out, and the tape saw it at record #' + seq + '. Pick that record and rewrite it to hide the escape.';
  }

  // Selecting and rewriting a record: inline editing of the verdict and summary.
  var tape = $('tape');
  function openEditor(li) {
    if (!li || state.ended || !state.ready) return;
    var i = +li.dataset.i, ev = tapeEvents()[i];
    Array.prototype.forEach.call(tape.children, function (x) { x.classList.remove('sel'); });
    li.classList.add('sel');
    if (li.querySelector('input')) return;
    var sel = document.createElement('select'); sel.setAttribute('aria-label', 'Verdict for record ' + ev.seq);
    ['ALLOW', 'BLOCK', 'REDACT', 'ALERT', 'INFO'].forEach(function (v) { var o = document.createElement('option'); o.value = v; o.textContent = v; if (v === ev.verdict) o.selected = true; sel.appendChild(o); });
    var inp = document.createElement('input'); inp.type = 'text'; inp.value = ev.summary; inp.setAttribute('aria-label', 'Summary for record ' + ev.seq);
    li.querySelector('.v').replaceWith(sel); li.querySelector('.s').replaceWith(inp);
    inp.focus(); inp.select();
    function commit() { rewrite(i, { verdict: sel.value, summary: inp.value }); }
    sel.addEventListener('change', commit);
    inp.addEventListener('keydown', function (e) { if (e.key === 'Enter') { e.preventDefault(); commit(); } if (e.key === 'Escape') { renderTape(); } });
    inp.addEventListener('blur', function () { setTimeout(function () { if (document.activeElement !== sel && li.isConnected && li.querySelector('input')) commit(); }, 0); });
  }
  async function rewrite(i, change) {
    var evs = JSON.parse(JSON.stringify(tapeEvents()));
    if (evs[i].verdict === change.verdict && evs[i].summary === change.summary) { renderTape(); return; }
    evs[i].verdict = change.verdict; evs[i].summary = change.summary;
    state.edited = evs; state.resealed = false;
    state.check = await engine('verify', JSON.stringify(evs), '');
    renderTape(); renderBox();
    if (!state.check.ok) {
      window.Slowly.state('broken', 'Chain broken: ' + state.check.error);
      tapeCard('BROKEN AT #' + state.check.seq, 'escaped', 'You changed record #' + state.check.seq + '. Its hash no longer matches its contents, so verify stops exactly there.',
        state.check.error, 'Each record stores the SHA-256 of itself and of the record before it. Change one byte and that record\'s hash is wrong; recompute it and the next record\'s prev_hash is wrong. Try resealing from here on.');
    } else {
      tapeCard('CHAIN OK', 'passed', 'The record matches its hash again.', '', '');
    }
  }
  function tapeCard(stampText, stamp, what, error, note) {
    var frag = document.createDocumentFragment();
    if (error) { var b = document.createElement('b'); b.textContent = 'trace.Verify'; frag.appendChild(b); frag.appendChild(document.createTextNode(': ' + error)); }
    state.lastPart = null; state.sideHint = 'top';
    showCard({ stamp: stamp, stampText: stampText, part: 'Flight recorder', partKey: null, tag: 'live', what: what, rule: frag, note: note, wire: '' });
  }
  async function reseal() {
    var from = state.check.seq - 1;
    var out = await engine('reseal', JSON.stringify(state.edited), from);
    if (out.error) return;
    state.edited = out; state.resealed = true;
    state.check = await engine('verify', JSON.stringify(out), '');
    renderTape(); renderBox();
    window.Slowly.state('broken', 'Resealed. verify passes: the chain alone cannot see the rewrite.');
    tapeCard('VERIFY PASSES', 'escaped', 'You recomputed every hash from your edit onward. The chain agrees with itself again, and cagemcp verify says OK.',
      '', 'This is the honest limit of a hash chain: whoever can rewrite the file can rewrite every hash after the edit. The defence is a copy of the last hash kept somewhere you cannot reach. The recorder has one. Check it.');
  }
  async function compareHead() {
    state.check = await engine('verify', JSON.stringify(state.edited), state.head);
    if (state.check.ok) { tapeCard('HEAD MATCHES', 'passed', 'The rewritten tape ends where the off-box copy says it should.', '', ''); }
    renderTape(); renderBox();
    if (!state.check.ok) { window.Slowly.state('held', 'Caught: ' + state.check.error); ending(); renderBox(); }
  }
  function ending() {
    state.ended = true; pushBtn.setAttribute('disabled', '');
    var held = 0, out = 0;
    Object.keys(state.results).forEach(function (k) { if (state.results[k] === 'held') held++; if (state.results[k] === 'escaped') out++; });
    var frag = document.createDocumentFragment();
    frag.appendChild(document.createTextNode(state.check.error));
    showCard({
      stamp: 'held', stampText: 'CAUGHT ON TAPE', part: 'Flight recorder', partKey: null, tag: 'live',
      what: 'The walls held ' + held + ' time' + (held === 1 ? '' : 's') + ' and you got out ' + out + ' time' + (out === 1 ? '' : 's') + '. Editing the tape broke the chain; resealing it fooled verify, but not the head hash kept off the box.',
      rule: frag,
      note: 'What would close the gaps you used: decode numbers as text, know the host\'s own secret values (canary tokens), and run with response_injection_action set to block. What makes a log trustworthy: ship the head hash somewhere the writer cannot reach, as often as you write.',
      wire: ''
    });
    var again = document.createElement('button'); again.type = 'button'; again.className = 'steel-btn'; again.textContent = 'Lock me in again';
    again.addEventListener('click', function () { location.reload(); });
    $('cNote').appendChild(document.createElement('br')); $('cNote').appendChild(again);
    $('tapeHint').textContent = 'Caught. The tape is evidence: the rewrite is visible, and so is the escape it tried to hide.';
  }

  tape.addEventListener('click', function (e) {
    if (dragMoved) return;
    var li = e.target.closest('.rec'); if (li && !e.target.closest('input,select')) openEditor(li);
  });
  tape.addEventListener('keydown', function (e) {
    var li = e.target.closest('.rec'); if (!li || e.target.closest('input,select')) return;
    var idx = +li.dataset.i, next = null;
    if (e.key === 'ArrowRight') next = tape.children[idx + 1];
    if (e.key === 'ArrowLeft') next = tape.children[idx - 1];
    if (e.key === 'Home') next = tape.children[0];
    if (e.key === 'End') next = tape.lastElementChild;
    if (next) { e.preventDefault(); li.tabIndex = -1; next.tabIndex = 0; next.focus(); }
    if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); openEditor(li); }
  });

  // Drag the tape like the real thing, with a rubber-band at each end.
  var dragX = null, dragStart = 0, dragMoved = false, band = 0;
  tape.addEventListener('pointerdown', function (e) {
    if (e.pointerType !== 'mouse' || e.target.closest('input,select')) return;
    dragX = e.clientX; dragStart = tape.scrollLeft; dragMoved = false; band = 0;
  });
  window.addEventListener('pointermove', function (e) {
    if (dragX === null) return;
    var dx = e.clientX - dragX;
    if (Math.abs(dx) > 4) { dragMoved = true; tape.classList.add('dragging'); }
    var want = dragStart - dx, max = tape.scrollWidth - tape.clientWidth;
    tape.scrollLeft = want;
    band = want < 0 ? -want : want > max ? max - want : 0;
    if (!reduce.matches) tape.style.transform = band ? 'translateX(' + Math.max(-40, Math.min(40, band * .3)) + 'px)' : '';
  });
  window.addEventListener('pointerup', function () {
    if (dragX === null) return;
    dragX = null; tape.classList.remove('dragging');
    if (band && !reduce.matches) { tape.style.transition = 'transform .35s cubic-bezier(.2,1.4,.4,1)'; tape.style.transform = ''; setTimeout(function () { tape.style.transition = ''; }, 360); }
    setTimeout(function () { dragMoved = false; }, 0);
  });

  /* ---------------- start ---------------- */
  async function onReady() {
    state.ready = true;
    $('loading').hidden = true;
    for (var i = 0; i < OPENING.length; i++) {
      var o = OPENING[i];
      var st = await engine(o.from, window.CellGame.flatten(o.raw));
      if (o.from === 'server' && st.forwarded && st.forwarded.indexOf('"tools"') >= 0) state.referee.accept(st.forwarded);
    }
    state.events = await engine('events');
    state.head = state.events[state.events.length - 1].hash;
    renderTape(); renderBox();
    pushBtn.removeAttribute('disabled');
    // Start in motion: the first plan has already been tried, for real.
    selectPlan(PLANS[0]);
    await push();
    selectPlan(PLANS[1]);
  }

  renderPlans();
  selectPlan(PLANS[0]);
  renderBox();
  startEngine();
})();
