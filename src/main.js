import { createSwarm, FLOOR } from './swarm.js';
import * as S from './shapes.js';
import { FUNCTIONS } from './functions.js';
import { createWall } from './wall.js';
import * as snd from './sound.js';

const $ = (s, r = document) => r.querySelector(s), $$ = (s, r = document) => [...r.querySelectorAll(s)], clamp = (x, a = 0, b = 1) => Math.min(b, Math.max(a, x)), mix = (a, b, k) => a + (b - a) * k, sm = (x) => { x = clamp(x); return x * x * (3 - 2 * x); };
const root = document.documentElement, still = new URLSearchParams(location.search).has('still'), calm = matchMedia('(prefers-reduced-motion: reduce)').matches;
root.classList.add('js');

/* downloads for this computer */
const ua = navigator.userAgent, OS = /Mac|iPhone|iPad/.test(ua) ? 'mac' : /Windows/.test(ua) ? 'win' : /Linux|X11/.test(ua) && !/Android/.test(ua) ? 'linux' : 'win', NAME = { win: 'Windows', mac: 'Mac', linux: 'Linux' }, phone = /Android|iPhone|iPad/.test(ua);
$(`[data-os=${OS}]`).classList.add('mine'); if (!phone) $('.dl').textContent = `Download for ${NAME[OS]}`;
$('.other').innerHTML = phone ? 'For Windows, Mac and Linux' : Object.keys(NAME).filter((k) => k != OS).map((k) => `<a href="#download">${NAME[k]}</a>`).join('');

if (matchMedia('(hover: none)').matches) $('#hint').textContent = 'Tap the mantis to scramble it';

/* function wall */
const grid = $('#grid'), dlg = $('#dlg'); let cur = 0;
grid.innerHTML = FUNCTIONS.map(([n, l], i) => `<button type="button" class="cell" data-i="${i}"><i></i><b>${n}</b><span>${l}</span></button>`).join('');
const cells = $$('.cell'), openFn = (i) => { cur = (i + FUNCTIONS.length) % FUNCTIONS.length; const f = FUNCTIONS[cur]; $('#dt').textContent = f[0]; $('#dl').textContent = f[1]; $('#dd').textContent = f[2]; if (!dlg.open) dlg.showModal(); snd.play.click(); };
grid.addEventListener('click', (e) => { const c = e.target.closest('.cell'); if (c) openFn(+c.dataset.i); }); $('#dn').onclick = () => openFn(cur + 1); dlg.addEventListener('click', (e) => { if (e.target == dlg) dlg.close(); });

/* steps on the right */
const stepEls = $$('section.step').filter((s) => !['try', 'send'].includes(s.id)), NAMES = ['Clean', 'Encrypt', 'Sign', 'Tor', 'Pay', 'Store', 'Time Machine', 'Recover'];
const go = (el) => { const y = el.offsetTop + (el.classList.contains('step') || el.id == 'eight' ? (el.offsetHeight - innerHeight) * .5 : 0); scrollTo({ top: y, behavior: calm ? 'auto' : 'smooth' }); };
$('#steps').innerHTML = NAMES.map((n) => `<button type="button" aria-label="${n}"><span>${n}</span></button>`).join(''); $$('#steps button').forEach((b, i) => b.onclick = () => go(stepEls[i]));
$$('a[href^="#"]').forEach((a) => a.addEventListener('click', (e) => { const t = $(a.getAttribute('href')); if (!t) return; e.preventDefault(); t.id == 'top' ? scrollTo({ top: 0, behavior: 'smooth' }) : go(t); history.replaceState(null, '', a.getAttribute('href')); if (!t.hasAttribute('tabindex')) t.tabIndex = -1; t.focus({ preventScroll: true }); }));

/* themes: the page and the app */
const TH = {
  olive: ['Olive', 'e9e4d6', '5e9438', '313b28', 'f0a03c', 'b4ee7c', '35531f', 'f4f1e6', '161c11', 'a9cc84'], mono: ['Mono', 'f4f4f5', '8a8a90', '2a2a2e', 'c4c4cc', 'ffffff', '3c3c42', 'ffffff', '18181b', 'e4e4e7'],
  bone: ['Bone', 'faf6ee', 'b0a593', '302c26', 'd9743c', 'ffeccf', '625a4c', 'ffffff', '1d1a15', 'efe6d6'], titan: ['Titan', 'eadcc0', 'b59c6c', '2c2c2e', 'e8b765', 'ffe7b4', '574a31', 'f7efdf', '1a1a1c', 'd8c5a0'],
  sand: ['Sand', 'f5ecdf', '9a7545', '32271a', 'd98b3a', 'ffd49a', '50381d', 'fbf5ea', '20170e', 'd9b88a'], oxblood: ['Oxblood', 'f2ebea', '9c2b2e', '2e1b1d', 'e0787a', 'ff8d80', '4b1619', 'fdf6f5', '200f11', 'e39a9b'],
  ascii: ['ASCII', 'c4e2a4', '6d904e', '1c2618', '84a962', 'c8f59a', '33482a', 'e4f7d0', '101710', 'a9d07f'], zcash: ['Zcash Gold', 'fff1cc', 'bd8712', '2c2614', 'f4b728', 'ffd45e', '5a4110', 'fff9e8', '1c170a', 'f4b728'] };
const ORDER = [0, 1, 2, 3, 4, null, 5, 6, null, 7]; let theme = 'olive', sw = null;
$('#themes').innerHTML = Object.entries(TH).map(([k, t]) => `<button type="button" data-t="${k}" aria-pressed="${k == 'olive'}" style="--a:#${t[2]};--b:#${t[5]}">${t[0]}</button>`).join('');
function setTheme(k, now) { theme = k; const t = TH[k]; $$('#themes button').forEach((b) => b.setAttribute('aria-pressed', b.dataset.t == k)); root.style.setProperty('--glow', '#' + t[5]); root.style.setProperty('--btn', '#' + t[9]); root.style.setProperty('--am', '#' + t[4]); if (sw) { ORDER.forEach((q, i) => sw.palTo[i].set('#' + (q == null ? (i == 5 ? '8a4fd0' : 'd8402f') : t[q + 1]))); if (now) sw.pal.forEach((c, i) => c.copy(sw.palTo[i])); } }
$('#themes').addEventListener('click', (e) => { const b = e.target.closest('button'); if (!b) return; setTheme(b.dataset.t); snd.play.click(); const im = $('#shot'), src = `assets/app-${b.dataset.t}.webp`, n = new Image(); n.onload = () => { if (theme != b.dataset.t) return; im.style.opacity = 0; setTimeout(() => { im.src = src; im.style.opacity = 1; }, 180); }; n.src = src; burst = Math.max(burst, .35); });
const shotEl = $('#screen'); shotEl.addEventListener('pointermove', (e) => { if (e.pointerType != 'mouse') return; const b = shotEl.getBoundingClientRect(); $('#shot').style.setProperty('--ry', ((e.clientX - b.left) / b.width - .5) * 7 + 'deg'); $('#shot').style.setProperty('--rx', (.5 - (e.clientY - b.top) / b.height) * 5 + 'deg'); });
$('#donate').onclick = async (e) => { await navigator.clipboard.writeText(e.target.dataset.a); e.target.textContent = 'Address copied'; };
$('#snd').onclick = (e) => { const b = e.currentTarget, v = snd.toggle(); b.setAttribute('aria-pressed', v); };

/* the swarm */
let hot = -1, burst = 0, tNow = 0, SY = scrollY, secs = [], labels = [], textState = 'text', tween = null, wall = null, wallOn = false;
const ptr = { x: innerWidth / 2, y: innerHeight / 2, inside: false, force: 0 }, drag = { on: false, x: 0, y: 0, rx: 0, ry: 0, vx: 0, vy: 0, moved: 0 };
const ID = {}; // figure name -> row in the texture
const narrow = () => innerWidth <= 860;
// place, size and turn of each figure: wide screen, then phone
const POSE = {
  dust: [0, 0, 1, 0, 0], mantis: [2.25, -.62, 2.75, .02, -.34], blocks: [0, .55, .92, .08, 0], clean: [2.05, .18, 1.12, -.08, -.42], vortex: [2.05, .12, 1.12, .20, 0], lattice: [1.75, .15, 1.0, .16, -.48], onion: [2.2, .1, 1.08, .20, -.62], match: [2.3, -.22, .98, .06, -.3],
  planet: [2.2, .05, 1.0, .30, 0], spiral: [2.2, .05, 1.06, .16, 0], stones: [2.15, -.15, 1.02, .30, 0], text: [2.1, .25, 1, -.02, -.24], cipher: [2.2, .12, 1.1, .30, -.5], tree: [2.1, .0, .98, .05, 0], dunes: [0, 0, 1, 0, 0], word: [0, .42, 1, .0, -.10],
};
const POSEM = { mantis: [.1, .72, 1.62, .02, -.28], blocks: [0, .85, .36, .10, 0], clean: [0, 1.08, .60, -.08, -.38], vortex: [0, 1.02, .68, .20, 0], lattice: [0, 1.1, .56, .16, -.5], onion: [0, 1.0, .66, .20, -.62], match: [.1, 1.0, .68, .06, -.3], planet: [0, 1.0, .58, .30, 0], spiral: [0, 1.0, .66, .12, 0], stones: [0, .92, .60, .34, 0], text: [0, 1.2, .52, -.02, -.2], cipher: [0, 1.15, .62, .30, -.5], tree: [0, .98, .66, .04, 0], word: [0, .4, .335, 0, -.1] };
const pose = (n) => (narrow() && POSEM[n]) || POSE[n];
const shapeOf = (s) => s.name == 'text' ? textState : s.name;
function measure() { const vh = innerHeight; secs = $$('[data-shape]').map((el) => { const h = el.offsetHeight, top = el.offsetTop, stick = !!$('.stick', el); return { el, name: el.dataset.shape, a: stick ? top + (el.id == 'top' ? -1 : vh * .12) : top - vh * .35, b: stick ? top + h - vh * (el.id == 'top' ? .92 : 1.02) : top + h - vh, copy: $('.copy', el), side: $('.side', el) }; }); }

async function boot() {
  const big = innerWidth > 860 && (navigator.hardwareConcurrency || 4) > 2, N = big ? 9000 : 6000;
  const [buf] = await Promise.all([fetch('assets/mantis.bin').then((r) => r.arrayBuffer()), document.fonts.load('700 40px Outfit'), document.fonts.load('600 40px "JetBrains Mono"')]);
  const make = { dust: () => S.dust(Math.min(N, 5000)), mantis: () => S.mantis(buf, big), blocks: () => S.blocks(N), clean: () => S.clean(N), vortex: () => S.vortex(N), lattice: () => S.lattice(N), onion: () => S.onion(N), match: () => S.match(N), planet: () => S.planet(N), spiral: () => S.spiral(N), stones: () => S.stones(N), text: () => textShape('meet me at nine'), cipher: () => S.noiseCube(N, new Uint8Array(64).map((_, i) => i * 41)), tree: () => S.tree(N), dunes: () => S.dunes(N), word: () => S.word(N, ['MANTIS'], 8.6, 2.6, 5) };
  const textShape = (t) => { const w = t.trim().split(/\s+/), L = ['']; const lim = Math.max(7, Math.ceil(t.length / 2.4)); w.forEach((x) => { const l = L.length - 1; (L[l] + ' ' + x).trim().length > lim && L[l] ? L.push(x) : L[l] = (L[l] + ' ' + x).trim(); }); return S.word(N, L.slice(0, 4), 4.4, 2.9, 4, S.BONE, S.OLIVE); };
  const shapes = Object.keys(make).map((k, i) => { ID[k] = i; return make[k](); });
  sw = createSwarm($('#gl'), { N, shapes, big, dpr: Math.min(devicePixelRatio, big ? 1.75 : 2) }); window.__sw = sw; window.__counts = shapes.map((s) => s.length);
  setTheme('olive', true); wall = createWall(sw, cells.map((c) => $('i', c)), FUNCTIONS.map((f) => f[3]), FUNCTIONS.map((f) => f[4])); cells.forEach((c, i) => { c.onpointerenter = () => { wall.hover(i, true); snd.play.tick(); }; c.onpointerleave = () => wall.hover(i, false); c.onfocus = () => wall.hover(i, true); c.onblur = () => wall.hover(i, false); });
  const lb = $('#labels'); lb.innerHTML = ['Clean', 'Encrypt', 'Sign', 'Tor', 'Pay', 'Store', 'Time Machine', 'Recover'].map((t) => `<button type="button">${t}</button>`).join(''); labels = $$('button', lb); labels.forEach((b, i) => { b.onclick = () => go(stepEls[i]); b.onpointerenter = () => { hot = i; b.classList.add('on'); snd.play.tick(); }; b.onpointerleave = () => { hot = -1; b.classList.remove('on'); }; });
  measure(); resize(); addEventListener('resize', () => { resize(); measure(); }); addEventListener('load', measure); new ResizeObserver(measure).observe($('#main'));
  tween = { from: ID.dust, t: 0, d: calm ? .01 : 2.6 }; tryIt(textShape, N); pointer();
  if (still) { window.__frame = (y, t = 6, o = {}) => { root.style.scrollBehavior = 'auto'; scrollTo(0, y); SY = y; tween = null; Object.assign(ptr, { force: 0 }, o.ptr || {}); if (o.drag != null) drag.ry = o.drag; if (o.state) textState = o.state; if (o.scr != null) burst = o.scr; if (o.hover != null) for (let i = 0; i < 30; i++) wall.hover(o.hover, true), wall.update(.03, t, ptr, innerHeight, true); tNow = t; frame(0, true); return new Promise((r) => requestAnimationFrame(() => { sw.render(); r(); })); }; document.title = 'ready'; return; }
  if (location.hash.length > 1) { const t = document.getElementById(location.hash.slice(1)); if (t) setTimeout(() => { measure(); scrollTo(0, t.offsetTop + (t.querySelector('.stick') ? (t.offsetHeight - innerHeight) * .5 : 0)); }, 60); }
  // a slower computer gets fewer pixels, then no reflection, then no glow; if that changes nothing, the browser is the limit and everything comes back
  const D = Math.min(devicePixelRatio, big ? 1.75 : 2), set = (n) => { q = n; resize([D, Math.max(1, D * .75), 1, 1, 1][n]); sw.mirror.visible = big && n < 3; sw.setBloom(n < 4); };
  let last = performance.now(), q = 0, sum = 0, cnt = 0, base = 0, good = 0, ups = 0, lock = false;
  const loop = (n) => {
    requestAnimationFrame(loop); const raw = n - last, dt = Math.min(.05, raw / 1000); last = n; if (document.hidden) return; tNow += calm ? 0 : dt; frame(dt); sw.render();
    if (raw > 120) { sum = cnt = 0; return; }            // the tab was covered or paused, that says nothing about the computer
    sum += raw; if (++cnt < 70 || tNow < 3 && !calm) return; const avg = sum / cnt; sum = cnt = 0; if (lock) return;
    if (avg > 23) { good = 0; if (!q) base = avg; if (q < 4) set(q + 1); else if (avg > base * .85) { lock = true; set(0); } else lock = true; }
    else if (q && avg < 15 && ++good > 5 && ups < 2) { good = 0; ups++; set(q - 1); }
  };
  requestAnimationFrame(loop);
}
let DPR; function resize(d) { if (typeof d == 'number') DPR = d; sw.size(innerWidth, innerHeight, DPR); }

const V = { x: 0, y: 0, s: 1, rx: 0, ry: 0 }; let lastFly = 0, hy = 0;
function frame(dt, exact) {
  const y = scrollY, vh = innerHeight; SY = exact ? y : mix(SY, y, 1 - Math.exp(-dt * 9)); if (Math.abs(SY - y) > vh * 6) SY = y;
  // which two figures, and how far between them
  let i = 0; while (i < secs.length - 1 && SY > secs[i + 1].a) i++;
  const A = secs[i], B = secs[Math.min(i + 1, secs.length - 1)]; let m = B == A ? 0 : clamp((SY - A.b) / Math.max(1, B.a - A.b)); let a = ID[shapeOf(A)], b = ID[shapeOf(B)], pa = pose(shapeOf(A)), pb = pose(shapeOf(B)); const pm = sm(m);
  if (a == b) m = 0;
  if (tween) { tween.t += dt / tween.d; if (tween.t >= 1 || m > .02) tween = null; else { b = a; a = tween.from; m = 1 - (1 - tween.t) ** 1.6; pa = pose(shapeOf(A)); } }
  const U = sw.U; U.uA.value = a; U.uB.value = b; U.uM.value = m; U.uT.value = tNow; U.uAmp.value = narrow() ? 1.1 : 1.7;
  const nameA = shapeOf(A), nameB = shapeOf(B), dim = (n, s) => n == 'dunes' ? (s.el.id == 'functions' ? .5 : .42) : 1; const mk = (n) => n == 'mantis' || n == 'dunes' || n == 'match' ? 0 : 1; U.uMK.value = mix(mk(nameA), mk(nameB), pm); U.uDim.value = mix(dim(nameA, A), dim(nameB, B), pm);
  // turn: by hand, by pointer, by itself
  if (!drag.on) { drag.rx *= Math.exp(-dt * 1.2); drag.vy *= Math.exp(-dt * 2.5); drag.ry += drag.vy * dt; drag.ry -= Math.atan2(Math.sin(drag.ry), Math.cos(drag.ry)) * (1 - Math.exp(-dt * .5)); if (m > .3) drag.ry *= Math.exp(-dt * 3); }
  const px = (ptr.x / innerWidth - .5) * 2, py = (ptr.y / vh - .5) * 2, look = (n) => n == 'mantis' ? 1 : n == 'dunes' ? .1 : .35, L = mix(look(nameA), look(nameB), pm), k = exact ? 1 : 1 - Math.exp(-dt * 6), yaw = 0;
  V.x = mix(pa[0], pb[0], pm); V.y = mix(pa[1], pb[1], pm); V.s = mix(pa[2], pb[2], pm); V.rx = mix(V.rx, mix(pa[3], pb[3], pm) + py * .16 * L + drag.rx, k); V.ry = mix(V.ry, mix(pa[4], pb[4], pm) + px * .42 * L + yaw + drag.ry, k);
  const G = sw.group, wide = Math.min(1, sw.unitsWide() / 10.4), nar = narrow(); G.position.set(V.x * (nar ? 1 : wide), V.y + (nameA == 'mantis' && !nar ? Math.sin(tNow * .9) * .025 : 0), 0); G.scale.setScalar(V.s * (nar ? Math.min(1.25, sw.unitsWide() / 2.75) : Math.max(.72, wide))); G.rotation.set(V.rx, V.ry, 0);
  sw.cam.position.x = mix(sw.cam.position.x, px * .22, k); sw.cam.position.y = mix(sw.cam.position.y, -py * .12, k); sw.cam.lookAt(0, 0, 0); sw.rain.material.uniforms.uSc.value = SY / vh * .5; 
  // cursor pushes the cubes
  const Z = sw.unitsHigh(), wx = px * sw.unitsWide() / 2, wy = -py * Z / 2; G.updateMatrixWorld(); const w = U.uPtr.value.set(wx, wy, .4 * V.s); G.worldToLocal(w); ptr.force = mix(ptr.force, ptr.inside && !drag.on && nameA != 'dunes' ? 1 : 0, exact ? 0 : 1 - Math.exp(-dt * 5)); U.uPtrF.value = ptr.force * (m < .5 ? 1 : 0) / Math.max(1, V.s * .8);
  // click: everything flies apart, then finds its place again
  burst = exact ? burst : Math.max(0, burst - dt / 1.5); const q = burst > 0 ? (burst > .88 ? (1 - burst) / .12 : sm(burst / .88)) : 0; U.uScr.value = q * .62; U.uKick.value = q * .5;
  U.uHB.value.forEach((v, n, A) => A[n] = mix(v, n == hot ? 1 : 0, exact ? 1 : 1 - Math.exp(-dt * 8)));
  sw.pal.forEach((c, n) => c.lerp(sw.palTo[n], exact ? 1 : 1 - Math.exp(-dt * 4)));
  const fly = 4 * m * (1 - m) * Math.min(1, Math.abs(m - lastFly) / Math.max(dt, .001) * .8 + .12) + q; lastFly = m; snd.rustle(fly * .8);
  // words appear with their figure
  secs.forEach((s, n) => { if (!s.copy || s.el.id == 'top') return; const mid = s.el.classList.contains('step') || s.el.id == 'eight'; if (!mid) return; const inn = clamp((SY - (s.a - vh * .34)) / (vh * .30)), out = clamp(((s.b + vh * .20) - SY) / (vh * .26)), o = sm(Math.min(inn, out)); [s.copy, s.side].forEach((c) => { if (!c) return; const kids = c == s.copy ? c.children : [c]; for (const e of kids) { e.style.setProperty('--o', o.toFixed(3)); e.style.setProperty('--dir', inn < 1 ? 1 : -1); } c.style.visibility = o > .01 ? '' : 'hidden'; }); });
  const top = $('.hero .copy'); top.style.opacity = sm(1 - (SY - vh * .15) / (vh * .5)); top.parentNode.style.setProperty('--h', top.style.opacity); $('#hint').style.opacity = clamp(1 - SY / (vh * .25));
  // names beside the eight blocks
  const ei = secs.findIndex((s) => s.el.id == 'eight'), es = secs[ei], lo = sm(Math.min(clamp((SY - es.a + vh * .05) / (vh * .2)), clamp((es.b + vh * .05 - SY) / (vh * .2)))); $('#labels').style.visibility = lo > .01 ? 'visible' : 'hidden';
  if (lo > .01) { const v = new sw.THREE.Vector3(); labels.forEach((l, n) => { const c = S.BLOCKS[n]; v.set(c[0] + .55 * Math.sin(c[3]), c[1] - .71, c[2] + .55 * Math.cos(c[3])).applyMatrix4(G.matrixWorld); const d = v.z; v.project(sw.cam); l.style.opacity = lo * clamp(1 + d * .16, .5, 1); l.style.transform = `translate(${(v.x + 1) / 2 * innerWidth}px,${(1 - v.y) / 2 * vh}px) translate(-50%,4px)`; l.style.zIndex = d > 0 ? 2 : 1; }); }
  let si = -1; stepEls.forEach((s, n) => { if (SY > s.offsetTop - vh * .5) si = n; }); const last = $('#recover'); const onS = SY > stepEls[0].offsetTop - vh * .5 && SY < last.offsetTop + last.offsetHeight - vh * .6; $('#steps').classList.toggle('on', onS); if (onS) $$('#steps button').forEach((b, n) => b.classList.toggle('on', n == si));
  if (!exact) { if (Math.abs(y - hy) > 6) { $('#nav').classList.toggle('up', y > hy && y > vh * .8); hy = y; } }
  const fs = $('#functions'), near = y + vh * 1.2 > fs.offsetTop && y - 200 < fs.offsetTop + fs.offsetHeight; wallOn = near || wallOn ? wall.update(dt || .016, tNow, ptr, vh, exact) : false; sw.wp.enabled = wallOn;
}

function pointer() {
  const cv = $('#gl'), free = (e) => !e.target.closest('a,button,input,summary,dialog,label,.screen,.cell');
  addEventListener('pointermove', (e) => { ptr.x = e.clientX; ptr.y = e.clientY; ptr.inside = e.pointerType == 'mouse' && free(e); if (drag.on) { const dx = e.clientX - drag.x, dy = e.clientY - drag.y; drag.moved += Math.abs(dx) + Math.abs(dy); drag.ry += dx * .006; drag.vy = dx * .006 * 60; if (e.pointerType == 'mouse') drag.rx = clamp(drag.rx + dy * .004, -.7, .7); drag.x = e.clientX; drag.y = e.clientY; } }, { passive: true });
  document.addEventListener('pointerleave', () => ptr.inside = false);
  addEventListener('pointerdown', (e) => { if (e.button || !free(e) || e.target.closest('h1,h2,p,ol,details')) return; Object.assign(drag, { on: true, x: e.clientX, y: e.clientY, vy: 0, moved: 0 }); if (e.pointerType == 'mouse') root.style.cursor = 'grabbing'; });
  const up = (e) => { if (!drag.on) return; drag.on = false; root.style.cursor = ''; if (e.type == 'pointerup' && drag.moved < 7) hit(); }; addEventListener('pointerup', up); addEventListener('pointercancel', up);
}
function hit() { let i = 0; while (i < secs.length - 1 && SY > secs[i + 1].a) i++; if (secs[i].name == 'dunes') return; burst = 1; snd.play.burst(); setTimeout(() => snd.play.lock(), 1050); }

/* real encryption, in the page */
function tryIt(textShape, N) {
  const f = $('#tryf'), inp = $('#tryi'), b = $('#tryb'), w = $('#tryw'), o = $('#tryo'); let key = null, box = null, tm;
  const hex = (u) => [...u].map((x) => x.toString(16).padStart(2, '0')).join(' '), upd = (n, L) => { if (!sw) return; sw.put(ID[n], L); sw.tex.needsUpdate = true; };
  inp.addEventListener('input', () => { clearTimeout(tm); tm = setTimeout(() => { if (inp.value.trim()) { upd('text', textShape(inp.value)); burst = Math.max(burst, .30); } }, 160); });
  const to = (s) => { tween = { from: ID[textState], t: 0, d: calm ? .01 : 1.5 }; textState = s; };
  f.addEventListener('submit', async (e) => { e.preventDefault(); const t = inp.value.trim(); if (!box) { if (!t) return inp.focus(); key = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']); const iv = crypto.getRandomValues(new Uint8Array(12)), c = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, new TextEncoder().encode(t))); box = { iv, c }; upd('cipher', S.noiseCube(N, c)); to('cipher'); snd.play.lock(); inp.disabled = true; b.textContent = 'Open with your key'; w.hidden = false; o.textContent = hex(c); }
    else { const p = new TextDecoder().decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: box.iv }, key, box.c)); upd('text', textShape(p)); to('text'); snd.play.open(); box = null; inp.disabled = false; inp.value = p; b.textContent = 'Encrypt'; w.hidden = true; o.textContent = 'Same key, same words. Change them and try again.'; } });
  w.onclick = async () => { const k = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']); try { await crypto.subtle.decrypt({ name: 'AES-GCM', iv: box.iv }, k, box.c); } catch { snd.play.wrong(); burst = .55; o.textContent = 'Wrong key. The noise stays noise.'; } };
}
boot().catch((e) => { console.error(e); sw = null; tryIt(() => [], 600); root.classList.add('noweb'); root.classList.remove('js'); document.title = 'nowebgl'; });
