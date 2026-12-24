// All sound is made here, nothing is loaded. Off until you press the button.
let ac, out, grains, gg, drone;
export let on = false;
function start() {
  ac = new (window.AudioContext || window.webkitAudioContext)(); out = ac.createGain(); out.gain.value = 0; out.connect(ac.destination);
  const L = ac.sampleRate * 3, b = ac.createBuffer(2, L, ac.sampleRate);        // a handful of falling cubes, looped
  for (let c = 0; c < 2; c++) { const d = b.getChannelData(c); for (let k = 0; k < 520; k++) { const s = Math.floor(Math.random() * L), f = 900 + Math.random() ** 2 * 5200, a = .03 + Math.random() ** 3 * .30, n = 500 + Math.random() * 900; for (let i = 0; i < n; i++) d[(s + i) % L] += Math.sin(i * f * 6.283 / ac.sampleRate) * a * Math.exp(-i / n * 7); } }
  grains = ac.createBufferSource(); grains.buffer = b; grains.loop = true; gg = ac.createGain(); gg.gain.value = 0; grains.connect(gg).connect(out); grains.start();
  drone = ac.createGain(); drone.gain.value = .10; const lp = ac.createBiquadFilter(); lp.type = 'lowpass'; lp.frequency.value = 260; [55, 82.4, 110.3].forEach((f, i) => { const o = ac.createOscillator(); o.type = i ? 'triangle' : 'sawtooth'; o.frequency.value = f; const g = ac.createGain(); g.gain.value = .33; o.connect(g).connect(lp); o.start(); }); lp.connect(drone).connect(out);
}
export function toggle() { if (!ac) start(); ac.resume(); on = !on; out.gain.setTargetAtTime(on ? .55 : 0, ac.currentTime, .15); return on; }
export function rustle(v) { if (on) { gg.gain.setTargetAtTime(Math.min(1, v), ac.currentTime, .06); grains.playbackRate.setTargetAtTime(.8 + v * .5, ac.currentTime, .1); } }
function note(f, t, l, type = 'sine', v = .2, to) { const o = ac.createOscillator(), g = ac.createGain(), n = ac.currentTime + t; o.type = type; o.frequency.setValueAtTime(f, n); if (to) o.frequency.exponentialRampToValueAtTime(to, n + l); g.gain.setValueAtTime(0, n); g.gain.linearRampToValueAtTime(v, n + .006); g.gain.exponentialRampToValueAtTime(.0008, n + l); o.connect(g).connect(out); o.start(n); o.stop(n + l + .02); }
export const play = { tick() { on && note(1900 + Math.random() * 900, 0, .05, 'sine', .07); }, click() { on && (note(320, 0, .09, 'triangle', .3, 120), note(2400, 0, .03, 'square', .04)); }, lock() { on && (note(180, 0, .35, 'sine', .5, 60), note(740, .05, .5, 'triangle', .12), note(1109, .12, .7, 'sine', .10)); }, open() { on && [523, 659, 784, 1047].forEach((f, i) => note(f, i * .07, .7, 'triangle', .13)); }, wrong() { on && (note(150, 0, .3, 'sawtooth', .22, 90), note(141, .02, .35, 'square', .10, 80)); }, burst() { on && (note(90, 0, .6, 'sine', .7, 34), note(600, 0, .4, 'sawtooth', .05, 90)); } };
