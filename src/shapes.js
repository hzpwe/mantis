// Every figure on the page is a list of cubes: x y z, size, colour, glow, motion, motion value, stretch.
import { ICON, PALI } from './icons.js';

let seed = 7;
export const rnd = () => { seed = (seed * 1664525 + 1013904223) >>> 0; return seed / 4294967296; };
const { PI, sin, cos, sqrt, abs, floor, max, min } = Math, TAU = PI * 2;
export const BONE = 0, OLIVE = 1, METAL = 2, AMBER = 3, GLOW = 4, VIOLET = 5, MOSS = 6, PAPER = 7, RED = 8, NIGHT = 9;

const list = () => {
  const a = [];
  a.v = (x, y, z, s, p, e = 0, m = 0, k = 0, sx = 1, sy = 1, sz = 1) => a.push([x, y, z, s, p, e, m, k, sx, sy, sz]);
  return a;
};
// keep making the cubes a little bigger until the figure fits the budget
const fit = (N, p0, f) => { for (let p = p0; ; p *= 1.035) { const a = f(p); if (a.length <= N) return a; } };
const shell = (n, f) => { for (let i = 0; i < n; i++) for (let j = 0; j < n; j++) for (let k = 0; k < n; k++) if (!i || !j || !k || i == n - 1 || j == n - 1 || k == n - 1) f(i, j, k); };

export function mantis(buf, big) {
  const d = new DataView(buf); let o = 0;
  if (!big) o = 8 + d.getUint32(0, true) * 10;
  const n = d.getUint32(o, true), p = d.getFloat32(o + 4, true), a = list(); o += 8;
  for (let i = 0; i < n; i++, o += 10) {
    const x = d.getInt16(o, true) / 1e4, y = d.getInt16(o + 2, true) / 1e4, z = d.getInt16(o + 4, true) / 1e4, k = d.getInt16(o + 6, true) / 100, c = d.getUint8(o + 8), e = d.getUint8(o + 9) / 50, w = k < 0 ? -k : 1;
    a.v(x, y, z + (rnd() - .5) * .008, p * .97, c, c == GLOW ? e * .8 : 0, 0, 0, w, w, k < 0 ? 4 : max(1, k));
  }
  return a;
}

const FACE = ['photo', 'noise', 'seal', 'tor', 'match', 'store', 'time', 'words12'];
export const BLOCKS = FACE.map((_, b) => { const c = b % 4; return [[-2.72, -.92, .92, 2.72][c], b < 4 ? .97 : -.97, c % 3 ? .15 : -.35, [.40, .14, -.14, -.40][c]]; }); // x y z turn
export function blocks(N) {
  const small = N < 8000, n = small ? 13 : max(11, floor(sqrt(N / 8 / 6)) + 1), L = 1.26, s = L / n, a = list();
  BLOCKS.forEach((_, b) => {
    const ic = ICON[FACE[b]], off = floor((n - 11) / 2);
    shell(n, (i, j, k) => {
      let p = METAL, e = 0, x = (i - (n - 1) / 2) * s, y = (j - (n - 1) / 2) * s, z = (k - (n - 1) / 2) * s, q = 0;
      if (small && !k && j < n - 1 && j && i && i < n - 1) return;
      const pic = (u) => { const r = ic[10 - (j - off)], t = r && r[u - off]; return t && t != '.' ? t : 0; };
      if (k == n - 1) q = pic(i); else if (k == 0) q = pic(n - 1 - i);
      const ed = (i == 0 || i == n - 1) + (j == 0 || j == n - 1) + (k == 0 || k == n - 1);
      if (q) { p = PALI[q]; e = q == 'g' ? .50 : q == 'k' ? 0 : .10; z += z > 0 ? .035 : -.035; }
      else if (j == (b < 4 ? 0 : n - 1) && ed >= 2) { p = GLOW; e = .55; }
      a.v(x, y, z, s * .98, p, e, 5, b);
    });
  });
  return a;
}

export function cube(N, L = 2.1) {
  const n = floor(sqrt(N / 6)) + 1, s = L / n, a = list(), h = (n - 1) / 2;
  shell(n, (i, j, k) => { const m = [i, j, k].filter((q) => abs(q - h) < 1).length, g = m >= 1; a.v((i - h) * s, (j - h) * s, (k - h) * s, s * .95, g ? GLOW : METAL, g ? 1.1 : 0); });
  return a;
}

// 1. a landscape in relief, the hidden data floats away from it
export function clean(N) {
  const W = 3.5, H = 2.3, tags = ['GPS', 'DATE', 'NAME'];
  return fit(N, .024, (p) => {
    const a = list(), nx = floor(W / p), ny = floor(H / p);
    for (let i = 0; i < nx; i++) for (let j = 0; j < ny; j++) {
      const u = i / nx, v = j / ny, edge = i < 2 || j < 2 || i > nx - 3 || j > ny - 3;
      const m1 = .60 - abs(u - .36) * 1.45 + .03 * sin(u * 47), m2 = .43 - abs(u - .70) * 1.25 + .025 * sin(u * 39 + 1), sun = (u - .77) ** 2 * (W / H) ** 2 + (v - .74) ** 2 < .012;
      let z = 0, c = NIGHT, e = 0;
      if (edge) { z = .16; c = METAL; }
      else if (v < m2) { z = .30 + (m2 - v) * .5; c = v > m2 - .07 ? BONE : OLIVE; }
      else if (v < m1) { z = .12 + (m1 - v) * .4; c = v > m1 - .11 ? PAPER : MOSS; }
      else if (sun) { z = .10; c = AMBER; e = .5; }
      else z = .02 * sin(i * .5) * cos(j * .4);
      a.v((u - .5) * W, (v - .5) * H, z - .1, p * .985, c, e, 0, 0, 1, 1, z > .05 ? min(14, z / p) : 1);
    }
    let t = 0;
    for (const [w, x0, y0, z0, r] of [[tags[0], -1.45, 1.05, .80, .10], [tags[1], 1.05, -.98, .95, -.07], [tags[2], .75, 1.28, .70, .05]]) {
      const g = raster(w, 600, 90), q = .040;
      for (const [x, y] of g.at(.56 / 90, q)) { t++; const go = rnd() < .42; a.v(x0 + x * cos(r) - y * sin(r), y0 + y * cos(r) + x * sin(r), z0, q * .95, AMBER, .30, go ? 3 : 4, go ? rnd() : .012); }
    }
    return a;
  });
}

// 2. tidy rings of a page spin down into noise
export function vortex(N) {
  const a = list();
  for (let i = 0; i < N * .86; i++) {
    const h = (i / (N * .86)), f = h ** .82, y = 1.75 - f * 3.05, R = .34 + 1.75 * (1 - f) ** 1.7, mess = f ** 2.2, row = floor(f * 26), th = i * 2.399963;
    const yy = f < .62 ? 1.75 - (row + .5) / 26 * 3.05 : y, r = R + (rnd() - .5) * (.05 + mess * .85), gap = f < .62 && (floor(th / TAU * 9 + row * 1.7) % 9 == 0);
    const c = f < .45 ? (row % 4 == 1 ? OLIVE : BONE) : rnd() < .34 ? GLOW : rnd() < .25 ? AMBER : rnd() < .4 ? BONE : OLIVE;
    a.v(r * cos(th), yy + (rnd() - .5) * mess * .5, r * sin(th), gap ? 0 : .030 + .028 * rnd() + (f < .45 ? .012 : 0), c, c == GLOW ? .45 : c == AMBER ? .35 : 0, 1, .35 + f * 2.2, f < .5 ? 2.0 : 1, 1, f < .5 ? 1 : 1);
  }
  const n = floor(sqrt(N * .13 / 6)) + 1, s = .62 / n;
  shell(n, (i, j, k) => { const m = [i, j, k].some((q) => abs(q - (n - 1) / 2) < .8); a.v((i - (n - 1) / 2) * s, -1.62 + (j - (n - 1) / 2) * s, (k - (n - 1) / 2) * s, s * .96, m ? GLOW : METAL, m ? 1.3 : 0, 1, .5); });
  return a;
}

// 3. a lattice with one signature running through it
export function lattice(N) {
  const a = list(), nx = 15, ny = 9, nz = 7, d = .29;
  for (let i = 0; i < nx; i++) for (let j = 0; j < ny; j++) for (let k = 0; k < nz; k++) {
    const x = (i - 7) * d, y = (j - 4) * d, z = (k - 3) * d, far = sqrt((x / 2.1) ** 2 + (y / 1.25) ** 2 + (z / 1) ** 2);
    a.v(x, y, z, .062 * max(.35, 1.25 - far * .6), k % 2 ? OLIVE : BONE, 0);
    if (i < nx - 1 && (j + k) % 2 == 0) a.v(x + d / 2, y, z, .010, MOSS, .25, 0, 0, d / .010 * .72, 1, 1);
  }
  const P = [[-2.3, -.3, .5], [-1.9, .75, .1], [-1.62, -.7, -.2], [-1.25, .55, .2], [-1.0, -.55, .5], [-.55, .1, .6], [-.3, -.35, .3], [.05, .25, 0], [.2, -.4, -.2], [.55, .8, -.1], [.62, -.85, .3], [.95, .1, .6], [1.25, -.25, .5], [1.6, .15, .2], [2.4, -.55, -.1], [1.2, -.95, .2], [-.6, -1.02, .5], [-1.9, -.9, .4]];
  const M = min(5200, N - a.length - 60), cr = (p, q, r, s, t) => .5 * (2 * q + (r - p) * t + (2 * p - 5 * q + 4 * r - s) * t * t + (3 * q - p - 3 * r + s) * t ** 3);
  for (let i = 0; i < M; i++) {
    const u = i / M * (P.length - 1), j = min(P.length - 2, floor(u)), t = u - j, g = (q) => P[max(0, min(P.length - 1, q))], w = .052 * (.55 + .75 * abs(sin(u * 1.9))) * min(1, (P.length - 1 - u) * .9 + .1);
    const an = rnd() * TAU, q = sqrt(rnd()) * w, c = [0, 1, 2].map((m) => cr(g(j - 1)[m], g(j)[m], g(j + 1)[m], g(j + 2)[m], t));
    a.v(c[0] + cos(an) * q, c[1] + sin(an) * q, c[2] + (rnd() - .5) * w, .030, rnd() < .16 ? BONE : AMBER, .55, 4, .012);
  }
  return a;
}

// 4. three shells round one file
export function onion(N) {
  return fit(N, .058, (p) => {
    const a = list(), cut = [[1.80, VIOLET, .16], [1.24, OLIVE, -.24], [.74, BONE, .38]];
    for (const [R, c, sp] of cut) {
      const n = floor(4 * PI * R * R / (p * p) * .80);
      for (let i = 0; i < n; i++) {
        const y = 1 - 2 * (i + .5) / n, r = sqrt(1 - y * y), th = i * 2.399963, x = r * cos(th), z = r * sin(th);
        if (x > -.12 && z > -.12 && y > -.42) continue;                       // the open wedge
        const rim = (x > -.155 && z > -.155 && y > -.455), band = abs(sin(y * 9)) < .10;
        a.v(x * R, y * R, z * R, p * .90, rim ? GLOW : band ? METAL : c, rim ? .45 : 0, 9, sp, rim ? 1.45 : 1, rim ? 1.45 : 1, rim ? 1.45 : 1);
      }
    }
    const n = 9, s = .60 / n; shell(n, (i, j, k) => { const m = [i, j, k].some((q) => q == 4); a.v((i - 4) * s, (j - 4) * s, (k - 4) * s, s * .95, m ? AMBER : METAL, m ? 1.4 : 0, 1, .9); });
    return a;
  });
}

// 5. a wallet that burns after one use: a match
export function match(N) {
  const a = list(), n = 7, s = .044, H = floor(N * .34 / (4 * n - 4));
  for (let j = 0; j < H; j++) for (let i = 0; i < n; i++) for (let k = 0; k < n; k++) {
    if (i && k && i < n - 1 && k < n - 1) continue;
    const y = -2.0 + j * s, burn = max(0, (y - .05) / .75), black = burn + rnd() * .3 > .55; if (y > .62) continue;
    a.v((i - 3) * s + burn * burn * .16, y, (k - 3) * s, s * (1 - burn * .25), black ? METAL : rnd() < .12 ? PAPER : BONE, black && rnd() < .2 ? .0 : 0);
  }
  while (a.length < N - 40) {
    const h = rnd() ** 1.25, w = .47 * sin(PI * min(1, h * .92 + .13)) * (1 - h * .55), an = rnd() * TAU, r = sqrt(rnd()) * w, core = r < w * .42 && h < .5;
    a.v(.10 + r * cos(an), .42 + h * 1.75, r * sin(an), .030 + .030 * rnd(), core ? PAPER : h > .8 && rnd() < .4 ? RED : AMBER, core ? 1.3 : .75, 7, rnd());
  }
  return a;
}

// 6. a small planet of blocks
export function planet(N) {
  return fit(N, .066, (p) => {
    const a = list(), R = 1.42, n = floor((R + .5) / p), hh = (x, y, z) => .5 + .5 * sin(x * 3.1 + 1.3) * cos(y * 3.7 - .6) * sin(z * 2.9 + 2.1) + .28 * sin(x * 9 + y * 7) * cos(z * 8);
    const rad = (x, y, z) => { const r = sqrt(x * x + y * y + z * z) || 1, q = floor(max(0, hh(x / r, y / r, z / r)) * 5) / 5; return [r, R + q * .30, q]; };
    const inn = (i, j, k) => { const [r, m] = rad(i * p, j * p, k * p); return r < m; };
    for (let i = -n; i <= n; i++) for (let j = -n; j <= n; j++) for (let k = -n; k <= n; k++) {
      if (!inn(i, j, k)) continue;
      if (inn(i + 1, j, k) && inn(i - 1, j, k) && inn(i, j + 1, k) && inn(i, j - 1, k) && inn(i, j, k + 1) && inn(i, j, k - 1)) continue;
      const [r, , q] = rad(i * p, j * p, k * p), l = rnd(); let c = q > .75 ? BONE : q > .35 ? OLIVE : NIGHT, e = 0;
      if (l < .035) { c = GLOW; e = 1.2; } else if (l < .055) { c = AMBER; e = 1; }
      a.v(i * p, j * p, k * p, p * .93, c, e, 1, .16);
    }
    const M = floor(N * .13); for (let i = 0; i < M; i++) { const t = i / M * TAU, r = 2.25 + (rnd() - .5) * .22, c = rnd() < .5 ? GLOW : AMBER; a.v(r * cos(t), (rnd() - .5) * .05 + .30 * sin(t), r * sin(t), .022 + .035 * rnd(), c, .6, 1, .30); }
    return a;
  });
}

// 7. every version is a page on a spiral
export function spiral(N) {
  const a = list(), pages = 30, w = 11, h = floor((N - 60) / pages / w), s = .062;
  for (let g = 0; g < pages; g++) {
    const f = g / (pages - 1), th = g * .47 - 1.2, y = -1.75 + f * 3.5, R = 1.18 + .30 * f, hot = g == 19, c0 = hot ? AMBER : g % 2 ? PAPER : BONE;
    for (let i = 0; i < w; i++) for (let j = 0; j < h; j++) {
      const r = R + (i - w / 2) * s * .80, text = j % 3 == 1 && j > 1 && i > 0 && i < w - 1 - (j * 7 + g) % 4, yy = y + (j - h / 2) * s * .66;
      a.v(r * cos(th), yy, r * sin(th), s * .97, text ? (hot ? BONE : OLIVE) : c0, hot ? (text ? 0 : .75) : 0, 1, .20, 1, .66, 1);
    }
  }
  return a;
}

// 8. twelve stones lift the drive
export function stones(N) {
  const a = list(), n = 5, H = floor(N * .60 / 12 / (4 * n - 4)), s = .068;
  for (let g = 0; g < 12; g++) {
    const t = g / 12 * TAU + .13, cx = 2.0 * cos(t), cz = 2.0 * sin(t), q = floor(H * (.80 + .20 * sin(g * 2.4)));
    for (let j = 0; j < q; j++) for (let i = 0; i < n; i++) for (let k = 0; k < n; k++) {
      if (i && k && i < n - 1 && k < n - 1 && j < q - 1) continue;
      const cap = j >= q - 1, rune = !cap && j > q * .35 && j < q * .75 && i == 2 && (j + g) % 3 != 0;
      a.v(cx + (i - 2) * s, -1.75 + j * s, cz + (k - 2) * s, s * .95, rune ? AMBER : cap ? BONE : METAL, rune ? 1.3 : 0);
    }
  }
  const m = floor(sqrt(N * .24 / 6)) + 1, d = 1.12 / m, h = (m - 1) / 2;
  shell(m, (i, j, k) => { const g = [i, j, k].some((q) => abs(q - h) < .9); a.v((i - h) * d, .55 + (j - h) * d, (k - h) * d, d * .95, g ? GLOW : METAL, g ? 1.3 : 0, 1, .35); });
  while (a.length < N - 40) { const t = rnd() * TAU, r = 2.0 * sqrt(rnd()) * .8; a.v(r * cos(t), -1.7, r * sin(t), .02 + .016 * rnd(), rnd() < .6 ? GLOW : AMBER, .9, 7, rnd()); }
  return a;
}

// one key grows endless addresses
export function tree(N) {
  const a = list(), tips = []; let left = N * .30;
  const grow = (x, y, z, dx, dy, dz, r, len, d) => {
    const st = floor(len / .045);
    for (let i = 0; i < st; i++) {
      const w = r * (1 - i / st * .35), k = max(1, floor(w / .03 * 2.6)); dx += (rnd() - .5) * .05; dz += (rnd() - .5) * .05; x += dx * .040; y += dy * .045; z += dz * .040;
      for (let q = 0; q < k && left > 0; q++, left--) { const t = q / k * TAU + i; a.v(x + w * cos(t), y, z + w * sin(t), max(.028, w * .42), rnd() < .12 ? BONE : AMBER, .12); }
    }
    if (d == 0) return tips.push([x, y, z]);
    const m = d > 3 ? 3 : 2; for (let q = 0; q < m; q++) { const t = q / m * TAU + rnd() * 1.6, sp = .55 + rnd() * .35; grow(x, y, z, dx * .6 + cos(t) * sp, .75 + rnd() * .3, dz * .6 + sin(t) * sp, r * .66, len * .74, d - 1); }
  };
  grow(0, -2.05, 0, .06, 1, .02, .15, 1.0, 4);
  while (a.length < N - 60) {
    const t = tips[floor(rnd() * tips.length)], q = () => (rnd() + rnd() + rnd() - 1.5) * .52, c = rnd();
    a.v(t[0] + q(), t[1] + q() * 1.15 + .12 - .16 * (t[0] ** 2 + t[2] ** 2) * .5, t[2] + q(), .042 + .040 * rnd(), c < .60 ? OLIVE : c < .84 ? MOSS : c < .95 ? BONE : GLOW, c >= .95 ? 1.1 : 0, c > .90 ? 8 : 4, c > .90 ? rnd() : .02, 1.3, .7, 1);
  }
  return a;
}

export function dunes(N) {
  const a = list(), nx = floor(sqrt(N * 2.4)), nz = floor(N / nx);
  for (let i = 0; i < nx; i++) for (let k = 0; k < nz; k++) {
    const x = (i / nx - .5) * 17, z = -k / nz * 9 + 2.6, y = .22 * sin(x * .9 + z) + .16 * sin(z * 1.7 - x * .4), c = rnd();
    a.v(x, -2.55 + y, z, .070, c < .006 ? GLOW : c < .010 ? AMBER : c < .3 ? NIGHT : METAL, c < .010 ? .8 : 0, 10, (x * .9 + z) * .1, 1, 1.6, 1);
  }
  return a;
}

export function dust(N) { const a = list(); for (let i = 0; i < N; i++) { const t = rnd() * TAU, u = rnd() * 2 - 1, r = 4.6 * rnd() ** .5 + .4, q = sqrt(1 - u * u), c = rnd(); a.v(r * q * cos(t) * 1.5, r * u, r * q * sin(t), .02 + .03 * rnd(), c < .4 ? GLOW : c < .6 ? AMBER : MOSS, c < .6 ? .5 : 0, 4, .05); } return a; }

export function noiseCube(N, bytes) {
  const a = list(), n = floor(sqrt(N * .92 / 6)) + 1, s = 2.0 / n, h = (n - 1) / 2; let q = 0;
  shell(n, (i, j, k) => {
    const b = bytes[q++ % bytes.length] ^ ((q * 37) & 255), out = (b / 255 - .4) * .16, m = max(abs(i - h), abs(j - h), abs(k - h)), nx = abs(i - h) == m ? Math.sign(i - h) : 0, ny = abs(j - h) == m ? Math.sign(j - h) : 0, nz = abs(k - h) == m ? Math.sign(k - h) : 0;
    const c = b < 60 ? GLOW : b < 84 ? AMBER : b < 170 ? METAL : MOSS;
    a.v((i - h) * s + nx * out, (j - h) * s + ny * out, (k - h) * s + nz * out, s * .93, c, c == GLOW ? .65 : c == AMBER ? .5 : 0, 1, .28);
  });
  return a;
}

// letters
let cv;
export function raster(text, weight, size, lines = [text]) {
  cv ||= document.createElement('canvas'); const g = cv.getContext('2d', { willReadFrequently: true }), f = `${weight} ${size}px Outfit, sans-serif`;
  g.font = f; const w = Math.ceil(max(...lines.map((l) => g.measureText(l).width))) + 8, lh = size * 1.06, H = Math.ceil(lh * lines.length + size * .3);
  cv.width = w; cv.height = H; g.font = f; g.textAlign = 'center'; g.textBaseline = 'alphabetic'; g.fillStyle = '#fff'; lines.forEach((l, i) => g.fillText(l, w / 2, size * .92 + i * lh));
  const d = g.getImageData(0, 0, w, H).data;
  return { w, h: H, at(scale, p) { const o = [], st = p / scale; for (let y = st / 2; y < H; y += st) for (let x = st / 2; x < w; x += st) if (d[(floor(y) * w + floor(x)) * 4 + 3] > 120) o.push([(x - w / 2) * scale, (H / 2 - y) * scale]); return o; } };
}
export function word(N, lines, W, Hmax, deep = 3, color = BONE, side = OLIVE) {
  const r = raster('', 700, 150, lines), k = min(W / r.w, Hmax / r.h);
  return fit(N, .022, (p) => { const a = list(); for (const [x, y] of r.at(k, p)) { a.v(x, y, .12, p * .94, color, .04); a.v(x, y, -.02 - deep * p * .5, p * .94, side, 0, 0, 0, 1, 1, deep); } return a; });
}
