// 24 small pictures made of cubes. Each one plays when you point at it.
import * as THREE from 'three';
import { ICON, PALI } from './icons.js';
import { rnd } from './shapes.js';
const ease = (x) => 1 - (1 - Math.min(1, Math.max(0, x))) ** 3;

export function createWall(sw, items, names, kinds) {
  const cubes = []; items.forEach((el, n) => ICON[names[n]].forEach((row, j) => [...row].forEach((ch, i) => { if (ch != '.') cubes.push({ n, i: i - 5, j: 5 - j, p: PALI[ch], g: ch == 'g' ? .20 : ch == 'a' ? .10 : ch == 'v' || ch == 'r' ? .16 : .02, r: [rnd() - .5, rnd() - .5, rnd() - .5, rnd()] }); })));
  const N = cubes.length, g = new THREE.BufferGeometry(); g.setAttribute('position', new THREE.BufferAttribute(sw.chamfer.P, 3)); g.setAttribute('normal', new THREE.BufferAttribute(sw.chamfer.N, 3)); g.setIndex(sw.chamfer.I);
  const cp = new Float32Array(N), ce = new Float32Array(N); cubes.forEach((c, i) => cp[i] = c.p);
  g.setAttribute('aP', new THREE.InstancedBufferAttribute(cp, 1)); const ea = new THREE.InstancedBufferAttribute(ce, 1); ea.setUsage(THREE.DynamicDrawUsage); g.setAttribute('aE', ea);
  const m = new THREE.MeshStandardMaterial(); m.onBeforeCompile = (s) => {
    s.uniforms.uPal = sw.U.uPal; s.uniforms.uMR = sw.U.uMR;
    s.vertexShader = 'attribute float aP, aE; uniform vec3 uPal[10]; uniform vec2 uMR[10]; varying vec3 vC; varying float vE; varying vec2 vMR;\n' + s.vertexShader.replace('#include <begin_vertex>', '#include <begin_vertex>\n vC = uPal[int(aP + .5)]; vMR = uMR[int(aP + .5)]; vE = aE;');
    s.fragmentShader = 'varying vec3 vC; varying float vE; varying vec2 vMR;\n' + s.fragmentShader.replace('#include <color_fragment>', 'diffuseColor.rgb = vC;').replace('#include <roughnessmap_fragment>', 'float roughnessFactor = vMR.y;').replace('#include <metalnessmap_fragment>', 'float metalnessFactor = vMR.x * .6;').replace('#include <emissivemap_fragment>', 'totalEmissiveRadiance = vC * vE * 1.5;');
  }; m.customProgramCacheKey = () => 'wall';
  const mesh = new THREE.InstancedMesh(g, m, N); mesh.frustumCulled = false; mesh.instanceMatrix.setUsage(THREE.DynamicDrawUsage); sw.wall.add(mesh);
  const st = items.map(() => ({ h: 0, t: 0, on: false, seen: 0 })), O = new THREE.Object3D(), G = new THREE.Matrix4(), E = new THREE.Euler(), Q = new THREE.Quaternion(), V = new THREE.Vector3(), S = new THREE.Vector3(), Z = new THREE.Matrix4().makeScale(0, 0, 0);
  const idx = items.map((_, n) => cubes.map((c, i) => c.n == n ? i : -1).filter((i) => i >= 0));
  return {
    hover(n, on) { if (on && !st[n].on) st[n].t = 0; st[n].on = on; },
    update(dt, T, ptr, vh, all) {
      let any = false;
      items.forEach((el, n) => {
        const b = el.getBoundingClientRect(), s = st[n], vis = b.bottom > -80 && b.top < vh + 80 && b.width; if (!vis) { if (s.vis !== false) idx[n].forEach((i) => mesh.setMatrixAt(i, Z)); s.vis = false; return; }
        any = true; s.vis = true; s.seen = Math.min(1.6, s.seen + (b.top < vh * .94 ? dt : 0)); if (all) s.seen = 1.6; s.h += ((s.on ? 1 : 0) - s.h) * Math.min(1, dt * 9); s.t += dt;
        const cx = b.left + b.width / 2, cy = b.top + b.height / 2, u = Math.min(b.width, b.height) / 13.6, k = kinds[n], h = s.h, t = s.t;
        E.set(.30 - (ptr.y - cy) / vh * .5 + (k == 'spin' ? 0 : 0), -.42 + (ptr.x - cx) / 900 * .7 + (k == 'spin' ? h * Math.min(t, 1) * Math.PI * 2 * ease(t / 1.4) : 0), 0); Q.setFromEuler(E); G.compose(V.set(cx, -cy, 0), Q, S.set(u, u, u));
        idx[n].forEach((i) => {
          const c = cubes[i], [r0, r1, r2, r3] = c.r; let x = c.i, y = c.j, z = 0, sc = .9, a = 0, e = c.g;
          const q = ease((s.seen - r3 * .5) / .9); if (q < 1) { x += r0 * 26 * (1 - q); y += (r1 * 18 - 9) * (1 - q); z += r2 * 40 * (1 - q); a += (1 - q) * 7 * r0; sc *= .25 + .75 * q; }
          if (h > .002) {
            const R = Math.hypot(c.i, c.j);
            if (k == 'wave') z += Math.sin(t * 6 - R * .9) * 1.3 * h, e += h * .3 * Math.max(0, Math.sin(t * 6 - R * .9));
            else if (k == 'layers') z += (c.p == 3 || c.p == 5 ? 3 : c.p == 0 ? 1.7 : c.p == 4 ? -.6 : -2) * h * (.75 + .25 * Math.sin(t * 2.4)), e += h * .10;
            else if (k == 'rise') { const f = (t * .8 + (5 - c.j) * .035 + r3 * .12) % 1.9, w = f < 1 ? 1 - ease(f * 1.7) : 0; y += w * 9 * h; z += w * r2 * 6 * h; e += h * .18; }
            else if (k == 'dissolve') { const f = Math.max(0, Math.sin(t * 1.5 - .5) * 1.5 - .35 + (c.i + r0 * 4) * .10) * h; x += f * (3 + r3 * 5); y += r1 * f * 7; z += r2 * f * 8; a += f * 5 * r0; sc *= Math.max(.25, 1 - f * .4); e += f * .3; }
            else if (k == 'pulse') { const w = Math.max(0, Math.sin(t * 5 + c.i * .6 + c.j * .35)); z += w * 1.6 * h; sc *= 1 + w * .06 * h; e += w * .45 * h; }
            else e += h * .15;
          }
          O.position.set(x, y, z); O.rotation.set(a, a * .7, a * .4); O.scale.set(sc, sc, sc * (c.p == 0 || c.p == 3 ? 1.7 : 1.2)); O.updateMatrix(); O.matrix.premultiply(G); mesh.setMatrixAt(i, O.matrix); ce[i] = e;
        });
      });
      if (any) { mesh.instanceMatrix.needsUpdate = true; ea.needsUpdate = true; } return any;
    },
  };
}
