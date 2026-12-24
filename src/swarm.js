// The swarm: thousands of cubes in one draw call. All figures live in one texture, the graphics card moves the cubes between them.
import * as THREE from 'three';
import { EffectComposer } from 'three/addons/postprocessing/EffectComposer.js';
import { RenderPass } from 'three/addons/postprocessing/RenderPass.js';
import { UnrealBloomPass } from 'three/addons/postprocessing/UnrealBloomPass.js';
import { OutputPass } from 'three/addons/postprocessing/OutputPass.js';
import { rnd, BLOCKS } from './shapes.js';

const W = 240;   // cubes per texture row (3 texels each)
export const THEMES = {};
export const FLOOR = -2.12;

function chamferBox(c = .13) {
  const P = [], Nn = [], I = [], h = .5, q = h - c, ax = [[0, 1, 2], [1, 2, 0], [2, 0, 1]], key = {};
  for (const [a, b, d] of ax) for (const s of [-1, 1]) {
    const o = P.length / 3; for (const [u, v] of [[-1, -1], [1, -1], [1, 1], [-1, 1]]) { const p = [0, 0, 0], n = [0, 0, 0]; p[a] = s * h; p[b] = u * q; p[d] = v * q; n[a] = s; P.push(...p); Nn.push(...n); key[[a, Math.sign(p[0]), Math.sign(p[1]), Math.sign(p[2])]] = P.length / 3 - 1; }
    s > 0 ? I.push(o, o + 1, o + 2, o, o + 2, o + 3) : I.push(o, o + 2, o + 1, o, o + 3, o + 2);
  }
  const tri = (a, b, c_) => { const g = (i) => new THREE.Vector3(P[i * 3], P[i * 3 + 1], P[i * 3 + 2]), A = g(a), n = g(b).sub(A).cross(g(c_).sub(A)); n.dot(A.add(g(b)).add(g(c_))) > 0 ? I.push(a, b, c_) : I.push(a, c_, b); };
  for (const [a, b, d] of ax) for (const u of [-1, 1]) for (const v of [-1, 1]) {   // twelve edges along axis d
    const k = (f, w) => { const s = [0, 0, 0]; s[a] = u; s[b] = v; s[d] = w; return key[[f, ...s]]; }; tri(k(a, -1), k(a, 1), k(b, 1)); tri(k(a, -1), k(b, 1), k(b, -1));
  }
  for (const x of [-1, 1]) for (const y of [-1, 1]) for (const z of [-1, 1]) tri(key[[0, x, y, z]], key[[1, x, y, z]], key[[2, x, y, z]]);
  return { P: new Float32Array(P), N: new Float32Array(Nn), I };
}

const HEAD = /* glsl */`
  precision highp sampler2D;
  uniform sampler2D tD; uniform float uA, uB, uM, uT, uScr, uAmp, uPtrF, uKick, uDim; uniform vec3 uPtr; uniform vec4 uBC[8]; uniform float uHB[8]; uniform vec3 uPal[10]; uniform vec2 uMR[10]; uniform float uFl, uMir, uMK;
  attribute float aId; attribute vec4 aR; varying vec3 vC; varying float vE; varying vec2 vMR; varying float vF;
  vec4 T(float s, int k){ int i = int(aId) * 3 + k; return texelFetch(tD, ivec2(i % ${W * 3}, int(s) * ROWS + i / ${W * 3}), 0); }
  mat3 rx(float a){ float c=cos(a),s=sin(a); return mat3(1,0,0, 0,c,s, 0,-s,c);} mat3 ry(float a){ float c=cos(a),s=sin(a); return mat3(c,0,-s, 0,1,0, s,0,c);} mat3 rz(float a){ float c=cos(a),s=sin(a); return mat3(c,s,0, -s,c,0, 0,0,1);}
  void motion(inout vec3 p, vec4 c, inout float k, inout mat3 R, inout float e){
    int m = int(c.z + .5); float a = c.w; vec3 r = aR.yzw - .5;
    if (m == 1) { mat3 q = ry(uT * a); p = q * p; R = q; }
    else if (m == 3) { float f = fract(uT * .085 + a); p += (vec3(.55, .75, .9) + r * 1.5) * f * f * 1.5; k *= 1. - smoothstep(.55, 1., f); R = rx(f * 4. * r.x) * ry(f * 5. * r.y); }
    else if (m == 4) { p += sin(uT * (.8 + aR.y) + aR.yzw * 40.) * a; }
    else if (m == 5) { float h = uHB[int(a + .5)]; vec4 b = uBC[int(a + .5)]; mat3 q = ry(b.w + sin(uT * .5 + a * 1.7) * .10 + h * .35) * rx(.05 + sin(uT * .6 + a * 2.3) * .05); p = q * (p * (1. + h * .14)); p += b.xyz + vec3(0., sin(uT * .8 + a * 2.7) * .045, h * .45); R = q; e = e * (1. + h * .8); }
    else if (m == 7) { float f = fract(uT * (.28 + .22 * aR.y) + a); p.y += f * .95; p.x += sin(uT * 3. + p.y * 4.) * .07 * f; p.xz *= 1. - f * .45; k *= (1. - f) * (.6 + .4 * smoothstep(0., .15, f)); }
    else if (m == 8) { float f = fract(uT * .07 + a); p.y -= f * f * 3.4; p.xz += vec2(sin(uT + a * 30.), cos(uT * .8 + a * 20.)) * .35 * f; k *= 1. - smoothstep(.75, 1., f); R = rx(uT * r.x * 4.) * rz(uT * r.y * 4.); }
    else if (m == 9) { mat3 q = ry(sin(uT * .35 * sign(a) + a * 3.) * .30); p = q * p; R = q; }
    else if (m == 10) { p.y += .13 * sin(uT * .8 + a * 8.) + .06 * sin(uT * 1.3 + p.x * 1.7); }
  }`;
const BEGIN = /* glsl */`
  vec4 a0 = T(uA, 0), a1 = T(uA, 1), a2 = T(uA, 2), b0 = T(uB, 0), b1 = T(uB, 1), b2 = T(uB, 2);
  float ka = 1., kb = 1., ea = a1.y, eb = b1.y; mat3 Ra = mat3(1.), Rb = mat3(1.); vec3 pa = a0.xyz, pb = b0.xyz; motion(pa, a1, ka, Ra, ea); motion(pb, b1, kb, Rb, eb);
  float e = smoothstep(0., 1., clamp(uM * 1.55 - aR.x * .55, 0., 1.)), fly = 4. * e * (1. - e);
  float rot_ = max(fly, uScr * (.55 + .45 * aR.x)); vec3 r_ = aR.yzw - .5;
  vec3 pos = mix(pa, pb, e) + r_ * fly * uAmp + vec3(sin(e * 5. + aR.y * 6.3), cos(e * 4. + aR.z * 6.3), sin(e * 6. + aR.w * 6.3)) * fly * uAmp * .22;
  pos += (r_ * vec3(5.5, 4.2, 4.5) + normalize(pos + .001) * (.4 + aR.x)) * uScr;
  vec3 sz = mix(a0.w * a2.xyz * ka, b0.w * b2.xyz * kb, e); float sm = min(min(sz.x, sz.y), sz.z); sz = mix(sz, vec3(max(sm, min(max(sz.x, max(sz.y, sz.z)), .035))), rot_ * .85);
  float em = mix(ea, eb, e); vC = mix(uPal[int(a1.x + .5)], uPal[int(b1.x + .5)], e); vMR = mix(uMR[int(a1.x + .5)], uMR[int(b1.x + .5)], e);
  vec3 dp = pos - uPtr; float pf = exp(-dot(dp.xy, dp.xy) / .16) * uPtrF; pos += (normalize(dp + r_ * .3 + vec3(0., 0., .25)) * .24 + vec3(0., 0., .22 * aR.y)) * pf; em += pf * .22;
  vec3 t_ = r_ * (rot_ * 11. + pf * 3.); mat3 R = rx(t_.x) * ry(t_.y) * rz(t_.z) * (e < .5 ? Ra : Rb);
  vE = (em + uKick * .5 * aR.x) * uDim; vC *= uDim; objectNormal = R * normal;
  vec3 local_ = R * (position * sz) + pos;`;

export function createSwarm(canvas, { N, shapes, big, dpr }) {
  const R = new THREE.WebGLRenderer({ canvas, antialias: false, powerPreference: 'high-performance', stencil: false }); R.setPixelRatio(dpr); R.toneMapping = THREE.ACESFilmicToneMapping; R.toneMappingExposure = 1.12;
  const scene = new THREE.Scene(), cam = new THREE.PerspectiveCamera(32, 1, .1, 60); cam.position.z = 10.2; scene.background = new THREE.Color(0x040504);
  // light panels turned into reflections
  const es = new THREE.Scene(); es.background = new THREE.Color(0x030403); const panel = (x, y, z, w, h, c, s) => { const m = new THREE.Mesh(new THREE.PlaneGeometry(w, h), new THREE.MeshBasicMaterial({ color: new THREE.Color(c).multiplyScalar(s), side: THREE.DoubleSide })); m.position.set(x, y, z); m.lookAt(0, 0, 0); es.add(m); };
  panel(-3, 7, 5, 6, 3, 0xfff3dc, 7); panel(-9, 1, 1, 2, 8, 0x9be04a, 8); panel(9, 2, -1, 2, 7, 0xff9a36, 8); panel(3, 4, 9, 4, 1.2, 0xfff6e6, 4); panel(0, -7, 2, 9, 4, 0x3a5a20, 1.2); panel(-4, 3, -8, 5, 2, 0xd8ffb0, 5);
  const pm = new THREE.PMREMGenerator(R); scene.environment = pm.fromScene(es, .03).texture; scene.environmentIntensity = .62;
  const dl = new THREE.DirectionalLight(0xfff0d8, 1.75); dl.position.set(-5, 7, 5); const dg = new THREE.DirectionalLight(0x9be04a, 1.5); dg.position.set(-8, 1, -3); const da = new THREE.DirectionalLight(0xff9a36, 1.9); da.position.set(8, 2, -3); scene.add(dl, dg, da);

  const SH = shapes.length, ROWS = Math.ceil(N / W), data = new Float32Array(W * 3 * ROWS * SH * 4);
  const tex = new THREE.DataTexture(data, W * 3, ROWS * SH, THREE.RGBAFormat, THREE.FloatType);
  function put(si, L) {
    const key = L.map((v) => v[0] * .7 + v[1] * .5 + (rnd() - .5) * 1.4), ix = [...L.keys()].sort((a, b) => key[a] - key[b]), base = si * ROWS * W * 3 * 4, n = Math.min(L.length, N);
    for (let i = 0; i < N; i++) {
      // spare cubes hide inside the figure, spread evenly so the order still matches
      const v = i < n ? L[ix[i]] : L[ix[Math.floor(rnd() * n)]], o = base + slot[i] * 12;
      data[o] = v[0]; data[o + 1] = v[1]; data[o + 2] = v[2]; data[o + 3] = i < n ? v[3] : 0; data[o + 4] = v[4]; data[o + 5] = v[5]; data[o + 6] = v[6]; data[o + 7] = v[7]; data[o + 8] = v[8]; data[o + 9] = v[9]; data[o + 10] = v[10];
    }
  }
  const slot = [...Array(N).keys()];
  shapes.forEach((L, i) => put(i, L)); tex.needsUpdate = true;

  const cb = chamferBox(), g = new THREE.InstancedBufferGeometry(); g.setAttribute('position', new THREE.BufferAttribute(cb.P, 3)); g.setAttribute('normal', new THREE.BufferAttribute(cb.N, 3)); g.setIndex(cb.I); g.instanceCount = N;
  const id = new Float32Array(N), ar = new Float32Array(N * 4); for (let i = 0; i < N; i++) { id[i] = i; for (let k = 0; k < 4; k++) ar[i * 4 + k] = rnd(); }
  g.setAttribute('aId', new THREE.InstancedBufferAttribute(id, 1)); g.setAttribute('aR', new THREE.InstancedBufferAttribute(ar, 4));
  const pal = Array.from({ length: 10 }, () => new THREE.Color()), palTo = Array.from({ length: 10 }, () => new THREE.Color());
  const MR = [[0, .42], [.15, .40], [.30, .40], [.62, .32], [0, .5], [.2, .4], [.2, .5], [0, .55], [0, .5], [.45, .5]].map((q) => new THREE.Vector2(...q));
  const U = { tD: { value: tex }, uA: { value: 0 }, uB: { value: 0 }, uM: { value: 0 }, uT: { value: 0 }, uScr: { value: 0 }, uHB: { value: new Array(8).fill(0) }, uBC: { value: BLOCKS.map((b) => new THREE.Vector4(...b)) }, uAmp: { value: 1.6 }, uPtr: { value: new THREE.Vector3(99, 99, 0) }, uPtrF: { value: 0 }, uKick: { value: 0 }, uDim: { value: 1 }, uPal: { value: pal }, uMR: { value: MR }, uFl: { value: FLOOR }, uMK: { value: 1 } };
  const patch = (mat, mir) => {
    mat.onBeforeCompile = (s) => {
      Object.assign(s.uniforms, U, { uMir: { value: mir } });
      s.vertexShader = HEAD.replace('ROWS', ROWS) + '\n' + s.vertexShader.replace('#include <beginnormal_vertex>', 'vec3 objectNormal;' + BEGIN).replace('#include <begin_vertex>', 'vec3 transformed = local_; float wy = (modelMatrix * vec4(transformed, 1.)).y; vF = uMir > .5 ? smoothstep(uFl - 2.6, uFl, wy) * step(wy, uFl) * .30 * uMK : 1.;');
      s.fragmentShader = 'varying vec3 vC; varying float vE; varying vec2 vMR; varying float vF;\n' + s.fragmentShader.replace('#include <color_fragment>', 'diffuseColor.rgb = vC;').replace('#include <roughnessmap_fragment>', 'float roughnessFactor = vMR.y;').replace('#include <metalnessmap_fragment>', 'float metalnessFactor = vMR.x;')
        .replace('#include <emissivemap_fragment>', 'totalEmissiveRadiance = vC * vE * .95;').replace('#include <opaque_fragment>', '#include <opaque_fragment>\n gl_FragColor.rgb *= vF;');
    }; mat.customProgramCacheKey = () => 'sw' + mir; return mat;
  };
  const group = new THREE.Group(), mesh = new THREE.Mesh(g, patch(new THREE.MeshStandardMaterial({ envMapIntensity: 1 }), 0)); mesh.frustumCulled = false; group.add(mesh); scene.add(group);
  const mirror = new THREE.Mesh(g, patch(new THREE.MeshStandardMaterial({}), 1)); mirror.frustumCulled = false; mirror.matrixAutoUpdate = false; mirror.matrixWorldAutoUpdate = false; mirror.visible = big; scene.add(mirror);
  const flip = new THREE.Matrix4().makeTranslation(0, 2 * FLOOR, 0).multiply(new THREE.Matrix4().makeScale(1, -1, 1));

  // pools of light on the floor
  const pool = new THREE.Mesh(new THREE.PlaneGeometry(44, 16), new THREE.ShaderMaterial({ transparent: true, depthWrite: false, blending: THREE.AdditiveBlending, uniforms: { uG: { value: pal[4] }, uAm: { value: pal[3] }, uX: { value: 0 }, uK: { value: 1 } },
    vertexShader: 'varying vec2 v; void main(){ v = position.xy; gl_Position = projectionMatrix * modelViewMatrix * vec4(position, 1.); }',
    fragmentShader: `varying vec2 v; uniform vec3 uG, uAm; uniform float uX, uK; float h(vec2 p){ return fract(sin(dot(p, vec2(12.9, 78.2))) * 43758.5); } float n(vec2 p){ vec2 i = floor(p), f = fract(p); f = f*f*(3.-2.*f); return mix(mix(h(i), h(i+vec2(1,0)), f.x), mix(h(i+vec2(0,1)), h(i+vec2(1,1)), f.x), f.y); }
      void main(){ vec2 p = v - vec2(uX, 0.); float r = .55 + .45 * n(v * vec2(2.2, 5.)) * n(v * vec2(5., 11.) + 3.); vec3 c = uG * exp(-dot((p + vec2(2.2, 0.)) * vec2(.34, .30), (p + vec2(2.2, 0.)) * vec2(.34, .30))) * .085 + uAm * exp(-dot((p - vec2(2.6, .6)) * vec2(.36, .34), (p - vec2(2.6, .6)) * vec2(.36, .34))) * .075; gl_FragColor = vec4(c * r * uK * smoothstep(8., 2., v.y), 1.); }` }));
  pool.rotation.x = -Math.PI / 2; pool.position.set(0, FLOOR, 0); scene.add(pool);

  // falling characters behind everything
  const M = big ? 260 : 120, atlas = document.createElement('canvas'); atlas.width = 512; atlas.height = 128; { const c = atlas.getContext('2d'); c.fillStyle = '#fff'; c.font = '600 46px "JetBrains Mono", monospace'; c.textAlign = 'center'; c.textBaseline = 'middle'; [...'0123456789ABCDEF'].forEach((h, i) => c.fillText(h, (i % 8) * 64 + 32, (i >> 3) * 64 + 34)); }
  const pg = new THREE.BufferGeometry(), pp = new Float32Array(M * 3), pr = new Float32Array(M * 2); for (let i = 0; i < M; i++) { pp[i * 3] = (rnd() - .5) * 20; pp[i * 3 + 1] = rnd() * 9; pp[i * 3 + 2] = -7 + rnd() * 7.2; pr[i * 2] = Math.floor(rnd() * 16); pr[i * 2 + 1] = .3 + rnd() * .7; }
  pg.setAttribute('position', new THREE.BufferAttribute(pp, 3)); pg.setAttribute('r', new THREE.BufferAttribute(pr, 2));
  const at = new THREE.CanvasTexture(atlas), rain = new THREE.Points(pg, new THREE.ShaderMaterial({ transparent: true, depthWrite: false, blending: THREE.AdditiveBlending, uniforms: { t: { value: at }, uT: U.uT, uG: { value: pal[4] }, uS: { value: 1 }, uSc: { value: 0 } },
    vertexShader: 'attribute vec2 r; uniform float uT, uS, uSc; varying vec2 c; varying float a; void main(){ vec3 p = position; p.y = mod(p.y - uT * .22 * r.y + uSc * .8, 9.) - 4.2; c = vec2(mod(r.x, 8.), 1. - floor(r.x / 8.)); a = r.y * smoothstep(-4.2, -2.6, p.y) * smoothstep(4.8, 3., p.y); vec4 m = modelViewMatrix * vec4(p, 1.); gl_Position = projectionMatrix * m; gl_PointSize = uS * .135 / -m.z; }',
    fragmentShader: 'uniform sampler2D t; uniform vec3 uG; varying vec2 c; varying float a; void main(){ vec2 q = vec2(gl_PointCoord.x, 1. - gl_PointCoord.y); float k = texture2D(t, vec2((c.x + q.x) / 8., (c.y + q.y) / 2.)).a; gl_FragColor = vec4(uG * k * a * .26, 1.); }' })); rain.frustumCulled = false; scene.add(rain);

  // the wall of functions is drawn on top, in screen pixels
  const wall = new THREE.Scene(), wcam = new THREE.OrthographicCamera(0, 1, 0, -1, -600, 600); wall.environment = scene.environment; wall.environmentIntensity = .8; const w1 = dl.clone(), w2 = da.clone(), w3 = dg.clone(); w1.intensity = 2.6; wall.add(w1, w2, w3);

  const rt = new THREE.WebGLRenderTarget(4, 4, { type: THREE.HalfFloatType, samples: big ? 4 : 2 }), comp = new EffectComposer(R, rt); comp.setPixelRatio(dpr); comp.addPass(new RenderPass(scene, cam));
  const wp = new RenderPass(wall, wcam); wp.clear = false; wp.clearDepth = true; wp.enabled = false; comp.addPass(wp);
  const bloom = new UnrealBloomPass(new THREE.Vector2(4, 4), .30, .55, 1.0); comp.addPass(bloom); comp.addPass(new OutputPass());

  let vw = 1, vh = 1;
  const api = { R, scene, cam, group, U, wall, wcam, wp, pal, palTo, comp, bloom, rain, pool, geometry: g, put, tex, chamfer: cb, MR, THREE,
    size(w, h, d = dpr) { vw = w; vh = h; R.setPixelRatio(d); comp.setPixelRatio(d); R.setSize(w, h, false); comp.setSize(w, h); cam.aspect = w / h; cam.fov = 32; cam.updateProjectionMatrix(); wcam.right = w; wcam.bottom = -h; wcam.updateProjectionMatrix(); rain.material.uniforms.uS.value = h * d * 1.75; },
    unitsHigh: () => 2 * cam.position.z * Math.tan(cam.fov * Math.PI / 360), unitsWide: () => 2 * cam.position.z * Math.tan(cam.fov * Math.PI / 360) * vw / vh,
    render() { group.updateMatrixWorld(true); mirror.matrixWorld.multiplyMatrices(flip, group.matrixWorld); mirror.matrix.copy(mirror.matrixWorld); mirror.modelViewMatrix; pool.material.uniforms.uX.value = group.position.x; comp.render(); },
    mirror, setBloom(v) { bloom.enabled = v; } };
  return api;
}
