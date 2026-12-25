// The stacked-floors view of the attack graph. The page loads the bundled scene.min.js. After a change here:
// npm i three@0.180.0 esbuild@0.25.9
// npx esbuild scene.js --bundle --minify --format=iife --global-name=Floors --legal-comments=eof --outfile=scene.min.js
import * as T from "three";
import { RoundedBoxGeometry } from "three/examples/jsm/geometries/RoundedBoxGeometry.js";
import { RoomEnvironment } from "three/examples/jsm/environments/RoomEnvironment.js";
import { OrbitControls } from "three/examples/jsm/controls/OrbitControls.js";

const RED = new T.Color("#dc1409"), GOLD = new T.Color("#f0b429"), COLD = new T.Color("#d6dade"), SLATE = new T.Color("#7d868f"), GAP = 4.3, CELL = 2.7;
const still = matchMedia("(prefers-reduced-motion:reduce)").matches;
const std = o => new T.MeshStandardMaterial({ roughness: .45, metalness: .05, ...o });

/** zones: [{name, hosts}] from the outside in. on: {hover, pick, place} */
export function floors(canvas, zones, links, path, on) {
  const r = new T.WebGLRenderer({ canvas, antialias: true, alpha: true });
  r.toneMapping = T.NeutralToneMapping; r.shadowMap.enabled = true; r.shadowMap.type = T.PCFSoftShadowMap; r.shadowMap.autoUpdate = false;
  const scene = new T.Scene(), cam = new T.OrthographicCamera(-1, 1, 1, -1, .1, 200);
  scene.environment = new T.PMREMGenerator(r).fromScene(new RoomEnvironment(), .04).texture; scene.environmentIntensity = .6;
  const sun = new T.DirectionalLight(0xffffff, 2.1); sun.position.set(-8, 22, 12); sun.castShadow = true; sun.shadow.mapSize.set(2048, 2048); sun.shadow.radius = 6; sun.shadow.bias = -.0005;

  const cols = Math.max(2, Math.ceil(Math.sqrt(Math.max(...zones.map(z => z.hosts.length)) * 1.4))), rows = Math.ceil(Math.max(...zones.map(z => z.hosts.length)) / cols);
  const W = cols * CELL + 1, D = rows * CELL + .8, H = (zones.length - 1) * GAP, all = new T.Group(), hosts = new Map(), marks = [];
  Object.assign(sun.shadow.camera, { left: -W, right: W, top: W + H / 2, bottom: -W - H / 2, near: 1, far: 70 }); scene.add(sun, all);

  zones.forEach((z, i) => {
    const y = H / 2 - i * GAP;
    const slab = new T.Mesh(new RoundedBoxGeometry(W, .16, D, 3, .07), std({ color: 0xffffff, transparent: true, opacity: .8, roughness: .3, depthWrite: false }));
    slab.position.y = y - .08; slab.receiveShadow = true; slab.renderOrder = i ? 1 : 2; all.add(slab);
    marks.push({ key: "zone:" + z.name, at: new T.Vector3(-W / 2 - .15, y, -D / 2) });
    // the ones on the path go in the middle, the rest fill in around them
    const n = z.hosts.length, spots = [];
    for (let k = 0; k < n; k++) { const row = Math.floor(k / cols), inRow = Math.min(cols, n - row * cols), used = Math.ceil(n / cols); spots.push([(k % cols - (inRow - 1) / 2) * CELL, (row - (used - 1) / 2) * CELL]); }
    const front = [...spots].sort((a, b) => Math.hypot(a[0], a[1] - CELL / 2) - Math.hypot(b[0], b[1] - CELL / 2));
    [...z.hosts].sort((a, b) => path.includes(b.id) - path.includes(a.id)).forEach((h, k) => {
      const [x, zz] = front[k], p = h.max_p_exploit || 0, tall = .3 + p * 1.15, jewel = h.is_crown_jewel, g = new T.Group();
      const mat = std({ color: path.includes(h.id) ? RED : COLD.clone().lerp(SLATE, p * .75), transparent: true });
      const box = new T.Mesh(new RoundedBoxGeometry(1.15, tall, 1.15, 4, .1), mat); box.position.y = tall / 2; box.castShadow = box.receiveShadow = true; g.add(box);
      if (jewel) { const cap = new T.Mesh(new T.OctahedronGeometry(.42), std({ color: GOLD, metalness: .75, roughness: .22 })); cap.scale.y = 1.25; cap.position.y = tall + .62; cap.castShadow = true; g.add(cap); }
      const ring = new T.Mesh(new T.RingGeometry(.92, 1.02, 48), new T.MeshBasicMaterial({ color: 0x111111, transparent: true, opacity: .9, depthWrite: false })); ring.visible = false; ring.rotation.x = -Math.PI / 2; ring.position.y = .012; g.add(ring);
      g.position.set(x, y, zz); all.add(g); box.userData.id = h.id;
      hosts.set(h.id, { g, box, mat, ring, top: new T.Vector3(x, y + tall + (jewel ? 1.2 : 0), zz), foot: new T.Vector3(x, y, zz), floor: i });
      marks.push({ key: h.id, at: new T.Vector3(x, y, zz + .62) });
    });
  });
  const boxes = [...hosts.values()].map(h => h.box);

  function curve(a, b) {
    const s = hosts.get(a), t = hosts.get(b), from = s.top.clone(), to = t.top.clone(), out = Math.max(.6, from.distanceTo(to) * .28);
    if (s.floor == t.floor) return new T.CubicBezierCurve3(from, from.clone().add(new T.Vector3(0, out, 0)), to.clone().add(new T.Vector3(0, out, 0)), to);
    // between floors: out of the side of the box, then straight down onto the next one
    const side = s.foot.clone(); side.y += .25; return new T.CubicBezierCurve3(side, side.clone().add(new T.Vector3((to.x - side.x) * .6, 0, (to.z - side.z) * .6 + .9)), to.clone().add(new T.Vector3(0, GAP * .55, 0)), to);
  }
  const steps = path.slice(1).map((id, i) => {
    const c = curve(path[i], id), g = new T.TubeGeometry(c, 90, .085, 12), m = new T.Mesh(g, new T.MeshBasicMaterial({ color: RED })), bead = new T.Mesh(new T.SphereGeometry(.2, 24, 16), new T.MeshBasicMaterial({ color: RED }));
    m.renderOrder = bead.renderOrder = 3; g.setDrawRange(0, 0); bead.visible = false;
    const tip = new T.Mesh(new T.ConeGeometry(.24, .5, 24), m.material); tip.position.copy(c.getPoint(1)); tip.position.y += .25; tip.rotation.x = Math.PI; tip.visible = false; tip.renderOrder = 3;
    // a ring where it goes through a floor
    const holes = []; for (let k = 1; k < 200; k++) for (let f = 0; f < zones.length; f++) { const y = H / 2 - f * GAP, p = c.getPoint(k / 200), q = c.getPoint((k - 1) / 200); if ((p.y - y) * (q.y - y) < 0) { const o = new T.Mesh(new T.RingGeometry(.2, .3, 40), new T.MeshBasicMaterial({ color: RED, side: T.DoubleSide })); o.rotation.x = -Math.PI / 2; o.position.set(p.x, y + .015, p.z); o.visible = false; o.userData.at = k / 200; all.add(o); holes.push(o); } }
    all.add(m, bead, tip); return { c, g, bead, tip, holes, n: g.index.count };
  });
  const lineMat = new T.MeshBasicMaterial({ color: 0x15171a, transparent: true, opacity: .55 }), web = new T.Group(); all.add(web);

  const ctl = new OrbitControls(cam, canvas); ctl.enablePan = false; ctl.minPolarAngle = .55; ctl.maxPolarAngle = 1.35; ctl.minZoom = .6; ctl.maxZoom = 3; ctl.enableDamping = !still;
  cam.position.setFromSphericalCoords(60, 1.06, -.5);
  let w = 0, h = 0, busy = false, run = null, until = 0, from = 0;
  const v = new T.Vector3();
  function reveal(t) { // t counts steps, so 1.5 is halfway through the second
    steps.forEach((s, i) => { const k = Math.max(0, Math.min(1, t - i)), e = k * k * (3 - 2 * k); s.g.setDrawRange(0, Math.floor(s.n * e / 6) * 6); s.bead.visible = k > 0 && k < 1; s.bead.position.copy(s.c.getPoint(e)); s.tip.visible = k >= 1; s.holes.forEach(o => o.visible = e > o.userData.at); });
    on.step && on.step(Math.min(steps.length, Math.floor(t + .001)));
  }
  function frame(now) {
    busy = false;
    if (run !== null) { const t = still ? steps.length : (now - run) / 1500; reveal(t); if (t >= steps.length) run = null; until = now + 200; }
    const drift = ctl.update(); r.render(scene, cam);
    const put = {}; for (const m of marks) { v.copy(m.at).project(cam); put[m.key] = [(v.x + 1) / 2 * w, (1 - v.y) / 2 * h]; } on.place(put);
    if (run !== null || drift || now < until) kick();
  }
  function kick() { if (!busy && w) { busy = true; requestAnimationFrame(frame); } }
  ctl.addEventListener("change", kick);

  const ray = new T.Raycaster(), at = new T.Vector2(); let down = null, over = null;
  const hit = e => { const b = canvas.getBoundingClientRect(); at.set((e.clientX - b.left) / b.width * 2 - 1, 1 - (e.clientY - b.top) / b.height * 2); ray.setFromCamera(at, cam); const x = ray.intersectObjects(boxes)[0]; return x ? x.object.userData.id : null; };
  canvas.addEventListener("pointermove", e => { if (e.buttons) return; const id = hit(e); if (id !== over) { over = id; canvas.style.cursor = id ? "pointer" : ""; on.hover(id); } });
  canvas.addEventListener("pointerleave", () => { if (over) { over = null; on.hover(null); } });
  canvas.addEventListener("pointerdown", e => down = [e.clientX, e.clientY]);
  canvas.addEventListener("pointerup", e => { if (down && Math.hypot(e.clientX - down[0], e.clientY - down[1]) < 5) on.pick(hit(e)); });

  return {
    size(a, b) {
      w = a; h = b; r.setPixelRatio(Math.min(devicePixelRatio, 2)); r.setSize(w, h, false);
      const wide = W * .88 + D * .5 + (w < h ? 4.6 : 3.4), tall = H * .88 + D * .47 + W * .24 + 2.4, s = Math.max(tall / 2, wide / 2 * h / w);
      cam.left = -s * w / h; cam.right = s * w / h; cam.top = s; cam.bottom = -s; cam.updateProjectionMatrix(); r.shadowMap.needsUpdate = true; kick();
    },
    play() { run = performance.now(); kick(); },
    done() { run = null; reveal(steps.length); kick(); },
    home() { ctl.reset(); cam.position.setFromSphericalCoords(60, 1.06, -.5); ctl.update(); kick(); },
    /** dim: hosts to fade. pick: the one with a ring. show: links to draw */
    look(dim, pick, show) {
      for (const [id, x] of hosts) { x.mat.opacity = dim.has(id) ? .16 : 1; x.box.castShadow = !dim.has(id); x.ring.visible = id == pick; }
      web.children.forEach(m => m.geometry.dispose()); web.clear();
      for (const l of show) if (hosts.has(l[0]) && hosts.has(l[1])) web.add(new T.Mesh(new T.TubeGeometry(curve(l[0], l[1]), 36, .022, 6), lineMat));
      r.shadowMap.needsUpdate = true; kick();
    },
  };
}
