// The stacked-floors view of the attack graph. The page loads the bundled scene.min.js. After a change here:
// npm i three@0.180.0 esbuild@0.25.9
// npx esbuild scene.js --bundle --minify --format=iife --global-name=Floors --legal-comments=eof --outfile=scene.min.js
import * as T from "three";
import { RoundedBoxGeometry } from "three/examples/jsm/geometries/RoundedBoxGeometry.js";
import { RoomEnvironment } from "three/examples/jsm/environments/RoomEnvironment.js";
import { OrbitControls } from "three/examples/jsm/controls/OrbitControls.js";

// every zone gets its own color. Red is only ever the attack and gold only the target, so neither is in the list
export const COLORS = ["#2f86ff", "#a24bff", "#00c2a8", "#e64fd0", "#7ac943", "#4fc3f7"];
const RED = new T.Color("#ff2d46"), GOLD = new T.Color("#ffc42e"), BG = new T.Color("#0a0d18"), GAP = 5.5, CELL = 2.75, THICK = .3;
const still = matchMedia("(prefers-reduced-motion:reduce)").matches;
const std = o => new T.MeshStandardMaterial({ roughness: .82, metalness: 0, ...o });

/** zones: [{name, hosts}] from the outside in. on: {hover, pick, place} */
export function floors(canvas, zones, links, path, on) {
  const r = new T.WebGLRenderer({ canvas, antialias: true, alpha: false });
  r.setClearColor(BG); r.toneMapping = T.NoToneMapping; r.shadowMap.enabled = true; r.shadowMap.type = T.PCFSoftShadowMap; r.shadowMap.autoUpdate = false;
  const scene = new T.Scene(), cam = new T.OrthographicCamera(-1, 1, 1, -1, .1, 200);
  scene.environment = new T.PMREMGenerator(r).fromScene(new RoomEnvironment(), .04).texture; scene.environmentIntensity = .42;
  const sun = new T.DirectionalLight(0xffffff, 2.3); sun.position.set(-15, 17, 13); sun.castShadow = true; sun.shadow.mapSize.set(2048, 2048); sun.shadow.radius = 6; sun.shadow.bias = -.0005;

  const cols = Math.max(2, Math.ceil(Math.sqrt(Math.max(...zones.map(z => z.hosts.length)) * 1.4))), rows = Math.ceil(Math.max(...zones.map(z => z.hosts.length)) / cols);
  const W = cols * CELL + 1.5, D = rows * CELL + 2.1, H = (zones.length - 1) * GAP, all = new T.Group(), hosts = new Map(), marks = [], slabs = [];
  Object.assign(sun.shadow.camera, { left: -W, right: W, top: W + H / 2, bottom: -W - H / 2, near: 1, far: 70 }); scene.add(sun, all);

  zones.forEach((z, i) => {
    const y = H / 2 - i * GAP;
    const hue = new T.Color(COLORS[i % COLORS.length]); slabs.push({ y, name: z.name, hue });
    // the ones on the path go in the middle, the rest fill in around them
    const n = z.hosts.length, spots = [];
    for (let k = 0; k < n; k++) { const row = Math.floor(k / cols), inRow = Math.min(cols, n - row * cols), used = Math.ceil(n / cols); spots.push([(k % cols - (inRow - 1) / 2) * CELL - (used - 1 - row) % 2 * 1.1, (row - (used - 1) / 2) * CELL - .85]); }
    const front = [...spots].sort((a, b) => Math.hypot(a[0], a[1] - CELL / 2) - Math.hypot(b[0], b[1] - CELL / 2));
    [...z.hosts].sort((a, b) => path.includes(b.id) - path.includes(a.id)).forEach((h, k) => {
      const [x, zz] = front[k], p = h.max_p_exploit || 0, tall = .3 + p * 1.15, jewel = h.is_crown_jewel, g = new T.Group();
      const mat = std({ color: path.includes(h.id) ? RED : hue, transparent: true });
      // a stack of servers, more of them the easier it is to break into
      const box = new T.Group(), n = Math.max(1, Math.round(tall / .29)), unit = new RoundedBoxGeometry(1.3, .24, 1.3, 2, .035), slot = new T.MeshBasicMaterial({ color: 0xffffff, transparent: true });
      for (let u = 0; u < n; u++) {
        const m = new T.Mesh(unit, mat), l = new T.Mesh(new T.BoxGeometry(.62, .05, .02), slot);
        m.position.y = .13 + u * .29; l.position.set(-.18, m.position.y, .652); m.castShadow = m.receiveShadow = true; m.userData.id = h.id; box.add(m, l);
      }
      const topY = n * .29; g.add(box);
      if (jewel) { const cap = new T.Mesh(new T.OctahedronGeometry(.5), std({ color: GOLD, roughness: .3, emissive: GOLD, emissiveIntensity: .35 })); cap.scale.y = 1.3; cap.position.y = topY + .75; cap.castShadow = true; g.add(cap); }
      const ring = new T.Mesh(new T.RingGeometry(.92, 1.02, 48), new T.MeshBasicMaterial({ color: 0xffffff, transparent: true, opacity: .95, depthWrite: false })); ring.visible = false; ring.rotation.x = -Math.PI / 2; ring.position.y = .012; g.add(ring);
      g.position.set(x, y, zz); all.add(g);
      hosts.set(h.id, { g, box, mat, slot, ring, top: new T.Vector3(x, y + topY + (jewel ? 1.5 : 0), zz), foot: new T.Vector3(x, y, zz), floor: i });
      marks.push({ key: h.id, up: !path.includes(h.id) && topY > .6, at: path.includes(h.id) || topY < .6 ? new T.Vector3(x, y, zz + .7) : new T.Vector3(x, y + topY * .5, zz + .65) });
    });
  });
  const boxes = [...hosts.values()].flatMap(h => h.box.children);

  function curve(a, b) {
    const s = hosts.get(a), t = hosts.get(b), from = s.top.clone(), to = t.top.clone(), out = Math.max(.6, from.distanceTo(to) * .28);
    if (s.floor == t.floor) return new T.CubicBezierCurve3(from, from.clone().add(new T.Vector3(0, out, 0)), to.clone().add(new T.Vector3(0, out, 0)), to);
    // between floors: out of the side of the box, then straight down onto the next one
    const side = s.foot.clone(); side.y += .25; const lip = new T.Vector3(s.foot.x + 1.5, s.foot.y, s.foot.z + .55), bend = new T.Vector3(lip.x + (to.x - lip.x) * .35, lip.y - 1.1, lip.z + (to.z - lip.z) * .35);
    return new T.CatmullRomCurve3([side, new T.Vector3(side.x + .95, side.y + .12, side.z + .4), lip, bend, to.clone().add(new T.Vector3(0, .7, 0)), to], false, "centripetal");
  }
  const steps = path.slice(1).map((id, i) => {
    const c = curve(path[i], id), g = new T.TubeGeometry(c, 120, .13, 14), m = new T.Mesh(g, new T.MeshBasicMaterial({ color: RED })), bead = new T.Mesh(new T.SphereGeometry(.27, 24, 16), new T.MeshBasicMaterial({ color: RED }));
    m.renderOrder = bead.renderOrder = 3; g.setDrawRange(0, 0); bead.visible = false;
    const tip = new T.Mesh(new T.ConeGeometry(.36, .6, 28), m.material); tip.position.copy(c.getPoint(1)); tip.position.y += .3; tip.rotation.x = Math.PI; tip.visible = false; tip.renderOrder = 3;
    // remember where it goes through a floor, that's where the hole goes
    const holes = [];
    for (let k = 1; k < 400; k++) for (let f = 0; f < slabs.length; f++) {
      const y = slabs[f].y, p = c.getPoint(k / 400), q = c.getPoint((k - 1) / 400);
      if ((p.y < y) != (q.y < y)) holes.push({ f, x: p.x, z: p.z, at: k / 400 });
    }
    const glow = [.24, .4].map(w => { const h = new T.Mesh(new T.TubeGeometry(c, 120, w, 14), new T.MeshBasicMaterial({ color: RED, transparent: true, opacity: .16, depthWrite: false })); h.geometry.setDrawRange(0, 0); h.renderOrder = 2; all.add(h); return h.geometry; });
    all.add(m, bead, tip); return { c, g, glow, bead, tip, holes, n: g.index.count };
  });
  // floors with the zone name printed on them, and a real hole where the attack comes through
  function print(name, hue) {
    const c = document.createElement("canvas"), g = c.getContext("2d"), k = 110; c.width = W * k; c.height = D * k;
    g.fillStyle = "#" + BG.clone().lerp(hue, .1).getHexString(); g.fillRect(0, 0, c.width, c.height); g.strokeStyle = g.fillStyle = "#" + hue.getHexString(); g.lineWidth = .14 * k; g.strokeRect(0, 0, c.width, c.height);
    if ("fontStretch" in g) g.fontStretch = "condensed";
    let px = 1.25 * k; const set = () => g.font = `800 ${px}px Archivo, sans-serif`; set();
    while (g.measureText(name).width > c.width * .94 && px > 20) { px *= .94; set(); }
    g.fillText(name, .22 * k, c.height - .26 * k);
    const t = new T.CanvasTexture(c); t.colorSpace = T.SRGBColorSpace; t.anisotropy = 16; return t;
  }
  const rough = (o, i) => Array.from({ length: 11 }, (_, k) => { const a = k / 11 * Math.PI * 2, d = .62 + .3 * Math.abs(Math.sin(k * 5.3 + i * 2.1)); return [o.x + Math.cos(a) * d, o.z + Math.sin(a) * d]; });
  slabs.forEach((z, i) => {
    const cuts = steps.flatMap(s => s.holes).filter(o => o.f == i), top = std({ map: print(z.name, z.hue) }), edge = std({ color: z.hue, emissive: z.hue, emissiveIntensity: .35 });
    const make = open => {
      const sh = new T.Shape([[-W / 2, -D / 2], [W / 2, -D / 2], [W / 2, D / 2], [-W / 2, D / 2]].map(p => new T.Vector2(...p)));
      if (open) cuts.forEach((o, k) => sh.holes.push(new T.Path(rough(o, i + k).map(([x, zz]) => new T.Vector2(x, -zz)))));
      const g = new T.ExtrudeGeometry(sh, { depth: THICK, bevelEnabled: false }), p = g.attributes.position, uv = g.attributes.uv;
      for (let k = 0; k < p.count; k++) uv.setXY(k, p.getX(k) / W + .5, p.getY(k) / D + .5);
      const m = new T.Mesh(g, [top, edge]); m.rotation.x = -Math.PI / 2; m.position.y = z.y - THICK; m.castShadow = m.receiveShadow = true; all.add(m); return m;
    };
    const whole = make(false); if (!cuts.length) return;
    const broken = make(true), bits = new T.Group(); broken.visible = bits.visible = false; all.add(bits);
    // dark behind the hole and a hot rim around it
    cuts.forEach((o, k) => { const m = new T.Mesh(new T.ShapeGeometry(new T.Shape(rough(o, i + k).map(([x, zz]) => new T.Vector2(x, -zz)))), new T.MeshBasicMaterial({ color: 0x05060c, side: T.DoubleSide })); m.rotation.x = -Math.PI / 2; m.position.y = z.y - THICK + .02; bits.add(m);
      const rim = new T.CurvePath(), p = rough(o, i + k).map(([x, zz]) => new T.Vector3(x, z.y + .02, zz)); p.forEach((a, q) => rim.add(new T.LineCurve3(a, p[(q + 1) % p.length])));
      for (const [w, op] of [[.05, 1], [.15, .25]]) bits.add(new T.Mesh(new T.TubeGeometry(rim, 132, w, 8, true), new T.MeshBasicMaterial({ color: RED, transparent: op < 1, opacity: op, depthWrite: op == 1 }))); });
    // the pieces it knocked out, falling
    cuts.forEach((o, k) => {
      const e = rough(o, i + k);
      for (let q = 0; q < 7; q++) {
        const a = e[q], b = e[q + 1], sh = new T.Shape([new T.Vector2(0, 0), new T.Vector2((a[0] - o.x) * .55, (a[1] - o.z) * .55), new T.Vector2((b[0] - o.x) * .55, (b[1] - o.z) * .55)]);
        const m = new T.Mesh(new T.ExtrudeGeometry(sh, { depth: .16, bevelEnabled: false }), edge);
        m.position.set((a[0] + o.x) / 2 + Math.sin(q * 9) * .5, z.y - .9 - (q * 37 % 10) * .16, (a[1] + o.z) / 2 + Math.cos(q * 5) * .35); m.rotation.set(q * 1.7, q * 2.3, q); m.castShadow = true; bits.add(m);
      }
    });
    cuts.forEach(o => o.set = on => { if (broken.visible == on) return; broken.visible = bits.visible = on; whole.visible = !on; r.shadowMap.needsUpdate = true; });
  });
  // thin posts, so it reads as one building
  for (const [x, z] of [[-1, -1], [1, -1], [1, 1]]) for (let i = 1; i < slabs.length; i++) {
    const m = new T.Mesh(new T.BoxGeometry(.1, GAP - THICK, .1), std({ color: slabs[i].hue })); m.position.set(x * (W / 2 - .2), slabs[i].y + (GAP - THICK) / 2, z * (D / 2 - .2)); m.castShadow = true; all.add(m);
  }
  const lineMat = new T.MeshBasicMaterial({ color: 0xffffff, transparent: true, opacity: .75 }), web = new T.Group(); all.add(web);

  const ctl = new OrbitControls(cam, canvas); ctl.enablePan = false; ctl.minPolarAngle = .55; ctl.maxPolarAngle = 1.35; ctl.minZoom = .6; ctl.maxZoom = 3; ctl.enableDamping = !still;
  cam.position.setFromSphericalCoords(60, 1.06, -.5);
  let w = 0, h = 0, busy = false, run = null, until = 0, from = 0;
  const v = new T.Vector3();
  function reveal(t) { // t counts steps, so 1.5 is halfway through the second
    steps.forEach((s, i) => { const k = Math.max(0, Math.min(1, t - i)), e = k * k * (3 - 2 * k); [s.g, ...s.glow].forEach(g => g.setDrawRange(0, Math.floor(s.n * e / 6) * 6)); s.bead.visible = k > 0 && k < 1; s.bead.position.copy(s.c.getPoint(e)); s.tip.visible = k >= 1; s.holes.forEach(o => o.set(e > o.at)); });
    on.step && on.step(Math.min(steps.length, Math.floor(t + .001)));
  }
  function frame(now) {
    busy = false;
    if (run !== null) { const t = still ? steps.length : (now - run) / 1500; reveal(t); if (t >= steps.length) run = null; until = now + 200; }
    const drift = ctl.update(); r.render(scene, cam);
    const put = {}; for (const m of marks) { v.copy(m.at).project(cam); put[m.key] = [(v.x + 1) / 2 * w, (1 - v.y) / 2 * h, m.up]; } on.place(put);
    if (run !== null || drift || now < until) kick();
  }
  function kick() { if (!busy && w) { busy = true; requestAnimationFrame(frame); } }
  ctl.addEventListener("change", kick);

  const ray = new T.Raycaster(), at = new T.Vector2(); let down = null, over = null;
  const hit = e => { const b = canvas.getBoundingClientRect(); at.set((e.clientX - b.left) / b.width * 2 - 1, 1 - (e.clientY - b.top) / b.height * 2); ray.setFromCamera(at, cam); const x = ray.intersectObjects(boxes).find(x => x.object.userData.id); return x ? x.object.userData.id : null; };
  canvas.addEventListener("pointermove", e => { if (e.buttons) return; const id = hit(e); if (id !== over) { over = id; canvas.style.cursor = id ? "pointer" : ""; on.hover(id); } });
  canvas.addEventListener("pointerleave", () => { if (over) { over = null; on.hover(null); } });
  canvas.addEventListener("pointerdown", e => down = [e.clientX, e.clientY]);
  canvas.addEventListener("pointerup", e => { if (down && Math.hypot(e.clientX - down[0], e.clientY - down[1]) < 5) on.pick(hit(e)); });

  return {
    size(a, b) {
      w = a; h = b; r.setPixelRatio(Math.min(devicePixelRatio, 2)); r.setSize(w, h, false);
      // on a wide screen the building stands to the right, in front of the number
      const side = w > 900, wide = W * .88 + D * .5 + .6, tall = H * .88 + D * .5 + W * .24 + 2.6, s = Math.max(tall / 2, wide / 2 * h / (side ? w * .64 : w)), dx = side ? s * w / h * .33 : 0, dy = side ? -.1 : .2;
      cam.left = -s * w / h - dx; cam.right = s * w / h - dx; cam.top = s + dy; cam.bottom = -s + dy; cam.updateProjectionMatrix(); r.shadowMap.needsUpdate = true; kick();
    },
    play() { run = performance.now(); kick(); },
    done() { run = null; reveal(steps.length); kick(); },
    home() { ctl.reset(); cam.position.setFromSphericalCoords(60, 1.06, -.5); ctl.update(); kick(); },
    /** dim: hosts to fade. pick: the one with a ring. show: links to draw */
    look(dim, pick, show) {
      for (const [id, x] of hosts) { x.mat.opacity = dim.has(id) ? .2 : 1; x.slot.opacity = x.mat.opacity; x.box.children.forEach(m => m.castShadow = !!m.userData.id && !dim.has(id)); x.ring.visible = id == pick; }
      web.children.forEach(m => m.geometry.dispose()); web.clear();
      for (const l of show) if (hosts.has(l[0]) && hosts.has(l[1])) web.add(new T.Mesh(new T.TubeGeometry(curve(l[0], l[1]), 36, .035, 6), lineMat));
      r.shadowMap.needsUpdate = true; kick();
    },
  };
}
