#!/usr/bin/env node
// Enforces the strict architectural invariants of amcore-hiro-ts:
// 1. Zero runtime npm dependencies in package.json.
// 2. Strict 4-layer DAG (Layer 0 -> Layer 1 -> Layer 2 -> Layer 3), no upward or cyclic imports.
// 3. No `node:*` imports outside explicit Node-only adapter files.
// 4. No browser DOM / Chrome extension globals in Layer 0-2 core modules.
import { readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const SRC = join(ROOT, "src");

const MODULE_LAYER = {
  // Layer 0: primitives, transport, storage
  util: 0,
  crypto: 0,
  net: 0,
  store: 0,
  // Layer 1: protocol, DRM, media primitives
  fairplay: 1,
  account: 1,
  ampapi: 1,
  hls: 1,
  lyrics: 1,
  mp4: 1,
  // Layer 2: root orchestration, playback, activity
  root: 2,
  playback: 2,
  activity: 2,
  // Layer 3: browser execution engines
  player: 3,
  downloader: 3,
};

// Explicit allowed intra-layer dependencies (acyclic).
const ALLOWED_SAME_LAYER = {
  net: new Set(["util", "crypto"]),
  store: new Set(["util", "crypto"]),
  crypto: new Set(["util"]),
  account: new Set(["fairplay"]),
  ampapi: new Set(["hls"]),
  mp4: new Set(["fairplay"]),
  playback: new Set(["root"]),
};

const NODE_ALLOWED_FILES = new Set([
  "src/net/node-http.ts",
  "src/store/node-fs.ts",
]);

const errors = [];

// 1. Zero runtime dependencies check.
const pkg = JSON.parse(readFileSync(join(ROOT, "package.json"), "utf8"));
const deps = pkg.dependencies ? Object.keys(pkg.dependencies) : [];
if (deps.length > 0) {
  errors.push(`package.json must have zero runtime dependencies, found: ${deps.join(", ")}`);
}

// Recursively list .ts files under src/.
function walk(dir) {
  const out = [];
  for (const name of readdirSync(dir)) {
    const full = join(dir, name);
    const st = statSync(full);
    if (st.isDirectory()) out.push(...walk(full));
    else if (name.endsWith(".ts")) out.push(full);
  }
  return out;
}

function moduleOf(filePath) {
  const rel = relative(SRC, filePath).replace(/\\/g, "/");
  const seg = rel.split("/")[0];
  if (!seg || seg.endsWith(".ts")) return "root";
  return seg;
}

const IMPORT_RE = /(?:import|export)\s+(?:type\s+)?(?:[\s\S]*?\s+from\s+)?["']([^"']+)["']/g;
const DYNAMIC_IMPORT_RE = /import\s*\(\s*["']([^"']+)["']\s*\)/g;
const DOM_GLOBAL_RE = /\b(?:(?:document|window|localStorage|sessionStorage|chrome)\s*(?:\.|\[)|new\s+DOMParser\b|DOMParser\s*\()/;

const files = statSync(SRC, { throwIfNoEntry: false }) ? walk(SRC) : [];
const graph = new Map();

for (const file of files) {
  const rel = relative(ROOT, file).replace(/\\/g, "/");
  const mod = moduleOf(file);
  const layer = MODULE_LAYER[mod];
  if (layer === undefined) {
    errors.push(`${rel}: unknown top-level module "${mod}" — register it in scripts/check-dag.mjs`);
    continue;
  }
  if (!graph.has(mod)) graph.set(mod, new Set());

  const src = readFileSync(file, "utf8");
  const specifiers = [];
  for (const re of [IMPORT_RE, DYNAMIC_IMPORT_RE]) {
    re.lastIndex = 0;
    let m;
    while ((m = re.exec(src)) !== null) {
      if (m[1]) specifiers.push(m[1]);
    }
  }

  for (const spec of specifiers) {
    if (spec.startsWith("node:")) {
      if (!NODE_ALLOWED_FILES.has(rel)) {
        errors.push(`${rel}: forbidden Node builtin import "${spec}" outside Node-only adapters`);
      }
      continue;
    }
    if (!spec.startsWith(".")) {
      errors.push(`${rel}: forbidden bare/npm runtime import "${spec}" (strict zero runtime deps)`);
      continue;
    }
    const targetPath = resolve(dirname(file), spec.replace(/\.js$/, ".ts"));
    const targetMod = moduleOf(targetPath);
    const targetLayer = MODULE_LAYER[targetMod];
    if (targetLayer === undefined) {
      errors.push(`${rel}: import "${spec}" resolves to unknown module "${targetMod}"`);
      continue;
    }
    if (targetMod === mod) continue;

    graph.get(mod).add(targetMod);
    if (targetLayer > layer) {
      errors.push(
        `${rel}: upward layer import forbidden (${mod}[L${layer}] -> ${targetMod}[L${targetLayer}])`,
      );
    } else if (targetLayer === layer) {
      const allowed = ALLOWED_SAME_LAYER[mod];
      if (!allowed || !allowed.has(targetMod)) {
        errors.push(
          `${rel}: undeclared same-layer import (${mod}[L${layer}] -> ${targetMod}[L${targetLayer}])`,
        );
      }
    }
  }

  // Strip comments before checking forbidden DOM globals in Layer 0-2.
  if (layer <= 2) {
    const stripped = src
      .replace(/\/\*[\s\S]*?\*\//g, "")
      .replace(/\/\/[^\n]*/g, "");
    const m = DOM_GLOBAL_RE.exec(stripped);
    if (m) {
      errors.push(`${rel}: forbidden DOM/extension global "${m[0]}" in Layer ${layer} module`);
    }
  }
}

// Cycle detection on module graph.
const visiting = new Set();
const visited = new Set();
function dfs(node, trail) {
  if (visited.has(node)) return;
  if (visiting.has(node)) {
    errors.push(`module dependency cycle detected: ${[...trail, node].join(" -> ")}`);
    return;
  }
  visiting.add(node);
  for (const next of graph.get(node) ?? []) {
    dfs(next, [...trail, node]);
  }
  visiting.delete(node);
  visited.add(node);
}
for (const mod of graph.keys()) dfs(mod, []);

if (errors.length > 0) {
  console.error("check-dag FAILED:");
  for (const e of errors) console.error(`  - ${e}`);
  process.exit(1);
}

console.log(`check-dag OK (${files.length} source files, 0 runtime deps, 4-layer DAG verified)`);
