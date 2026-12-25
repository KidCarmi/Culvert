// Third-party inventory of the production bundle (compliance finding F-002).
//
// package-lock.json says what was INSTALLED. This plugin records what the
// bundler actually put into the shipped files: for every emitted chunk it
// reads the build's own module graph, attributes each module to the npm
// package it came from (or to a bundler-injected runtime helper), copies that
// package's license files verbatim, and writes the result, together with the
// SHA-256 of every file in dist, to frontend/bundle-inventory.json.
//
// The inventory is committed generated output, drift-gated with dist
// (scripts/check-generated-drift.sh). internal/compliance reads it without
// Node: it binds the inventory to the committed dist by digest, holds every
// package to the reviewed list in compliance/frontend-packages.yaml, and
// reproduces the license texts in the binary's third-party notices.
//
// It adds no dependency and changes no emitted byte: it only observes.
import { createHash } from "node:crypto";
import { existsSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, relative, sep } from "node:path";
import type { Plugin } from "vite";

export const inventoryFileName = "bundle-inventory.json";

// The file names upstreams use for license and notice texts. Kept identical
// to licenseFileRE in internal/compliance/artifact.go.
const licenseFileRE =
  /^(licen[sc]e|copying|notice|unlicense|patents)([.-].*)?$/i;

// Modules the bundler injects itself. They are real third-party code in the
// shipped chunk that no import statement and no production dependency names.
const virtualOwners: readonly (readonly [prefix: string, pkg: string])[] = [
  ["\0vite/", "vite"],
  ["\0rolldown/", "rolldown"],
];

export interface LicenseFile {
  name: string;
  text: string;
}

export interface InventoryPackage {
  name: string;
  version: string;
  /** The `license` field of the package's own package.json ("" if absent). */
  license: string;
  /** Number of this package's modules the shipped chunks contain. */
  modules: number;
  /** Rendered size of those modules before minification, in bytes. */
  bytes: number;
  /** Shipped files that contain code from this package. */
  files: string[];
  /** Bundler-injected helper modules attributed to this package. */
  virtual: string[];
  license_files: LicenseFile[];
}

export interface InventoryFile {
  path: string;
  sha256: string;
  bytes: number;
}

export interface Inventory {
  schema: 1;
  /** Every file in dist: the inventory describes exactly these bytes. */
  files: InventoryFile[];
  /** First-party modules in the shipped chunks. */
  app_modules: number;
  packages: InventoryPackage[];
  /** Modules that are neither first-party nor attributable to a package. */
  unattributed: string[];
}

export type Attribution =
  | { kind: "app" }
  | { kind: "package"; dir: string }
  | { kind: "virtual"; pkg: string; id: string }
  | { kind: "unknown"; id: string };

function toPosix(p: string): string {
  return sep === "/" ? p : p.split(sep).join("/");
}

/** isInventory checks the shape of a parsed inventory document. */
export function isInventory(v: unknown): v is Inventory {
  if (typeof v !== "object" || v === null) return false;
  const fields = new Map<string, unknown>(Object.entries(v));
  return (
    fields.get("schema") === 1 &&
    typeof fields.get("app_modules") === "number" &&
    Array.isArray(fields.get("files")) &&
    Array.isArray(fields.get("packages")) &&
    Array.isArray(fields.get("unattributed"))
  );
}

/**
 * attribute says where one module of the build graph came from. `id` is the
 * bundler's module id: an absolute path, possibly with a query, or a virtual
 * id that starts with a NUL byte.
 */
export function attribute(id: string, root: string): Attribution {
  for (const [prefix, pkg] of virtualOwners) {
    if (id.startsWith(prefix)) return { kind: "virtual", pkg, id: id.slice(1) };
  }
  const clean = toPosix((id.split("?")[0] ?? "").replace(/^\0+/, ""));
  const marker = "/node_modules/";
  const at = clean.lastIndexOf(marker);
  if (at >= 0) {
    const parts = clean.slice(at + marker.length).split("/");
    const name = parts[0]?.startsWith("@")
      ? parts.slice(0, 2).join("/")
      : (parts[0] ?? "");
    if (name !== "" && !id.startsWith("\0")) {
      return {
        kind: "package",
        dir: clean.slice(0, at + marker.length) + name,
      };
    }
    return { kind: "unknown", id: id.replace(/^\0+/, "") };
  }
  const posixRoot = toPosix(root);
  if (!id.startsWith("\0") && clean.startsWith(posixRoot + "/")) {
    return { kind: "app" };
  }
  return { kind: "unknown", id: id.replace(/^\0+/, "") };
}

/** findPackageDir resolves `name` the way Node would, starting at `from`. */
export function findPackageDir(from: string, name: string): string | undefined {
  let dir = from;
  for (;;) {
    const candidate = join(dir, "node_modules", name);
    if (existsSync(join(candidate, "package.json"))) return candidate;
    const parent = dirname(dir);
    if (parent === dir) return undefined;
    dir = parent;
  }
}

interface PackageIdentity {
  name: string;
  version: string;
  license: string;
}

function readIdentity(dir: string): PackageIdentity | undefined {
  let parsed: unknown;
  try {
    parsed = JSON.parse(readFileSync(join(dir, "package.json"), "utf8"));
  } catch {
    return undefined;
  }
  if (typeof parsed !== "object" || parsed === null) return undefined;
  const fields = new Map<string, unknown>(Object.entries(parsed));
  const field = (key: string): string => {
    const v = fields.get(key);
    return typeof v === "string" ? v : "";
  };
  const name = field("name");
  const version = field("version");
  if (name === "" || version === "") return undefined;
  return { name, version, license: field("license") };
}

/** readLicenseFiles copies the license and notice files at the top of dir. */
export function readLicenseFiles(dir: string): LicenseFile[] {
  return readdirSync(dir, { withFileTypes: true })
    .filter((e) => e.isFile() && licenseFileRE.test(e.name))
    .map((e) => e.name)
    .sort()
    .map((name) => ({ name, text: readFileSync(join(dir, name), "utf8") }));
}

export interface ModuleRecord {
  id: string;
  /** The shipped file the module was rendered into. */
  file: string;
  bytes: number;
}

function sorted(values: Iterable<string>): string[] {
  return [...new Set(values)].sort();
}

/**
 * buildInventory turns the modules of the emitted chunks into the package
 * inventory. It is a pure function of the module list and the package
 * directories on disk, so it is tested without running a build.
 */
export function buildInventory(
  modules: readonly ModuleRecord[],
  root: string,
): Omit<Inventory, "files"> {
  const byDir = new Map<string, InventoryPackage>();
  const unattributed: string[] = [];
  let appModules = 0;
  for (const m of modules) {
    const a = attribute(m.id, root);
    if (a.kind === "app") {
      appModules++;
      continue;
    }
    if (a.kind === "unknown") {
      unattributed.push(a.id);
      continue;
    }
    let dir: string | undefined;
    if (a.kind === "package") {
      dir = a.dir;
    } else {
      // A bundler-injected helper: Vite is a direct devDependency of this
      // project; Rolldown is resolved from Vite, which is what loaded it.
      const vite = findPackageDir(root, "vite");
      dir = a.pkg === "vite" ? vite : findPackageDir(vite ?? root, a.pkg);
    }
    const identity = dir === undefined ? undefined : readIdentity(dir);
    if (dir === undefined || identity === undefined) {
      unattributed.push(a.kind === "virtual" ? a.id : toPosix(m.id));
      continue;
    }
    let pkg = byDir.get(dir);
    if (pkg === undefined) {
      pkg = {
        ...identity,
        modules: 0,
        bytes: 0,
        files: [],
        virtual: [],
        license_files: readLicenseFiles(dir),
      };
      byDir.set(dir, pkg);
    }
    pkg.modules++;
    pkg.bytes += m.bytes;
    pkg.files.push(m.file);
    if (a.kind === "virtual") pkg.virtual.push(a.id);
  }
  const packages = [...byDir.values()]
    .map((p) => ({ ...p, files: sorted(p.files), virtual: sorted(p.virtual) }))
    .sort((a, b) =>
      a.name === b.name
        ? a.version.localeCompare(b.version, "en")
        : a.name < b.name
          ? -1
          : 1,
    );
  return {
    schema: 1,
    app_modules: appModules,
    packages,
    unattributed: sorted(unattributed),
  };
}

function listFiles(dir: string): string[] {
  const out: string[] = [];
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    const p = join(dir, e.name);
    if (e.isDirectory()) out.push(...listFiles(p));
    else out.push(p);
  }
  return out;
}

/** digestTree lists every file under dir with its SHA-256, sorted by path. */
export function digestTree(dir: string): InventoryFile[] {
  return listFiles(dir)
    .map((p) => {
      const data = readFileSync(p);
      return {
        path: toPosix(relative(dir, p)),
        sha256: createHash("sha256").update(data).digest("hex"),
        bytes: data.length,
      };
    })
    .sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
}

/**
 * bundleInventory is the build plugin. It records every module of every
 * emitted chunk, including modules that rendered no JavaScript (a stylesheet
 * a package ships is extracted into a CSS asset, but its module stays in the
 * chunk's module list), and every asset's source files.
 */
export function bundleInventory(): Plugin {
  let root = "";
  let outDir = "";
  let modules: ModuleRecord[] = [];
  let built = false;
  return {
    name: "culvert:bundle-inventory",
    apply: "build",
    enforce: "post",
    configResolved(config) {
      root = config.root;
      outDir = join(config.root, config.build.outDir);
    },
    buildStart() {
      modules = [];
      built = false;
    },
    generateBundle(_options, bundle) {
      for (const [file, output] of Object.entries(bundle)) {
        if (output.type === "chunk") {
          for (const [id, m] of Object.entries(output.modules)) {
            modules.push({ id, file, bytes: m.renderedLength });
          }
          continue;
        }
        for (const source of output.originalFileNames) {
          // Asset sources are root-relative; a package's asset is the only
          // kind that needs attributing, first-party ones are counted with
          // the chunk that imports them.
          if (source.includes("node_modules/")) {
            modules.push({ id: join(root, source), file, bytes: 0 });
          }
        }
      }
      built = true;
    },
    closeBundle() {
      if (!built) return;
      const inventory: Inventory = {
        ...buildInventory(modules, root),
        files: digestTree(outDir),
      };
      const ordered: Inventory = {
        schema: inventory.schema,
        files: inventory.files,
        app_modules: inventory.app_modules,
        packages: inventory.packages,
        unattributed: inventory.unattributed,
      };
      writeFileSync(
        join(root, inventoryFileName),
        JSON.stringify(ordered, null, 2) + "\n",
      );
    },
  };
}
