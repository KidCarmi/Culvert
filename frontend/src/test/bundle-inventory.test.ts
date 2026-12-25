// The third-party inventory of the production bundle (compliance finding
// F-002) is derived from the build's module graph by
// vite-bundle-inventory.ts. These tests pin the attribution rules on a
// synthetic package tree, and then hold the COMMITTED inventory to the
// committed dist, so a bundler upgrade that stops reporting modules cannot
// pass as "the bundle contains nothing".
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, it } from "vitest";
import {
  attribute,
  buildInventory,
  digestTree,
  inventoryFileName,
  isInventory,
} from "../../vite-bundle-inventory";

const frontendRoot = process.cwd();

function fakeProject(): string {
  const root = mkdtempSync(join(tmpdir(), "inventory-"));
  const pkg = (dir: string, json: object, files: Record<string, string>) => {
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, "package.json"), JSON.stringify(json));
    for (const [name, text] of Object.entries(files)) {
      writeFileSync(join(dir, name), text);
    }
  };
  const nm = join(root, "node_modules");
  pkg(
    join(nm, "lib"),
    { name: "lib", version: "1.2.3", license: "MIT" },
    { LICENSE: "MIT text", "NOTICE.md": "notice text", "README.md": "readme" },
  );
  pkg(
    join(nm, "@scope", "ui"),
    { name: "@scope/ui", version: "2.0.0", license: "Apache-2.0" },
    { "LICENSE.txt": "Apache text" },
  );
  pkg(join(nm, "bare"), { name: "bare", version: "0.1.0" }, {});
  pkg(
    join(nm, "vite"),
    { name: "vite", version: "8.0.0", license: "MIT" },
    { "LICENSE.md": "Vite license" },
  );
  // Rolldown is resolved from Vite, not from the project.
  pkg(
    join(nm, "vite", "node_modules", "rolldown"),
    { name: "rolldown", version: "1.0.0", license: "MIT" },
    { LICENSE: "Rolldown license" },
  );
  // A nested copy at another version is a different package directory.
  pkg(
    join(nm, "@scope", "ui", "node_modules", "lib"),
    { name: "lib", version: "0.9.0", license: "ISC" },
    { LICENSE: "ISC text" },
  );
  return root;
}

it("attributes a module to app code, a package, a bundler helper or nothing", () => {
  const root = "/work/frontend";
  expect(attribute("/work/frontend/src/main.tsx", root)).toEqual({
    kind: "app",
  });
  expect(attribute("/work/frontend/index.html", root)).toEqual({ kind: "app" });
  expect(
    attribute("/work/frontend/node_modules/lib/dist/index.js?v=1", root),
  ).toEqual({ kind: "package", dir: "/work/frontend/node_modules/lib" });
  expect(
    attribute(
      "/work/frontend/node_modules/a/node_modules/@scope/ui/x.js",
      root,
    ),
  ).toEqual({
    kind: "package",
    dir: "/work/frontend/node_modules/a/node_modules/@scope/ui",
  });
  expect(attribute("\0vite/preload-helper.js", root)).toEqual({
    kind: "virtual",
    pkg: "vite",
    id: "vite/preload-helper.js",
  });
  expect(attribute("\0rolldown/runtime.js", root)).toEqual({
    kind: "virtual",
    pkg: "rolldown",
    id: "rolldown/runtime.js",
  });
  // Never guessed into "app": an unknown injected module, and a file from
  // outside the project, are reported as unattributed.
  expect(attribute("\0some-plugin/helper.js", root)).toEqual({
    kind: "unknown",
    id: "some-plugin/helper.js",
  });
  expect(attribute("/elsewhere/shared/util.js", root)).toEqual({
    kind: "unknown",
    id: "/elsewhere/shared/util.js",
  });
});

it("builds the package inventory from the chunk modules", () => {
  const root = fakeProject();
  const nm = join(root, "node_modules");
  const inv = buildInventory(
    [
      { id: join(root, "src", "main.tsx"), file: "assets/a.js", bytes: 10 },
      { id: join(nm, "lib", "index.js"), file: "assets/a.js", bytes: 100 },
      { id: join(nm, "lib", "extra.js"), file: "assets/b.js", bytes: 5 },
      // A stylesheet renders no JavaScript but its package still ships.
      { id: join(nm, "@scope", "ui", "ui.css"), file: "assets/a.js", bytes: 0 },
      {
        id: join(nm, "@scope", "ui", "node_modules", "lib", "i.js"),
        file: "assets/a.js",
        bytes: 7,
      },
      { id: join(nm, "bare", "index.js"), file: "assets/a.js", bytes: 1 },
      { id: "\0vite/preload-helper.js", file: "assets/a.js", bytes: 30 },
      { id: "\0rolldown/runtime.js", file: "assets/a.js", bytes: 20 },
      { id: "\0mystery/runtime.js", file: "assets/a.js", bytes: 3 },
      { id: join(nm, "gone", "index.js"), file: "assets/a.js", bytes: 3 },
    ],
    root,
  );
  expect(inv.app_modules).toBe(1);
  expect(inv.packages.map((p) => `${p.name}@${p.version}`)).toEqual([
    "@scope/ui@2.0.0",
    "bare@0.1.0",
    "lib@0.9.0",
    "lib@1.2.3",
    "rolldown@1.0.0",
    "vite@8.0.0",
  ]);
  const lib = inv.packages.find((p) => p.version === "1.2.3");
  expect(lib).toMatchObject({
    license: "MIT",
    modules: 2,
    bytes: 105,
    files: ["assets/a.js", "assets/b.js"],
    virtual: [],
  });
  // License and notice files are copied verbatim; a README is not one.
  expect(lib?.license_files).toEqual([
    { name: "LICENSE", text: "MIT text" },
    { name: "NOTICE.md", text: "notice text" },
  ]);
  // A package with no license file and no license field is recorded as
  // exactly that; the compliance gate, not this plugin, refuses it.
  expect(inv.packages.find((p) => p.name === "bare")).toMatchObject({
    license: "",
    license_files: [],
  });
  expect(inv.packages.find((p) => p.name === "vite")?.virtual).toEqual([
    "vite/preload-helper.js",
  ]);
  expect(inv.packages.find((p) => p.name === "rolldown")).toMatchObject({
    version: "1.0.0",
    virtual: ["rolldown/runtime.js"],
  });
  // What could not be traced is listed, never dropped. No absolute path of
  // this machine leaves the module id that is reported.
  expect(inv.unattributed).toHaveLength(2);
  expect(inv.unattributed).toContain("mystery/runtime.js");
});

it("committed inventory describes the committed dist and names what it bundles", () => {
  const inv: unknown = JSON.parse(
    readFileSync(join(frontendRoot, inventoryFileName), "utf8"),
  );
  expect(isInventory(inv)).toBe(true);
  if (!isInventory(inv)) return;
  expect(inv.files).toEqual(digestTree(join(frontendRoot, "dist")));
  const entry = inv.files.find((f) => /^assets\/index-.*\.js$/.test(f.path));
  expect(entry).toBeDefined();
  if (entry === undefined) return;
  expect(entry.sha256).toBe(
    createHash("sha256")
      .update(readFileSync(join(frontendRoot, "dist", entry.path)))
      .digest("hex"),
  );
  const names = inv.packages.map((p) => p.name);
  for (const expected of ["react", "react-dom", "vite"]) {
    expect(names).toContain(expected);
  }
  expect(inv.unattributed).toEqual([]);
  for (const p of inv.packages) {
    expect(p.license_files.length, `${p.name} license text`).toBeGreaterThan(0);
  }
  // Deterministic output: no machine path may be recorded.
  expect(JSON.stringify(inv)).not.toContain(frontendRoot);
});
