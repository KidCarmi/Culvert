// Frontend binding extractor (prototype). Type-checked with the TypeScript
// compiler API: a call is an API call only when its callee RESOLVES (through
// imports/aliases) to the declaration of apiRequest/apiDownloadRequest in
// src/api/client.ts; a direct fetch() outside that file is reported as a
// bypass of the gated client. Emits TSV: kind, file:line, method, path, detail.
const ts = require("typescript");
const path = require("path");
const fs = require("fs");

const root = process.argv[2]; // frontend dir
const src = path.join(root, "src");
const files = [];
(function walk(d) {
  for (const e of fs.readdirSync(d, { withFileTypes: true })) {
    const p = path.join(d, e.name);
    if (e.isDirectory()) walk(p);
    else if (/\.(ts|tsx)$/.test(e.name) && !/\.(test|spec)\.tsx?$/.test(e.name) && !p.includes(`${path.sep}test${path.sep}`)) files.push(p);
  }
})(src);
const testFiles = [];
(function walk(d) {
  if (!fs.existsSync(d)) return;
  for (const e of fs.readdirSync(d, { withFileTypes: true })) {
    const p = path.join(d, e.name);
    if (e.isDirectory() && e.name !== "node_modules") walk(p);
    else if (/\.(test|spec)\.tsx?$/.test(e.name)) testFiles.push(p);
  }
})(root);

const program = ts.createProgram(files, {
  jsx: ts.JsxEmit.ReactJSX, target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ESNext,
  moduleResolution: ts.ModuleResolutionKind.Bundler, allowJs: false, noEmit: true, skipLibCheck: true,
});
const checker = program.getTypeChecker();
const clientFile = path.join(src, "api", "client.ts");
const gated = new Set(["apiRequest", "apiDownloadRequest"]);
const out = [];
const rel = (sf, pos) => `${path.relative(root, sf.fileName)}:${sf.getLineAndCharacterOfPosition(pos).line + 1}`;

function resolve(sym) {
  while (sym && sym.flags & ts.SymbolFlags.Alias) sym = checker.getAliasedSymbol(sym);
  return sym;
}
function pathOf(e) {
  if (ts.isStringLiteralLike(e)) return { p: e.text, dyn: false };
  if (ts.isTemplateExpression(e)) return { p: e.head.text + "{…}" + e.templateSpans.map((s) => s.literal.text).join("{…}"), dyn: false, templ: true };
  return { p: "", dyn: true };
}
function methodOf(opts) {
  if (!opts) return "GET";
  if (!ts.isObjectLiteralExpression(opts)) {
    // Not a literal: ask the type checker for the type of its `method`.
    const prop = checker.getTypeAtLocation(opts).getProperty("method");
    if (!prop) return "GET";
    const t = checker.getTypeOfSymbolAtLocation(prop, opts);
    const lits = (t.isUnion() ? t.types : [t]).filter((x) => x.isStringLiteral()).map((x) => x.value);
    const undef = (t.isUnion() ? t.types : [t]).some((x) => x.flags & ts.TypeFlags.Undefined);
    if (lits.length === 1 && !undef) return lits[0];
    if (lits.length === 0 && undef) return "GET";
    return "DYNAMIC";
  }
  for (const pr of opts.properties) {
    if (ts.isPropertyAssignment(pr) && pr.name.getText() === "method") {
      return ts.isStringLiteralLike(pr.initializer) ? pr.initializer.text : "DYNAMIC";
    }

  }
  return "GET";
}

for (const sf of program.getSourceFiles()) {
  if (!sf.fileName.startsWith(src)) continue;
  (function visit(n) {
    if (ts.isCallExpression(n)) {
      const sym = resolve(checker.getSymbolAtLocation(n.expression));
      const decl = sym && sym.declarations && sym.declarations[0];
      if (decl && path.resolve(decl.getSourceFile().fileName) === clientFile && gated.has(sym.name)) {
        const { p, dyn } = pathOf(n.arguments[0]);
        out.push(["api", rel(sf, n.getStart()), methodOf(n.arguments[2]), dyn ? "DYNAMIC" : p, sym.name]);
      } else if (ts.isIdentifier(n.expression) && n.expression.text === "fetch" && path.resolve(sf.fileName) !== clientFile) {
        out.push(["bypass", rel(sf, n.getStart()), "", "", "direct fetch() outside the gated client"]);
      }
    }
    if (ts.isJsxAttribute(n) && n.name.getText() === "data-capability") {
      const v = n.initializer;
      const lit = v && ts.isStringLiteral(v) ? v.text : null;
      out.push(["binding", rel(sf, n.getStart()), "", lit ?? "DYNAMIC", lit ? "" : "non-literal capability id"]);
    }
    ts.forEachChild(n, visit);
  })(sf);
}
// Test declarations: test("title") / it("title"), and whether skippable.
for (const f of testFiles) {
  const sf = ts.createSourceFile(f, fs.readFileSync(f, "utf8"), ts.ScriptTarget.ES2022, true);
  (function visit(n) {
    if (ts.isCallExpression(n)) {
      let callee = n.expression, mod = "";
      if (ts.isPropertyAccessExpression(callee)) { mod = callee.name.text; callee = callee.expression; }
      if (ts.isIdentifier(callee) && ["test", "it"].includes(callee.text) && n.arguments[0] && ts.isStringLiteralLike(n.arguments[0])) {
        const skippable = ["skip", "fixme", "todo"].includes(mod) || (function has(x) {
          if (ts.isCallExpression(x) && ts.isPropertyAccessExpression(x.expression) && ["skip", "fixme"].includes(x.expression.name.text)) return true;
          return ts.forEachChild(x, has) || false;
        })(n);
        if (mod === "" || ["skip", "fixme", "only", "todo"].includes(mod))
          out.push(["test", path.relative(root, f), skippable ? "skippable" : "runs", n.arguments[0].text, ""]);
      }
    }
    ts.forEachChild(n, visit);
  })(sf);
}
for (const r of out) console.log(r.join("\t"));
