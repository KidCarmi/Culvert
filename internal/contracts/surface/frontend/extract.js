// Frontend extractor for the Management Surface Contract (ADR-0066).
//
// Usage: NODE_PATH=<dir holding typescript> node extract.js <frontend dir>
//
// Runs from the BASE branch against the pull request's frontend tree, which it
// only PARSES: the TypeScript compiler API type-checks src/ in memory (noEmit)
// and nothing from the tree is executed, imported or required. TypeScript
// itself must be the version pinned by the BASE frontend/package-lock.json,
// installed outside the pull request's tree with scripts disabled.
//
// Output: TSV on stdout, sorted, one row per finding:
//   api      file:line  METHOD  path         gated client function
//   bypass   file:line                       why it bypasses the gated client
//   binding  file:line          capability   ("DYNAMIC" when not a literal)
//   test     file       runs|skippable  title
//
// A call is an API call only when its callee RESOLVES (through imports and
// aliases) to apiRequest/apiDownloadRequest declared in src/api/client.ts.
// A direct or qualified fetch(), a gated function or fetch used as a value,
// raw transports (XMLHttpRequest, EventSource, WebSocket, also qualified or
// used as values) and navigator.sendBeacon are bypass rows (ASTRA rounds 1
// and 2); the checker fails on every bypass row.
"use strict";

const fs = require("fs");
const path = require("path");
const ts = require("typescript");

if (process.argv.length !== 3) {
  process.stderr.write("usage: node extract.js <frontend dir>\n");
  process.exit(2);
}
const root = path.resolve(process.argv[2]);
const src = path.join(root, "src");
const clientFile = path.join(src, "api", "client.ts");
const GATED = new Set(["apiRequest", "apiDownloadRequest"]);
const RAW_TRANSPORTS = new Set(["XMLHttpRequest", "EventSource", "WebSocket"]);
const TEST_FILE = /\.(test|spec)\.tsx?$/;

function walk(dir, keep, out) {
  if (!fs.existsSync(dir)) return out;
  const entries = fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  for (const e of entries) {
    const p = path.join(dir, e.name);
    if (e.isSymbolicLink()) continue; // never follow a link out of the tree
    if (e.isDirectory()) {
      if (e.name !== "node_modules") walk(p, keep, out);
    } else if (keep(p, e.name)) {
      out.push(p);
    }
  }
  return out;
}

const sources = walk(src, (p, n) => /\.(ts|tsx)$/.test(n) && !TEST_FILE.test(n) && !p.includes(`${path.sep}test${path.sep}`), []);
const testFiles = walk(root, (p, n) => TEST_FILE.test(n), []);

const program = ts.createProgram(sources, {
  jsx: ts.JsxEmit.ReactJSX,
  target: ts.ScriptTarget.ES2022,
  module: ts.ModuleKind.ESNext,
  moduleResolution: ts.ModuleResolutionKind.Bundler,
  allowJs: false,
  noEmit: true,
  skipLibCheck: true,
  types: [],
});
const checker = program.getTypeChecker();
const rows = [];
const rel = (sf, pos) => `${path.relative(root, sf.fileName)}:${sf.getLineAndCharacterOfPosition(pos).line + 1}`;
const sameFile = (a, b) => path.resolve(a) === path.resolve(b);

function isDeclName(n) {
  const p = n.parent;
  return Boolean(p && p.name === n && (ts.isVariableDeclaration(p) || ts.isFunctionDeclaration(p) || ts.isParameter(p) ||
    ts.isPropertyAssignment(p) || ts.isMethodDeclaration(p) || ts.isPropertyDeclaration(p) || ts.isBindingElement(p)));
}

function resolveSymbol(sym) {
  while (sym && sym.flags & ts.SymbolFlags.Alias) sym = checker.getAliasedSymbol(sym);
  return sym;
}

function declOf(n) {
  const sym = resolveSymbol(checker.getSymbolAtLocation(n));
  return { sym, decl: sym && sym.declarations && sym.declarations[0] };
}

function isGatedSymbol(sym, decl) {
  return Boolean(decl && sameFile(decl.getSourceFile().fileName, clientFile) && GATED.has(sym.name));
}

function pathOf(e) {
  if (!e) return "DYNAMIC";
  if (ts.isStringLiteralLike(e)) return e.text;
  if (ts.isTemplateExpression(e)) return e.head.text + "{…}" + e.templateSpans.map((s) => s.literal.text).join("{…}");
  return "DYNAMIC";
}

// mayCarryMethod reports whether a spread value's type (or any member of a
// union) has a `method` property that would override an earlier one.
function mayCarryMethod(t) {
  const parts = t.isUnion() ? t.types : [t];
  return parts.some((x) => x.getProperty("method") !== undefined || (x.flags & (ts.TypeFlags.Any | ts.TypeFlags.Unknown)) !== 0);
}

// methodOf reads the HTTP method from the options argument: a literal, or the
// type of a non-literal's `method` property.
function methodOf(opts) {
  if (!opts) return "GET";
  if (ts.isObjectLiteralExpression(opts)) {
    // Later properties win, as in JavaScript; a spread may carry a method.
    let method = "GET";
    for (const pr of opts.properties) {
      if (ts.isPropertyAssignment(pr) && pr.name.getText() === "method") {
        method = ts.isStringLiteralLike(pr.initializer) ? pr.initializer.text : "DYNAMIC";
      } else if (ts.isShorthandPropertyAssignment(pr) && pr.name.text === "method") {
        method = "DYNAMIC";
      } else if (ts.isSpreadAssignment(pr) && mayCarryMethod(checker.getTypeAtLocation(pr.expression))) {
        method = "DYNAMIC";
      }
    }
    return method;
  }
  const prop = checker.getTypeAtLocation(opts).getProperty("method");
  if (!prop) return "GET";
  const t = checker.getTypeOfSymbolAtLocation(prop, opts);
  const parts = t.isUnion() ? t.types : [t];
  const lits = parts.filter((x) => x.isStringLiteral()).map((x) => x.value);
  const undef = parts.some((x) => x.flags & ts.TypeFlags.Undefined);
  if (lits.length === 1 && !undef) return lits[0];
  if (lits.length === 0 && undef) return "GET";
  return "DYNAMIC";
}

function visitCall(sf, n, inClient) {
  const { sym, decl } = declOf(n.expression);
  if (isGatedSymbol(sym, decl)) {
    rows.push(["api", rel(sf, n.getStart()), methodOf(n.arguments[2]), pathOf(n.arguments[0]), sym.name]);
  } else if (!inClient && ts.isIdentifier(n.expression) && n.expression.text === "fetch") {
    rows.push(["bypass", rel(sf, n.getStart()), "", "", "direct fetch() outside the gated client"]);
  }
}

// visitValueUse: a gated client function or fetch used as a VALUE hides every
// later call made through it; window.fetch() is a qualified transport call.
function visitValueUse(sf, n) {
  const { sym, decl } = declOf(n);
  const gated = isGatedSymbol(sym, decl);
  const isFetch = Boolean(decl && sym.name === "fetch" && decl.getSourceFile().isDeclarationFile);
  if (!gated && !isFetch) return;
  const p = n.parent;
  if (ts.isImportSpecifier(p) || ts.isImportClause(p) || ts.isExportSpecifier(p)) return;
  const isCallee = ts.isCallExpression(p) && p.expression === n;
  const isQualifiedCallee = ts.isPropertyAccessExpression(p) && p.name === n && ts.isCallExpression(p.parent) && p.parent.expression === p;
  if (isFetch && isQualifiedCallee) {
    rows.push(["bypass", rel(sf, n.getStart()), "", "", "qualified fetch() outside the gated client"]);
  } else if (!isCallee && !isQualifiedCallee) {
    rows.push(["bypass", rel(sf, n.getStart()), "", "", `${sym.name} used as a value (calls through it cannot be resolved)`]);
  }
}

// Raw transports: by the LAST name of the constructor expression, so a
// qualified form (new window.XMLHttpRequest()) counts; and as values.
function visitTransport(sf, n) {
  if (ts.isNewExpression(n)) {
    const e = n.expression;
    const last = ts.isIdentifier(e) ? e.text : ts.isPropertyAccessExpression(e) ? e.name.text : "";
    if (RAW_TRANSPORTS.has(last)) rows.push(["bypass", rel(sf, n.getStart()), "", "", `new ${e.getText()} outside the gated client`]);
  }
  if (ts.isIdentifier(n) && RAW_TRANSPORTS.has(n.text) && !isDeclName(n)) {
    const p = n.parent;
    const isCtor = ts.isNewExpression(p) && p.expression === n;
    const isQualCtor = ts.isPropertyAccessExpression(p) && p.name === n && ts.isNewExpression(p.parent) && p.parent.expression === p;
    const { decl } = declOf(n);
    if (!isCtor && !isQualCtor && decl && decl.getSourceFile().isDeclarationFile && !ts.isTypeReferenceNode(p) && !ts.isExpressionWithTypeArguments(p)) {
      rows.push(["bypass", rel(sf, n.getStart()), "", "", `${n.text} used as a value outside the gated client`]);
    }
  }
  if (ts.isPropertyAccessExpression(n) && n.name.text === "sendBeacon") {
    rows.push(["bypass", rel(sf, n.getStart()), "", "", "navigator.sendBeacon outside the gated client"]);
  }
}

function visitBinding(sf, n) {
  if (!ts.isJsxAttribute(n) || n.name.getText() !== "data-capability") return;
  const v = n.initializer;
  const lit = v && ts.isStringLiteral(v) ? v.text : null;
  rows.push(["binding", rel(sf, n.getStart()), "", lit === null ? "DYNAMIC" : lit, lit === null ? "non-literal capability id" : ""]);
}

for (const sf of program.getSourceFiles()) {
  if (sf.isDeclarationFile || !path.resolve(sf.fileName).startsWith(src + path.sep)) continue;
  const inClient = sameFile(sf.fileName, clientFile);
  (function visit(n) {
    if (ts.isCallExpression(n)) visitCall(sf, n, inClient);
    if (!inClient) {
      if (ts.isIdentifier(n) && !isDeclName(n)) visitValueUse(sf, n);
      visitTransport(sf, n);
    }
    visitBinding(sf, n);
    ts.forEachChild(n, visit);
  })(sf);
}

// Test declarations: test("title") / it("title"), and whether skippable.
function hasSkipCall(x) {
  if (ts.isCallExpression(x) && ts.isPropertyAccessExpression(x.expression) && ["skip", "fixme"].includes(x.expression.name.text)) return true;
  return ts.forEachChild(x, hasSkipCall) || false;
}
for (const f of testFiles) {
  const sf = ts.createSourceFile(f, fs.readFileSync(f, "utf8"), ts.ScriptTarget.ES2022, true);
  (function visit(n) {
    if (ts.isCallExpression(n)) {
      let callee = n.expression;
      let mod = "";
      if (ts.isPropertyAccessExpression(callee)) {
        mod = callee.name.text;
        callee = callee.expression;
      }
      const titled = n.arguments[0] && ts.isStringLiteralLike(n.arguments[0]);
      if (ts.isIdentifier(callee) && ["test", "it"].includes(callee.text) && titled && ["", "skip", "fixme", "only", "todo"].includes(mod)) {
        const skippable = ["skip", "fixme", "todo"].includes(mod) || hasSkipCall(n);
        rows.push(["test", path.relative(root, f), skippable ? "skippable" : "runs", n.arguments[0].text, ""]);
      }
    }
    ts.forEachChild(n, visit);
  })(sf);
}

const clean = (s) => String(s).replace(/[\t\r\n]/g, " ");
const lines = rows.map((r) => r.map(clean).join("\t")).sort();
process.stdout.write(lines.length ? lines.join("\n") + "\n" : "");
