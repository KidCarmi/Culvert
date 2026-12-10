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

// Test declarations: test("title") / it("title"), and whether skippable. A
// test is "runs" only when nothing around it can stop it: not its own
// modifier or body, not an enclosing suite's modifier (describe.skip,
// describe.todo, xdescribe, describe.skipIf(…), test.describe.fixme, …, at
// any depth), not a skip call or skipping hook in any enclosing scope
// (a group-level or file-level test.skip(cond)), and not a declaration made
// under a condition, loop or unrecognised call. Unknown shapes fail closed.
const TEST_ROOTS = new Set(["test", "it"]);
const TEST_MODS = new Set(["", "skip", "fixme", "only", "todo"]);
const SUITE_ROOTS = new Set(["describe", "xdescribe", "fdescribe", "suite"]);
// Suite modifiers that can never stop a nested test; any other (skip, todo,
// fixme, skipIf, runIf, each, …) can, or is not understood.
const SUITE_RUN_MODS = new Set(["describe", "only", "concurrent", "sequential", "serial", "parallel", "shuffle"]);
const SKIP_NAMES = new Set(["skip", "fixme"]);

// chainOf reads a callee such as test.describe.skip or describe.skipIf(c)
// as its root identifier and modifier names; null when the root is not an
// identifier (an element access, a call result, …).
function chainOf(e) {
  const mods = [];
  for (;;) {
    if (ts.isPropertyAccessExpression(e)) {
      mods.unshift(e.name.text);
      e = e.expression;
    } else if (ts.isCallExpression(e)) {
      e = e.expression;
    } else {
      break;
    }
  }
  return ts.isIdentifier(e) ? { root: e.text, mods } : null;
}

// testDecl returns the modifier of a test declaration, or null.
function testDecl(n) {
  if (!ts.isCallExpression(n) || !n.arguments[0] || !ts.isStringLiteralLike(n.arguments[0])) return null;
  let callee = n.expression;
  let mod = "";
  if (ts.isPropertyAccessExpression(callee)) {
    mod = callee.name.text;
    callee = callee.expression;
  }
  return ts.isIdentifier(callee) && TEST_ROOTS.has(callee.text) && TEST_MODS.has(mod) ? mod : null;
}

// suiteDecl reports whether a call declares a suite and, if so, whether its
// own modifiers can stop the tests in it.
function suiteDecl(n) {
  if (!ts.isCallExpression(n)) return null;
  const c = chainOf(n.expression);
  if (!c) return null;
  const isSuite = SUITE_ROOTS.has(c.root) || (TEST_ROOTS.has(c.root) && c.mods[0] === "describe");
  if (!isSuite) return null;
  return { stops: c.root === "xdescribe" || c.mods.some((m) => !SUITE_RUN_MODS.has(m)) };
}

function isSkipCall(x) {
  if (!ts.isCallExpression(x)) return false;
  const e = x.expression;
  return (ts.isPropertyAccessExpression(e) && SKIP_NAMES.has(e.name.text)) || (ts.isIdentifier(e) && SKIP_NAMES.has(e.text));
}

function hasSkipCall(x) {
  if (isSkipCall(x)) return true;
  return ts.forEachChild(x, hasSkipCall) || false;
}

// scopeSkips reports a skip call in a scope (a file or a suite callback)
// outside the tests and suites declared in it: a group-level test.skip(),
// a skipping hook, or a helper that skips.
function scopeSkips(scope) {
  return (function visit(x) {
    if (x !== scope && (testDecl(x) !== null || suiteDecl(x))) return false;
    if (isSkipCall(x)) return true;
    return ts.forEachChild(x, visit) || false;
  })(scope);
}

const isFn = (x) => ts.isArrowFunction(x) || ts.isFunctionExpression(x);
const TRANSPARENT = (x) => ts.isExpressionStatement(x) || ts.isBlock(x) || ts.isParenthesizedExpression(x);

// enclosingStops walks from a test declaration to its file and reports
// whether anything on the way can stop it.
function enclosingStops(n) {
  for (let p = n.parent; p; p = p.parent) {
    if (ts.isSourceFile(p)) return scopeSkips(p);
    if (TRANSPARENT(p)) continue;
    if (isFn(p) && ts.isCallExpression(p.parent) && p.parent.arguments.includes(p)) {
      const suite = suiteDecl(p.parent);
      if (!suite || suite.stops || scopeSkips(p)) return true;
      p = p.parent; // the suite call itself has been judged
      continue;
    }
    return true; // a condition, loop, unrecognised call or function: not provably run
  }
  return true;
}

function isSkippable(n, mod) {
  return ["skip", "fixme", "todo"].includes(mod) || n.arguments.slice(1).some(hasSkipCall) || enclosingStops(n);
}

for (const f of testFiles) {
  const sf = ts.createSourceFile(f, fs.readFileSync(f, "utf8"), ts.ScriptTarget.ES2022, true);
  (function visit(n) {
    const mod = testDecl(n);
    if (mod !== null) {
      rows.push(["test", path.relative(root, f), isSkippable(n, mod) ? "skippable" : "runs", n.arguments[0].text, ""]);
    }
    ts.forEachChild(n, visit);
  })(sf);
}

const clean = (s) => String(s).replace(/[\t\r\n]/g, " ");
const lines = rows.map((r) => r.map(clean).join("\t")).sort();
process.stdout.write(lines.length ? lines.join("\n") + "\n" : "");
