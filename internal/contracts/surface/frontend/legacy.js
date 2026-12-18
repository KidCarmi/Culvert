// Legacy GUI extractor for the Management Surface Contract (ADR-0066 §16.7).
//
// Usage: NODE_PATH=<dir holding typescript> node legacy.js <repository dir>
//
// Runs from the BASE branch against the pull request's tree, of which it reads
// exactly one file, static/index.html (the legacy admin console), and only
// PARSES it: the HTML is tokenised here, every inline script and inline
// handler is parsed by the TypeScript compiler in JavaScript mode, and the
// type checker resolves names across the page's classic scripts (one global
// scope). Nothing from the tree is executed, imported or required;
// noResolve keeps the compiler from following any reference directive, and
// no file but the page and TypeScript's own lib files is ever read.
// TypeScript must be the version pinned by the BASE frontend/package-lock.json.
//
// Output: TSV on stdout, sorted, one row per finding (positions are lines of
// static/index.html, never of an extracted script):
//   legacy-source   static/index.html  sha256  scripts  inline script blocks and handlers parsed
//   legacy-api      file:line  METHOD  path  via  fields
//   legacy-bypass   file:line  transport  path  enclosing function
//   legacy-hidden   file:line                   why a call cannot be seen
//   legacy-binding  file:line          capability ("DYNAMIC" when not a literal)
//   legacy-issue    file[:line]                 why the page cannot be read with certainty
//   legacy-note     file[:line]                 a bounded, documented exclusion
//
// A legacy-api row is every call that reaches the network: a call of the
// page's API helpers api()/apiFetch() (HELPERS), a raw transport (fetch, also
// qualified as window.fetch or window["fetch"], XMLHttpRequest.open,
// EventSource, WebSocket, navigator.sendBeacon), or a call of a page function
// that forwards one of its parameters into one of those (a wrapper, inferred
// to a fixpoint). The row is placed at the outermost call whose arguments
// decide the request, with the path built from literals only: a part that is
// not a literal is "{…}", and a path with no literal head is DYNAMIC; nothing
// is guessed and nothing is dropped. A parameter the function changes
// anywhere (assigned, destructured, a for-in/of target, or through
// arguments) is not its caller's argument: what it carries is DYNAMIC. "fields" lists the literal top-level keys
// of a JSON body ("" no body, DYNAMIC not literal, FORM a form/blob body, RAW
// a non-object body; a DYNAMIC member means more keys than the literal ones).
//
// A raw transport call outside the helpers is also a legacy-bypass row (the
// checker reports it per enclosing function). Anything that would hide a
// call is a legacy-hidden row, which the checker always fails: a helper,
// wrapper that forwards a path or method, or transport used as a value (an
// alias, an array or object member, fetch.call, (0, api)(…)), a computed
// member call on a global object (window[name]()), and code built from
// strings (eval, Function, string timers, dynamic import, script elements,
// document.write). Anything the extractor cannot read with certainty (a
// script that does not parse, an external or unknown-type script, an
// unterminated tag, a missing or duplicate helper) is a legacy-issue row,
// which the checker always fails.
"use strict";

const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const ts = require("typescript");

if (process.argv.length !== 3) {
  process.stderr.write("usage: node legacy.js <repository dir>\n");
  process.exit(2);
}

// The fixed page this channel reads; neither the workflow nor a pull request
// chooses it.
const PAGE = "static/index.html";
const HELPERS = new Set(["api", "apiFetch"]);
// External scripts that are vendored third-party libraries, not management
// clients; listed as notes. Any other external script is an issue.
const VENDORED = new Map([["chart.umd.js", "Chart.js charting library (vendored, draws the dashboard; not analysed)"]]);
const JS_TYPES = new Set(["", "module", "text/javascript", "application/javascript", "application/ecmascript", "application/x-ecmascript",
  "application/x-javascript", "text/ecmascript", "text/javascript1.0", "text/javascript1.1", "text/javascript1.2", "text/javascript1.3",
  "text/javascript1.4", "text/javascript1.5", "text/jscript", "text/livescript", "text/x-ecmascript", "text/x-javascript"]);
const INERT_TYPES = new Set(["application/json", "application/ld+json", "importmap", "speculationrules"]);
const RAW_TEXT = new Set(["style", "textarea", "title", "xmp", "iframe", "noembed", "noframes", "noscript"]);
const URL_ATTRS = new Set(["href", "src", "action", "formaction", "xlink:href", "data", "poster"]);
const CTORS = new Set(["XMLHttpRequest", "EventSource", "WebSocket"]);
const NAV_PROPS = new Set(["href", "src", "action", "formAction", "location"]);
const GLOBAL_OBJECTS = new Set(["window", "globalThis", "self", "top", "parent", "frames", "document"]);
const STRING_CODE = new Set(["eval", "Function", "setTimeout", "setInterval", "setImmediate", "execScript"]);
const UNK = { unk: true };

const rows = [];
const emit = (...r) => rows.push(r);
const repo = path.resolve(process.argv[2]);
const pageFile = path.join(repo, PAGE);

function finish() {
  const clean = (s) => String(s).replace(/[\t\r\n]/g, " ");
  const lines = rows.map((r) => r.map(clean).join("\t")).sort();
  process.stdout.write(lines.length ? lines.join("\n") + "\n" : "");
}

// readPage refuses anything but a regular file reached without a symlink.
function readPage() {
  let cur = repo;
  for (const part of PAGE.split("/")) {
    cur = path.join(cur, part);
    let st;
    try {
      st = fs.lstatSync(cur);
    } catch {
      emit("legacy-issue", PAGE, "", "", `${PAGE} is missing: the legacy GUI channel reads it at this fixed path`);
      return null;
    }
    if (st.isSymbolicLink()) {
      emit("legacy-issue", PAGE, "", "", `${PAGE} is reached through a symlink: refused`);
      return null;
    }
  }
  if (!fs.lstatSync(pageFile).isFile()) {
    emit("legacy-issue", PAGE, "", "", `${PAGE} is not a regular file`);
    return null;
  }
  return fs.readFileSync(pageFile);
}

// ── HTML ─────────────────────────────────────────────────────────────────
// A tokeniser for the subset of HTML the page uses: comments, doctype and
// processing instructions, start and end tags with quoted or bare attribute
// values, and raw-text elements. Script content ends at the first "</script"
// followed by whitespace, "/" or ">", as in a browser; content that holds
// "<!--" (the HTML script-data escape states, which change where a script
// ends) is refused.

const ENTITIES = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", nbsp: " ", Tab: "\t", NewLine: "\n", lpar: "(", rpar: ")",
  lsqb: "[", rsqb: "]", lbrack: "[", rbrack: "]", lcub: "{", rcub: "}", lbrace: "{", rbrace: "}", comma: ",", period: ".",
  colon: ":", semi: ";", sol: "/", bsol: "\\", equals: "=", excl: "!", quest: "?", num: "#", percnt: "%", plus: "+", grave: "`",
  Hat: "^", lowbar: "_", verbar: "|", vert: "|", ast: "*", dollar: "$", commat: "@" };

function decodeEntities(s) {
  return s.replace(/&(#[0-9]+|#[xX][0-9a-fA-F]+|[A-Za-z][A-Za-z0-9]*);?/g, (m, e) => {
    if (e[0] === "#") {
      const n = e[1] === "x" || e[1] === "X" ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10);
      return Number.isFinite(n) && n > 0 && n <= 0x10ffff ? String.fromCodePoint(n) : "�";
    }
    return Object.prototype.hasOwnProperty.call(ENTITIES, e) ? ENTITIES[e] : m;
  });
}

function scanHTML(text, lineOf) {
  const scripts = []; // {start, end, line}
  const snippets = []; // {start, text, what}
  const issue = (pos, msg) => emit("legacy-issue", `${PAGE}:${lineOf(pos)}`, "", "", msg);
  let i = 0;
  const n = text.length;
  while (i < n) {
    const lt = text.indexOf("<", i);
    if (lt < 0) break;
    i = lt;
    if (text.startsWith("<!--", i)) {
      const end = text.indexOf("-->", i + 4);
      if (end < 0) {
        issue(i, "unterminated HTML comment");
        return { scripts, snippets };
      }
      i = end + 3;
      continue;
    }
    if (text[i + 1] === "!" || text[i + 1] === "?" || (text[i + 1] === "/" && !/[A-Za-z]/.test(text[i + 2] || ""))) {
      const end = text.indexOf(">", i + 1);
      i = end < 0 ? n : end + 1;
      continue;
    }
    const closing = text[i + 1] === "/";
    const nameStart = i + (closing ? 2 : 1);
    if (!/[A-Za-z]/.test(text[nameStart] || "")) {
      i++;
      continue;
    }
    const tag = readTag(text, nameStart, closing);
    if (!tag) {
      issue(i, "unterminated tag");
      return { scripts, snippets };
    }
    if (closing) {
      i = tag.end;
      continue;
    }
    for (const a of tag.attrs) attribute(a, snippets, lineOf);
    const name = tag.name.toLowerCase();
    i = tag.end;
    if (name === "script" && !tag.selfClosingIgnored) {
      const close = findRawEnd(text, i, "script");
      if (close < 0) {
        issue(lt, "unterminated script element");
        return { scripts, snippets };
      }
      script(tag, text, i, close, lt, scripts, lineOf);
      i = close;
    } else if (RAW_TEXT.has(name)) {
      const close = findRawEnd(text, i, name);
      if (close < 0) {
        issue(lt, `unterminated ${name} element`);
        return { scripts, snippets };
      }
      i = close;
    } else if (name === "plaintext") {
      issue(lt, "plaintext element: the rest of the page is not markup");
      return { scripts, snippets };
    }
  }
  return { scripts, snippets };
}

function readTag(text, at, closing) {
  let j = at;
  while (j < text.length && !/[\s/>]/.test(text[j])) j++;
  const name = text.slice(at, j);
  const attrs = [];
  for (;;) {
    while (j < text.length && /[\s/]/.test(text[j])) j++;
    if (j >= text.length) return null;
    if (text[j] === ">") return { name, attrs, end: j + 1, selfClosingIgnored: false };
    const an = j;
    j++;
    while (j < text.length && !/[\s/>=]/.test(text[j])) j++;
    const aname = text.slice(an, j);
    let k = j;
    while (k < text.length && /\s/.test(text[k])) k++;
    let value = null;
    let vstart = -1;
    if (text[k] === "=") {
      k++;
      while (k < text.length && /\s/.test(text[k])) k++;
      const q = text[k];
      if (q === '"' || q === "'") {
        const e = text.indexOf(q, k + 1);
        if (e < 0) return null;
        vstart = k + 1;
        value = text.slice(k + 1, e);
        j = e + 1;
      } else {
        vstart = k;
        let e = k;
        while (e < text.length && !/[\s>]/.test(text[e])) e++;
        value = text.slice(k, e);
        j = e;
      }
    }
    if (!closing) attrs.push({ name: aname, lname: aname.toLowerCase(), value, vstart, at: an });
  }
}

function findRawEnd(text, from, name) {
  const re = new RegExp(`</${name}[\\s/>]`, "ig");
  re.lastIndex = from;
  const m = re.exec(text);
  return m ? m.index : -1;
}

function attribute(a, snippets, lineOf) {
  const where = `${PAGE}:${lineOf(a.at)}`;
  if (a.value === null) {
    if (a.lname === "data-capability") emit("legacy-binding", where, "", "DYNAMIC", "data-capability without a value");
    return;
  }
  const v = decodeEntities(a.value);
  if (a.lname === "data-capability") {
    emit("legacy-binding", where, "", v, "markup");
  } else if (URL_ATTRS.has(a.lname) && v.trim().startsWith("/api/")) {
    emit("legacy-api", where, "GET", v.trim(), `markup ${a.lname}`, "");
  } else if (a.lname.startsWith("on")) {
    snippets.push({ start: a.vstart, text: v, what: `inline ${a.lname} handler` });
  } else if (URL_ATTRS.has(a.lname) && /^javascript:/i.test(v.replace(/[\s\u0000-\u001f]/g, ""))) {
    snippets.push({ start: a.vstart, text: v.replace(/^[\s\u0000-\u001f]*javascript:/i, (m) => " ".repeat(m.length)), what: `javascript: URL in ${a.lname}` });
  } else if (a.lname === "srcdoc") {
    emit("legacy-issue", where, "", "", "srcdoc attribute: a nested document the extractor does not read");
  }
}

function script(tag, text, start, end, tagAt, scripts, lineOf) {
  const where = `${PAGE}:${lineOf(tagAt)}`;
  const attr = (n) => tag.attrs.find((a) => a.lname === n);
  const typeAttr = attr("type");
  const type = typeAttr && typeAttr.value !== null ? decodeEntities(typeAttr.value).trim().toLowerCase() : "";
  const src = attr("src");
  if (!JS_TYPES.has(type)) {
    if (INERT_TYPES.has(type)) {
      emit("legacy-note", where, "", "", `script of type ${type} is data, not executed`);
    } else {
      emit("legacy-issue", where, "", "", `script of type ${JSON.stringify(type)} is not a type the extractor classifies`);
    }
    return;
  }
  if (src) {
    const name = decodeEntities(src.value || "").trim();
    if (VENDORED.has(name)) {
      emit("legacy-note", where, "", "", `external script ${name}: ${VENDORED.get(name)}`);
    } else {
      emit("legacy-issue", where, "", "", `external script ${JSON.stringify(name)} is not analysed`);
    }
    if (text.slice(start, end).trim() !== "") emit("legacy-note", where, "", "", "inline content of an external script is never executed");
    return;
  }
  const body = text.slice(start, end);
  // "<!--" then "<script" puts the HTML tokeniser in the script-data
  // double-escaped state, where "</script>" does not end the element: the
  // block would end later than here.
  const esc = body.indexOf("<!--");
  if (esc >= 0 && /<script[\s/>]/i.test(body.slice(esc))) {
    emit("legacy-issue", where, "", "", "script contains \"<!--\" and then \"<script\": the HTML script-data escape states change where it ends");
    return;
  }
  scripts.push({ start, text: body, what: "script", module: type === "module", at: tagAt });
}

// ── JavaScript ───────────────────────────────────────────────────────────

function virtualText(full, start, body) {
  // Lines and columns of the page: a block's text keeps its own offset in a
  // file of blank lines and spaces, so every position maps to the page.
  const before = full.slice(0, start);
  const nl = (before.match(/\n/g) || []).length;
  const col = start - (before.lastIndexOf("\n") + 1);
  return "\n".repeat(nl) + " ".repeat(col) + body;
}

function buildProgram(units) {
  const options = {
    allowJs: true, checkJs: false, noEmit: true, noResolve: true, types: [], target: ts.ScriptTarget.ES2022,
    lib: ["lib.es2022.d.ts", "lib.dom.d.ts"], moduleDetection: ts.ModuleDetectionKind.Legacy,
  };
  const host = ts.createCompilerHost(options, true);
  const files = new Map(units.map((u) => [u.name, u]));
  const libDir = path.dirname(ts.getDefaultLibFilePath(options));
  const origGet = host.getSourceFile.bind(host);
  const isLib = (name) => path.dirname(path.resolve(name)) === libDir && /\.d\.ts$/.test(name) && fs.existsSync(name);
  host.getSourceFile = (name, lang, onError) => {
    const u = files.get(name);
    if (u) return ts.createSourceFile(name, u.text, lang, true, ts.ScriptKind.JS);
    return isLib(name) ? origGet(name, lang, onError) : undefined;
  };
  // Only the page's units and TypeScript's own lib/*.d.ts are ever visible.
  host.fileExists = (name) => files.has(name) || isLib(name);
  host.readFile = (name) => (isLib(name) ? fs.readFileSync(name, "utf8") : undefined);
  host.directoryExists = (name) => path.resolve(name) === libDir;
  host.getDirectories = () => [];
  host.realpath = (name) => name;
  host.writeFile = () => {};
  return ts.createProgram(units.map((u) => u.name), options, host);
}

function main() {
  const buf = readPage();
  if (buf === null) return;
  const text = buf.toString("utf8");
  const starts = [0];
  for (let k = 0; k < text.length; k++) if (text.charCodeAt(k) === 10) starts.push(k + 1);
  const lineOf = (pos) => {
    let lo = 0;
    let hi = starts.length - 1;
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1;
      if (starts[mid] <= pos) lo = mid;
      else hi = mid - 1;
    }
    return lo + 1;
  };
  const { scripts, snippets } = scanHTML(text, lineOf);
  const units = [...scripts, ...snippets].map((u, k) => ({ ...u, name: `/legacy/${k}.js`, text: virtualText(text, u.start, u.text) }));
  emit("legacy-source", PAGE, "", crypto.createHash("sha256").update(buf).digest("hex"), String(units.length));
  if (units.length === 0) {
    emit("legacy-issue", PAGE, "", "", "no inline script: the legacy GUI channel found nothing to read");
    return;
  }
  const program = buildProgram(units);
  const sources = units.map((u) => program.getSourceFile(u.name));
  let parsed = true;
  for (let k = 0; k < units.length; k++) {
    const sf = sources[k];
    for (const d of program.getSyntacticDiagnostics(sf)) {
      parsed = false;
      const line = d.start === undefined ? lineOf(units[k].start) : sf.getLineAndCharacterOfPosition(d.start).line + 1;
      emit("legacy-issue", `${PAGE}:${line}`, "", "", `${units[k].what} does not parse: ${ts.flattenDiagnosticMessageText(d.messageText, " ")}`);
    }
    if (sf.externalModuleIndicator && !units[k].module) {
      parsed = false;
      emit("legacy-issue", `${PAGE}:${lineOf(units[k].start)}`, "", "", `${units[k].what} uses module syntax in a classic script`);
    }
  }
  if (!parsed) return; // fail closed: a partial reading is no reading
  new Analysis(program, sources).run();
}

// ── Analysis ─────────────────────────────────────────────────────────────

class Analysis {
  constructor(program, sources) {
    this.checker = program.getTypeChecker();
    this.sources = sources;
    this.helpers = new Map(); // helper name -> declaration
    this.wrappers = new Map(); // function node -> {sites: [call], hard: bool}
    this.reassigned = new Set(); // symbols assigned after their declaration (a parameter also when changed through arguments)
    this.appended = new Set(); // symbols only ever extended with +=
    this.propWrites = new Map(); // symbol -> {keys: Set, dynamic: bool}
    this.calls = []; // every call/new expression
    this.refs = new Map(); // function node -> {called: n, value: [identifier]}
  }

  pos(n) {
    const sf = n.getSourceFile();
    return `${PAGE}:${sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1}`;
  }

  symbolOf(n) {
    let s = this.checker.getSymbolAtLocation(n);
    while (s && s.flags & ts.SymbolFlags.Alias) s = this.checker.getAliasedSymbol(s);
    return s;
  }

  isLib(sym) {
    return Boolean(sym && sym.declarations && sym.declarations.length && sym.declarations.every((d) => d.getSourceFile().isDeclarationFile));
  }

  run() {
    for (const sf of this.sources) this.index(sf);
    this.findHelpers();
    if (this.helpers.size !== HELPERS.size) return;
    this.inferWrappers();
    for (const c of this.calls) this.emitCall(c);
    for (const sf of this.sources) this.scanValues(sf);
    for (const sf of this.sources) this.navigations(sf);
  }

  // navigations: a same-origin /api/ URL the page navigates to or links
  // (a.href = "/api/export?…", window.open, location.assign) is a GET of
  // that route. A navigation whose URL has no literal /api/ head is not
  // reported: it cannot be told from a link to anything else.
  navigations(sf) {
    const nav = (n, e, via) => {
      const v = this.ev(e, this.fnEnv(namedFunctionOf(n)));
      const p = pathText(v);
      if (p.startsWith("/api/")) emit("legacy-api", this.pos(n), "GET", p, via, "");
    };
    const visit = (n) => {
      if (ts.isBinaryExpression(n) && n.operatorToken.kind === ts.SyntaxKind.EqualsToken) {
        const l = skipParens(n.left);
        const name = ts.isIdentifier(l) ? (l.text === "location" && this.isLib(this.symbolOf(l)) ? "location" : "") : memberName(l);
        if (NAV_PROPS.has(name)) nav(n, n.right, `navigation (${name})`);
      }
      if (ts.isCallExpression(n)) {
        const e = skipParens(n.expression);
        const name = memberName(e);
        const obj = ts.isPropertyAccessExpression(e) ? memberName(skipParens(e.expression)) : "";
        if ((name === "open" && (obj === "window" || ts.isIdentifier(e) && this.isLib(this.symbolOf(e)))) ||
          ((name === "assign" || name === "replace") && obj === "location")) {
          nav(n, n.arguments[0], `navigation (${name})`);
        }
      }
      ts.forEachChild(n, visit);
    };
    visit(sf);
  }

  // index records calls, reassignments and property writes, and bindings.
  index(sf) {
    const visit = (n) => {
      if (ts.isCallExpression(n) || ts.isNewExpression(n)) this.calls.push(n);
      if (ts.isBinaryExpression(n) && n.operatorToken.kind >= ts.SyntaxKind.FirstAssignment && n.operatorToken.kind <= ts.SyntaxKind.LastAssignment) {
        this.assigned(n.left, n.right, n.operatorToken.kind === ts.SyntaxKind.PlusEqualsToken);
      }
      if ((ts.isPrefixUnaryExpression(n) || ts.isPostfixUnaryExpression(n)) &&
        (n.operator === ts.SyntaxKind.PlusPlusToken || n.operator === ts.SyntaxKind.MinusMinusToken)) {
        this.assigned(n.operand, null);
      }
      // for (x of …) / for (x in …) without a declaration assigns x.
      if ((ts.isForInStatement(n) || ts.isForOfStatement(n)) && !ts.isVariableDeclarationList(n.initializer)) {
        this.assigned(n.initializer, null);
      }
      if (ts.isIdentifier(n) && n.text === "arguments" && !isDeclName(n) && !isMemberName(n)) this.argumentsUse(n);
      this.binding(n);
      ts.forEachChild(n, visit);
    };
    visit(sf);
  }

  assigned(left, right, append = false) {
    const l = skipParens(left);
    if (ts.isIdentifier(l)) {
      const s = this.symbolOf(l);
      // `q += …` only appends: the value keeps its literal head.
      if (s && append) this.appended.add(s);
      else if (s) this.reassigned.add(s);
    } else if ((ts.isPropertyAccessExpression(l) || ts.isElementAccessExpression(l)) && ts.isIdentifier(skipParens(l.expression))) {
      const s = this.symbolOf(skipParens(l.expression));
      if (!s) return;
      const w = this.propWrites.get(s) || { keys: new Set(), dynamic: false };
      const key = ts.isPropertyAccessExpression(l) ? l.name.text : ts.isStringLiteralLike(l.argumentExpression) ? l.argumentExpression.text : null;
      if (key === null) w.dynamic = true;
      else w.keys.add(key);
      this.propWrites.set(s, w);
      // dataset.capability = … is a binding (visited by binding()).
      void right;
    } else if (ts.isObjectLiteralExpression(l) || ts.isArrayLiteralExpression(l)) {
      for (const id of identifiersIn(l)) {
        const s = this.symbolOf(id);
        if (s) this.reassigned.add(s);
      }
    }
  }

  // argumentsUse: a function's arguments object aliases its parameters (in
  // a classic script), so anything but reading arguments.length or
  // arguments[k] (a write, or the object passed or stored anywhere) may
  // change them: every parameter of that function counts as reassigned.
  argumentsUse(n) {
    let fn = n.parent;
    while (fn && !(ts.isFunctionLike(fn) && !ts.isArrowFunction(fn))) fn = fn.parent;
    if (!fn || !fn.parameters) return;
    const p = n.parent;
    if (ts.isPropertyAccessExpression(p) && p.expression === n && p.name.text === "length" && !isAssignmentTarget(p)) return;
    if (ts.isElementAccessExpression(p) && p.expression === n && !isAssignmentTarget(p)) return;
    for (const prm of fn.parameters) {
      for (const id of bindingNames(prm.name)) {
        const s = this.symbolOf(id);
        if (s) this.reassigned.add(s);
      }
    }
  }

  // binding emits data-capability bindings made from script: setAttribute,
  // dataset.capability and markup in string or template literals.
  binding(n) {
    if (ts.isCallExpression(n) && ts.isPropertyAccessExpression(n.expression) && n.expression.name.text === "setAttribute" &&
      n.arguments.length >= 2 && ts.isStringLiteralLike(n.arguments[0]) && n.arguments[0].text.toLowerCase() === "data-capability") {
      const v = n.arguments[1];
      emit("legacy-binding", this.pos(n), "", ts.isStringLiteralLike(v) ? v.text : "DYNAMIC", "setAttribute");
    }
    if (ts.isBinaryExpression(n) && n.operatorToken.kind === ts.SyntaxKind.EqualsToken) {
      const l = skipParens(n.left);
      const isDataset = (e) => ts.isPropertyAccessExpression(e) && e.name.text === "dataset";
      const capKey = ts.isPropertyAccessExpression(l) ? l.name.text : ts.isElementAccessExpression(l) && ts.isStringLiteralLike(l.argumentExpression) ? l.argumentExpression.text : null;
      if (capKey === "capability" && isDataset(skipParens(l.expression))) {
        emit("legacy-binding", this.pos(n), "", ts.isStringLiteralLike(n.right) ? n.right.text : "DYNAMIC", "dataset.capability");
      }
    }
    if (ts.isStringLiteralLike(n) || ts.isTemplateExpression(n)) {
      const raw = ts.isTemplateExpression(n) ? n.getText() : n.text;
      const re = /data-capability\s*=\s*("([^"]*)"|'([^']*)'|([^\s>"'`]*))/gi;
      for (let m = re.exec(raw); m; m = re.exec(raw)) {
        const v = m[2] !== undefined ? m[2] : m[3] !== undefined ? m[3] : m[4];
        const lit = ts.isTemplateExpression(n) ? !v.includes("${") : true;
        emit("legacy-binding", this.pos(n), "", lit && v !== "" ? decodeEntities(v) : "DYNAMIC", "markup in a string");
      }
    }
  }

  findHelpers() {
    const found = new Map();
    for (const sf of this.sources) {
      for (const st of sf.statements) {
        if (ts.isFunctionDeclaration(st) && st.name && HELPERS.has(st.name.text)) {
          if (found.has(st.name.text)) {
            emit("legacy-issue", this.pos(st), "", "", `helper ${st.name.text}() is declared more than once`);
            found.set(st.name.text, null);
          } else {
            found.set(st.name.text, st);
          }
        }
      }
    }
    for (const name of HELPERS) {
      const d = found.get(name);
      if (!d) {
        if (d === undefined) emit("legacy-issue", PAGE, "", "", `helper ${name}() is not declared as a top-level function: legacy calls cannot be resolved`);
        continue;
      }
      if (!this.containsRawFetch(d)) {
        emit("legacy-issue", this.pos(d), "", "", `helper ${name}() does not call fetch: the extractor's model of it no longer holds`);
        continue;
      }
      this.helpers.set(name, d);
    }
  }

  containsRawFetch(node) {
    let hit = false;
    const visit = (n) => {
      if (ts.isCallExpression(n) && this.rawKind(n) === "fetch") hit = true;
      if (!hit) ts.forEachChild(n, visit);
    };
    visit(node);
    return hit;
  }

  // rawKind names the raw transport a call or construction uses, or "".
  rawKind(n) {
    if (ts.isNewExpression(n)) {
      const e = skipParens(n.expression);
      const name = memberName(e);
      if (name && CTORS.has(name) && this.libOrGlobal(e)) return name;
      return "";
    }
    const e = skipParens(n.expression);
    const name = memberName(e);
    if (name === "fetch" && this.libOrGlobal(e)) return "fetch";
    if (name === "sendBeacon" && (ts.isPropertyAccessExpression(e) || ts.isElementAccessExpression(e))) return "sendBeacon";
    if (name === "open" && ts.isPropertyAccessExpression(e)) {
      const t = this.checker.getTypeAtLocation(e.expression);
      const sym = t && (t.getSymbol() || t.aliasSymbol);
      if (sym && sym.name === "XMLHttpRequest") return "XMLHttpRequest.open";
    }
    return "";
  }

  // libOrGlobal: an identifier resolving to TypeScript's lib, or a member of
  // a global object (window.fetch, globalThis["fetch"]).
  libOrGlobal(e) {
    if (ts.isIdentifier(e)) return this.isLib(this.symbolOf(e));
    const obj = skipParens(e.expression);
    return ts.isIdentifier(obj) && GLOBAL_OBJECTS.has(obj.text) && this.isGlobal(this.symbolOf(obj));
  }

  // isGlobal: a lib declaration, or the built-in globalThis (no declaration).
  isGlobal(sym) {
    return Boolean(sym && (this.isLib(sym) || !sym.declarations || sym.declarations.length === 0));
  }

  // transportOf classifies a call: a raw transport, a helper or a wrapper.
  transportOf(n) {
    const raw = this.rawKind(n);
    if (raw) return { kind: "raw", raw };
    if (!ts.isCallExpression(n)) return null;
    const e = skipParens(n.expression);
    if (!ts.isIdentifier(e)) return null;
    const sym = this.symbolOf(e);
    const decl = sym && sym.valueDeclaration;
    if (!decl) return null;
    for (const [name, d] of this.helpers) if (d === decl) return { kind: "helper", name };
    const fn = functionOfDecl(decl);
    if (fn && this.wrappers.has(fn)) return { kind: "wrapper", fn };
    return null;
  }

  // ── abstract evaluation ──
  // env: Map(parameter symbol -> {expr, env} | "symbolic"). A value is
  // {str: [parts]} (parts are strings or UNK), {obj: node, env}, {json: v},
  // {form: true} or {unk: true}; .params collects symbolic parameters read.

  ev(e, env, depth = 0) {
    if (!e || depth > 24) return { unk: true };
    e = skipParens(e);
    if (ts.isStringLiteralLike(e) || ts.isNumericLiteral(e)) return { str: [e.text] };
    if (ts.isTemplateExpression(e)) {
      const parts = [e.head.text];
      const params = new Set();
      for (const s of e.templateSpans) {
        const v = this.ev(s.expression, env, depth + 1);
        merge(params, v);
        if (v.str) parts.push(...v.str);
        else parts.push(UNK);
        parts.push(s.literal.text);
      }
      return withParams({ str: parts }, params);
    }
    if (ts.isBinaryExpression(e)) {
      const op = e.operatorToken.kind;
      if (op === ts.SyntaxKind.PlusToken) {
        const l = this.ev(e.left, env, depth + 1);
        const r = this.ev(e.right, env, depth + 1);
        const params = new Set();
        merge(params, l);
        merge(params, r);
        if (!l.str && !r.str) return withParams({ unk: true }, params);
        return withParams({ str: [...(l.str || [UNK]), ...(r.str || [UNK])] }, params);
      }
      if (op === ts.SyntaxKind.BarBarToken || op === ts.SyntaxKind.QuestionQuestionToken) {
        const l = this.ev(e.left, env, depth + 1);
        const r = this.ev(e.right, env, depth + 1);
        // `body || {}`: the left value when the right is an empty object
        // literal (no keys to add); otherwise not decidable.
        const params = new Set();
        merge(params, l);
        merge(params, r);
        if (r.obj && r.obj.properties.length === 0 && !l.str) return withParams({ ...l }, params);
        return withParams({ unk: true }, params);
      }
      return withParams({ unk: true }, paramsOf(this, e, env));
    }
    if (ts.isConditionalExpression(e)) {
      const a = this.ev(e.whenTrue, env, depth + 1);
      const b = this.ev(e.whenFalse, env, depth + 1);
      const params = paramsOf(this, e.condition, env);
      merge(params, a);
      merge(params, b);
      if (a.str && b.str && a.str.length === 1 && b.str.length === 1 && a.str[0] === b.str[0]) return withParams({ str: a.str }, params);
      return withParams({ unk: true }, params);
    }
    if (ts.isObjectLiteralExpression(e)) return { obj: e, env };
    if (ts.isArrayLiteralExpression(e)) return withParams({ raw: true }, paramsOf(this, e, env));
    if (ts.isCallExpression(e)) {
      const c = skipParens(e.expression);
      if (ts.isPropertyAccessExpression(c) && c.name.text === "stringify" && ts.isIdentifier(c.expression) && c.expression.text === "JSON" &&
        this.isLib(this.symbolOf(c.expression))) {
        const v = this.ev(e.arguments[0], env, depth + 1);
        return withParams({ json: v }, v.params);
      }
      const inl = this.inline(e, env, depth);
      if (inl) return inl;
      return withParams({ unk: true }, paramsOf(this, e, env));
    }
    if (ts.isNewExpression(e)) {
      const name = memberName(skipParens(e.expression));
      if (name === "FormData" || name === "URLSearchParams" || name === "Blob" || name === "File") return withParams({ form: true }, paramsOf(this, e, env));
      return withParams({ unk: true }, paramsOf(this, e, env));
    }
    if (ts.isIdentifier(e)) return this.evIdent(e, env, depth);
    return withParams({ unk: true }, paramsOf(this, e, env));
  }

  // inline evaluates a call of a named page function whose only return
  // statement is its result (polV(path) => path + … + "ifVersion=" + v), with
  // its parameters bound to the call's arguments. Anything else is not
  // inlined.
  inline(call, env, depth) {
    const c = skipParens(call.expression);
    if (!ts.isIdentifier(c)) return null;
    const sym = this.symbolOf(c);
    const fn = sym && sym.valueDeclaration && !this.reassigned.has(sym) ? functionOfDecl(sym.valueDeclaration) : null;
    const ret = fn && soleReturn(fn);
    if (!ret) return null;
    const inner = new Map();
    for (let k = 0; k < fn.parameters.length; k++) {
      const p = fn.parameters[k];
      const s = ts.isIdentifier(p.name) && !p.dotDotDotToken ? this.symbolOf(p.name) : null;
      if (s) inner.set(s, { expr: call.arguments[k], env });
    }
    const v = this.ev(ret, inner, depth + 1);
    const params = paramsOf(this, call, env);
    merge(params, v);
    return withParams({ ...v }, params);
  }

  evIdent(e, env, depth) {
    return this.evSymbol(this.symbolOf(e), env, depth);
  }

  evSymbol(sym, env, depth) {
    while (sym && sym.flags & ts.SymbolFlags.Alias) sym = this.checker.getAliasedSymbol(sym);
    if (!sym || depth > 24) return { unk: true };
    if (env && env.has(sym)) {
      const b = env.get(sym);
      if (b === "symbolic") return withParams({ unk: true }, new Set([sym]));
      const v = this.ev(b.expr, b.env, depth + 1);
      // A parameter the function changes anywhere (assignment, compound or
      // logical assignment, ++/--, destructuring, for-in/of, a closure, or
      // through arguments) is not the caller's argument: not known, though
      // still dependent on what the caller passed.
      if (this.reassigned.has(sym) || this.appended.has(sym)) return withParams({ unk: true }, v.params);
      // A property written on the parameter adds to the argument's keys.
      const w = this.propWrites.get(sym);
      if (w && v.obj) return { ...v, extra: mergeWrites(v.extra, w) };
      return v;
    }
    const d = sym.valueDeclaration;
    if (d && ts.isParameter(d)) return { unk: true };
    if (d && ts.isVariableDeclaration(d) && d.initializer && ts.isIdentifier(d.name) && !this.reassigned.has(sym)) {
      const v = this.ev(d.initializer, env, depth + 1);
      if (this.appended.has(sym)) return v.str ? withParams({ str: [...v.str, UNK] }, v.params) : withParams({ unk: true }, v.params);
      if (v.obj) return { ...v, extra: this.propWrites.get(sym) };
      return v;
    }
    return { unk: true };
  }

  // request reads a transport call's request (url, method, body values)
  // under env; for a wrapper it returns one request per inner site.
  requests(n, env, stack) {
    const t = this.transportOf(n);
    if (!t) return [];
    const args = n.arguments || [];
    if (t.kind === "raw") {
      switch (t.raw) {
        case "fetch":
          return [this.fromOptions(this.ev(args[0], env), args[1], env, ["fetch"], true)];
        case "sendBeacon":
          return [{ url: this.ev(args[0], env), method: { str: ["POST"] }, body: args[1] ? this.ev(args[1], env) : null, via: ["sendBeacon"], raw: true }];
        case "XMLHttpRequest.open":
          return [{ url: this.ev(args[1], env), method: this.ev(args[0], env), body: { unk: true }, via: ["XMLHttpRequest"], raw: true }];
        case "XMLHttpRequest":
          return []; // the request is its open() call
        default:
          return [{ url: this.ev(args[0], env), method: { str: ["GET"] }, body: null, via: [t.raw], raw: true }];
      }
    }
    if (t.kind === "helper") return [this.fromOptions(this.ev(args[0], env), args[1], env, [t.name], t.name === "api")];
    if (stack.includes(t.fn) || stack.length > 16) return [{ url: { unk: true }, method: { unk: true }, body: { unk: true }, via: ["recursion"] }];
    const w = this.wrappers.get(t.fn);
    const inner = new Map();
    const ps = t.fn.parameters;
    for (let k = 0; k < ps.length; k++) {
      const s = ts.isIdentifier(ps[k].name) ? this.symbolOf(ps[k].name) : null;
      if (!s) continue;
      if (ps[k].dotDotDotToken || !args[k]) inner.set(s, { expr: undefined, env });
      else inner.set(s, { expr: args[k], env });
    }
    const out = [];
    for (const site of w.sites) {
      for (const r of this.requests(site, inner, [...stack, t.fn])) out.push({ ...r, via: [fnName(t.fn), ...r.via] });
    }
    return out;
  }

  // fromOptions reads method and body from a fetch-style options argument.
  // jsonObjects: the helper serialises an object body itself (api()).
  fromOptions(url, opts, env, via, jsonObjects) {
    if (!opts) return { url, method: { str: ["GET"] }, body: null, via };
    const o = this.ev(opts, env);
    if (!o.obj) return { url, method: withParams({ unk: true }, o.params), body: withParams({ unk: true }, o.params), via };
    let method = { str: ["GET"] };
    let body = null;
    const read = (obj, oenv, extra) => {
      for (const p of obj.properties) {
        if (ts.isSpreadAssignment(p)) {
          const s = this.ev(p.expression, oenv);
          if (s.obj) read(s.obj, s.env, s.extra);
          else {
            method = withParams({ unk: true }, s.params);
            body = withParams({ unk: true }, s.params);
          }
          continue;
        }
        const key = propName(p);
        if (key === null) {
          method = { unk: true };
          body = { unk: true };
          continue;
        }
        const val = (n) => (ts.isPropertyAssignment(n) ? this.ev(n.initializer, oenv)
          : ts.isShorthandPropertyAssignment(n) ? this.evSymbol(this.checker.getShorthandAssignmentValueSymbol(n), oenv, 0) : { unk: true });
        if (key === "method") method = val(p);
        if (key === "body") body = val(p);
      }
      if (extra && (extra.dynamic || extra.keys.has("method"))) method = { unk: true };
      if (extra && (extra.dynamic || extra.keys.has("body"))) body = { unk: true };
    };
    read(o.obj, o.env, o.extra);
    if (body && body.obj && !jsonObjects) body = { raw: true };
    return { url, method, body, via };
  }

  // fnParams returns env binding every parameter of fn to "symbolic".
  fnEnv(fn) {
    const env = new Map();
    if (!fn) return env;
    for (const p of fn.parameters) {
      for (const id of bindingNames(p.name)) {
        const s = this.symbolOf(id);
        if (s) env.set(s, "symbolic");
      }
    }
    return env;
  }

  // inferWrappers marks every named page function that forwards one of its
  // parameters into a transport's url, method or body, to a fixpoint.
  inferWrappers() {
    for (let round = 0; round < 32; round++) {
      let changed = false;
      for (const c of this.calls) {
        const fn = namedFunctionOf(c);
        if (!fn || this.isHelperBody(c) || !this.transportOf(c)) continue;
        const reqs = this.requests(c, this.fnEnv(fn), []);
        const hard = reqs.some((r) => hasParams(r.url) || hasParams(r.method));
        const soft = reqs.some((r) => hasParams(r.body));
        if (!hard && !soft) continue;
        const w = this.wrappers.get(fn) || { sites: [], hard: false };
        if (!w.sites.includes(c)) {
          w.sites.push(c);
          changed = true;
        }
        if (hard && !w.hard) {
          w.hard = true;
          changed = true;
        }
        this.wrappers.set(fn, w);
      }
      if (!changed) return;
    }
    emit("legacy-issue", PAGE, "", "", "wrapper inference did not converge");
  }

  isHelperBody(n) {
    for (const d of this.helpers.values()) if (n.pos >= d.pos && n.end <= d.end && n.getSourceFile() === d.getSourceFile()) return true;
    return false;
  }

  // isForwarding: the call is a wrapper's inner site, reported at the
  // wrapper's callers instead (unless the wrapper is also used as a value).
  // A wrapper with no direct call (an entry point nothing in the page calls
  // by name) or one also used as a value reports its inner sites itself,
  // with its parameters unknown: a call is never dropped.
  isForwarding(c) {
    const fn = namedFunctionOf(c);
    const w = fn && this.wrappers.get(fn);
    return Boolean(w && w.sites.includes(c) && !this.usedAsValue(fn) && this.directlyCalled(fn));
  }

  directlyCalled(fn) {
    if (!this.direct) {
      this.direct = new Set();
      for (const c of this.calls) {
        const t = this.transportOf(c);
        if (t && t.kind === "wrapper") this.direct.add(t.fn);
      }
    }
    return this.direct.has(fn);
  }

  usedAsValue(fn) {
    if (!this.valueUse) this.valueUse = this.collectValueUses();
    return this.valueUse.has(fn);
  }

  collectValueUses() {
    const used = new Map();
    for (const sf of this.sources) {
      const visit = (n) => {
        if (ts.isIdentifier(n) && !isDeclName(n)) {
          const sym = this.symbolOf(n);
          const fn = sym && sym.valueDeclaration && functionOfDecl(sym.valueDeclaration);
          if (fn && (this.wrappers.has(fn) || [...this.helpers.values()].includes(fn)) && !isCallee(n)) {
            if (!used.has(fn)) used.set(fn, []);
            used.get(fn).push(n);
          }
        }
        ts.forEachChild(n, visit);
      };
      visit(sf);
    }
    return used;
  }

  emitCall(c) {
    if (this.isHelperBody(c)) return;
    const t = this.transportOf(c);
    if (!t) return;
    const fn = namedFunctionOf(c);
    if (t.kind === "raw") emit("legacy-bypass", this.pos(c), t.raw, "", fn ? fnName(fn) : "(script)");
    if (this.isForwarding(c)) return;
    const env = this.fnEnv(fn);
    for (const r of this.requests(c, env, [])) {
      emit("legacy-api", this.pos(c), methodText(r.method), pathText(r.url), r.via.join(">"), fieldsText(r.body));
    }
  }

  // scanValues reports every way a call could be hidden from emitCall.
  scanValues(sf) {
    const hidden = (n, why) => emit("legacy-hidden", this.pos(n), "", "", why);
    const visit = (n) => {
      if (ts.isIdentifier(n) && !isDeclName(n) && !isTypePosition(n) && !ts.isTypeOfExpression(n.parent)) {
        const sym = this.symbolOf(n);
        const decl = sym && sym.valueDeclaration;
        const fn = decl && functionOfDecl(decl);
        const isHelper = fn && [...this.helpers.values()].includes(fn);
        const w = fn && this.wrappers.get(fn);
        const transportName = (n.text === "fetch" || CTORS.has(n.text)) && this.isLib(sym);
        if ((isHelper || (w && w.hard) || transportName) && !isCallee(n) && !isMemberCalleeName(n) && !isGlobalMemberObject(n)) {
          hidden(n, `${n.text} used as a value: calls through it cannot be resolved`);
        }
        if (STRING_CODE.has(n.text) && this.isLib(sym) && !isMemberName(n)) this.stringCode(n, n.text, hidden);
      }
      if (ts.isElementAccessExpression(n)) {
        const obj = skipParens(n.expression);
        if (ts.isIdentifier(obj) && GLOBAL_OBJECTS.has(obj.text) && this.isGlobal(this.symbolOf(obj)) && !ts.isStringLiteralLike(n.argumentExpression)) {
          hidden(n, `computed member of ${obj.text}: what it names cannot be resolved`);
        }
        if (ts.isStringLiteralLike(n.argumentExpression) && (n.argumentExpression.text === "fetch" || CTORS.has(n.argumentExpression.text) ||
          STRING_CODE.has(n.argumentExpression.text) || n.argumentExpression.text === "sendBeacon") && !isCalleeExpr(n) && !isNewCallee(n)) {
          hidden(n, `${n.argumentExpression.text} read as a value: calls through it cannot be resolved`);
        }
      }
      if (ts.isPropertyAccessExpression(n) && (n.name.text === "fetch" || CTORS.has(n.name.text) || n.name.text === "sendBeacon") &&
        !isCalleeExpr(n) && !isNewCallee(n) && !ts.isPropertyAccessExpression(n.parent) && this.libOrGlobalMember(n)) {
        hidden(n, `${n.getText()} read as a value: calls through it cannot be resolved`);
      }
      this.globalMember(n, hidden);
      if (ts.isCallExpression(n) && n.expression.kind === ts.SyntaxKind.ImportKeyword) hidden(n, "dynamic import()");
      if (ts.isCallExpression(n) && ts.isPropertyAccessExpression(n.expression)) {
        const nm = n.expression.name.text;
        if ((nm === "write" || nm === "writeln") && ts.isIdentifier(n.expression.expression) && n.expression.expression.text === "document") {
          hidden(n, "document.write can add scripts the extractor does not see");
        }
        if (nm === "createElement" && n.arguments[0]) this.createElement(n, hidden);
        if (nm === "createContextualFragment") hidden(n, "createContextualFragment runs the scripts in its markup");
      }
      if (ts.isBinaryExpression(n) && n.operatorToken.kind === ts.SyntaxKind.EqualsToken && memberName(skipParens(n.left)) === "srcdoc" &&
        !ts.isIdentifier(skipParens(n.left))) {
        hidden(n, "srcdoc assignment: a nested document the extractor does not read");
      }
      ts.forEachChild(n, visit);
    };
    visit(sf);
  }

  // createElement: a literal tag other than "script"; a tag that is a
  // parameter of a named page function counts when every call of that
  // function passes such a literal and the function is never used as a value.
  createElement(n, hidden) {
    const a = skipParens(n.arguments[0]);
    if (ts.isStringLiteralLike(a)) {
      if (a.text.trim().toLowerCase() === "script") hidden(n, "creates a script element");
      return;
    }
    const fn = namedFunctionOf(n);
    const sym = ts.isIdentifier(a) ? this.symbolOf(a) : null;
    const k = fn && sym && sym.valueDeclaration ? fn.parameters.indexOf(sym.valueDeclaration) : -1;
    if (k < 0 || this.reassigned.has(sym)) {
      hidden(n, "createElement with a computed tag name");
      return;
    }
    const target = fn;
    let ok = true;
    for (const c of this.calls) {
      if (!ts.isCallExpression(c) || !ts.isIdentifier(skipParens(c.expression))) continue;
      const s = this.symbolOf(skipParens(c.expression));
      if (!s || !s.valueDeclaration || functionOfDecl(s.valueDeclaration) !== target) continue;
      const arg = c.arguments[k] && skipParens(c.arguments[k]);
      if (!arg || !ts.isStringLiteralLike(arg) || arg.text.trim().toLowerCase() === "script") {
        hidden(c, `${fnName(target)}() creates an element whose tag is not a literal other than "script"`);
        ok = false;
      }
    }
    if (ok && this.functionValueUses(target).length) hidden(n, `${fnName(target)}() creates elements by a computed tag and is used as a value`);
  }

  functionValueUses(fn) {
    const out = [];
    for (const sf of this.sources) {
      const visit = (x) => {
        if (ts.isIdentifier(x) && !isDeclName(x) && !isCallee(x)) {
          const s = this.symbolOf(x);
          if (s && s.valueDeclaration && functionOfDecl(s.valueDeclaration) === fn) out.push(x);
        }
        ts.forEachChild(x, visit);
      };
      visit(sf);
    }
    return out;
  }

  libOrGlobalMember(n) {
    const obj = skipParens(n.expression);
    if (ts.isIdentifier(obj)) return GLOBAL_OBJECTS.has(obj.text) || obj.text === "navigator";
    return true; // a.b.fetch: not provably harmless
  }

  // globalMember reports a member of a global object (window.x, self["x"],
  // globalThis.x) that names a page helper or wrapper, or code built from
  // strings. A top-level page function is also a property of the global
  // object, so window.api(...) is the helper call the identifier rule sees as
  // api(...); emitCall resolves identifiers only, so such a call is reported
  // as hidden rather than dropped. A qualified eval or string timer runs code
  // exactly as the bare one does.
  globalMember(n, hidden) {
    if (!ts.isPropertyAccessExpression(n) && !(ts.isElementAccessExpression(n) && ts.isStringLiteralLike(n.argumentExpression))) return;
    const obj = skipParens(n.expression);
    if (!ts.isIdentifier(obj) || !GLOBAL_OBJECTS.has(obj.text) || !this.isGlobal(this.symbolOf(obj))) return;
    const name = memberName(n);
    if (STRING_CODE.has(name)) {
      this.stringCode(n, name, hidden);
      return;
    }
    if (this.pageFunctionNames().has(name)) {
      hidden(n, `${obj.text}.${name}: a page helper or wrapper reached through the global object is not resolved`);
    }
  }

  // pageFunctionNames: the names of the helpers and the inferred wrappers.
  pageFunctionNames() {
    if (!this.pageFnNames) {
      this.pageFnNames = new Set(this.helpers.keys());
      for (const fn of this.wrappers.keys()) {
        const nm = fnName(fn);
        if (nm) this.pageFnNames.add(nm);
      }
    }
    return this.pageFnNames;
  }

  // stringCode: n is the callee expression (an identifier or a global
  // member), name the function it names.
  stringCode(n, name, hidden) {
    const p = n.parent;
    const call = (ts.isCallExpression(p) || ts.isNewExpression(p)) && skipParens(p.expression) === n ? p : null;
    if (name === "eval" || name === "Function" || name === "execScript") {
      hidden(n, `${name}: code built from strings`);
      return;
    }
    // Timers run a string argument as code; a function argument is fine.
    if (!call) {
      hidden(n, `${name} used as a value`);
      return;
    }
    const a0 = call.arguments && call.arguments[0];
    if (a0 && !ts.isArrowFunction(a0) && !ts.isFunctionExpression(a0)) {
      const t = this.checker.getTypeAtLocation(a0);
      if (!(t.getCallSignatures && t.getCallSignatures().length)) hidden(n, `${name} with a non-function argument runs a string as code`);
    }
  }
}

// ── helpers ──────────────────────────────────────────────────────────────

function skipParens(e) {
  while (e && (ts.isParenthesizedExpression(e) || ts.isNonNullExpression(e))) e = e.expression;
  return e;
}

function memberName(e) {
  if (ts.isIdentifier(e)) return e.text;
  if (ts.isPropertyAccessExpression(e)) return e.name.text;
  if (ts.isElementAccessExpression(e) && ts.isStringLiteralLike(e.argumentExpression)) return e.argumentExpression.text;
  return "";
}

function propName(p) {
  const n = p.name;
  if (!n) return null;
  if (ts.isIdentifier(n) || ts.isStringLiteralLike(n) || ts.isNumericLiteral(n)) return n.text;
  if (ts.isComputedPropertyName(n) && ts.isStringLiteralLike(n.expression)) return n.expression.text;
  return null;
}

function isDeclName(n) {
  const p = n.parent;
  return Boolean(p && p.name === n && (ts.isVariableDeclaration(p) || ts.isFunctionDeclaration(p) || ts.isFunctionExpression(p) ||
    ts.isParameter(p) || ts.isPropertyAssignment(p) || ts.isMethodDeclaration(p) || ts.isPropertyDeclaration(p) ||
    ts.isBindingElement(p) || ts.isClassDeclaration(p) || ts.isGetAccessor(p) || ts.isSetAccessor(p) || ts.isPropertyAccessExpression(p)));
}

function isMemberName(n) {
  return ts.isPropertyAccessExpression(n.parent) && n.parent.name === n;
}

function isTypePosition(n) {
  return ts.isTypeReferenceNode(n.parent) || ts.isExpressionWithTypeArguments(n.parent) || ts.isTypeQueryNode(n.parent);
}

// isCallee: the identifier is the called expression (through parentheses
// only, never through a comma or another operator).
function isCallee(n) {
  let e = n;
  while (ts.isParenthesizedExpression(e.parent)) e = e.parent;
  const p = e.parent;
  return ((ts.isCallExpression(p) || ts.isNewExpression(p)) && p.expression === e) || ts.isTaggedTemplateExpression(p) && p.tag === e;
}

function isCalleeExpr(n) {
  return isCallee(n);
}

function isNewCallee(n) {
  let e = n;
  while (ts.isParenthesizedExpression(e.parent)) e = e.parent;
  return ts.isNewExpression(e.parent) && e.parent.expression === e;
}

// isMemberCalleeName: `fetch` in `window.fetch(…)` (judged on the member).
function isMemberCalleeName(n) {
  return ts.isPropertyAccessExpression(n.parent) && n.parent.name === n;
}

// isGlobalMemberObject: `window` in `window.fetch` is not itself a transport.
function isGlobalMemberObject() {
  return false;
}

function identifiersIn(n) {
  const out = [];
  const visit = (x) => {
    if (ts.isIdentifier(x)) out.push(x);
    ts.forEachChild(x, visit);
  };
  visit(n);
  return out;
}

function bindingNames(name) {
  if (ts.isIdentifier(name)) return [name];
  const out = [];
  for (const el of name.elements || []) if (!ts.isOmittedExpression(el)) out.push(...bindingNames(el.name));
  return out;
}

// functionOfDecl maps a declaration to the function it names: a function
// declaration, or a variable initialised with a function or arrow.
function functionOfDecl(d) {
  if (ts.isFunctionDeclaration(d)) return d;
  if (ts.isVariableDeclaration(d) && d.initializer) {
    const i = skipParens(d.initializer);
    if (ts.isArrowFunction(i) || ts.isFunctionExpression(i)) return i;
  }
  return null;
}

// soleReturn returns the expression a function returns when that is its
// only return statement (or an arrow's expression body), else null.
function soleReturn(fn) {
  if (!fn.body) return null;
  if (!ts.isBlock(fn.body)) return fn.body;
  const rets = [];
  const visit = (n) => {
    if (n !== fn && (ts.isFunctionLike(n) || ts.isClassLike(n))) return;
    if (ts.isReturnStatement(n)) rets.push(n);
    ts.forEachChild(n, visit);
  };
  ts.forEachChild(fn.body, visit);
  const last = fn.body.statements[fn.body.statements.length - 1];
  return rets.length === 1 && rets[0] === last && last.expression ? last.expression : null;
}

function isNamedFunction(n) {
  if (ts.isFunctionDeclaration(n) && n.name) return true;
  return (ts.isArrowFunction(n) || ts.isFunctionExpression(n)) && ts.isVariableDeclaration(n.parent) && n.parent.initializer === n && ts.isIdentifier(n.parent.name);
}

// namedFunctionOf returns the nearest enclosing named function, crossing
// anonymous callbacks (whose own parameters stay unknown).
function namedFunctionOf(n) {
  for (let p = n.parent; p; p = p.parent) if (isNamedFunction(p)) return p;
  return null;
}

function fnName(fn) {
  if (ts.isFunctionDeclaration(fn)) return fn.name.text;
  return fn.parent.name.text;
}

// isAssignmentTarget: the expression is written (the left of an assignment,
// through any destructuring pattern, a for-in/of target, or ++/--).
function isAssignmentTarget(n) {
  let e = n;
  for (;;) {
    const p = e.parent;
    if (!p) return false;
    if (ts.isParenthesizedExpression(p) || ts.isNonNullExpression(p) || ts.isArrayLiteralExpression(p) || ts.isSpreadElement(p) ||
      ts.isSpreadAssignment(p) || ts.isObjectLiteralExpression(p) || (ts.isPropertyAssignment(p) && p.initializer === e) ||
      ts.isShorthandPropertyAssignment(p)) {
      e = p;
      continue;
    }
    if (ts.isBinaryExpression(p) && p.left === e && p.operatorToken.kind >= ts.SyntaxKind.FirstAssignment &&
      p.operatorToken.kind <= ts.SyntaxKind.LastAssignment) return true;
    if ((ts.isForInStatement(p) || ts.isForOfStatement(p)) && p.initializer === e) return true;
    if ((ts.isPrefixUnaryExpression(p) || ts.isPostfixUnaryExpression(p)) &&
      (p.operator === ts.SyntaxKind.PlusPlusToken || p.operator === ts.SyntaxKind.MinusMinusToken)) return true;
    if (ts.isDeleteExpression(p)) return true;
    return false;
  }
}

function mergeWrites(a, b) {
  if (!a) return b;
  return { keys: new Set([...a.keys, ...b.keys]), dynamic: a.dynamic || b.dynamic };
}

function withParams(v, params) {
  if (params && params.size) v.params = params;
  return v;
}

function merge(set, v) {
  if (v && v.params) for (const p of v.params) set.add(p);
}

function hasParams(v) {
  if (!v) return false;
  if (v.params && v.params.size) return true;
  if (v.json) return hasParams(v.json);
  return false;
}

// paramsOf collects symbolic parameters read anywhere inside an expression
// the evaluator does not model, so dependence on a parameter is never lost.
function paramsOf(an, e, env) {
  const out = new Set();
  if (!env) return out;
  for (const id of identifiersIn(e)) {
    const s = an.symbolOf(id);
    if (s && env.get(s) === "symbolic") out.add(s);
  }
  return out;
}

function pathText(v) {
  if (!v || !v.str) return "DYNAMIC";
  let s = "";
  let lastUnk = false;
  for (const p of v.str) {
    if (p === UNK) {
      if (!lastUnk) s += "{…}";
      lastUnk = true;
    } else if (p !== "") {
      s += p;
      lastUnk = false;
    }
  }
  if (s === "" || s.startsWith("{…}")) return "DYNAMIC";
  return s;
}

function methodText(v) {
  if (!v || !v.str || v.str.length !== 1 || v.str[0] === UNK) return "DYNAMIC";
  return v.str[0].toUpperCase();
}

function fieldsText(body) {
  if (body === null || body === undefined) return "";
  const v = body.json ? body.json : body;
  if (v.form) return "FORM";
  if (v.raw || v.str) return "RAW";
  if (!v.obj) return "DYNAMIC";
  const keys = new Set();
  let dynamic = false;
  const collect = (obj, extra, oenv, an) => {
    for (const p of obj.properties) {
      if (ts.isSpreadAssignment(p)) {
        dynamic = true;
        continue;
      }
      const k = propName(p);
      if (k === null || /[,\t\r\n]/.test(k)) dynamic = true;
      else keys.add(k);
    }
    if (extra) {
      for (const k of extra.keys) keys.add(k);
      if (extra.dynamic) dynamic = true;
    }
    void oenv;
    void an;
  };
  collect(v.obj, v.extra);
  const list = [...keys].sort();
  if (dynamic) list.push("DYNAMIC");
  return list.join(",");
}

main();
finish();
