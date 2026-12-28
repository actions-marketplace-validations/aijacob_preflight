// A small YAML reader for CI files. It keeps the line of every value, which is what a finding needs, and covers
// what workflow files use: block and flow maps and lists, quoted and multi-line text, `|` and `>` blocks, comments,
// anchors and aliases. Anything it cannot read returns null, and the caller falls back to line patterns.

const MAX_SIZE = 600_000;
const MAX_DEPTH = 60;
const KEY = /^((?:"(?:[^"\\]|\\.)*"|'(?:[^']|'')*'|[^\s"'#&*!|>%@`{}[\],-][^:#]*?|-[^\s:#][^:#]*?|[^\s"'#[\]{},]))\s*:(?=\s|$)/;

export function parseYaml(text) {
  if (typeof text !== 'string' || text.length > MAX_SIZE) return null;
  const lines = text.replace(/^\uFEFF/, '').split(/\r?\n/).map((raw, i) => {
    const m = raw.match(/^ */)[0].length;
    return { n: i + 1, indent: m, raw, text: raw.slice(m) };
  });
  const p = new Reader(lines);
  try {
    const i = p.skip(0);
    if (i >= lines.length) return null;
    const [node] = p.block(i, lines[i].indent, 0);
    return node;
  } catch {
    return null;
  }
}

class Reader {
  constructor(lines) {
    this.lines = lines;
    this.anchors = new Map();
  }

  skip(i) {
    while (i < this.lines.length) {
      const t = this.lines[i].text;
      if (t.trim() && !t.startsWith('#') && !/^(?:---|\.\.\.)\s*(?:#.*)?$/.test(t) && !/^%/.test(t)) break;
      i++;
    }
    return i;
  }

  block(i, indent, depth) {
    if (depth > MAX_DEPTH) throw new Error('too deep');
    const l = this.lines[i];
    if (l.text.startsWith('\t')) throw new Error('tab indent');
    if (/^-(?:\s|$)/.test(l.text)) return this.seq(i, indent, depth);
    if (keyOf(l.text)) return this.map(i, indent, depth);
    return this.scalar(l.text, i, indent - 1, depth);
  }

  seq(i, indent, depth) {
    const node = { k: 'seq', line: this.lines[i].n, items: [] };
    for (;;) {
      i = this.skip(i);
      const l = this.lines[i];
      if (!l || l.indent !== indent || !/^-(?:\s|$)/.test(l.text)) break;
      const rest = l.text.slice(1);
      const pad = rest.match(/^\s*/)[0].length;
      const body = rest.slice(pad);
      if (!body || body.startsWith('#')) {
        const j = this.skip(i + 1);
        if (this.lines[j] && this.lines[j].indent > indent) {
          const [v, next] = this.block(j, this.lines[j].indent, depth + 1);
          node.items.push(v);
          i = next;
        } else {
          node.items.push(str('', l.n));
          i++;
        }
        continue;
      }
      // `- key: value` opens a map whose other keys line up with `key`.
      const inner = indent + 1 + pad;
      if (/^-(?:\s|$)/.test(body) || keyOf(body)) {
        const saved = this.lines[i];
        this.lines[i] = { n: l.n, indent: inner, raw: l.raw, text: body };
        const [v, next] = this.block(i, inner, depth + 1);
        this.lines[i] = saved;
        node.items.push(v);
        i = next;
      } else {
        const [v, next] = this.value(body, i, indent, depth);
        node.items.push(v);
        i = next;
      }
    }
    if (this.lines[i] && this.lines[i].indent > indent) throw new Error('bad indent');
    return [node, i];
  }

  map(i, indent, depth) {
    const node = { k: 'map', line: this.lines[i].n, items: new Map() };
    for (;;) {
      i = this.skip(i);
      const l = this.lines[i];
      if (!l || l.indent !== indent) break;
      const m = keyOf(l.text);
      if (!m) break;
      const key = unquote(m[1].trim());
      const [value, next] = this.value(l.text.slice(m[0].length).trim(), i, indent, depth);
      if (key === '<<' && value.k === 'map') for (const [k, v] of value.items) { if (!node.items.has(k)) node.items.set(k, v); }
      else node.items.set(key, { line: l.n, value });
      i = next;
    }
    if (this.lines[i] && this.lines[i].indent > indent) throw new Error('bad indent');
    return [node, i];
  }

  value(rest, i, indent, depth) {
    const line = this.lines[i].n;
    const anchor = rest.match(/^&([\w-]+)\s*/);
    if (anchor) {
      const [v, next] = this.value(rest.slice(anchor[0].length), i, indent, depth);
      this.anchors.set(anchor[1], v);
      return [v, next];
    }
    const alias = rest.match(/^\*([\w-]+)\s*(?:#.*)?$/);
    if (alias) return [this.anchors.get(alias[1]) || str('', line), i + 1];
    const tag = rest.match(/^![\w!:/.-]*\s+/);
    if (tag) rest = rest.slice(tag[0].length);
    if (!rest || rest.startsWith('#')) {
      const j = this.skip(i + 1);
      const l = this.lines[j];
      // A list may sit at the same indent as the key that owns it.
      if (l && (l.indent > indent || (l.indent === indent && /^-(?:\s|$)/.test(l.text) && !/^-(?:\s|$)/.test(this.lines[i].text)))) return this.block(j, l.indent, depth + 1);
      return [str('', line), i + 1];
    }
    const head = rest.match(/^([|>])([+-]?\d?[+-]?)\s*(?:#.*)?$/);
    if (head) return this.literal(head, i, indent);
    return this.scalar(rest, i, indent, depth);
  }

  literal(head, i, indent) {
    const line = this.lines[i].n;
    const body = [];
    let j = i + 1;
    let inner = null;
    for (; j < this.lines.length; j++) {
      const l = this.lines[j];
      if (!l.raw.trim()) {
        body.push({ n: l.n, text: '' });
        continue;
      }
      if (l.indent <= indent) break;
      if (inner === null) inner = l.indent;
      body.push({ n: l.n, text: l.raw.slice(Math.min(inner, l.indent)) });
    }
    while (body.length && !body[body.length - 1].text) body.pop();
    const chomp = /-/.test(head[2]) ? '' : '\n';
    return [{ k: 'str', line, value: body.map((b) => b.text).join(head[1] === '>' ? ' ' : '\n') + (body.length ? chomp : ''), block: head[1], lines: body }, j];
  }

  scalar(rest, i, indent, depth) {
    const line = this.lines[i].n;
    const q = rest[0];
    if (q === '"' || q === "'" || q === '[' || q === '{') {
      let joined = rest;
      let j = i;
      let end = closing(joined, q);
      while (end < 0) {
        j++;
        if (j >= this.lines.length || j - i > 400) throw new Error('unterminated');
        joined += `\n${this.lines[j].text}`;
        end = closing(joined, q);
      }
      const piece = joined.slice(0, end + 1);
      if (q === '"' || q === "'") return [str(unquote(piece), line), j + 1];
      return [flow(piece, line, depth), j + 1];
    }
    let value = stripComment(rest);
    let j = i + 1;
    // Plain text continues on deeper lines.
    while (j < this.lines.length) {
      const l = this.lines[j];
      if (!l.raw.trim() || l.indent <= indent || l.text.startsWith('#')) break;
      value += ` ${stripComment(l.text)}`;
      j++;
    }
    return [str(value.trim(), line), j];
  }
}

// Keys are short. Looking no further keeps a hostile megabyte-long line cheap.
const keyOf = (t) => t.slice(0, 400).match(KEY);
const str = (value, line) => ({ k: 'str', line, value, lines: [{ n: line, text: value }] });

function stripComment(s) {
  const m = s.match(/\s#/);
  return m ? s.slice(0, m.index) : s;
}

function unquote(s) {
  if (s[0] === '"' && s.endsWith('"') && s.length > 1) return s.slice(1, -1).replace(/\\(.)/g, (_, c) => ({ n: '\n', t: '\t', r: '\r' })[c] ?? c);
  if (s[0] === "'" && s.endsWith("'") && s.length > 1) return s.slice(1, -1).replace(/''/g, "'");
  return s;
}

/** Index of the character that closes a quoted text, list or map, or -1. */
function closing(s, open) {
  if (open === '"' || open === "'") {
    for (let i = 1; i < s.length; i++) {
      if (open === '"' && s[i] === '\\') i++;
      else if (s[i] === open) {
        if (open === "'" && s[i + 1] === "'") i++;
        else return i;
      }
    }
    return -1;
  }
  let depth = 0;
  let q = null;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (q) {
      if (c === '\\' && q === '"') i++;
      else if (c === q) q = null;
    } else if (c === '"' || c === "'") q = c;
    else if (c === '#' && /\s/.test(s[i - 1] || ' ')) {
      while (i < s.length && s[i] !== '\n') i++;
    } else if (c === '[' || c === '{') depth++;
    else if ((c === ']' || c === '}') && --depth === 0) return i;
  }
  return -1;
}

function flow(src, line, depth) {
  if (depth > MAX_DEPTH) throw new Error('too deep');
  const isMap = src[0] === '{';
  const parts = splitFlow(src.slice(1, -1));
  if (!isMap) return { k: 'seq', line, items: parts.map((p) => flowValue(p, line, depth)) };
  const node = { k: 'map', line, items: new Map() };
  for (const p of parts) {
    const m = p.match(/^("(?:[^"\\]|\\.)*"|'(?:[^']|'')*'|[^:]+?)\s*:\s*([\s\S]*)$/);
    if (m) node.items.set(unquote(m[1].trim()), { line, value: flowValue(m[2], line, depth) });
    else node.items.set(p, { line, value: str('', line) });
  }
  return node;
}

function flowValue(p, line, depth) {
  const t = p.trim();
  if ((t[0] === '[' || t[0] === '{') && closing(t, t[0]) === t.length - 1) return flow(t, line, depth + 1);
  return str(unquote(t), line);
}

function splitFlow(s) {
  const out = [];
  let depth = 0;
  let q = null;
  let cur = '';
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (q) {
      if (c === '\\' && q === '"') cur += s[i++];
      else if (c === q) q = null;
    } else if (c === '"' || c === "'") q = c;
    else if (c === '#' && /\s/.test(s[i - 1] || ' ')) {
      while (i < s.length && s[i] !== '\n') i++;
      continue;
    } else if (c === '[' || c === '{') depth++;
    else if (c === ']' || c === '}') depth--;
    else if (c === ',' && depth === 0) {
      if (cur.trim()) out.push(cur.trim());
      cur = '';
      continue;
    }
    cur += s[i];
  }
  if (cur.trim()) out.push(cur.trim());
  return out;
}

// ---------- reading helpers ----------
export const get = (node, ...path) => path.reduce((n, key) => (n?.k === 'map' ? n.items.get(key)?.value : undefined), node);
export const lineOf = (node, key) => (node?.k === 'map' ? node.items.get(key)?.line : undefined);
export const text = (node) => (node?.k === 'str' ? node.value : '');
export const entries = (node) => (node?.k === 'map' ? [...node.items].map(([key, e]) => ({ key, line: e.line, value: e.value })) : []);
export const items = (node) => (node?.k === 'seq' ? node.items : node?.k === 'str' && node.value ? [node] : []);

/** Every text value below a node, with its line. */
export function* strings(node) {
  if (!node) return;
  if (node.k === 'str') yield node;
  else if (node.k === 'seq') for (const x of node.items) yield* strings(x);
  else for (const e of node.items.values()) yield* strings(e.value);
}
