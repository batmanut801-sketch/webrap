/** Parsing and compiling of adblock rule text. Pure so it runs in tests. */

export interface CompiledRules {
  hosts: string[];
  patterns: string[];
  css: string[];
}

// High enough for a full list such as AdGuard Base (about 66,000 domains and 14,000 hiding rules).
const MAX_CSS = 30000;
const MAX_HOSTS = 120000;

/** Selectors WebKit's content blockers do not understand; keeping them would waste rules. */
const EXTENDED = /:-abp|:has-text|:upward|:remove|:style|:xpath|:contains|:matches-|:watch-|:nth-ancestor|:others|:if\b|^\+js|[{}]|\\/;

export function parseRules(text: string): string[] {
  const out: string[] = [];
  const seen = new Set<string>();
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith('!') || line.startsWith('[') || line.startsWith('# ') || line === '#') continue;
    if (line.startsWith('@@') || line.includes('#@#')) continue;
    if (seen.has(line)) continue;
    seen.add(line);
    out.push(line);
  }
  return out;
}

/** Hosts files and plain domain lists (Peter Lowe's) become `||domain^` rules. */
export function normalizeList(text: string): string[] {
  const lines = text.split(/\r?\n/).map((l) => {
    const m = /^\s*(?:0\.0\.0\.0|127\.0\.0\.1)\s+([a-z0-9.-]+\.[a-z]{2,})\s*(?:#.*)?$/i.exec(l);
    return m ? `||${m[1]}^` : l;
  });
  return parseRules(lines.join('\n'));
}

export function compileRules(rules: string[]): CompiledRules {
  const hosts = new Set<string>();
  const patterns: string[] = [];
  const css: string[] = [];
  for (const rule of rules) {
    if (rule.startsWith('##')) {
      const sel = rule.slice(2).trim();
      if (sel && !EXTENDED.test(sel) && css.length < MAX_CSS) css.push(sel);
      continue;
    }
    if (rule.includes('##') || rule.includes('#?#') || rule.includes('#$#') || rule.includes('#%#')) continue;
    const body = rule.split('$')[0];
    const m = /^\|\|([a-z0-9.-]+)\^?\/?$/i.exec(body);
    if (m) {
      if (hosts.size < MAX_HOSTS) hosts.add(m[1].toLowerCase());
    } else if (/^[^|*^\s]{4,}$/.test(body) && body.startsWith('/')) {
      patterns.push(body);
    }
  }
  return { hosts: [...hosts], patterns: patterns.slice(0, 2000), css };
}

export function hostBlocked(host: string, hosts: Set<string>): boolean {
  let h = host.toLowerCase();
  while (h.includes('.')) {
    if (hosts.has(h)) return true;
    h = h.slice(h.indexOf('.') + 1);
  }
  return false;
}

export function countRules(text: string): number {
  return parseRules(text).length;
}
