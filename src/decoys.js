/**
 * Which keys are guarded, and the decoys that stand in for them.
 *
 * Nothing here reads or writes a file, the network or the environment.
 */
import { canonicalHost } from "./certificates.js";

/** @typedef {{ hosts: readonly string[], header: string }} Rule */

/**
 * The keys guarded without being asked, by environment variable. Hosts are
 * exact names: a suffix like `googleapis.com` would also hand the key to every
 * other service under it.
 * @type {Readonly<Record<string, Rule>>}
 */
export const DEFAULT_RULES = {
  ANTHROPIC_API_KEY: { hosts: ["api.anthropic.com"], header: "x-api-key" },
  OPENAI_API_KEY: { hosts: ["api.openai.com"], header: "authorization" },
  GEMINI_API_KEY: { hosts: ["generativelanguage.googleapis.com"], header: "x-goog-api-key" },
  OPENROUTER_API_KEY: { hosts: ["openrouter.ai"], header: "authorization" },
};

/** Settings that send a provider's key to another host than its rule names. */
export const BASE_URLS = {
  ANTHROPIC_BASE_URL: "ANTHROPIC_API_KEY",
  OPENAI_BASE_URL: "OPENAI_API_KEY",
};

/** Variables that look like they hold a secret, to report the ones left alone. */
export const LOOKS_SECRET = /(?:^|_)(?:TOKEN|KEY|SECRET|PASSWORD|PASSWD|PAT|ACCESS_KEY_ID)(?:_?\d+)?$/;
/** An address with a password in it, as a DATABASE_URL often is. */
const HOLDS_PASSWORD = /^[a-z][a-z0-9+.-]*:\/\/[^/\s:@]*:[^/\s@]+@/i;

const MIN_LENGTH = 16;

/**
 * `NAME=host[,host…][:header]`, as given to --key.
 * @returns {[string, Rule]}
 */
export function parseRule(text) {
  const match = /^([A-Za-z_][A-Za-z0-9_]*)=([^:]+)(?::([A-Za-z0-9-]+))?$/.exec(text);
  if (!match || /^\d+$/.test(match[3] ?? "")) throw new Error(`not a key rule: ${text}. Write NAME=host or NAME=host:header.`);
  const [, name, hosts, header = "authorization"] = match;
  return [name, { hosts: hosts.split(",").map((host) => canonicalHost(host.trim())), header: header.toLowerCase() }];
}

/**
 * The sites of one --allow: exact host names, separated by commas.
 * @returns {string[]}
 */
export function parseAllowed(text) {
  return text.split(",").map((part) => {
    const host = part.trim().toLowerCase();
    if (!/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(host)) {
      throw new Error(`not a site: ${part.trim() || "(empty)"}. Write exact host names, like github.com, with no https://, port or *.`);
    }
    return host;
  });
}

/**
 * Replaces every key the rules name. `env` is not modified.
 *
 * @param {Record<string, string | undefined>} env
 * @param {Readonly<Record<string, Rule>>} rules
 * @param {(size: number) => Uint8Array} randomBytes
 * @returns {{ env: Record<string, string | undefined>, swaps: import("./proxy.js").Swap[], guarded: string[], unguarded: string[] }}
 *   `unguarded` names the variables that look secret and were left alone.
 */
export function replaceKeys(env, rules, randomBytes) {
  const replaced = { ...env };
  const guarded = [];
  /** @type {Map<string, import("./proxy.js").Swap>} */
  const byReal = new Map();
  for (const [name, rule] of Object.entries(rules)) {
    const real = env[name];
    if (!real) continue;
    if (real.length < MIN_LENGTH || !/^[\x21-\x7e]+$/.test(real)) throw new Error(`${name} does not look like a key, so it cannot be guarded. If the command does not need it, unset it for this run.`);
    const known = byReal.get(real);
    if (known && (known.header !== rule.header || known.hosts.join() !== rule.hosts.join())) {
      throw new Error(`${name} holds the same key as another variable with a different rule.`);
    }
    const swap = known ?? { decoy: makeDecoy(real, randomBytes), real, hosts: [...rule.hosts], header: rule.header };
    byReal.set(real, swap);
    guarded.push(name);
  }
  // By value, not by name: the same key under a second name, or inside a
  // longer value, would reach the command untouched.
  const names = new Set(guarded);
  const longestFirst = [...byReal.values()].sort((a, b) => b.real.length - a.real.length); // one key can start with another
  for (const [name, value] of Object.entries(env)) {
    if (!value) continue;
    let text = value;
    for (const { real, decoy } of longestFirst) text = text.replaceAll(real, decoy);
    if (text === value) continue;
    replaced[name] = text;
    names.add(name);
  }
  const unguarded = Object.keys(env).filter((name) => env[name] && (LOOKS_SECRET.test(name) || HOLDS_PASSWORD.test(env[name])) && !names.has(name)).sort();
  return { env: replaced, swaps: [...byReal.values()], guarded, unguarded };
}

const LETTERS_AND_DIGITS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

/**
 * A value shaped like `real` that opens nothing: the same public prefix
 * (`sk-ant-api03-`, `sk-proj-`, `AIza`) and length, with everything after it drawn at
 * random. Tools check the shape of a key before they use it.
 */
export function makeDecoy(real, randomBytes) {
  // Short lower-case words with at most two digits are a key's type. Anything else at
  // the front could be part of the secret, and is redrawn.
  const typed = /^(?:AIza|(?:(?:[a-z]{2,8}\d{0,2}|v\d)[-_]){1,3})/.exec(real)?.[0] ?? "";
  const prefix = real.length - typed.length >= MIN_LENGTH ? typed : "";
  for (;;) {
    let decoy = prefix;
    while (decoy.length < real.length) {
      for (const byte of randomBytes(64)) {
        // 248 = 4 × 62: above it, `%` would favour the first few letters.
        if (byte < 248 && decoy.length < real.length) decoy += LETTERS_AND_DIGITS[byte % 62];
      }
    }
    if (decoy !== real) return decoy;
  }
}
