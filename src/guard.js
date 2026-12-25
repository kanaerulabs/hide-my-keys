/**
 * Puts the pieces together: decoys for the keys, the proxy that swaps them
 * back, and the environment that sends a command through it.
 */
import { randomBytes } from "node:crypto";
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import tls from "node:tls";
import { createCertificateAuthority } from "./certificates.js";
import { BASE_URLS, DEFAULT_RULES, replaceKeys } from "./decoys.js";
import { startProxy } from "./proxy.js";

/** Where Linux distributions and macOS keep the system's trusted roots. */
const SYSTEM_ROOTS = ["/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/cert.pem"];

/** The proxy refuses loopback anyway, and local tool servers live there. */
const NO_PROXY = "localhost,127.0.0.1,::1";

/**
 * @param {object} options
 * @param {Record<string, string | undefined>} options.env the environment holding the real keys
 * @param {Readonly<Record<string, import("./decoys.js").Rule>>} [options.rules] added to, or in place of, the default ones
 * @param {readonly string[]} [options.allowedHosts] when given, the proxy reaches only these and the hosts the keys are for
 * @param {boolean} [options.shared] let other users read the certificate, for a command that runs as one
 * @param {(event: import("./proxy.js").ProxyEvent) => void} [options.onEvent]
 * @param {object} [options.proxy] for tests: passed to startProxy
 * @returns {Promise<{
 *   env: Record<string, string>,
 *   changed: Record<string, string>,
 *   holdsKey: (text: string) => boolean,
 *   guarded: { name: string, hosts: readonly string[] }[],
 *   unguarded: string[],
 *   close: () => Promise<void>,
 * }>} `env` is the whole environment for the command, `changed` the part that differs
 */
export async function startGuard({ env, rules = {}, allowedHosts, shared = false, onEvent, proxy: proxyOptions = {} }) {
  const allRules = { ...DEFAULT_RULES, ...rules };
  for (const name of ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"]) {
    if (env[name]) throw new Error(`${name} is already set. hide-my-keys cannot pass requests on to another proxy.`);
  }
  for (const [setting, key] of Object.entries(BASE_URLS)) {
    if (!env[setting] || !env[key]) continue;
    const url = URL.canParse(env[setting]) ? new URL(env[setting]) : undefined;
    const reachable = url?.protocol === "https:" && (url.port === "" || url.port === "443");
    if (!reachable || !allRules[key].hosts.includes(url.hostname)) {
      throw new Error(
        reachable
          ? `${setting} sends ${key} to ${url.hostname}. If that is right, add --key ${key}=${url.hostname}:${allRules[key].header}`
          : `${setting} is not an https address on port 443, so ${key} cannot be guarded.`,
      );
    }
  }

  const { env: replaced, swaps, guarded, unguarded } = replaceKeys(env, allRules, randomBytes);
  if (!swaps.length) throw new Error(`no key to guard. Set one of ${Object.keys(allRules).join(", ")}, or name yours with --key.`);

  const ca = createCertificateAuthority();
  // The usual temporary folder can be closed to other users, as on macOS.
  const dir = mkdtempSync(join(shared ? "/tmp" : tmpdir(), "hide-my-keys-"));
  let proxy;
  try {
    // Certificates are public. The authority's key stays in this process.
    const own = join(dir, "hide-my-keys.pem");
    const all = join(dir, "all-roots.pem");
    const added = env.NODE_EXTRA_CA_CERTS && existsSync(env.NODE_EXTRA_CA_CERTS) ? readFileSync(env.NODE_EXTRA_CA_CERTS, "utf8") : "";
    writeFileSync(own, `${added}\n${ca.certificatePem}`);
    writeFileSync(all, `${systemRoots(env.SSL_CERT_FILE)}\n${added}\n${ca.certificatePem}`);
    if (shared) {
      chmodSync(dir, 0o755); // set here, whatever the umask
      for (const file of [own, all]) chmodSync(file, 0o644);
    }
    proxy = await startProxy({ ca, swaps, allowedHosts, onEvent, ...proxyOptions });

    const url = `http://127.0.0.1:${proxy.port}`;
    const settings = {
      HTTPS_PROXY: url,
      https_proxy: url,
      // Only with a list of allowed sites: the proxy answers plain http with a
      // refusal, and without the list such requests are none of its business.
      ...(allowedHosts && { HTTP_PROXY: url, http_proxy: url, ALL_PROXY: url, all_proxy: url }),
      NO_PROXY,
      no_proxy: NO_PROXY,
      NODE_USE_ENV_PROXY: "1", // Node's own fetch ignores HTTPS_PROXY without it
      NODE_EXTRA_CA_CERTS: own,
      SSL_CERT_FILE: all,
      REQUESTS_CA_BUNDLE: all,
      CURL_CA_BUNDLE: all,
    };
    const next = { ...replaced, ...settings };
    const started = proxy;
    return {
      env: next,
      changed: Object.fromEntries(Object.entries(next).filter(([name, value]) => value !== undefined && value !== env[name])),
      holdsKey: (text) => swaps.some((swap) => text.includes(swap.real)),
      guarded: guarded.map((name) => ({ name, hosts: allRules[name].hosts })),
      unguarded,
      close: async () => {
        await started.close();
        rmSync(dir, { recursive: true, force: true });
      },
    };
  } catch (error) {
    await proxy?.close();
    rmSync(dir, { recursive: true, force: true });
    throw error;
  }
}

function systemRoots(preferred) {
  for (const file of [preferred, ...SYSTEM_ROOTS]) {
    if (file && existsSync(file)) return readFileSync(file, "utf8");
  }
  return tls.rootCertificates.join("\n"); // Node's own copy of the public roots
}
