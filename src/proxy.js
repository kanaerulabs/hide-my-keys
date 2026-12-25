/**
 * The proxy: an HTTP CONNECT proxy that puts a real key on the wire in place
 * of the decoy the guarded command holds, and only toward the exact hosts that
 * key is for.
 *
 * What it does with a CONNECT:
 * - A host some key is for, on port 443: TLS is opened with a certificate from
 *   this run's own authority, decoys in the request's headers are replaced by
 *   the real values, and the request, or the WebSocket it opens, goes on over
 *   a fresh, verified TLS connection to that same host.
 * - Any other host: a tunnel the proxy cannot see into. A decoy sent there is
 *   worthless.
 * - With `allowedHosts`, a host outside it, or a port other than 443: refused.
 *   An address inside a private network is refused too, also when an allowed
 *   name resolves to one.
 * - A loopback, link-local or unspecified address, a cloud metadata address, or
 *   one of this machine's own: refused, so the proxy is no way to reach local
 *   services. That holds for every spelling of such an address and for a name
 *   that resolves to one.
 *
 * A decoy in a place it does not belong, on a host the proxy opens, is refused
 * with a 403. A misrouted key then shows up as an error that says so, and not
 * as an odd 401 from the provider.
 *
 * Events carry host, method, path and outcome, never a header or a query.
 */
import dns from "node:dns";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import os from "node:os";
import tls from "node:tls";
import { canonicalHost } from "./certificates.js";

/**
 * One guarded key.
 * @typedef {object} Swap
 * @property {string} decoy what the command holds
 * @property {string} real what the provider gets
 * @property {readonly string[]} hosts exact host names, never suffixes
 * @property {string} header lower case; in `authorization` the key follows `Bearer`
 */

/**
 * @typedef {object} ProxyEvent
 * @property {"request" | "upgrade" | "tunnel" | "refused"} kind
 * @property {string} host
 * @property {number} port
 * @property {string} [method]
 * @property {string} [path] without its query, which can carry a secret
 * @property {number} [swapped] how many decoys were replaced
 * @property {number} [status]
 * @property {string} [reason]
 */

/** The reason in the event for anything the list of allowed sites stops. */
export const NOT_ALLOWED = "not on the list of allowed sites";

const OPENED = Symbol("hide-my-keys.opened");
const CLOSE_WITH = (status, text = "") => `HTTP/1.1 ${status}\r\nconnection: close\r\ncontent-type: text/plain\r\ncontent-length: ${Buffer.byteLength(text)}\r\n\r\n${text}`;

/**
 * Starts the proxy on a loopback port.
 *
 * @param {object} options
 * @param {ReturnType<typeof import("./certificates.js").createCertificateAuthority>} options.ca
 * @param {readonly Swap[]} options.swaps
 * @param {readonly string[]} [options.allowedHosts] exact names; when given, nothing else is reachable but the hosts the keys are for
 * @param {(event: ProxyEvent) => void} [options.onEvent]
 * @param {number} [options.dialTimeoutMs] how long a tunnel or WebSocket may take to reach its upstream
 * @param {string[]} [options.upstreamCa] for tests: what to trust in place of the public roots
 * @param {(host: string, port: number) => { host: string, port: number }} [options.dialTarget] for tests: where to really connect
 * @param {typeof dns.lookup} [options.resolve] for tests: the resolver
 * @returns {Promise<{ port: number, close: () => Promise<void> }>}
 */
export async function startProxy({ ca, swaps, allowedHosts, onEvent, upstreamCa, dialTarget, dialTimeoutMs = 30_000, resolve = dns.lookup }) {
  const emit = (event) => onEvent?.(event);
  const openedHosts = new Set(swaps.flatMap((swap) => swap.hosts));
  const reachable = allowedHosts && new Set([...openedHosts, ...allowedHosts]);
  const isRefused = reachable ? isNotPublic : isPrivateLiteral;
  const lookup = publicAddressLookup(resolve, isRefused);
  const dialOf = (target) => dialTarget?.(target.host, target.port) ?? target;

  // Every socket the proxy accepts or opens is tracked the moment it exists,
  // and one made after close() has begun is destroyed at once. close() is then
  // just "destroy everything tracked".
  //
  // Tracking also gives each socket an error listener from the start. Node
  // drops the HTTP server's own listener when it hands a CONNECT socket over,
  // so a client resetting at the wrong moment would be an uncaught ECONNRESET.
  const openSockets = new Set();
  let closing = false;
  const track = (socket) => {
    socket.on("error", () => socket.destroy());
    if (closing) {
      socket.destroy();
      return;
    }
    openSockets.add(socket);
    socket.once("close", () => openSockets.delete(socket));
  };

  // An upstream connection lives no longer than the client connection it
  // serves, nor than the proxy, nor than the dial deadline while it is still
  // being made.
  const serveFor = (client, upstream, establishedOn) => {
    track(upstream);
    let established = false;
    upstream.once(establishedOn, () => {
      established = true;
      upstream.setTimeout(0);
    });
    upstream.setTimeout(dialTimeoutMs, () => upstream.destroy(new Error(`no connection within ${dialTimeoutMs}ms`)));
    // Before the upstream is there, a clean hang-up (`end`, no error) is as
    // final as a reset: nothing is piped yet to carry it on. Afterwards the
    // pipes carry a half-close through as usual.
    const abandon = () => {
      if (established) return;
      upstream.destroy();
      client.destroy();
    };
    if (client.destroyed || client.readableEnded) abandon();
    client.once("end", abandon);
    client.once("close", () => upstream.destroy());
  };

  /** Where a request on an opened connection goes, and the headers it goes with. */
  const prepare = (req) => {
    const target = req.socket[OPENED];
    const about = { host: target.host, port: target.port, method: req.method, path: (req.url ?? "/").split("?")[0] };
    const edit = placeKeys(req, target.host, swaps);
    if (edit.refused) emit({ kind: "refused", ...about, status: 403, reason: edit.refused });
    return { target, about, edit };
  };

  // Serves the connections the proxy has opened; it never listens itself.
  const inner = http.createServer((req, res) => {
    const { target, about, edit } = prepare(req);
    if (edit.refused) {
      res.writeHead(403, { "content-type": "text/plain" }).end(`hide-my-keys: ${edit.refused}\n`);
      return;
    }
    const upstream = https.request(
      {
        ...dialOf(target),
        servername: target.host,
        method: req.method,
        path: req.url,
        lookup,
        ca: upstreamCa,
        rejectUnauthorized: true, // whatever NODE_TLS_REJECT_UNAUTHORIZED says
        agent: false,
      },
      (reply) => {
        reply.on("error", () => res.destroy());
        report({ status: reply.statusCode });
        try {
          res.writeHead(reply.statusCode ?? 502, reply.statusMessage, replyHeaders(reply, req));
        } catch (error) {
          fail(error);
          return;
        }
        reply.pipe(res);
      },
    );
    let reported = false;
    const report = (outcome) => {
      if (!reported) emit({ kind: "request", ...about, swapped: edit.swapped, ...outcome });
      reported = true;
    };
    let failed = false;
    const fail = (error) => {
      if (failed) return;
      failed = true;
      upstream.destroy();
      if (res.destroyed) return;
      emit({ kind: "refused", ...about, status: 502, reason: error.message });
      if (!res.headersSent) res.writeHead(502, { "content-type": "text/plain" });
      res.end();
    };
    upstream.on("socket", track);
    upstream.on("error", fail);
    // A client that hangs up mid-stream must end the provider's request too:
    // a generation nobody reads still costs money.
    res.on("close", () => {
      if (!res.writableFinished && !failed) {
        report({ reason: "the client left before the reply" });
        upstream.destroy();
      }
    });
    try {
      // One by one, not in the options above: NODE_DEBUG=https prints those.
      for (const [name, value] of Object.entries(edit.headers)) {
        if (name !== "trailer") upstream.setHeader(name, value);
      }
    } catch (error) {
      fail(error);
      return;
    }
    req.pipe(upstream);
  });

  inner.on("upgrade", (req, client, head) => {
    const { target, about, edit } = prepare(req);
    if (edit.refused) {
      client.end(CLOSE_WITH("403 Forbidden", `hide-my-keys: ${edit.refused}\n`));
      return;
    }
    const upstream = tls.connect({ ...dialOf(target), servername: target.host, lookup, ca: upstreamCa, rejectUnauthorized: true, ALPNProtocols: ["http/1.1"] });
    serveFor(client, upstream, "secureConnect");
    upstream.once("secureConnect", () => {
      emit({ kind: "upgrade", ...about, swapped: edit.swapped });
      upstream.write(requestHead(req, edit.headers));
      // What the client sends next goes on only once the provider has switched
      // protocols. After any other answer it would be a second request, and one
      // nobody has checked.
      let reply = Buffer.alloc(0);
      const readHead = (chunk) => {
        reply = Buffer.concat([reply, chunk]);
        const end = reply.indexOf("\r\n\r\n");
        if (end < 0) {
          if (reply.length > 65536) fail();
          return;
        }
        upstream.off("data", readHead);
        upstream.pause();
        if (/^HTTP\/1\.1 101 /.test(reply.toString("latin1", 0, 13))) {
          client.write(reply);
          if (head.length) upstream.write(head);
          client.pipe(upstream);
        } else {
          const lines = reply.toString("latin1", 0, end).split("\r\n").filter((line) => !/^(?:connection|keep-alive):/i.test(line));
          client.write(Buffer.concat([Buffer.from(`${lines.join("\r\n")}\r\nconnection: close`, "latin1"), reply.subarray(end)]));
          client.resume();
        }
        upstream.pipe(client);
      };
      upstream.on("data", readHead);
    });
    const fail = () => {
      client.destroy();
      upstream.destroy();
    };
    upstream.on("error", fail);
    client.on("error", fail);
  });

  // Plain-HTTP proxying is not offered: no key ever goes on a cleartext
  // request, and nothing else needs this listener.
  const outer = http.createServer((req, res) => {
    const wanted = URL.canParse(req.url ?? "") ? new URL(req.url) : undefined; // `GET http://site/`
    if (reachable && wanted) {
      const port = Number(wanted.port || 80);
      emit({ kind: "refused", host: wanted.hostname, port, status: 403, reason: NOT_ALLOWED });
      res.writeHead(403, { "content-type": "text/plain" }).end(`hide-my-keys: plain http is not allowed; ${wanted.hostname} can only be reached over https, if it is on the list\n`);
      return;
    }
    res.writeHead(405, { "content-type": "text/plain" }).end("hide-my-keys: CONNECT only\n");
  });
  outer.on("connection", track);
  outer.on("connect", (req, client, head) => {
    const target = parseAuthority(req.url ?? "");
    if (!target) {
      emit({ kind: "refused", host: String(req.url), port: 0, status: 400, reason: "bad CONNECT target" });
      client.end(CLOSE_WITH("400 Bad Request"));
      return;
    }
    // The list first: it needs no look at the address, and says which setting to change.
    if (reachable && (target.port !== 443 || !reachable.has(target.host))) {
      emit({ kind: "refused", ...target, status: 403, reason: NOT_ALLOWED });
      client.end(CLOSE_WITH("403 Forbidden", `hide-my-keys: ${target.host}:${target.port} is not on the list of allowed sites\n`));
      return;
    }
    if (isPrivateLiteral(target.host)) {
      emit({ kind: "refused", ...target, status: 403, reason: "address not reachable through the proxy" });
      client.end(CLOSE_WITH("403 Forbidden"));
      return;
    }
    if (target.port === 443 && openedHosts.has(target.host)) {
      client.write("HTTP/1.1 200 Connection Established\r\n\r\n");
      const leaf = ca.issueServerCertificate(target.host);
      const secure = new tls.TLSSocket(client, {
        isServer: true,
        key: leaf.keyPem,
        cert: leaf.certificatePem,
        ALPNProtocols: ["http/1.1"],
      });
      track(secure);
      secure[OPENED] = target;
      if (head.length) client.unshift(head);
      secure.on("error", () => client.destroy());
      inner.emit("connection", secure);
      return;
    }
    const upstream = net.connect({ ...dialOf(target), lookup });
    serveFor(client, upstream, "connect");
    let connected = false;
    upstream.once("connect", () => {
      connected = true;
      emit({ kind: "tunnel", ...target });
      client.write("HTTP/1.1 200 Connection Established\r\n\r\n");
      if (head.length) upstream.write(head);
      upstream.pipe(client);
      client.pipe(upstream);
    });
    upstream.on("error", (error) => {
      // `connecting` is already false by the time a refused dial reports its
      // error, so the 502 is decided on whether the tunnel ever opened.
      if (connected || client.writableEnded) {
        client.destroy();
        return;
      }
      const refused = error.code === PRIVATE_ADDRESS;
      emit({ kind: "refused", ...target, status: refused ? 403 : 502, reason: refused ? "address not reachable through the proxy" : error.message });
      client.end(CLOSE_WITH(refused ? "403 Forbidden" : "502 Bad Gateway"));
    });
    client.on("error", () => upstream.destroy());
  });

  await new Promise((done, reject) => {
    outer.once("error", reject);
    outer.listen(0, "127.0.0.1", done);
  });

  return {
    port: outer.address().port,
    close: () =>
      new Promise((done) => {
        closing = true;
        for (const socket of openSockets) socket.destroy();
        inner.close();
        outer.close(() => done());
      }),
  };
}

/**
 * The request's headers with every decoy for `host` replaced. A decoy anywhere
 * else in the request line or the headers refuses the request.
 *
 * @param {Pick<http.IncomingMessage, "headers" | "method" | "url">} req
 * @param {string} host
 * @param {readonly Swap[]} swaps
 * @returns {{ headers: http.OutgoingHttpHeaders, swapped: number, refused?: string }}
 */
export function placeKeys(req, host, swaps) {
  const headers = { ...req.headers };
  // Only `/path` targets. `http://other.example/` names its own authority,
  // which RFC 9112 says wins over Host, so a front end shared by several sites
  // could route the real key to another one. `//x` is refused because a
  // lenient server might read it as an authority.
  const url = req.url ?? "";
  if (!url.startsWith("/") || url.startsWith("//")) {
    return { headers, swapped: 0, refused: "the request names another host in its path" };
  }
  const hostHeader = String(req.headers.host ?? "").replace(/:\d+$/, "").toLowerCase();
  if (hostHeader && hostHeader !== host) {
    return { headers, swapped: 0, refused: "the Host header names another host" };
  }
  if (swaps.some((swap) => url.includes(swap.decoy))) {
    return { headers, swapped: 0, refused: "a decoy key is in the address; it belongs in a header" };
  }
  // TRACE asks the server to send the request back, headers included.
  if (req.method === "TRACE") return { headers, swapped: 0, refused: "TRACE would return the key" };
  let swapped = 0;
  for (const [name, value] of Object.entries(headers)) {
    const text = String(value);
    const swap = swaps.find((candidate) => text.includes(candidate.decoy));
    if (!swap) continue;
    if (!swap.hosts.includes(host)) {
      return { headers, swapped, refused: `the decoy key in ${name} is not for this host` };
    }
    if (swap.header !== name) {
      return { headers, swapped, refused: `the decoy key in ${name} belongs in ${swap.header}` };
    }
    const presented = name === "authorization" ? /^Bearer\s+(\S+)\s*$/i.exec(text)?.[1] : text.trim();
    if (presented !== swap.decoy) {
      return { headers, swapped, refused: `the decoy key in ${name} is not on its own` };
    }
    headers[name] = name === "authorization" ? `Bearer ${swap.real}` : swap.real;
    swapped += 1;
  }
  return { headers, swapped };
}

/** The reply's headers as they came, less what this connection cannot carry. */
function replyHeaders(reply, req) {
  const dropped = req.httpVersion === "1.0" ? ["trailer", "transfer-encoding"] : ["trailer"];
  const headers = [];
  for (let i = 0; i < reply.rawHeaders.length; i += 2) {
    if (!dropped.includes(reply.rawHeaders[i].toLowerCase())) headers.push(reply.rawHeaders[i], reply.rawHeaders[i + 1]);
  }
  return headers;
}

function requestHead(req, headers) {
  const lines = [`${req.method} ${req.url} HTTP/1.1`];
  for (const [name, value] of Object.entries(headers)) {
    for (const one of Array.isArray(value) ? value : [value]) {
      if (one !== undefined) lines.push(`${name}: ${one}`);
    }
  }
  return lines.join("\r\n") + "\r\n\r\n";
}

function parseAuthority(authority) {
  const match = /^(?:\[([0-9a-fA-F:.]+)\]|([^:[\]]+)):(\d{1,5})$/.exec(authority);
  if (!match) return undefined;
  const port = Number(match[3]);
  if (port < 1 || port > 65535) return undefined;
  try {
    return { host: canonicalHost(match[1] ?? match[2]), port };
  } catch {
    return undefined;
  }
}

const PRIVATE_ADDRESS = "EPRIVATEADDRESS";

/**
 * A `net` lookup over `resolve` that fails a name resolving to any address
 * `isRefused` does. Every resolved address must pass, since the
 * socket may try any of them.
 */
export function publicAddressLookup(resolve, isRefused = isPrivateLiteral) {
  return (hostname, options, callback) => resolve(hostname, options, (error, address, family) => {
    if (error) return callback(error, address, family);
    const addresses = typeof address === "string" ? [address] : address.map((entry) => entry.address);
    if (addresses.some(isRefused)) {
      const refused = Object.assign(new Error(`${hostname} resolves to an address the proxy does not reach`), { code: PRIVATE_ADDRESS });
      return callback(refused, "", 0);
    }
    callback(null, address, family);
  });
}

/**
 * Addresses the proxy never dials: loopback, link-local (including the usual
 * 169.254.169.254 metadata address), unspecified, the other cloud metadata
 * addresses (AWS and Google Cloud over IPv6, Alibaba), and this machine's own interface
 * addresses, which reach the same services as loopback. IPv6 is matched in
 * any spelling, including an IPv4 address carried in IPv6 (mapped
 * `::ffff:0:0/96`, the deprecated compatible `::/96`, and NAT64's
 * `64:ff9b::/96`), which a dual-stack socket or a NAT64 gateway delivers to
 * that IPv4 address.
 */
export function isPrivateLiteral(host) {
  const family = net.isIP(host);
  if (family === 4) {
    const [a, b] = host.split(".").map(Number);
    return a === 127 || a === 0 || (a === 169 && b === 254) || host === "100.100.100.200" || ownAddresses().has(host);
  }
  if (family === 6) {
    const groups = ipv6Groups(host);
    if ((groups[0] & 0xffc0) === 0xfe80) return true;
    const key = groups.join(":");
    if (METADATA_NETWORKS.some(([a, b]) => groups[0] === a && groups[1] === b) || ownAddresses().has(key)) return true;
    const zeros = (from, to) => groups.slice(from, to).every((group) => group === 0);
    const embedsIpv4 = (zeros(0, 5) && (groups[5] === 0 || groups[5] === 0xffff)) || (groups[0] === 0x64 && groups[1] === 0xff9b && zeros(2, 6));
    if (!embedsIpv4) return false;
    return isPrivateLiteral([groups[6] >> 8, groups[6] & 0xff, groups[7] >> 8, groups[7] & 0xff].join("."));
  }
  return host === "localhost" || host.endsWith(".localhost");
}

/**
 * Whether an address is anything but a public one. Used with a list of allowed
 * sites: a name on it that resolves into a private network is not the site
 * that was allowed.
 */
export function isNotPublic(host) {
  if (isPrivateLiteral(host)) return true;
  if (net.isIPv4(host)) {
    const [a, b, c] = host.split(".").map(Number);
    return a === 10 || (a === 100 && b >= 64 && b <= 127) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) ||
      (a === 192 && b === 0 && (c === 0 || c === 2)) || (a === 198 && (b === 18 || b === 19 || (b === 51 && c === 100))) || (a === 203 && b === 0 && c === 113) || a >= 224;
  }
  // Only 2000::/3 is handed out for public use. Teredo, the documentation
  // range and 6to4 lie inside it, and NAT64 outside it carries public IPv4.
  const groups = ipv6Groups(host);
  const [first, second] = groups;
  if (first === 0x64 && second === 0xff9b && groups.slice(2, 6).every((group) => group === 0)) {
    return isNotPublic([groups[6] >> 8, groups[6] & 0xff, groups[7] >> 8, groups[7] & 0xff].join("."));
  }
  return (first & 0xe000) !== 0x2000 || (first === 0x2001 && (second === 0 || second === 0xdb8)) || first === 0x2002;
}

/** AWS (`fd00:ec2::/32`) and Google Cloud (`fd20:ce::/32`). */
const METADATA_NETWORKS = [[0xfd00, 0xec2], [0xfd20, 0xce]];

/**
 * This machine's interface addresses, IPv4 as written and IPv6 as its groups.
 * Read on each check, since interfaces come and go (DHCP, VPNs, Docker).
 */
function ownAddresses() {
  const addresses = new Set();
  for (const entries of Object.values(os.networkInterfaces())) {
    for (const entry of entries ?? []) {
      addresses.add(entry.family === "IPv6" ? ipv6Groups(entry.address.split("%")[0]).join(":") : entry.address);
    }
  }
  return addresses;
}

/** The eight 16-bit groups of an address `net.isIP` accepts as IPv6. */
function ipv6Groups(address) {
  let text = address.toLowerCase();
  const dotted = /(\d+)\.(\d+)\.(\d+)\.(\d+)$/.exec(text);
  if (dotted) {
    const [a, b, c, d] = dotted.slice(1).map(Number);
    text = `${text.slice(0, dotted.index)}${((a << 8) | b).toString(16)}:${((c << 8) | d).toString(16)}`;
  }
  const parse = (part) => (part ? part.split(":").map((group) => parseInt(group, 16)) : []);
  if (!text.includes("::")) return parse(text);
  const [head, tail] = text.split("::");
  const front = parse(head);
  const back = parse(tail);
  return [...front, ...new Array(8 - front.length - back.length).fill(0), ...back];
}
