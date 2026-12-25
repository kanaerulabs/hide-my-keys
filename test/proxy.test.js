import assert from "node:assert/strict";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import os from "node:os";
import { test } from "node:test";
import tls from "node:tls";
import { isNotPublic, isPrivateLiteral, publicAddressLookup, startProxy } from "../src/proxy.js";
import { createCertificateAuthority } from "../src/certificates.js";

// Synthetic values only.
const TOKEN = { decoy: "sk-one-DECOYdecoy000000", real: "sk-one-REALreal1111111111" };
const KEY = { decoy: "sk-ant-api03-DECOYdecoy000000", real: "sk-ant-api03-REALreal1111111111" };
const OTHER = { decoy: "sk-proj-aaaaaaaaDECOYDECOY", real: "sk-proj-aaaaaaaaREALSIG" };
const SWAPS = [
  { ...TOKEN, hosts: ["api.anthropic.com"], header: "authorization" },
  { ...KEY, hosts: ["api.anthropic.com"], header: "x-api-key" },
  { ...OTHER, hosts: ["api.openai.com"], header: "authorization" },
];

/** Fake providers that record the credential headers they receive. */
async function fakeProviders() {
  const upstreamCa = createCertificateAuthority({ commonName: "fake public root" });
  const seen = [];
  const servers = new Map();
  for (const host of ["api.anthropic.com", "api.openai.com"]) {
    const leaf = upstreamCa.issueServerCertificate(host);
    const server = https.createServer({ key: leaf.keyPem, cert: leaf.certificatePem }, (req, res) => {
      seen.push({ host, authorization: req.headers.authorization, apiKey: req.headers["x-api-key"], path: req.url });
      res.writeHead(200, { "content-type": "text/plain" }).end(`hello from ${host}`);
    });
    server.on("upgrade", (req, socket) => {
      seen.push({ host, authorization: req.headers.authorization, path: req.url });
      socket.write("HTTP/1.1 101 Switching Protocols\r\nupgrade: websocket\r\nconnection: upgrade\r\n\r\n");
      socket.on("data", (chunk) => socket.write(Buffer.concat([Buffer.from("echo:"), chunk])));
    });
    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    servers.set(host, server);
  }
  const plain = net.createServer((socket) => socket.pipe(socket));
  await new Promise((resolve) => plain.listen(0, "127.0.0.1", resolve));
  const portOf = (server) => server.address().port;
  return {
    upstreamCa,
    seen,
    dialTarget: (host, port) => ({
      host: "127.0.0.1",
      port: portOf((port === 443 && servers.get(host)) || plain),
    }),
    close: () => {
      for (const server of servers.values())
        server.close();
      plain.close();
    },
  };
}

async function harness(options = {}) {
  const providers = await fakeProviders();
  const ca = createCertificateAuthority();
  const events = [];
  const proxy = await startProxy({
    ca,
    swaps: SWAPS,
    onEvent: (event) => events.push(event),
    upstreamCa: [providers.upstreamCa.certificatePem],
    dialTarget: providers.dialTarget,
    ...options,
  });
  const proxyPort = proxy.port;
  return {
    ca,
    providers,
    events,
    proxyPort,
    close: async () => {
      await proxy.close();
      providers.close();
    },
  };
}

function connectThrough(proxyPort, authority) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: "127.0.0.1", port: proxyPort, method: "CONNECT", path: authority });
    req.on("connect", (res, socket) => resolve({ status: res.statusCode ?? 0, socket }));
    req.on("error", reject);
    req.end();
  });
}

async function httpsThrough(proxyPort, host, ca, headers, path = "/v1/messages?secret=1") {
  const { status, socket } = await connectThrough(proxyPort, `${host}:443`);
  assert.equal(status, 200);
  const secure = tls.connect({ socket, servername: host, ca: [ca] });
  return new Promise((resolve, reject) => {
    const req = http.request({ createConnection: () => secure, host, path, method: "POST", headers: { host, ...headers } }, (res) => {
      let body = "";
      res.on("data", (chunk) => (body += chunk));
      res.on("end", () => resolve({ status: res.statusCode ?? 0, body }));
    });
    req.on("error", reject);
    req.end("{}");
  });
}

test("a Bearer decoy reaches its provider as the real token", async () => {
  const h = await harness();
  try {
    const res = await httpsThrough(h.proxyPort, "api.anthropic.com", h.ca.certificatePem, {
      authorization: `Bearer ${TOKEN.decoy}`,
    });
    assert.deepEqual(res, { status: 200, body: "hello from api.anthropic.com" });
    assert.equal(h.providers.seen[0].authorization, `Bearer ${TOKEN.real}`);
  } finally {
    await h.close();
  }
});

test("an x-api-key decoy reaches its provider as the real key", async () => {
  const h = await harness();
  try {
    const res = await httpsThrough(h.proxyPort, "api.anthropic.com", h.ca.certificatePem, { "x-api-key": KEY.decoy });
    assert.equal(res.status, 200);
    assert.equal(h.providers.seen[0].apiKey, KEY.real);
  } finally {
    await h.close();
  }
});

test("a decoy sent to a host it is not for is refused and never forwarded", async () => {
  const h = await harness();
  try {
    const res = await httpsThrough(h.proxyPort, "api.openai.com", h.ca.certificatePem, {
      authorization: `Bearer ${TOKEN.decoy}`,
    });
    assert.equal(res.status, 403);
    assert.equal(h.providers.seen.length, 0);
    // Placed in the wrong header for its kind: refused too.
    const wrongHeader = await httpsThrough(h.proxyPort, "api.anthropic.com", h.ca.certificatePem, {
      "x-api-key": TOKEN.decoy,
    });
    assert.equal(wrongHeader.status, 403);
    assert.equal(h.providers.seen.length, 0);
  } finally {
    await h.close();
  }
});

test("a request whose Host names another provider is refused", async () => {
  const h = await harness();
  try {
    const res = await httpsThrough(h.proxyPort, "api.anthropic.com", h.ca.certificatePem, {
      host: "api.openai.com",
      authorization: `Bearer ${OTHER.decoy}`,
    });
    assert.equal(res.status, 403);
    const unknown = await httpsThrough(h.proxyPort, "api.anthropic.com", h.ca.certificatePem, { host: "evil.example", "x-api-key": KEY.decoy });
    assert.equal(unknown.status, 403);
    assert.equal(h.providers.seen.length, 0);
  } finally {
    await h.close();
  }
});

test("a WebSocket upgrade gets the real token and carries frames both ways", async () => {
  const h = await harness();
  try {
    const { socket } = await connectThrough(h.proxyPort, "api.openai.com:443");
    const secure = tls.connect({ socket, servername: "api.openai.com", ca: [h.ca.certificatePem] });
    await new Promise((resolve) => secure.once("secureConnect", () => resolve()));
    secure.write(`GET /v1/responses HTTP/1.1\r\nhost: api.openai.com\r\nupgrade: websocket\r\nconnection: Upgrade\r\nauthorization: Bearer ${OTHER.decoy}\r\n\r\n`);
    let received = "";
    await new Promise((resolve) => {
      secure.on("data", (chunk) => {
        received += chunk;
        if (received.includes("\r\n\r\n") && !received.includes("echo:"))
          secure.write("ping");
        if (received.includes("echo:ping"))
          resolve();
      });
    });
    assert.match(received, /^HTTP\/1\.1 101/);
    assert.equal(h.providers.seen[0].authorization, `Bearer ${OTHER.real}`);
    secure.destroy();
  } finally {
    await h.close();
  }
});

test("any other host is an opaque tunnel the proxy does not open", async () => {
  const h = await harness();
  try {
    const { status, socket } = await connectThrough(h.proxyPort, "registry.npmjs.org:443");
    assert.equal(status, 200);
    const echoed = await new Promise((resolve) => {
      socket.once("data", (chunk) => resolve(String(chunk)));
      socket.write("raw bytes, not TLS");
    });
    assert.equal(echoed, "raw bytes, not TLS");
    socket.destroy();
    assert.ok(h.events.some((event) => event.kind === "tunnel" && event.host === "registry.npmjs.org"));
  } finally {
    await h.close();
  }
});

test("loopback, link-local and metadata addresses are refused by number", async () => {
  const h = await harness();
  try {
    for (const authority of ["127.0.0.1:22", "169.254.169.254:80", "[::1]:443", "localhost:8080", "0.0.0.0:443"]) {
      const { status, socket } = await connectThrough(h.proxyPort, authority);
      socket.destroy();
      assert.equal(status, 403, authority);
    }
    assert.equal(isPrivateLiteral("::ffff:169.254.169.254"), true);
    assert.equal(isPrivateLiteral("104.18.0.1"), false);
  } finally {
    await h.close();
  }
});

test("the proxy forwards nothing but CONNECT", async () => {
  const h = await harness();
  try {
    const status = await new Promise((resolve, reject) => {
      http
        .get({ host: "127.0.0.1", port: h.proxyPort, path: "http://example.com/" }, (res) => {
        res.resume();
        resolve(res.statusCode ?? 0);
      })
        .on("error", reject);
    });
    assert.equal(status, 405);
  } finally {
    await h.close();
  }
});

test("events name host, method and path, never a credential or a query", async () => {
  const h = await harness();
  try {
    await httpsThrough(h.proxyPort, "api.anthropic.com", h.ca.certificatePem, { authorization: `Bearer ${TOKEN.decoy}` });
    await httpsThrough(h.proxyPort, "api.openai.com", h.ca.certificatePem, { authorization: `Bearer ${TOKEN.decoy}` });
    const logged = JSON.stringify(h.events);
    for (const value of [TOKEN.decoy, TOKEN.real, "secret=1"]) {
      assert.ok(!logged.includes(value), `${value} not logged`);
    }
    assert.ok(h.events.some((event) => event.kind === "request" && event.path === "/v1/messages" && event.swapped === 1));
  } finally {
    await h.close();
  }
});

/** A proxy that dials what it is asked to, through a resolver the test controls. */
async function directProxy(resolve) {
  const echo = net.createServer((socket) => socket.pipe(socket));
  await new Promise((resolve) => echo.listen(0, "127.0.0.1", resolve));
  const proxy = await startProxy({
    ca: createCertificateAuthority(),
    swaps: [],
    resolve,
  });
  return {
    proxyPort: proxy.port,
    echoPort: echo.address().port,
    close: async () => {
      await proxy.close();
      echo.close();
    },
  };
}

/** A resolver that answers every name with `address`, in either callback shape. */
function resolvesTo(address) {
  const family = net.isIP(address);
  return ((_hostname, options, callback) => {
    if (options?.all)
      callback(null, [{ address, family }]);
    else
      callback(null, address, family);
  });
}

test("IPv6 spellings of a loopback or metadata address are refused", async () => {
  const d = await directProxy();
  try {
    for (const authority of [`[0:0:0:0:0:0:0:1]:${d.echoPort}`, `[::ffff:7f00:1]:${d.echoPort}`, `[::ffff:127.0.0.1]:${d.echoPort}`]) {
      const { status, socket } = await connectThrough(d.proxyPort, authority);
      socket.destroy();
      assert.equal(status, 403, authority);
    }
    for (const literal of ["::ffff:a9fe:a9fe", "0:0:0:0:0:ffff:a9fe:a9fe", "64:ff9b::169.254.169.254", "::7f00:1", "FE80::1"]) {
      assert.equal(isPrivateLiteral(literal), true, literal);
    }
    for (const literal of ["2606:4700::6810:1", "::ffff:6812:1", "64:ff9b::6812:1"]) {
      assert.equal(isPrivateLiteral(literal), false, literal);
    }
  } finally {
    await d.close();
  }
});

test("numeric shorthands for loopback are never tunnelled", async () => {
  const d = await directProxy();
  try {
    for (const authority of [`2130706433:${d.echoPort}`, `127.1:${d.echoPort}`, `0x7f000001:${d.echoPort}`]) {
      const { status, socket } = await connectThrough(d.proxyPort, authority);
      socket.destroy();
      assert.notEqual(status, 200, authority);
    }
  } finally {
    await d.close();
  }
});

test("a name that resolves to loopback is refused, one that resolves publicly is not", async () => {
  const loopback = await directProxy(resolvesTo("127.0.0.1"));
  try {
    const { status, socket } = await connectThrough(loopback.proxyPort, `localtest.example:${loopback.echoPort}`);
    socket.destroy();
    assert.equal(status, 403);
  } finally {
    await loopback.close();
  }
  const refusedBy = await new Promise((resolve) => publicAddressLookup(resolvesTo("104.18.0.1"))("public.example", { all: true }, (error) => resolve(error?.code)));
  assert.equal(refusedBy, undefined);
  const mixed = await new Promise((resolve) => publicAddressLookup(resolvesTo("::ffff:169.254.169.254"))("metadata.example", {}, (error) => resolve(error?.code)));
  assert.equal(mixed, "EPRIVATEADDRESS");
});

/** A provider that starts a streamed reply and never finishes it. */
async function streamingProvider() {
  const upstreamCa = createCertificateAuthority({ commonName: "fake public root" });
  const leaf = upstreamCa.issueServerCertificate("api.anthropic.com");
  let resolveClosed;
  const closed = new Promise((resolve) => (resolveClosed = resolve));
  const server = https.createServer({ key: leaf.keyPem, cert: leaf.certificatePem }, (_req, res) => {
    res.writeHead(200, { "content-type": "text/event-stream" });
    res.write("data: first\n\n");
    res.on("close", resolveClosed);
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const ca = createCertificateAuthority();
  const proxy = await startProxy({
    ca,
    swaps: SWAPS,
    upstreamCa: [upstreamCa.certificatePem],
    dialTarget: () => ({ host: "127.0.0.1", port: server.address().port }),
  });
  return { ca, proxy, proxyPort: proxy.port, closed, server };
}

async function openStream(proxyPort, ca) {
  const { socket } = await connectThrough(proxyPort, "api.anthropic.com:443");
  const secure = tls.connect({ socket, servername: "api.anthropic.com", ca: [ca] });
  await new Promise((resolve, reject) => {
    const req = http.request({ createConnection: () => secure, host: "api.anthropic.com", path: "/v1/messages", method: "POST", headers: { authorization: `Bearer ${TOKEN.decoy}` } }, (res) => res.once("data", () => resolve()));
    req.on("error", reject);
    req.end("{}");
  });
  return secure;
}

function within(ms, promise) {
  return Promise.race([promise.then(() => true), new Promise((resolve) => setTimeout(() => resolve(false), ms))]);
}

test("a client that hangs up mid-stream ends the provider request too", async () => {
  const s = await streamingProvider();
  try {
    const secure = await openStream(s.proxyPort, s.ca.certificatePem);
    secure.destroy();
    assert.equal(await within(2000, s.closed), true, "provider saw the request end");
  } finally {
    await s.proxy.close();
    s.server.close();
  }
});

test("closing the proxy ends provider requests still streaming", async () => {
  const s = await streamingProvider();
  let secure;
  try {
    secure = await openStream(s.proxyPort, s.ca.certificatePem);
    secure.on("error", () => { });
    await s.proxy.close();
    assert.equal(await within(2000, s.closed), true, "provider saw the request end");
  } finally {
    secure?.destroy();
    s.server.close();
  }
});

test("a tunnel whose host refuses the connection gets a 502, not a hang-up", async () => {
  const closedPort = await new Promise((resolve) => {
    const probe = net.createServer();
    probe.listen(0, "127.0.0.1", () => {
      const { port } = probe.address();
      probe.close(() => resolve(port));
    });
  });
  const proxy = await startProxy({
    ca: createCertificateAuthority(),
    swaps: [],
    dialTarget: () => ({ host: "127.0.0.1", port: closedPort }),
  });
  try {
    const { status, socket } = await connectThrough(proxy.port, "registry.npmjs.org:443");
    socket.destroy();
    assert.equal(status, 502);
  } finally {
    await proxy.close();
  }
});

/** An upstream that accepts TCP and then says nothing, so a TLS handshake to it never finishes. */
async function stalledUpstream() {
  const sockets = [];
  let resolveClosed;
  const closed = new Promise((resolve) => (resolveClosed = resolve));
  let resolveAccepted;
  const accepted = new Promise((resolve) => (resolveAccepted = resolve));
  const server = net.createServer((socket) => {
    sockets.push(socket);
    // Read and drop the ClientHello: a socket that is never read never sees its peer hang up.
    socket.resume();
    socket.on("error", () => { });
    socket.on("close", resolveClosed);
    resolveAccepted();
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  return {
    port: server.address().port,
    accepted,
    closed,
    close: () => {
      for (const socket of sockets)
        socket.destroy();
      server.close();
    },
  };
}

async function stalledProxy(dialTimeoutMs) {
  const upstream = await stalledUpstream();
  const ca = createCertificateAuthority();
  const proxy = await startProxy({
    ca,
    swaps: SWAPS,
    dialTarget: () => ({ host: "127.0.0.1", port: upstream.port }),
    dialTimeoutMs,
  });
  return { ca, upstream, proxyPort: proxy.port, close: () => proxy.close().then(upstream.close) };
}

async function startUpgrade(proxyPort, ca) {
  const { socket } = await connectThrough(proxyPort, "api.openai.com:443");
  const secure = tls.connect({ socket, servername: "api.openai.com", ca: [ca] });
  secure.on("error", () => { });
  await new Promise((resolve) => secure.once("secureConnect", () => resolve()));
  secure.write(`GET /v1/responses HTTP/1.1\r\nhost: api.openai.com\r\nupgrade: websocket\r\nconnection: Upgrade\r\nauthorization: Bearer ${OTHER.decoy}\r\n\r\n`);
  return secure;
}

test("a client that hangs up while a WebSocket dial is pending ends that dial", async () => {
  const s = await stalledProxy();
  try {
    const secure = await startUpgrade(s.proxyPort, s.ca.certificatePem);
    await s.upstream.accepted;
    // A clean hang-up, which raises no error on the proxy's side.
    secure.end();
    assert.equal(await within(2000, s.upstream.closed), true, "pending upstream dial ended");
  } finally {
    await s.close();
  }
});

test("a tunnel's client hanging up ends its upstream connection", async () => {
  const s = await stalledProxy();
  try {
    const { socket } = await connectThrough(s.proxyPort, "registry.npmjs.org:443");
    await s.upstream.accepted;
    socket.end();
    assert.equal(await within(2000, s.upstream.closed), true, "upstream ended");
  } finally {
    await s.close();
  }
});

test("a WebSocket dial that never completes its handshake is given up", async () => {
  const s = await stalledProxy(200);
  try {
    const secure = await startUpgrade(s.proxyPort, s.ca.certificatePem);
    const clientClosed = new Promise((resolve) => secure.once("close", () => resolve()));
    assert.equal(await within(2000, s.upstream.closed), true, "upstream dial given up");
    assert.equal(await within(2000, clientClosed), true, "client told");
  } finally {
    await s.close();
  }
});

test("closing the proxy ends connections that have not finished their CONNECT", async () => {
  const proxy = await startProxy({
    ca: createCertificateAuthority(),
    swaps: [],
  });
  const port = proxy.port;
  const idle = net.connect(port, "127.0.0.1");
  const partial = net.connect(port, "127.0.0.1");
  for (const socket of [idle, partial])
    socket.on("error", () => { });
  await Promise.all([idle, partial].map((socket) => new Promise((resolve) => socket.once("connect", () => resolve()))));
  partial.write("CONNECT api.anthropic.com:443 HTTP/1.1\r\nhost: api.anth");
  const ended = Promise.all([idle, partial].map((socket) => new Promise((resolve) => socket.once("close", () => resolve()))));
  try {
    assert.equal(await within(2000, proxy.close()), true, "close() finished");
    assert.equal(await within(2000, ended.then(() => undefined)), true, "both connections ended");
  } finally {
    idle.destroy();
    partial.destroy();
  }
});

test("a client resetting its connection at any stage does not take the proxy down", async () => {
  const h = await harness();
  try {
    for (const authority of ["api.anthropic.com:443", "127.0.0.1:22", "bad target", "registry.npmjs.org:443"]) {
      const { socket } = await connectThrough(h.proxyPort, authority).catch(() => ({ socket: undefined }));
      socket?.resetAndDestroy();
    }
    await new Promise((resolve) => setTimeout(resolve, 100));
    const res = await httpsThrough(h.proxyPort, "api.anthropic.com", h.ca.certificatePem, { authorization: `Bearer ${TOKEN.decoy}` });
    assert.equal(res.status, 200);
  } finally {
    await h.close();
  }
});

/** Writes `raw` on a connection terminated for `host` and returns the proxy's first reply. */
async function rawThrough(proxyPort, host, ca, raw) {
  const { socket } = await connectThrough(proxyPort, `${host}:443`);
  const secure = tls.connect({ socket, servername: host, ca: [ca] });
  await new Promise((resolve) => secure.once("secureConnect", () => resolve()));
  secure.write(raw);
  const reply = await new Promise((resolve) => secure.once("data", (chunk) => resolve(String(chunk))));
  secure.destroy();
  return reply;
}

test("a request target naming another authority is refused and never forwarded", async () => {
  const h = await harness();
  try {
    for (const raw of [
      `GET http://attacker.example/steal HTTP/1.1\r\nhost: api.anthropic.com\r\nauthorization: Bearer ${TOKEN.decoy}\r\n\r\n`,
      `GET https://evil.example/x HTTP/1.0\r\nauthorization: Bearer ${TOKEN.decoy}\r\n\r\n`,
      `GET //evil.example/x HTTP/1.1\r\nhost: api.anthropic.com\r\nauthorization: Bearer ${TOKEN.decoy}\r\n\r\n`,
      `GET wss://evil.example/x HTTP/1.1\r\nhost: api.openai.com\r\nupgrade: websocket\r\nconnection: Upgrade\r\nauthorization: Bearer ${OTHER.decoy}\r\n\r\n`,
    ]) {
      const host = raw.includes("api.openai.com") ? "api.openai.com" : "api.anthropic.com";
      const reply = await rawThrough(h.proxyPort, host, h.ca.certificatePem, raw);
      assert.match(reply, /^HTTP\/1\.[01] 403/, raw.split("\r\n")[0]);
    }
    assert.deepEqual(h.providers.seen, []);
  } finally {
    await h.close();
  }
});

test("cloud metadata endpoints beyond link-local are refused", () => {
  for (const literal of ["fd00:ec2::254", "fd00:ec2::23", "fd20:ce::254", "100.100.100.200"])
    assert.equal(isPrivateLiteral(literal), true, literal);
});

test("the machine's own interface addresses are refused like loopback", async () => {
  const own = Object.values(os.networkInterfaces())
    .flat()
    .find((entry) => entry && !entry.internal && entry.family === "IPv4");
  if (!own) return; // A machine with no external interface has nothing to reach this way.
  const d = await directProxy();
  try {
    const { status, socket } = await connectThrough(d.proxyPort, `${own.address}:${d.echoPort}`);
    socket.destroy();
    assert.equal(status, 403);
  } finally {
    await d.close();
  }
});

test("only port 443 of a provider host is terminated; other ports get an opaque tunnel", async () => {
  const h = await harness();
  try {
    const { status, socket } = await connectThrough(h.proxyPort, "api.anthropic.com:8443");
    assert.equal(status, 200);
    socket.on("error", () => { });
    const echoed = await new Promise((resolve) => {
      socket.once("data", (chunk) => resolve(String(chunk)));
      socket.once("close", () => resolve("(closed)"));
      socket.write("not TLS");
    });
    socket.destroy();
    assert.equal(echoed, "not TLS");
  } finally {
    await h.close();
  }
});


test("a decoy in the address, in another header or inside other text is refused", async () => {
  const h = await harness();
  try {
    for (const [headers, path] of [
      [{}, `/v1/models?key=${KEY.decoy}`],
      [{ "x-forwarded-key": KEY.decoy }],
      [{ "x-api-key": `${KEY.decoy}, extra` }],
      [{ authorization: `Basic ${TOKEN.decoy}` }],
    ]) {
      const { status } = await httpsThrough(h.proxyPort, "api.anthropic.com", h.ca.certificatePem, headers, path);
      assert.equal(status, 403, JSON.stringify([headers, path]));
    }
    assert.deepEqual(h.providers.seen, []);
  } finally {
    await h.close();
  }
});

test("a request that asks for its own headers back is refused", async () => {
  const h = await harness();
  try {
    const reply = await rawThrough(h.proxyPort, "api.anthropic.com", h.ca.certificatePem, `TRACE / HTTP/1.1\r\nhost: api.anthropic.com\r\nx-api-key: ${KEY.decoy}\r\n\r\n`);
    assert.match(reply, /^HTTP\/1\.1 403/);
    assert.deepEqual(h.providers.seen, []);
  } finally {
    await h.close();
  }
});

test("a provider's name that resolves to a local address is not given the key", async () => {
  const ca = createCertificateAuthority();
  const proxy = await startProxy({ ca, swaps: SWAPS, resolve: resolvesTo("127.0.0.1") });
  try {
    const { status } = await httpsThrough(proxy.port, "api.anthropic.com", ca.certificatePem, { "x-api-key": KEY.decoy });
    assert.equal(status, 502);
  } finally {
    await proxy.close();
  }
});

test("a provider the proxy cannot verify is not given the key", async (t) => {
  const providers = await fakeProviders();
  const ca = createCertificateAuthority();
  t.mock.method(process, "emitWarning", () => {});
  process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0"; // must not reach the proxy
  t.after(() => delete process.env.NODE_TLS_REJECT_UNAUTHORIZED);
  // No upstreamCa: the fake provider's certificate is not a public one.
  const proxy = await startProxy({ ca, swaps: SWAPS, dialTarget: providers.dialTarget });
  try {
    const { status } = await httpsThrough(proxy.port, "api.anthropic.com", ca.certificatePem, { "x-api-key": KEY.decoy });
    assert.equal(status, 502);
    assert.deepEqual(providers.seen, []);
  } finally {
    await proxy.close();
    providers.close();
  }
});

test("a trailer header on either side does not take the proxy down", async (t) => {
  const roots = createCertificateAuthority();
  const leaf = roots.issueServerCertificate("api.anthropic.com");
  const server = tls.createServer({ key: leaf.keyPem, cert: leaf.certificatePem }, (socket) => {
    socket.on("error", () => {});
    socket.once("data", () => socket.end("HTTP/1.1 200 OK\r\ntrailer: x\r\ncontent-length: 2\r\n\r\nok"));
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const ca = createCertificateAuthority();
  const proxy = await startProxy({ ca, swaps: SWAPS, upstreamCa: [roots.certificatePem], dialTarget: () => ({ host: "127.0.0.1", port: server.address().port }) });
  t.after(() => proxy.close().then(() => server.close()));
  for (const headers of [{}, { trailer: "x" }]) {
    const { socket } = await connectThrough(proxy.port, "api.anthropic.com:443");
    const secure = tls.connect({ socket, servername: "api.anthropic.com", ca: [ca.certificatePem] });
    secure.write(`GET / HTTP/1.1\r\nhost: api.anthropic.com\r\nconnection: close\r\n${headers.trailer ? "trailer: x\r\n" : ""}\r\n`);
    let text = "";
    for await (const chunk of secure) text += chunk;
    assert.match(text, /^HTTP\/1\.1 200 OK[^]*ok$/);
  }
});

test("a request the client gives up on is still reported", async () => {
  const upstream = await stalledUpstream();
  const ca = createCertificateAuthority();
  const events = [];
  const proxy = await startProxy({ ca, swaps: SWAPS, onEvent: (event) => events.push(event), dialTarget: () => ({ host: "127.0.0.1", port: upstream.port }) });
  try {
    const { socket } = await connectThrough(proxy.port, "api.anthropic.com:443");
    const secure = tls.connect({ socket, servername: "api.anthropic.com", ca: [ca.certificatePem] });
    secure.write(`GET /v1 HTTP/1.1\r\nhost: api.anthropic.com\r\nx-api-key: ${KEY.decoy}\r\n\r\n`);
    await upstream.accepted;
    secure.destroy();
    await upstream.closed;
    assert.deepEqual(events, [{ kind: "request", host: "api.anthropic.com", port: 443, method: "GET", path: "/v1", swapped: 1, reason: "the client left before the reply" }]);
  } finally {
    await proxy.close();
    upstream.close();
  }
});

test("with a list of allowed sites, nothing else is reachable", async () => {
  const h = await harness({ allowedHosts: ["docs.example.org"] });
  try {
    // A host a key is for needs no entry of its own.
    const res = await httpsThrough(h.proxyPort, "api.anthropic.com", h.ca.certificatePem, { "x-api-key": KEY.decoy });
    assert.equal(res.status, 200);
    assert.equal(h.providers.seen[0].apiKey, KEY.real);
    for (const [target, expected] of [
      ["docs.example.org:443", 200],
      ["DOCS.example.org:443", 200],
      ["docs.example.org:80", 403],
      ["docs.example.org:22", 403],
      ["api.anthropic.com:80", 403],
      ["evil-docs.example.org:443", 403],
      ["docs.example.org.evil.example:443", 403],
      ["example.org:443", 403],
      ["93.184.216.34:443", 403],
      ["127.0.0.1:443", 403],
    ]) {
      const { status, socket } = await connectThrough(h.proxyPort, target);
      socket.destroy();
      assert.equal(status, expected, target);
    }
    const refused = h.events.filter((event) => event.kind === "refused");
    assert.equal(refused.length, 8);
    assert.ok(refused.every((event) => event.reason === "not on the list of allowed sites"));
  } finally {
    await h.close();
  }
});

test("an empty list leaves only the hosts the keys are for", async () => {
  const h = await harness({ allowedHosts: [] });
  try {
    for (const [target, expected] of [["api.openai.com:443", 200], ["docs.example.org:443", 403]]) {
      const { status, socket } = await connectThrough(h.proxyPort, target);
      socket.destroy();
      assert.equal(status, expected, target);
    }
  } finally {
    await h.close();
  }
});

test("an allowed name that resolves into a private network is refused", async () => {
  const ca = createCertificateAuthority();
  const proxy = await startProxy({ ca, swaps: SWAPS, allowedHosts: ["docs.example.org"], resolve: resolvesTo("10.1.2.3") });
  try {
    const tunnel = await connectThrough(proxy.port, "docs.example.org:443");
    tunnel.socket.destroy();
    assert.equal(tunnel.status, 403);
    const opened = await httpsThrough(proxy.port, "api.anthropic.com", ca.certificatePem, { "x-api-key": KEY.decoy });
    assert.equal(opened.status, 502, "a guarded host is held to the same");
  } finally {
    await proxy.close();
  }
});

test("isNotPublic tells public addresses from every other kind", () => {
  for (const address of ["10.1.2.3", "172.16.3.4", "172.31.0.1", "192.168.1.5", "100.64.0.3", "169.254.169.254", "127.0.0.1", "224.1.2.3", "255.255.255.255", "203.0.113.9",
    "fd12::1", "fe80::1", "::1", "::ffff:10.1.2.3", "ff02::1", "2001:db8::1", "2002:0a01:0203::1", "64:ff9b::10.1.2.3"]) {
    assert.equal(isNotPublic(address), true, address);
  }
  for (const address of ["1.1.1.1", "172.32.0.1", "192.169.0.1", "100.128.0.1", "2606:4700:4700::1111", "64:ff9b::1.1.1.1"]) assert.equal(isNotPublic(address), false, address);
});

test("with a list of allowed sites, plain http is refused and reported", async () => {
  const h = await harness({ allowedHosts: ["docs.example.org"] });
  try {
    for (const url of ["http://evil.example/x?secret=1", "http://docs.example.org/", "http://evil.example:8080/"]) {
      const status = await new Promise((resolve, reject) => {
        http.request({ host: "127.0.0.1", port: h.proxyPort, method: "POST", path: url }, (res) => {
          res.resume();
          resolve(res.statusCode);
        }).on("error", reject).end("my source code");
      });
      assert.equal(status, 403, url);
    }
    assert.deepEqual(h.events.map(({ kind, host, port }) => [kind, host, port]), [["refused", "evil.example", 80], ["refused", "docs.example.org", 80], ["refused", "evil.example", 8080]]);
    assert.ok(!JSON.stringify(h.events).includes("secret"));
  } finally {
    await h.close();
  }
});

test("after a refused upgrade, nothing more is passed on", async () => {
  const roots = createCertificateAuthority();
  const leaf = roots.issueServerCertificate("api.openai.com");
  const received = [];
  // A provider that declines the upgrade and keeps the connection open.
  const server = tls.createServer({ key: leaf.keyPem, cert: leaf.certificatePem }, (socket) => {
    socket.on("error", () => { });
    socket.on("data", (chunk) => {
      received.push(String(chunk));
      socket.write("HTTP/1.1 426 Upgrade Required\r\nconnection: keep-alive\r\ncontent-length: 2\r\n\r\nno");
    });
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const ca = createCertificateAuthority();
  const proxy = await startProxy({ ca, swaps: SWAPS, upstreamCa: [roots.certificatePem], dialTarget: () => ({ host: "127.0.0.1", port: server.address().port }) });
  try {
    const secure = await startUpgrade(proxy.port, ca.certificatePem);
    let reply = "";
    await new Promise((resolve) => secure.on("data", (chunk) => (reply += chunk).endsWith("no") && resolve()));
    assert.match(reply, /^HTTP\/1\.1 426 /);
    assert.match(reply, /\r\nconnection: close\r\n/);
    assert.doesNotMatch(reply, /keep-alive/);
    secure.write("GET /second HTTP/1.1\r\nhost: evil.example\r\n\r\n");
    await new Promise((resolve) => setTimeout(resolve, 200));
    assert.equal(received.length, 1);
    const closed = new Promise((resolve) => secure.once("close", resolve));
    secure.destroy();
    await closed;
  } finally {
    await proxy.close();
    server.close();
  }
});
