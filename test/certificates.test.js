import assert from "node:assert/strict";
import { X509Certificate, createPrivateKey } from "node:crypto";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import tls from "node:tls";
import { canonicalHost, createCertificateAuthority } from "../src/certificates.js";

test("the CA certificate is a self-signed CA that only signs certificates", () => {
  const ca = createCertificateAuthority();
  const cert = new X509Certificate(ca.certificatePem);
  assert.equal(cert.ca, true);
  assert.equal(cert.subject, cert.issuer);
  assert.equal(cert.verify(cert.publicKey), true);
  assert.equal(cert.keyUsage, undefined, "keyUsage is not an EKU list");
});

test("a leaf is a server certificate for exactly the host it was issued for", () => {
  const ca = createCertificateAuthority();
  const caCert = new X509Certificate(ca.certificatePem);
  const leaf = ca.issueServerCertificate("API.Anthropic.com.");
  const cert = new X509Certificate(leaf.certificatePem);
  assert.equal(cert.ca, false);
  assert.equal(cert.verify(caCert.publicKey), true, "signed by this run's authority");
  assert.equal(cert.checkIssued(caCert), true);
  assert.equal(cert.checkHost("api.anthropic.com"), "api.anthropic.com");
  assert.equal(cert.checkHost("evil.anthropic.com"), undefined);
  assert.equal(cert.checkHost("anthropic.com"), undefined);
  assert.deepEqual(cert.keyUsage, ["1.3.6.1.5.5.7.3.1"], "server auth only");
  assert.ok(createPrivateKey(leaf.keyPem).asymmetricKeyType === "ec", "the leaf's own key is returned");
});

test("a leaf for an IP literal names it as an address, not a DNS name", () => {
  const ca = createCertificateAuthority();
  const v4 = new X509Certificate(ca.issueServerCertificate("127.0.0.1").certificatePem);
  assert.equal(v4.checkIP("127.0.0.1"), "127.0.0.1");
  assert.equal(v4.subjectAltName, "IP Address:127.0.0.1");
  const v6 = new X509Certificate(ca.issueServerCertificate("fd00::1:2").certificatePem);
  assert.equal(v6.checkIP("fd00:0:0:0:0:0:1:2"), "fd00:0:0:0:0:0:1:2");
  // An IPv6 literal may end in dotted IPv4, compressed or not (RFC 4291 2.2).
  for (const mapped of ["::ffff:192.0.2.1", "0:0:0:0:0:ffff:192.0.2.1"]) {
    const cert = new X509Certificate(ca.issueServerCertificate(mapped).certificatePem);
    assert.equal(cert.checkIP("::ffff:c000:201"), "::ffff:c000:201", mapped);
  }
  assert.equal(new X509Certificate(ca.issueServerCertificate("api.openai.com").certificatePem).subjectAltName, "DNS:api.openai.com");
});

test("validity covers a slightly slow client clock and ends when asked", () => {
  const issuedAt = new Date("2026-12-11T00:00:00Z");
  const ca = createCertificateAuthority({
    now: () => issuedAt,
    validityMs: 24 * 60 * 60 * 1000,
  });
  const leaf = new X509Certificate(ca.issueServerCertificate("api.openai.com").certificatePem);
  assert.ok(new Date(leaf.validFrom) < issuedAt);
  assert.equal(new Date(leaf.validTo).toISOString(), "2026-12-12T00:00:00.000Z");
  // GeneralizedTime from 2050 (RFC 5280), still read back exactly.
  const late = createCertificateAuthority({ now: () => new Date("2051-01-01T00:00:00Z") });
  const lateLeaf = new X509Certificate(late.issueServerCertificate("api.openai.com").certificatePem);
  assert.equal(new Date(lateLeaf.validTo).toISOString(), "2051-01-31T00:00:00.000Z");
});

test("each host gets its own key, and a host keeps the one it was issued", () => {
  const ca = createCertificateAuthority();
  const first = ca.issueServerCertificate("api.openai.com");
  const second = ca.issueServerCertificate("api.anthropic.com");
  assert.notEqual(first.keyPem, second.keyPem);
  assert.equal(ca.issueServerCertificate("API.openai.com").certificatePem, first.certificatePem);
});

test("nothing but a plain host name or IP literal gets a certificate", () => {
  const ca = createCertificateAuthority();
  for (const bad of ["", "*", "*.openai.com", "a b.com", "host/path", "-x.com", "1.2.3", "x".repeat(254)]) {
    assert.throws(() => ca.issueServerCertificate(bad), /not a host name/, JSON.stringify(bad));
  }
  assert.equal(canonicalHost("Example.COM."), "example.com");
});

test("a TLS client that trusts only this run's authority completes a handshake", async () => {
  const ca = createCertificateAuthority();
  const leaf = ca.issueServerCertificate("localhost");
  const server = tls.createServer({ key: leaf.keyPem, cert: leaf.certificatePem }, (socket) => {
    socket.end("ok");
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  try {
    assert.equal(await handshake(port, "localhost", [ca.certificatePem]), "ok");
    await assert.rejects(handshake(port, "example.com", [ca.certificatePem]), {
      code: "ERR_TLS_CERT_ALTNAME_INVALID",
    });
    await assert.rejects(handshake(port, "localhost", undefined), {
      code: /^(?:UNABLE_TO_VERIFY_LEAF_SIGNATURE|UNABLE_TO_GET_ISSUER_CERT_LOCALLY)$/,
    });
  } finally {
    server.close();
  }
});

test("openssl accepts the chain as a TLS server certificate", (t) => {
  const probe = spawnSync("openssl", ["version"], { encoding: "utf8" });
  if (probe.status !== 0) {
    t.skip("openssl is not installed here");
    return;
  }
  const ca = createCertificateAuthority();
  const dir = mkdtempSync(join(tmpdir(), "hide-my-keys-test-"));
  try {
    writeFileSync(join(dir, "ca.pem"), ca.certificatePem);
    writeFileSync(join(dir, "leaf.pem"), ca.issueServerCertificate("api.openai.com").certificatePem);
    const verified = spawnSync("openssl", ["verify", "-x509_strict", "-purpose", "sslserver", "-verify_hostname", "api.openai.com",
      "-CAfile", join(dir, "ca.pem"), join(dir, "leaf.pem")], { encoding: "utf8" });
    assert.equal(verified.status, 0, verified.stdout + verified.stderr);
    assert.match(verified.stdout, /leaf\.pem: OK/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

function handshake(port, servername, ca) {
  return new Promise((resolve, reject) => {
    const socket = tls.connect({
      host: "127.0.0.1",
      port,
      servername,
      ca,
      rejectUnauthorized: true,
    });
    let body = "";
    socket.on("data", (chunk) => (body += chunk));
    socket.on("end", () => resolve(body));
    socket.on("error", reject);
  });
}
