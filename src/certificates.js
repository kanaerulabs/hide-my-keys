/**
 * A certificate authority that lives in memory for one run, and the per-host
 * server certificates it issues, so the proxy can open the TLS connections it
 * has to put a key into.
 *
 * Written with node:crypto alone: it needs few X.509 fields, and a dependency
 * here would be one more thing to trust with every request.
 *
 * Keys are ECDSA P-256. The authority's private key never leaves this module.
 * What it issues is a server certificate for exactly one host, never another
 * authority, so a program that steals one can only impersonate that host to
 * itself.
 *
 * Nothing here touches the filesystem, the network or the environment.
 */
import { createHash, generateKeyPairSync, randomBytes, sign } from "node:crypto";
import { isIP } from "node:net";

/** Longer than a run lasts. The key is gone when the process ends. */
const DEFAULT_VALIDITY_MS = 30 * 24 * 60 * 60 * 1000;
/** Back-dated so a client whose clock runs slightly behind still accepts. */
const CLOCK_SKEW_MS = 60 * 60 * 1000;

export function createCertificateAuthority(options = {}) {
  const now = options.now ?? (() => new Date());
  const validityMs = options.validityMs ?? DEFAULT_VALIDITY_MS;
  const commonName = options.commonName ?? "hide-my-keys (this run only)";
  const caKeys = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const caSpki = spkiDer(caKeys.publicKey);
  const caKeyId = keyIdentifier(caSpki);
  const caName = distinguishedName(commonName);
  const caCertificateDer = certificateDer({
    issuer: caName,
    subject: caName,
    subjectSpki: caSpki,
    signingKey: caKeys.privateKey,
    validity: validityWindow(now(), validityMs),
    extensions: [
      extension(OID.basicConstraints, true, seq(bool(true))),
      extension(OID.keyUsage, true, keyUsageBits(KEY_CERT_SIGN | CRL_SIGN)),
      extension(OID.subjectKeyIdentifier, false, octets(caKeyId)),
    ],
  });
  const certificatePem = pem("CERTIFICATE", caCertificateDer);
  const issued = new Map();

  return {
    certificatePem,
    issueServerCertificate(host) {
      const name = canonicalHost(host);
      const cached = issued.get(name);
      if (cached) return cached;
      const leafKeys = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
      const leafSpki = spkiDer(leafKeys.publicKey);
      const leafDer = certificateDer({
        issuer: caName,
        subject: distinguishedName(name),
        subjectSpki: leafSpki,
        signingKey: caKeys.privateKey,
        validity: validityWindow(now(), validityMs),
        extensions: [
          extension(OID.basicConstraints, true, seq()),
          extension(OID.keyUsage, true, keyUsageBits(DIGITAL_SIGNATURE)),
          extension(OID.extKeyUsage, false, seq(oid(OID.serverAuth))),
          extension(OID.subjectAltName, false, seq(subjectAltName(name))),
          extension(OID.authorityKeyIdentifier, false, seq(tlv(0x80, caKeyId))),
          extension(OID.subjectKeyIdentifier, false, octets(keyIdentifier(leafSpki))),
        ],
      });
      const result = {
        keyPem: leafKeys.privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
        certificatePem: pem("CERTIFICATE", leafDer),
      };
      issued.set(name, result);
      return result;
    },
  };
}

/**
 * Lower-cases a DNS name and drops one trailing dot; refuses anything else
 * that is not an IP literal. A leaf for "*" or a name with a space would be a
 * certificate no client should be handed.
 */
export function canonicalHost(host) {
  if (isIP(host)) return host;
  const name = host.toLowerCase().replace(/\.$/, "");
  const labels = name.split(".");
  if (name.length === 0 ||
    name.length > 253 ||
    !labels.every((label) => /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(label)) ||
    !/^[a-z]/.test(labels[labels.length - 1])) {
    throw new Error(`not a host name a certificate can be issued for: ${JSON.stringify(host)}`);
  }
  return name;
}

// ---------------------------------------------------------------------------
// DER encoding: only what an X.509 v3 certificate with these fields needs.

const OID = {
  ecdsaWithSha256: "1.2.840.10045.4.3.2",
  commonName: "2.5.4.3",
  subjectKeyIdentifier: "2.5.29.14",
  keyUsage: "2.5.29.15",
  subjectAltName: "2.5.29.17",
  basicConstraints: "2.5.29.19",
  authorityKeyIdentifier: "2.5.29.35",
  extKeyUsage: "2.5.29.37",
  serverAuth: "1.3.6.1.5.5.7.3.1",
};

// keyUsage bit numbers counted from the most significant bit (RFC 5280).
const DIGITAL_SIGNATURE = 1 << 0;
const KEY_CERT_SIGN = 1 << 5;
const CRL_SIGN = 1 << 6;

function tlv(tag, content) {
  const length = content.length;
  let header;
  if (length < 0x80)
    header = Buffer.from([tag, length]);
  else {
    const bytes = [];
    for (let n = length; n > 0; n >>= 8)
      bytes.unshift(n & 0xff);
    header = Buffer.from([tag, 0x80 | bytes.length, ...bytes]);
  }
  return Buffer.concat([header, content]);
}

const seq = (...items) => tlv(0x30, Buffer.concat(items));
const set = (...items) => tlv(0x31, Buffer.concat(items));
const octets = (value) => tlv(0x04, value);
const bool = (value) => tlv(0x01, Buffer.from([value ? 0xff : 0x00]));
const explicit = (tagNumber, inner) => tlv(0xa0 | tagNumber, inner);

function integer(value) {
  let bytes = value;
  while (bytes.length > 1 && bytes[0] === 0 && (bytes[1] & 0x80) === 0)
    bytes = bytes.subarray(1);
  if (bytes[0] & 0x80)
    bytes = Buffer.concat([Buffer.from([0]), bytes]);
  return tlv(0x02, bytes);
}

function oid(dotted) {
  const parts = dotted.split(".").map(Number);
  const out = [40 * parts[0] + parts[1]];
  for (const part of parts.slice(2)) {
    const base128 = [part & 0x7f];
    for (let n = part >>> 7; n > 0; n >>>= 7)
      base128.unshift(0x80 | (n & 0x7f));
    out.push(...base128);
  }
  return tlv(0x06, Buffer.from(out));
}

function bitString(content, unusedBits = 0) {
  return tlv(0x03, Buffer.concat([Buffer.from([unusedBits]), content]));
}

/** keyUsage as DER wants it: trailing zero bits dropped and counted as unused. */
function keyUsageBits(bits) {
  let highest = 0;
  for (let bit = 0; bit < 16; bit += 1)
    if (bits & (1 << bit))
      highest = bit;
  const byteCount = Math.floor(highest / 8) + 1;
  const bytes = Buffer.alloc(byteCount);
  for (let bit = 0; bit <= highest; bit += 1) {
    if (bits & (1 << bit))
      bytes[bit >> 3] |= 0x80 >> (bit & 7);
  }
  return bitString(bytes, byteCount * 8 - 1 - highest);
}

function time(date) {
  const iso = date.toISOString().replace(/[-:T]/g, "").slice(0, 14) + "Z";
  // RFC 5280: UTCTime through 2049, GeneralizedTime from 2050.
  return date.getUTCFullYear() < 2050
    ? tlv(0x17, Buffer.from(iso.slice(2), "ascii"))
    : tlv(0x18, Buffer.from(iso, "ascii"));
}

function distinguishedName(commonName) {
  return seq(set(seq(oid(OID.commonName), tlv(0x0c, Buffer.from(commonName, "utf8")))));
}

function subjectAltName(host) {
  const family = isIP(host);
  if (family === 4) return tlv(0x87, Buffer.from(host.split(".").map(Number)));
  if (family === 6) return tlv(0x87, ipv6Bytes(host));
  return tlv(0x82, Buffer.from(host, "ascii"));
}

function ipv6Bytes(address) {
  const [head, tail] = address.includes("::") ? address.split("::") : [address, undefined];
  // A trailing dotted IPv4 (`::ffff:192.0.2.1`) is two 16-bit groups, and has
  // to be counted as two before the `::` padding is worked out.
  const groups = (part) => (part ? part.split(":") : []).flatMap((group) => {
    if (!group.includes(".")) return [group];
    const [a, b, c, d] = group.split(".").map(Number);
    return [((a << 8) | b).toString(16), ((c << 8) | d).toString(16)];
  });
  const front = groups(head);
  const back = groups(tail);
  const zeros = tail === undefined ? [] : Array(8 - front.length - back.length).fill("0");
  return Buffer.from([...front, ...zeros, ...back].flatMap((group) => {
    const value = parseInt(group, 16);
    return [value >> 8, value & 0xff];
  }));
}

function extension(id, critical, value) {
  return seq(oid(id), ...(critical ? [bool(true)] : []), octets(value));
}

function validityWindow(issuedAt, validityMs) {
  const start = issuedAt.getTime() - CLOCK_SKEW_MS;
  return seq(time(new Date(start)), time(new Date(issuedAt.getTime() + validityMs)));
}

function spkiDer(publicKey) {
  return publicKey.export({ type: "spki", format: "der" });
}

/** RFC 5280 method 1: SHA-1 of the subjectPublicKey bits. */
function keyIdentifier(spki) {
  // The SPKI is SEQUENCE { AlgorithmIdentifier, BIT STRING }; take the BIT
  // STRING's content after its unused-bits byte.
  const outer = readTlv(spki, 0);
  const algorithm = readTlv(spki, outer.contentStart);
  const key = readTlv(spki, algorithm.end);
  return createHash("sha1").update(spki.subarray(key.contentStart + 1, key.end)).digest();
}

function readTlv(der, offset) {
  const first = der[offset + 1];
  let length = first;
  let contentStart = offset + 2;
  if (first & 0x80) {
    length = 0;
    for (let i = 0; i < (first & 0x7f); i += 1)
      length = (length << 8) | der[offset + 2 + i];
    contentStart += first & 0x7f;
  }
  return { contentStart, end: contentStart + length };
}

function certificateDer(input) {
  const signatureAlgorithm = seq(oid(OID.ecdsaWithSha256));
  const serial = randomBytes(16);
  serial[0] &= 0x7f;
  const tbs = seq(explicit(0, integer(Buffer.from([2]))), integer(serial), signatureAlgorithm, input.issuer, input.validity, input.subject, input.subjectSpki, explicit(3, seq(...input.extensions)));
  const signature = sign("sha256", tbs, input.signingKey);
  return seq(tbs, signatureAlgorithm, bitString(signature));
}

function pem(label, der) {
  const body = der.toString("base64").match(/.{1,64}/g).join("\n");
  return `-----BEGIN ${label}-----\n${body}\n-----END ${label}-----\n`;
}
