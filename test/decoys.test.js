import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { test } from "node:test";
import { DEFAULT_RULES, makeDecoy, parseRule, replaceKeys } from "../src/decoys.js";

const REAL = "sk-ant-api03-R3alR3alR3alR3alR3alR3al-R3al_R3alAA";

test("a decoy keeps the public prefix and the length, and nothing else", () => {
  for (const [real, prefix] of [
    [REAL, "sk-ant-api03-"],
    ["sk-proj-abcdefghijklmnopqrstuvwxyz012345", "sk-proj-"],
    ["ghp_abcdefghijklmnopqrstuvwxyz0123456789", "ghp_"],
    // No type at the front: the first characters are part of the secret.
    ["550e8400-e29b-41d4-a716-446655440000", ""],
    ["AIzaSyA-abcdefghijklmnopqrstuvwxyz01234", ""],
  ]) {
    const decoy = makeDecoy(real, randomBytes);
    assert.equal(decoy.length, real.length);
    assert.ok(decoy.startsWith(prefix));
    // Past the prefix, the longest run in common with the secret is chance.
    let run = 0;
    let longest = 0;
    for (let i = prefix.length; i < real.length; i += 1) longest = Math.max(longest, (run = decoy[i] === real[i] ? run + 1 : 0));
    assert.ok(longest < 6, `${longest} characters of ${real} kept`);
    assert.notEqual(makeDecoy(real, randomBytes), decoy, "drawn anew each time");
  }
});

test("a decoy is drawn evenly from letters and digits", () => {
  const counts = new Map();
  for (const char of makeDecoy("x".repeat(62_000), randomBytes)) counts.set(char, (counts.get(char) ?? 0) + 1);
  assert.equal(counts.size, 62);
  assert.ok(Math.min(...counts.values()) > 800 && Math.max(...counts.values()) < 1200);
});

test("the real key is gone from every variable, whatever its name", () => {
  const env = { ANTHROPIC_API_KEY: REAL, MY_COPY: REAL, HEADER: `x-api-key: ${REAL}`, PATH: "/bin" };
  const { env: next, swaps, unguarded } = replaceKeys(env, DEFAULT_RULES, randomBytes);
  assert.ok(!JSON.stringify(next).includes(REAL));
  assert.equal(next.MY_COPY, next.ANTHROPIC_API_KEY);
  assert.equal(next.HEADER, `x-api-key: ${next.ANTHROPIC_API_KEY}`);
  assert.equal(next.PATH, "/bin");
  assert.deepEqual(swaps, [{ decoy: next.ANTHROPIC_API_KEY, real: REAL, hosts: ["api.anthropic.com"], header: "x-api-key" }]);
  assert.deepEqual(unguarded, []);
  assert.equal(env.ANTHROPIC_API_KEY, REAL, "the input is not changed");
});

test("a key that starts with another key is replaced whole", () => {
  const long = `${REAL}LongerTail0123456789`;
  const { env } = replaceKeys({ ANTHROPIC_API_KEY: REAL, OPENAI_API_KEY: long, COPY: long }, DEFAULT_RULES, randomBytes);
  assert.equal(env.COPY, env.OPENAI_API_KEY);
  assert.ok(!env.COPY.includes("LongerTail"));
});

test("secrets no rule covers are named", () => {
  const env = { OPENAI_API_KEY: "sk-proj-abcdefghijklmnopqrstuvwxyz012345", GITHUB_TOKEN: "x", AWS_SECRET_ACCESS_KEY: "x", AWS_SESSION_TOKEN: "x", DB_PASSWORD: "x", EMPTY_TOKEN: "", KEYBOARD: "us" };
  assert.deepEqual(replaceKeys(env, DEFAULT_RULES, randomBytes).unguarded, ["AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "DB_PASSWORD", "GITHUB_TOKEN"]);
});

test("what cannot be guarded safely is an error, not a pass", () => {
  assert.throws(() => replaceKeys({ ANTHROPIC_API_KEY: "short" }, DEFAULT_RULES, randomBytes), /ANTHROPIC_API_KEY/);
  assert.throws(() => replaceKeys({ ANTHROPIC_API_KEY: `${REAL}\n` }, DEFAULT_RULES, randomBytes), /ANTHROPIC_API_KEY/);
  assert.throws(() => replaceKeys({ ANTHROPIC_API_KEY: `${REAL}…` }, DEFAULT_RULES, randomBytes), /ANTHROPIC_API_KEY/);
  assert.throws(() => replaceKeys({ ANTHROPIC_API_KEY: REAL, OPENAI_API_KEY: REAL }, DEFAULT_RULES, randomBytes), /same key/);
});

test("--key names exact hosts and a header", () => {
  assert.deepEqual(parseRule("GROQ_API_KEY=API.groq.com"), ["GROQ_API_KEY", { hosts: ["api.groq.com"], header: "authorization" }]);
  assert.deepEqual(parseRule("K=a.example,b.example:X-Key"), ["K", { hosts: ["a.example", "b.example"], header: "x-key" }]);
  for (const bad of ["K", "K=", "=a.example", "K=*.example.com", "K=https://a.example", "K=a.example:x y", "1K=a.example"]) {
    assert.throws(() => parseRule(bad), undefined, bad);
  }
});
