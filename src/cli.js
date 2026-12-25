import { spawn } from "node:child_process";
import { createWriteStream, readFileSync, rmSync, writeFileSync } from "node:fs";
import { constants } from "node:os";
import { parseArgs } from "node:util";
import { parseAllowed, parseRule } from "./decoys.js";
import { startGuard } from "./guard.js";
import { NOT_ALLOWED } from "./proxy.js";

const HELP = `hide-my-keys: run a coding agent without giving it your real API keys.

Usage
  hide-my-keys [options] -- <command> [arguments]
      Run the command with decoys in place of your keys.
  hide-my-keys serve [options] --settings <path>
      Keep the proxy running for a command that another user starts, and write
      the settings that command needs to a new file, removed at the end.

Options
  --key <NAME=host[:header]>  guard another key (repeatable). The header is
                              "authorization" with Bearer unless you name one
  --allow <site[,site]>       let the command reach only these sites and the ones
                              its keys are for (repeatable)
  --allow-none                only the sites its keys are for
  --strict                    stop if a variable that looks secret is not guarded
  --log <path>                append each request's host, method, path and outcome,
                              one JSON object a line
  --quiet                     print nothing unless something is wrong
  -h, --help                  show this help
  -v, --version               show the version

Guarded without asking: ANTHROPIC_API_KEY, OPENAI_API_KEY, GEMINI_API_KEY,
OPENROUTER_API_KEY.
`;

const SIGNALS = ["SIGINT", "SIGQUIT", "SIGTERM", "SIGHUP"];
/** A terminal sends these to the command as well; whether to stop is its choice. */
const FROM_TERMINAL = ["SIGINT", "SIGQUIT"];

/** Everything after the first `--` belongs to the command, untouched. */
function split(argv) {
  const at = argv.indexOf("--");
  return at < 0 ? [argv, []] : [argv.slice(0, at), argv.slice(at + 1)];
}

/** @returns {Promise<number>} the exit code */
export async function main(argv, { env = process.env, proxy } = {}) {
  const say = (text) => process.stderr.write(`hide-my-keys: ${text}\n`);
  const [own, command] = split(argv);
  let options;
  let words;
  const rules = {};
  let allowedHosts;
  try {
    ({ values: options, positionals: words } = parseArgs({
      args: own,
      allowPositionals: true,
      options: {
        key: { type: "string", multiple: true },
        allow: { type: "string", multiple: true },
        "allow-none": { type: "boolean" },
        strict: { type: "boolean" },
        log: { type: "string" },
        quiet: { type: "boolean" },
        settings: { type: "string" },
        help: { type: "boolean", short: "h" },
        version: { type: "boolean", short: "v" },
      },
    }));
    for (const text of options.key ?? []) {
      const [name, rule] = parseRule(text);
      if (!env[name]) throw new Error(`${name} is not set, so --key ${text} has nothing to guard.`);
      rules[name] = rule;
    }
    if (options.allow && options["allow-none"]) throw new Error("--allow and --allow-none cannot go together.");
    if (options.allow || options["allow-none"]) allowedHosts = [...new Set((options.allow ?? []).flatMap(parseAllowed))];
  } catch (error) {
    say(error.message);
    return 2;
  }
  if (options.help) {
    process.stdout.write(HELP);
    return 0;
  }
  if (options.version) {
    process.stdout.write(`${JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8")).version}\n`);
    return 0;
  }
  const serving = words[0] === "serve";
  if (serving ? words.length > 1 || command.length || !options.settings : words.length || !command.length || options.settings) {
    say("nothing to run. Put the command after --, like: hide-my-keys -- claude\n");
    process.stderr.write(HELP);
    return 2;
  }

  const log = options.log ? createWriteStream(options.log, { flags: "a", mode: 0o600 }) : undefined;
  log?.on("error", (error) => say(`cannot write the log: ${error.message}`));
  let used = 0;
  let refused = 0;
  const blocked = new Set();
  let guard;
  const signals = catchSignals();
  try {
    guard = await startGuard({
      env,
      rules,
      allowedHosts,
      shared: serving,
      proxy,
      onEvent: (event) => {
        if (event.swapped) used += 1;
        if (event.kind === "refused") refused += 1;
        if (event.reason === NOT_ALLOWED) blocked.add(event.port === 443 ? event.host : `${event.host}:${event.port}`);
        log?.write(`${JSON.stringify({ time: new Date().toISOString(), ...event })}\n`);
      },
    });
    if (guard.unguarded.length && options.strict) throw new Error(`not guarded: ${guard.unguarded.join(", ")}. Name each with --key, or unset it.`);
    if (command.some(guard.holdsKey)) throw new Error("the command line has a real key in it. Use the variable inside the command, or leave the key out.");
    if (serving) {
      // A new file, so its permissions are ours and nothing is overwritten.
      writeFileSync(options.settings, envFile(guard), { mode: 0o600, flag: "wx" });
    }
  } catch (error) {
    await guard?.close();
    log?.end();
    signals.release();
    say(error.code === "EEXIST" ? `${options.settings} already exists. Remove it, or name another file.` : error.message);
    return 2;
  }
  if (!options.quiet) {
    for (const { name, hosts } of guard.guarded) say(`${name} is a decoy; the real one goes only to ${hosts.join(", ")}`);
    if (allowedHosts) say(`the proxy reaches only ${[...new Set([...guard.guarded.flatMap(({ hosts }) => hosts), ...allowedHosts])].join(", ")}`);
    if (guard.unguarded.length) say(`passed through as they are: ${guard.unguarded.join(", ")}`);
    if (serving) say(`ready. Settings are in ${options.settings}. Stop with Ctrl-C.`);
  }
  const status = serving ? await signals.next.then(() => 0) : await run(command, guard.env, signals, say);
  await guard.close();
  signals.release();
  if (serving) rmSync(options.settings, { force: true });
  log?.end();
  if (!options.quiet && (used || refused)) say(`the real keys were used in ${used} ${used === 1 ? "request" : "requests"}${refused ? `, and ${refused} ${refused === 1 ? "was" : "were"} refused` : ""}`);
  if (!options.quiet && blocked.size) {
    const names = [...blocked].slice(0, 10);
    say(`not on the list, so not reached: ${names.join(", ")}${blocked.size > names.length ? `, and ${blocked.size - names.length} more` : ""}`);
  }
  return status;
}

/** Shell lines that turn another environment into the guarded one. */
function envFile({ changed }) {
  const quote = (value) => `'${value.replaceAll("'", `'\\''`)}'`;
  return Object.entries(changed).map(([name, value]) => `export ${name}=${quote(value)}\n`).join("");
}

/** Holds signals from before the first temporary file until everything is cleaned up. */
function catchSignals() {
  const listeners = new Set();
  let caught;
  let first;
  const next = new Promise((resolve) => (first = resolve));
  const handlers = SIGNALS.map((signal) => [
    signal,
    () => {
      caught ??= signal;
      first(signal);
      for (const listener of listeners) listener(signal);
    },
  ]);
  for (const [signal, handler] of handlers) process.on(signal, handler);
  return {
    next,
    /** The first signal so far. */
    caught: () => caught,
    listen: (listener) => listeners.add(listener),
    release: () => {
      for (const [signal, handler] of handlers) process.off(signal, handler);
    },
  };
}

function run([file, ...args], env, signals, say) {
  return new Promise((resolve) => {
    if (signals.caught()) {
      resolve(128 + constants.signals[signals.caught()]);
      return;
    }
    const failed = (error) => {
      say(error.code === "ENOENT" ? `command not found: ${file}` : `cannot start ${file || "an empty command"}: ${error.message}`);
      resolve(error.code === "ENOENT" ? 127 : 126);
    };
    let child;
    try {
      child = spawn(file, args, { env, stdio: "inherit" });
    } catch (error) {
      failed(error);
      return;
    }
    signals.listen((signal) => FROM_TERMINAL.includes(signal) || child.kill(signal));
    child.on("error", failed);
    child.on("exit", (code, signal) => resolve(code ?? 128 + constants.signals[signal]));
  });
}
