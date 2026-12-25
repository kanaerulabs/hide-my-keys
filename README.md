# hide-my-keys

Run a coding agent without giving it your real API keys, and choose which sites it may reach.

```
$ npx hide-my-keys --allow github.com,registry.npmjs.org -- claude
hide-my-keys: ANTHROPIC_API_KEY is a decoy; the real one goes only to api.anthropic.com
hide-my-keys: the proxy reaches only api.anthropic.com, github.com, registry.npmjs.org
```

The agent, and everything it starts, sees a key that looks right and opens nothing. A small proxy on your machine swaps in the real one, only on requests to the provider that key is for. If the decoy ends up in a log, a commit, a chat transcript or a stranger's server, it is worthless there.

With `--allow`, the same proxy refuses every site you didn't name. Leave it out, and only the keys are guarded.

## What it protects, and what it doesn't

Read this first.

| | `hide-my-keys -- agent` | `serve`, with the agent as another user |
| --- | --- | --- |
| The key leaks through the environment: a log, a crash report, a commit, `printenv` in a transcript | Stopped | Stopped |
| A planted instruction makes the agent send its environment somewhere | Stopped | Stopped |
| The agent goes looking for the key on your machine | **Not stopped.** It runs as you, so it can read your shell's startup files, or this process's own environment | Stopped, as long as that user can't read your files |
| The agent spends money with the key while it runs | Not stopped | Not stopped |
| The agent sends your code to a site you didn't `--allow` | Refused for programs that use the proxy, which most do. **A program that ignores the proxy settings gets through** | The same, and stopped for all of them with [two firewall rules](#close-the-way-around-it) |
| The agent sends your code to a site you did `--allow` | Not stopped | Not stopped |

It is not a sandbox. If you need to control which files an agent can read, use one, and put this next to it.

## Use it

Needs Node 20 or later, on Linux or macOS. It has no dependencies.

```sh
npx hide-my-keys -- claude                 # or any other command
npx hide-my-keys -- python my_agent.py
npx hide-my-keys --log requests.jsonl -- claude
```

These are guarded when they are set:

| Variable | Real key goes to | In |
| --- | --- | --- |
| `ANTHROPIC_API_KEY` | `api.anthropic.com` | `x-api-key` |
| `OPENAI_API_KEY` | `api.openai.com` | `Authorization: Bearer` |
| `GEMINI_API_KEY` | `generativelanguage.googleapis.com` | `x-goog-api-key` |
| `OPENROUTER_API_KEY` | `openrouter.ai` | `Authorization: Bearer` |

Add others by naming the exact host, and the header if it isn't a Bearer token:

```sh
npx hide-my-keys --key GROQ_API_KEY=api.groq.com --key MY_KEY=api.example.com:x-api-key -- my-agent
```

Other variables that look like secrets are passed through, and it tells you which. `--strict` stops instead.

### Choose the sites

```sh
npx hide-my-keys --allow github.com,registry.npmjs.org -- claude
npx hide-my-keys --allow-none -- claude       # only the sites your keys are for
```

Names are exact: `github.com` does not cover `api.github.com`. Only port 443 is open, plain `http://` is refused, and so is a name that leads into a private network. The sites your guarded keys are for are always on the list.

Two things get past the list:

- **Programs that don't use the proxy.** `git` over SSH is one, so prefer `https://` remotes. [Two firewall rules](#close-the-way-around-it) stop them all.
- **Sites that share a front door.** Big hosting networks serve many sites from one address. If one of them is on your list, a program that sets out to can ask for another site there. The proxy doesn't look inside those connections, so it can't tell.

At the end it prints the sites that were refused, so you can see what to add. Allow a site only if you would let the agent post your code there: anything it can reach, it can write to.

### As another user

This is the setup that keeps the key from an agent that goes looking. Make a user for agents once, then:

```sh
npx hide-my-keys serve --settings guard.env

# in another terminal
sudo install -o agent -m 600 guard.env ~agent/guard.env
sudo -iu agent
. ~/guard.env && claude
```

The settings file holds decoys in place of the guarded keys. While the proxy runs, anyone who has it can spend on your account through the proxy, so keep it to that user.

### Close the way around it

`--allow` works on programs that use the proxy. On Linux, when the agent runs as another user, two firewall rules make the proxy its only way out:

```sh
sudo iptables  -I OUTPUT -m owner --uid-owner agent ! -o lo -j REJECT
sudo ip6tables -I OUTPUT -m owner --uid-owner agent ! -o lo -j REJECT
```

They go in front of any rules you have, and last until the machine restarts. The agent can still reach services on your own machine, the DNS resolver among them.

## How it works

1. It draws a decoy for each key: same length, and the same first letters where those only say what kind of key it is. If the key appears in any other variable, it is replaced there too.
2. It makes a certificate authority in memory for this run and starts a proxy on `127.0.0.1`.
3. It starts your command with the decoys, the proxy's address and that authority's certificate. The certificate is trusted by that command only. Nothing is added to your system.
4. The proxy looks inside connections to the hosts your keys are for, and no others. There it swaps the decoy for the real key and sends the request on over a normal, verified TLS connection.
5. Every other connection is passed along unopened, or refused if you gave a list and it isn't on it.

A decoy in the wrong place gets a 403 that says so: another guarded host, another header, the address. Requests through the proxy to loopback, cloud metadata addresses and your own machine are refused.

That is about 1,250 lines in five files, comments included, with nothing to install underneath. Please read them before you trust them with a key: start at [`src/proxy.js`](src/proxy.js).

## Good to know

- **Plan sign-ins are not covered.** It guards API keys. It leaves a Claude or ChatGPT subscription login alone, on purpose.
- **Claude Code may ask** whether to use the key it found, on each run, because the decoy is new each time.
- **Programs that ignore the proxy or the certificate settings** will send the decoy itself and get a 401. Tried and working: Claude Code 2.1, curl, Python's urllib, and Node's `fetch` from version 22.21. On macOS, programs that only trust the system keychain will refuse the connection.
- **A provider that repeats your request headers back** would hand over the real key. We know of none among the hosts above. Check before you add one with `--key`.
- **If you already go through a proxy**, it stops and says so. It can't chain to another one yet.
- **Google keys in the address** (`?key=…`) are refused. Send them in the header.

## Others in this space

If you want a hosted vault, team policies or a full sandbox, there are bigger projects that do more. This one is short enough to check.

## Where it comes from

[Kanaeru Labs](https://kanaeru.ai) runs coding agents for a living. This began as the part that keeps provider keys out of their reach and holds them to the sites a job needs.

Found a hole? See [SECURITY.md](SECURITY.md). Everything else: [CONTRIBUTING.md](CONTRIBUTING.md).

[MIT](LICENSE).
