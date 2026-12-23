# Contributing

```sh
npm test        # needs curl and python3 for the end-to-end tests
```

There is nothing to install and no build step: the files in `src/` are what runs.

- `src/decoys.js`: which keys are guarded, and how a decoy is made
- `src/certificates.js`: the authority for one run
- `src/proxy.js`: where the real key goes on the wire
- `src/guard.js`: puts them together
- `src/cli.js`: the command line

What we hold to:

- No dependencies.
- Exact host names, never suffixes.
- When a key can't be guarded, stop and say so. Never pass it through quietly.
- Short enough to read in one sitting. A feature has to be worth its lines.

A change to `src/proxy.js` or `src/certificates.js` needs a test that fails without it. Use made-up keys in tests and issues, never real ones.

By opening a pull request you agree that your contribution is licensed under the Apache License 2.0, as section 5 of the license says.

We are a small team and read issues about once a week. Security reports come first.
