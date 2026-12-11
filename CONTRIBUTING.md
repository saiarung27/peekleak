# Contributing

The most useful contributions are new provider rules and new false-positive cases.

**Adding a rule** (`src/rules.js`):

1. Anchor it on the provider's documented format: a prefix, a length, a checksum or a structure. Rules that match "any long random string" are not accepted.
2. Add a generator for the format to `test/helpers/fakes.js` (keys are generated at run time; never commit a literal key, `npm run lint` checks).
3. Add positive and negative cases to `test/rules.test.js`, and the type to `bench/corpus.js`.
4. Run `npm test` and `npm run bench`. Precision and recall must stay at or above 99%.

**Reporting a false positive:** open an issue with the masked value peekleak printed, the rule id, and a few lines of surrounding code with the value replaced.

Keep the project at zero runtime dependencies.
