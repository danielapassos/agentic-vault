# Reviewing a guide change

The build embeds the SHA-256 of the companion ZIP in the handbook. Any file in the package, including a Python test, can change the manual, the page version and all page hashes.

1. Build the previous reviewed commit and your candidate in separate clean checkouts. In each, run the following commands. Use different output paths for each checkout.

   ```sh
   npm run build
   node scripts/review-guide.mjs manual > ../manual.txt
   node scripts/review-guide.mjs pages > ../pages.json
   node scripts/review-guide.mjs index > ../candidate-index.json
   node scripts/review-guide.mjs
   ```
2. Review the source and archive changes. Compare the manuals, page bodies, sequence, conditional dependencies, stop rules and owner-only steps. Trace any changed operation requirements in the verifier and the tests. Check every unexpected difference before continuing.
3. Only after review, copy the candidate manifest to `scripts/guide-index.json`. Set the digest in `localIndex` in `scripts/verify-guide.mjs` and the manual digest in `tests/guide-verifier.test.mjs` to the reviewed values. Index hashing uses compact JSON, independent of display indentation.
4. Run `npm test`, `npm run test:ui` and `npm run demo`. Rebuild and compare both digests. Review the final diff including the pins.

The script prints candidate values from your local build. It cannot establish the integrity of that build or authenticate a remote response. A deployed verifier needs an independent trusted channel for its current version and hash. Never replace a pin with a hash supplied by the same remote reply you are evaluating.
