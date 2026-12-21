# Releasing

Publishing is public and can't be fully undone (npm allows unpublishing only within 72 hours, and a version number can never be reused). These steps are for the maintainer.

## Before the first release

1. Make sure CI is green on the commit you will release (Linux, Windows, macOS, accuracy).
2. In CHANGELOG.md, change `Unreleased` in the version heading to the release date, and commit that.
3. Check the package name is still free: `npm view peekleak` should print a 404.
4. Make the GitHub repository public (Settings > General > Danger Zone > Change visibility). npm provenance only works for public repositories.

## Option A: publish from GitHub Actions, with provenance (recommended)

1. On npmjs.com, create a granular access token with read and write access to packages, then add it to the repository as an Actions secret named `NPM_TOKEN` (Settings > Secrets and variables > Actions). After the first release you can switch to npm trusted publishing for `.github/workflows/release.yml` and delete the token.
2. Create a GitHub release with the tag `v0.1.0` (the tag must match `version` in package.json). Publishing the release starts the `release` workflow: it runs lint, tests, the package check and the packed end-to-end test, then `npm publish --provenance --access public`.

## Option B: publish from your own computer

```sh
git checkout main && git pull
npm login                    # once
npm publish --access public  # runs lint, tests and the package check first (prepublishOnly)
```

This works without making the repository public, but the package page will show no provenance and the README's GitHub links will 404 until the repository is public.

## After publishing

```sh
npx peekleak@latest --version   # should print the new version
npx peekleak@latest http://127.0.0.1:5173   # with `node demo/sample-app.js` running
```
