# Releasing opensecuritybot

Published to the public npm registry as `opensecuritybot` (bin: `vapt`).

Releases are prepared by [release-please](https://github.com/googleapis/release-please)
(`.github/workflows/release-please.yml`): conventional commits on `main` accumulate into a
release PR that bumps `package.json`, `src/version.ts`, `CHANGELOG.md` and the README
version badge. Merging the release PR creates the tag and GitHub release, which triggers
`.github/workflows/publish.yml` (npm trusted publishing via OIDC, with provenance).

## 1. Merge the release PR

Review the proposed version and changelog in the release PR that release-please keeps open.

- `package.json` and `src/version.ts` must match — `test/version.test.ts` fails if they
  drift. release-please updates both via their `x-release-please-version` markers.
- First release after adopting release-please: fold the manual `[Unreleased]` notes into
  the proposed entry and delete the `[Unreleased]` section.
- Merging creates the tag and GitHub release. A Release created with the Actions token does
  **not** fire `publish.yml` (GitHub suppresses events raised by `GITHUB_TOKEN`), so set a
  `RELEASE_PLEASE_TOKEN` repo secret — a fine-grained PAT with **Contents** and **Pull
  requests: write** — to publish automatically. Without it, trigger the publish yourself:

  ```sh
  gh workflow run publish.yml --ref opensecuritybot-vX.Y.Z
  ```

## 2. Build and test

```sh
npm run build && npm run lint && npm test
```

Must be green (~103 tests). `publish.yml` re-runs build + tests before publishing, so a
failing test blocks the release even if the release PR was merged.

## 3. Inspect the tarball

```sh
npm run check:pack
```

Fails if `dist/cli.js`, the bundled skills, README or LICENSE are missing from the
tarball, or if repo-only paths (`src/`, `test/`, `examples/`, …) would be published.
This also runs in CI and in `prepublishOnly`.

## 4. Manual release (fallback)

If release-please is unavailable:

```sh
npm version minor --no-git-tag-version   # or patch / major
# edit src/version.ts and the README badge to match — release-please normally does this
git add -A && git commit -m "chore: release vX.Y.Z"
git push origin main
git tag vX.Y.Z && git push origin vX.Y.Z
```

Then create a GitHub Release for the tag, which triggers `publish.yml`.

Note: a `release` event runs the workflow file **from the tagged commit**, so tag only
after the publish workflow you want is already on that commit.

One-time setup: on npmjs.com, `opensecuritybot` → Settings → Trusted Publisher →
GitHub Actions, owner `Aditya-Prakash14`, repository `opensecuritybot`, workflow
`publish.yml`. After that the workflow needs **no token** — npm verifies it via OIDC.

## 5. Manual publish (last resort)

```sh
npm login
npm publish --access public
```

`prepublishOnly` runs `npm run build && npm test && node scripts/check-pack.mjs`, so a
failing test or an incomplete tarball blocks the publish. A manual publish cannot carry
provenance (that is OIDC-only) and will prompt for a 2FA one-time password — bypass-2FA
tokens are being deprecated for direct publishing, so expect the prompt. The same applies
to `npm stage reject` and `npm stage approve`.

## 6. Verify

```sh
npm view opensecuritybot version
npx opensecuritybot --version
npx opensecuritybot skills
```

## Notes

- A published version cannot be unpublished after 72 hours — if it is broken, publish a
  patch instead of trying to delete it.
- Common failures:
  - `E401` / `ENEEDAUTH` — expired or missing token.
  - `EOTP` — npm wants a 2FA one-time password; run `npm login`.
  - `E409` — that version already exists; bump the version.
  - `E404` on `PUT /opensecuritybot` — the OIDC token was issued (provenance is signed) but
    npm rejected the write. This almost always means the **Trusted Publisher** config does
    not match — fix it on npmjs.com → `opensecuritybot` → Settings → Trusted Publisher →
    GitHub Actions (owner `Aditya-Prakash14`, repository `opensecuritybot`, workflow
    `publish.yml`).
