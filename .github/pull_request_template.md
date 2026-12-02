## What does this change?

<!-- One or two sentences. Link the issue it closes, if any. -->
<!-- Conventional commit titles (feat:, fix:, docs: …) become changelog entries via release-please. -->

## Checklist

- [ ] `npm run build && npm run lint && npm test` pass
- [ ] New non-trivial logic has a test (or an assert-based self-check)
- [ ] `CHANGELOG.md` updated for user-visible changes
- [ ] No client engagement data, finding evidence, credentials or API keys in the diff

## Notes for reviewers

<!-- Anything subtle: behavior changes, migration notes, follow-ups. -->
<!-- If this touches src/scope-guard.ts, src/runner.ts or src/agent-prompt.ts, call it out explicitly — those are the trust boundary. -->
