# Contributing to rbird

rbird targets [BIRD 3.4.0](https://bird.nic.cz/doc/bird-3.4.0.html). The [roadmap](ROADMAP.md) describes the scope and how compatibility is measured. Linux is the first target.

1. Create a branch from `main`. Keep changes small and focused.
2. For a behavior change, add a regression test that fails before the fix. For compatibility work, compare with the pinned upstream release when possible.
3. Run `cargo test --locked --all-targets`. Run routing scenarios only in isolated network namespaces or a disposable VM, never against the host routing table.
4. Open a pull request. Describe what changed, include the commands you ran, and call out compatibility gaps or untested platforms. Preserve upstream notices and document the provenance of any code or fixtures you import.

When reporting a bug, include the rbird commit, OS, a minimal config with secrets removed, and expected versus actual output. For compatibility issues, include the upstream BIRD version and its output on the same input.
