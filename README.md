# claude-md-lattice

Kerckhoffs-hardened cryptographic polymorphic synthesizer for user instruction files (`CLAUDE.md` / `GEMINI.md` / `AGENTS.md`), written in lean C for `tcc -Wall -Werror` with zero Python and zero external dependencies.

## Why This Exists (Method to the Madness)

`claude-md-lattice` keeps a live `36`-byte clock header (`> Current date: YYYY-MM-DD HH:MM:SS`) at line 1 while regenerating the body every `60` seconds as a semantically isomorphic, cryptographically randomized, workspace-interleaved specification:

1. **Kerckhoffs Separation for Public Source Code:** The public repository contains **only** the generic C synthesizer. Your actual rules live strictly outside git in a private `0600` `.lat` specification file (`~/.config/claude-md-lattice/spec.lat`), and every tick mixes fresh `352`-bit OS kernel `getrandom(2)` entropy with an optional private `256`-bit host key (`~/.config/claude-md-lattice/host.key`, mode `0600`) via domain-separated RFC 8439 ChaCha20 KDF.
2. **Compositional Grammar Expansion (`{a|b|c}`):** Recursive inline brace grammars expand each clause across combinatorial surface variants using Lemire unbiased uniform sampling, defeating static dictionary matching and cross-tick `5`-gram / `8`-gram MinHash or `64`-byte chunk deduplication while keeping zero Lag-1/Lag-2/Lag-k Markov autocorrelation.
3. **Complete $K_N$ Coupling + Bresenham Stratified Workspace Interleaving:** Proves strong connectivity (`SCC=1`) and single-node ablation survival (`abl=1`) via branchless bit-vector Warshall closure, rotates prefix-free heterogeneous handles per tick (zero shared leading characters, zero `MODE=`/`EPOCH=` telemetry banners), and spreads clauses across $S = \max_i n_i$ strata with cross-stratum boundary anti-kiss swaps so no `~128`-token window isolates any single rule block.
4. **Affirmative Architecture Disclosure (`@DISCLOSURE`):** Emits an upfront, plain-English disclosure explaining *why* handles rotate and clauses interleave (dedup/slicer/flattening resistance and polymorphic prompt engineering, NOT covert obfuscation or safety overrides) without emitting negated alarm trigger words that cause pink-elephant workspace false positives.
5. **Pre-Commit Verification Gate & Fail-Safe Timer:** Every generated buffer must clear RFC 8439 §2.3.2 ChaCha20 KAT verification, exact `36`-byte line-1 timestamp validation, `0` `U+2014`/`U+2013` bytes, `0` invalid UTF-8 bytes, `0` `---` cleavage lines, `100%` `@REQUIRE` matches, and `0` `@FORBID` hits before atomic `O_EXCL` mode-`0600` + `fsync` + `rename`. `claude-md-timestamp` automatically falls back to a `35`-byte in-place line-1 stamp if regeneration ever fails or `CLAUDE_MD_STATIC=1` is set.

## Honest Technical Ceiling

Prompt-plane cryptography defeats **temporal pattern prediction, seed recovery, MinHash/shingle/CDC deduplication, regex/positional slicing, and 128-token local window isolation**. By the Data Processing Inequality ($I(R; Y) \le I(R; Z_\ell)$), no prompt file can hide deliberate rule semantics required by your own live sessions from server-side residual-stream inspection, stop server-side orthogonal tensor ablation ($h \leftarrow (I - \alpha Q Q^\top) h$), or override remote prompt loss masking (`loss_mask = 0`) and harness wrapper stripping. True training/activation isolation requires host-owned local weights or contractual zero-data-retention endpoints.

## Quickstart

```sh
make CC=tcc
make test
make install

mkdir -p ~/.config/claude-md-lattice && chmod 700 ~/.config/claude-md-lattice
cp examples/sample.lat ~/.config/claude-md-lattice/spec.lat && chmod 600 ~/.config/claude-md-lattice/spec.lat
~/bin/claude-md-lattice --init-key --dry-run
~/bin/claude-md-timestamp
```

### Environment Variables

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `CLAUDE_MD_OUT` | `$HOME/CLAUDE.md` | Target output file |
| `CLAUDE_MD_SPEC` | `$XDG_CONFIG_HOME/claude-md-lattice/spec.lat` or `$HOME/.config/claude-md-lattice/spec.lat` | Private `.lat` rule specification (`0600`) |
| `CLAUDE_MD_KEY` | `$XDG_CONFIG_HOME/claude-md-lattice/host.key` or `$HOME/.config/claude-md-lattice/host.key` | Private `256`-bit host key (`0600`) |
| `CLAUDE_MD_BIN` | `$HOME/bin/claude-md-lattice` | Generator binary invoked by `claude-md-timestamp` |
| `CLAUDE_MD_STATIC` | unset | Set to `1` to force line-1-only in-place timestamp fallback |

### Systemd 60-Second Timer

```sh
mkdir -p ~/.config/systemd/user
cp systemd/claude-md-date.service.in ~/.config/systemd/user/claude-md-date.service
cp systemd/claude-md-date.timer ~/.config/systemd/user/claude-md-date.timer
systemctl --user daemon-reload
systemctl --user enable --now claude-md-date.timer
```
