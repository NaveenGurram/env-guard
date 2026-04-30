# Env Guard — Secret leak detection for your editor

A language server (LSP) that scans your code for leaked secrets — API keys, tokens, passwords, private keys — and shows inline warnings before you commit them.

Works with any LSP-compatible editor. Ships with a Zed extension.

## Screenshots

![Secret detection errors](assets/env-guard-errors.png)
![Secret detection warnings](assets/env-guard-warnings.png)

## What it detects

| Pattern | Severity | Example |
|---------|----------|---------|
| AWS Access Key ID | Error | `AKIAIOSFODNN7EXAMPLE` |
| AWS Secret Access Key | Error | `aws_secret_access_key = "wJalr..."` |
| OpenAI API Key | Error | `sk-proj-...` |
| Anthropic/Claude API Key | Error | `sk-ant-api03-...` |
| Google AI/Gemini API Key | Error | `AIzaSy...` |
| Hugging Face Token | Error | `hf_...` |
| Cohere API Key | Error | `cohere_api_key = "..."` |
| Replicate API Token | Error | `r8_...` |
| GitHub Token | Error | `ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx` |
| Slack Token | Error | `xoxb-...` |
| Private Key header | Error | `-----BEGIN RSA PRIVATE KEY-----` |
| Generic API Key | Warning | `api_key = "sk-..."` |
| Generic Secret/Token/Password | Warning | `password = "hunter2"` |
| High-entropy credential strings | Hint | `key = "base64encodedstring..."` |

## Install

### LSP Server

```bash
cd env-guard/server
cargo install --path .
```

This puts the `env-guard` binary in `~/.cargo/bin/`.

### Zed Extension

1. Build the LSP server (above)
2. In Zed: `Cmd+Shift+P` → `zed: install dev extension`
3. Select the `env-guard/` directory

### Other Editors (Neovim, VS Code, etc.)

Any editor with LSP support can use env-guard. Point your LSP config at the `env-guard` binary with stdio transport.

Neovim example (with `nvim-lspconfig`):

```lua
vim.lsp.start({
  name = "env-guard",
  cmd = { "env-guard" },
})
```

## Architecture

```
┌──────────────┐     LSP (stdio)     ┌──────────────┐
│  Editor      │◄───────────────────▶│  env-guard   │
│  (Zed, nvim) │  diagnostics/       │  (Rust LSP)  │
└──────────────┘  notifications      └──────────────┘
                                           │
                                     ┌─────┴──────┐
                                     │ Regex rules │
                                     │ + entropy   │
                                     └────────────┘
```

- **LSP server** (`src/main.rs`) — Rust binary using `tower-lsp`. Scans on open, change, and save. Publishes diagnostics.
- **Zed extension** (`ext/`) — Thin Wasm wrapper that tells Zed how to launch the LSP.
- **Detection rules** — Regex patterns for known secret formats. Extensible.

## Design Decisions

- **LSP over editor-specific plugin** — One implementation works everywhere. Zed, Neovim, VS Code, Helix — any LSP client gets secret detection for free.
- **Regex + known patterns over ML** — Deterministic, fast, no false positive ambiguity. Known secret formats (AWS keys, GitHub tokens) have fixed prefixes that regex catches reliably.
- **Rust for the LSP** — Fast startup, low memory, compiles to a single binary. The Zed extension requires Rust/Wasm anyway, so one language for both.
- **Diagnostics over blocking** — Warnings, not errors. The LSP shows you the problem; it doesn't prevent you from saving. Pair with a pre-commit hook for enforcement.

## Project Structure

```
├── extension.toml       # Zed extension manifest
├── Cargo.toml           # Zed extension (Wasm)
├── src/
│   └── lib.rs           # Zed extension entry point
├── server/              # LSP server (standalone binary)
│   ├── Cargo.toml
│   └── src/main.rs      # LSP server (tower-lsp, regex scanning)
└── LICENSE
```

## License

MIT
