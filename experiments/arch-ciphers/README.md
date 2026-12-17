# Architecture and cipher coverage: ARM64 and x86_64, AES-GCM and ChaCha20-Poly1305

```sh
sh experiments/arch-ciphers/run.sh > experiments/arch-ciphers/results.jsonl
```

100% unprivileged Docker (`--network none --read-only --tmpfs /tmp:exec`, without `--privileged` and `CAP_BPF`) for `linux/arm64` and `linux/amd64`. SHA-256 hashes of binaries before and after match. Results are available at [results.jsonl](results.jsonl).

## Results on quiet `stripped` binaries of `rustls` (`ring 0.17.14`)

| Architecture | Selected cipher suite | Requests | Responses | Verification |
|---|---|---:|---:|---|
| `linux/arm64` | `ECDHE-RSA-CHACHA20-POLY1305` | 2 / 2 | 2 / 2 | `rust-agent-run --mode auto`: **2/2 span** (`200`, `503`, 0 secrets) |
| `linux/amd64` (`x86_64`, LTO) | `ECDHE-RSA-CHACHA20-POLY1305` | 2 / 2 | 2 / 2 | ramps `seal_avx2` + `open_avx2` |
| `linux/amd64` (`x86_64`, LTO) | `ECDHE-RSA-AES128-GCM-SHA256` | 2 / 2 | 2 / 2 | ramps `aesni_gcm_encrypt` + `aesni_gcm_decrypt` (7 arguments System V AMD64) |

## Technical notes

* On `x86_64` `aesni_gcm_decrypt` drops messages `< 96` bytes (returns `0`, decryption proceeds via `aes_hw_ctr32_encrypt_blocks`); `aesni_gcm_encrypt` is called for any length (including 48-byte responses).
* For `ChaCha20-Poly1305` on both architectures (`ARM64` and `x86_64`), the interception works for **any message length** without a threshold and without a trailing block.
