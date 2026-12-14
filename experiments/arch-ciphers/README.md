# Покрытие архитектур и шифров: ARM64 и x86_64, AES-GCM и ChaCha20-Poly1305

```sh
sh experiments/arch-ciphers/run.sh > experiments/arch-ciphers/results.jsonl
```

100% непривилегированный Docker (`--network none --read-only --tmpfs /tmp:exec`,
без `--privileged` и `CAP_BPF`) для `linux/arm64` и `linux/amd64`.
SHA-256 бинарников до и после совпал. Результаты — [results.jsonl](results.jsonl).

## Результаты на тихих `stripped` бинарниках `rustls` (`ring 0.17.14`)

| Архитектура | Согласованный шифр | Запросов | Ответов | Проверка |
|---|---|---:|---:|---|
| `linux/arm64` | `ECDHE-RSA-CHACHA20-POLY1305` | 2 / 2 | 2 / 2 | `rust-agent-run --mode auto`: **2/2 span** (`200`, `503`, 0 секретов) |
| `linux/amd64` (`x86_64`, LTO) | `ECDHE-RSA-CHACHA20-POLY1305` | 2 / 2 | 2 / 2 | трамплины `seal_avx2` + `open_avx2` |
| `linux/amd64` (`x86_64`, LTO) | `ECDHE-RSA-AES128-GCM-SHA256` | 2 / 2 | 2 / 2 | трамплины `aesni_gcm_encrypt` + `aesni_gcm_decrypt` (7 аргументов System V AMD64) |

## Технические заметки

* На `x86_64` `aesni_gcm_decrypt` пропускает сообщения `< 96` байт (возвращает
  `0`, расшифровка идёт через `aes_hw_ctr32_encrypt_blocks`); `aesni_gcm_encrypt`
  вызывается на любую длину (включая 48-байтовые ответы).
* Для `ChaCha20-Poly1305` на обеих архитектурах (`ARM64` и `x86_64`) перехват
  работает на **любую длину** сообщения без порога и без хвостового блока.
