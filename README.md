# stupid simple cia decryptor :)

Open `index.html`, give it encrypted `.cia` / `.3ds` files, download decrypted ones. Everything runs in the browser; nothing is uploaded. No build, no dependencies, no binaries.

- CIA -> decrypted CIA (title-key layer and NCCH layer removed, TMD hashes rebuilt, signatures left stale like `makerom -ignoresign`)
- 3DS/CCI -> decrypted, trimmed CCI
- Seed-crypto titles use `seeddb.js` (the `seeddb.bin` from ihaveamac/3DS-rom-tools, base64). Regenerate: `{ printf 'const SEEDDB_B64 = "'; base64 -w0 seeddb.bin; printf '";\n'; } > seeddb.js`

Replaces the closed-source `decrypt.exe`/`makerom.exe`/`ctrtool.exe` flow of Batch-CIA-3DS-Decryptor-Redux with ~300 lines of JS written from the open source of [3DSGuy/Project_CTR](https://github.com/3DSGuy/Project_CTR) (keys and algorithms from ctrtool).

Not handled: DSi modcrypt inside TWL CIAs (only the CIA layer is removed, as in the original script), prototype NCCH v1, dev-key titles. Output is held as browser Blobs, so multi-GB files need matching free RAM/disk.

`node test.js` runs a synthetic round-trip test; `node test.js /path/to/ctrtool` also dumps fixtures to `/tmp/sscd-fx` for comparison against ctrtool.
