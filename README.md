# pdf-lib-encrypt

**AES-256 password protection (and unlock) for [pdf-lib](https://github.com/Hopding/pdf-lib).**

pdf-lib deliberately ships **no encryption support at all**
([Hopding/pdf-lib#98](https://github.com/Hopding/pdf-lib/issues/98)) — a document that needs
a password, or one you need to strip a password from, is a dead end. This module implements
the ISO 32000 **standard security handler** on pdf-lib's own parsed object graph:

- **Write: AES-256** (`/V5 /R6 /AESV3` — PDF 2.0, opens in Acrobat X+ and every modern viewer).
- **Read/unlock: AES-256 and RC4** (R2/R3/R4-V2); AES-128 (`/AESV2`) is detected and
  rejected with a clear error instead of producing garbage.
- **Passwords are validated** (user hash, then owner hash) *before* anything is decrypted —
  a wrong password **throws**, it never silently "succeeds" into a corrupted document.
- **RC4-128 write** stays available behind `{ algo: "rc4" }` strictly for very old viewers.
  RC4 is cryptographically broken — never present it as real protection.

Pure JavaScript on the Web Crypto API. Runs in browsers, workers and Node 19+.
No native modules, no WASM, no dependencies beyond pdf-lib itself.

## Install

```sh
npm install pdf-lib-encrypt pdf-lib
```

## Usage

```js
import * as pdfLib from "pdf-lib";
import { configure, lock, unlockInPlace } from "pdf-lib-encrypt";

configure(pdfLib); // once, before anything else

// --- Password-protect (AES-256) ---------------------------------------
const doc = await pdfLib.PDFDocument.create();
doc.addPage([300, 200]).drawText("Confidential", { x: 20, y: 100, size: 14 });
const plain = await doc.save();

const encrypted = await lock(plain, "correct horse battery staple");
// -> Uint8Array of a PDF that every viewer will ask a password for

// --- Unlock a protected PDF you have the password for ------------------
const locked = await pdfLib.PDFDocument.load(encrypted, { ignoreEncryption: true });
await unlockInPlace(locked, "correct horse battery staple"); // throws on a wrong password
const plainAgain = await locked.save({ useObjectStreams: false });

// --- Legacy RC4 for ancient viewers (NOT security) ---------------------
const rc4File = await lock(plain, "pw", { algo: "rc4" });
```

### API

| Function | Description |
|---|---|
| `configure(pdfLib)` | Provide the pdf-lib module once, before anything else. |
| `lock(bytes, password, opts?)` | Encrypt a saved PDF. `opts.algo`: `"aes256"` (default) or `"rc4"`. `opts.permissions`: raw `/P` value. Returns `Promise<Uint8Array>`. |
| `unlockInPlace(pdfDoc, password)` | Decrypt a `PDFDocument` loaded with `ignoreEncryption: true`. Resolves `true` (unlocked), `false` (was not encrypted); **throws** on a wrong password or an unsupported handler. |

## How it works

pdf-lib serializes raw streams and hex strings byte-for-byte, so the handler operates on the
parsed object graph directly: save plaintext → reload (every object in its verbatim "raw"
representation) → derive the file key (Algorithm 2.B hash for R6) → encrypt every string and
stream → write the `/Encrypt` dictionary. Unlock is the inverse, after validating the
password against `/U` (or `/O` for the owner password).

The AES-256 path uses the Web Crypto API for SHA-256/384/512 and AES-CBC. Because Web Crypto
always applies PKCS#7 padding, the CBC helpers drop the extra block when encrypting and append
a synthetic one when decrypting, so the ciphertext matches the PDF specification exactly rather
than pdf-lib's or the browser's own conventions.

## Support matrix

| PDF encryption | Read / unlock | Write |
|---|---|---|
| AES-256 — `/V5 /R6 /AESV3` (PDF 2.0, Acrobat X+) | ✅ | ✅ **default** |
| AES-256 — `/V5 /R5` (deprecated Acrobat 9 extension) | ✅ | — |
| RC4-128 — `/V2 /R3` | ✅ | ✅ via `{ algo: "rc4" }` |
| RC4-40 — `/V1 /R2` | ✅ | — |
| RC4 inside `/V4` crypt filters | ✅ | — |
| AES-128 — `/V4 /AESV2` | ❌ clear error, never garbage | — |
| Public-key handlers (`/Adobe.PubSec`) | ❌ clear error | — |

Both the user password and the owner password are accepted when unlocking. An unsupported
handler throws with an explanatory message instead of silently producing a corrupted document:

| Situation | Error |
|---|---|
| Wrong password | `Wrong password for this PDF.` |
| AES-128 source | `This PDF uses AES-128 protection this editor cannot open yet…` |
| Non-standard handler | `This document uses a security handler this editor cannot open.` |
| AES file, no `crypto.subtle` | `This browser cannot open AES-encrypted PDFs.` |

### Known limitations

- **One password per document.** `lock()` sets the owner password equal to the user password,
  so it produces "open password" protection — not a separate permissions password.
- **`/P` is written but not enforced on unlock.** Permission flags are advisory in every PDF
  reader; treat them as metadata, never as a control.
- The trailer `/ID` is replaced with a fresh random value when locking.

## Security notes

- **AES-256 is the default and the only strength you should rely on.** `{ algo: "rc4" }` exists
  purely so ancient viewers can open a file; RC4 is broken and must never be described to end
  users as real protection.
- **A wrong password throws.** The user password is validated against `/U`, then the owner
  password against `/O`, *before* any object is touched. Many naive implementations skip this
  and hand back a document full of garbage bytes that looks like a successful unlock.
- **Encryption is not redaction.** Anyone with the password sees everything in the file. If
  content must be unreadable without a password, it has to be removed, not merely covered.
- The library never transmits anything. All key derivation and encryption happen in-process.

## Requirements

- **pdf-lib** `>= 1.17.0` (peer dependency — you install it yourself)
- **Web Crypto** (`globalThis.crypto`): built in to every modern browser, web worker, and
  **Node 19+**. The module **throws on import** if it is missing entirely
  (`code: "NO_WEBCRYPTO"`), so the failure is loud rather than silent.
- ⚠️ In the rare case where `crypto` exists but **`crypto.subtle` does not** — a browser page
  served over plain HTTP rather than HTTPS — `lock()` **silently falls back to RC4-128**.
  If you need a guarantee of AES-256, check `globalThis.crypto?.subtle` before calling, or
  serve the page over a secure context.
- No native modules, no WASM, no bundled binaries. The published package is a single ES module.
- **ESM only.** Use `import`. `require("pdf-lib-encrypt")` works only on Node 22.12+, which added
  `require(esm)`; on older Node it fails with `ERR_REQUIRE_ESM`. From CommonJS, use a dynamic
  import instead:

  ```js
  const { configure, lock } = await import("pdf-lib-encrypt");
  ```

## Alternatives

Worth knowing before you choose this one:

- **[`@cantoo/pdf-lib`](https://www.npmjs.com/package/@cantoo/pdf-lib)** — a maintained fork of
  pdf-lib that builds encryption into `save()`. It writes AES-256 at revision **R5** (the
  deprecated Acrobat 9 extension) rather than R6. Choose it if you are willing to replace your
  pdf-lib dependency with a fork; choose this module if you want to keep upstream pdf-lib and
  add encryption beside it.
- **qpdf-based tools** (`node-qpdf`, qpdf-wasm) — a mature C++ implementation, but it means a
  native binary or a multi-megabyte WASM payload, and it operates on files rather than on a
  `PDFDocument` you already have in memory.

This module's niche is narrow on purpose: **upstream pdf-lib, in the browser, no binaries.**

## Testing

```sh
npm install pdf-lib   # peer dep, for the tests
npm test
```

Covers AES-256 header fields, plaintext removal, unlock round-trip, wrong-password rejection,
`/P` permission passthrough, and the RC4 legacy path.

This handler also ships inside [DollarFix PDF](https://dollarfixpdf.com), where every release
additionally cross-validates the output against **pdf.js** — an independent implementation of
the PDF specification — to confirm that real viewers accept the files and reject wrong
passwords.

## License

MIT — see [LICENSE](LICENSE).
