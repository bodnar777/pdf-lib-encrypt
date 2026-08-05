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

The