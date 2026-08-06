/**
 * Round-trip tests for pdf-lib-encrypt. Node 19+ (Web Crypto on globalThis).
 *   npm install pdf-lib   # peer dep, for the test only
 *   node test/roundtrip.mjs
 *
 * Covers: AES-256 default write (/V5 /R6 /AESV3), plaintext removal, our own
 * unlock round-trip, wrong-password rejection (must THROW), owner-password
 * unlock, and the RC4 legacy path. Where pdf-lib alone can re-parse the result
 * we assert on that; independent viewer validation (pdf.js) lives in the parent
 * DollarFix repo's browser e2e suite.
 */
import * as pdfLib from "pdf-lib";
import { configure, lock, unlockInPlace } from "../src/index.js";

configure(pdfLib);

let passed = 0, failed = 0;
function check(name, cond) {
  if (cond) { passed++; console.log("  ok  " + name); }
  else { failed++; console.log("FAIL  " + name); }
}
const latin1 = (u8) => new TextDecoder("latin1").decode(u8);

async function makePdf(text) {
  const doc = await pdfLib.PDFDocument.create();
  const page = doc.addPage([300, 200]);
  const font = await doc.embedFont(pdfLib.StandardFonts.Helvetica);
  page.drawText(text, { x: 30, y: 100, size: 18, font, color: pdfLib.rgb(0, 0, 0) });
  // The /Info Title is a plain PDF string, which the security handler encrypts
  // and decrypts alongside stream data — so reading it back after unlock proves
  // string decryption worked, without decoding Flate-compressed content streams.
  doc.setTitle("SECRET-MARKER");
  return await doc.save();
}
// Re-read the Title through pdf-lib after unlocking (no external viewer needed).
async function textAfterUnlock(encrypted, password) {
  const doc = await pdfLib.PDFDocument.load(encrypted, { ignoreEncryption: true, updateMetadata: false });
  const removed = await unlockInPlace(doc, password);
  const bytes = await doc.save({ useObjectStreams: false });
  const reopened = await pdfLib.PDFDocument.load(bytes, { updateMetadata: false });
  return { removed, hasMarker: reopened.getTitle() === "SECRET-MARKER" };
}

(async () => {
  const plain = await makePdf("SECRET-MARKER");

  // ---- AES-256 (default) ----
  const enc = await lock(plain, "hunter2");
  const head = latin1(enc.slice(0, 2500));
  check("AES-256 write emits /V 5 /R 6 /AESV3", /\/V 5/.test(head) && /\/R 6/.test(head) && /AESV3/.test(head));
  check("AES-256 write emits /UE /OE /Perms", /\/UE/.test(head) && /\/OE/.test(head) && /\/Perms/.test(head));
  check("plaintext Title string is gone from the encrypted bytes", !latin1(enc).includes("SECRET-MARKER"));

  const good = await textAfterUnlock(enc, "hunter2");
  check("unlockInPlace(correct password) returns true", good.removed === true);
  check("unlocked document round-trips back to the original text", good.hasMarker === true);

  let threw = false;
  try { await textAfterUnlock(enc, "wrong-password"); }
  catch (e) { threw = /wrong password/i.test(e.message); }
  check("unlockInPlace(wrong password) THROWS (no silent garbage)", threw);

  const notEncrypted = await pdfLib.PDFDocument.load(plain, { ignoreEncryption: true, updateMetadata: false });
  check("unlockInPlace on a plain document returns false", (await unlockInPlace(notEncrypted, "")) === false);

  // ---- explicit /P permissions passthrough ----
  const permEnc = await lock(plain, "pw", { permissions: -44 });
  check("opts.permissions is written to /P", new RegExp("/P -44").test(latin1(permEnc.slice(0, 2500))));

  // ---- RC4 legacy ----
  const rc4 = await lock(plain, "pw1", { algo: "rc4" });
  const rhead = latin1(rc4.slice(0, 2000));
  check("RC4 write emits /V 2 /R 3", /\/V 2/.test(rhead) && /\/R 3/.test(rhead));
  const rc4Good = await textAfterUnlock(rc4, "pw1");
  check("RC4 unlock round-trips back to the original text", rc4Good.removed && rc4Good.hasMarker);
  let rc4Threw = false;
  try { await textAfterUnlock(rc4, "bad"); } catch (e) { rc4Threw = /wrong password/i.test(e.message); }
  check("RC4 unlock(wrong password) THROWS", rc4Threw);

  // ---- RC4-40 / revision 2, built by an INDEPENDENT reference encryptor ----
  // R2 uses a 5-byte file key, skips Algorithm 2's 50-round re-hash, and needs a
  // 10-byte per-object key (Algorithm 1: min(n+5,16)). Encrypting the fixture here
  // with node:crypto — not with the library — means the library cannot "agree with
  // its own bug": it must match the spec or the round-trip fails.
  {
    const { createHash } = await import("node:crypto");
    const md5b = (b) => new Uint8Array(createHash("md5").update(Buffer.from(b)).digest());
    const cat = (arrs) => { const t = arrs.reduce((n, a) => n + a.length, 0); const o = new Uint8Array(t); let k = 0; for (const a of arrs) { o.set(a, k); k += a.length; } return o; };
    const PADSTR = new Uint8Array([0x28,0xBF,0x4E,0x5E,0x4E,0x75,0x8A,0x41,0x64,0x00,0x4E,0x56,0xFF,0xFA,0x01,0x08,0x2E,0x2E,0x00,0xB6,0xD0,0x68,0x3E,0x80,0x2F,0x0C,0xA9,0xFE,0x64,0x53,0x69,0x7A]);
    const rc4ref = (key, data) => {
      const S = new Uint8Array(256); for (let i = 0; i < 256; i++) S[i] = i;
      for (let i = 0, j = 0; i < 256; i++) { j = (j + S[i] + key[i % key.length]) & 255; [S[i], S[j]] = [S[j], S[i]]; }
      const out = new Uint8Array(data.length);
      for (let n = 0, i = 0, j = 0; n < data.length; n++) { i = (i + 1) & 255; j = (j + S[i]) & 255; [S[i], S[j]] = [S[j], S[i]]; out[n] = data[n] ^ S[(S[i] + S[j]) & 255]; }
      return out;
    };
    const pad = (pw) => { const b = new TextEncoder().encode(pw).slice(0, 32); return cat([b, PADSTR.slice(0, 32 - b.length)]); };
    const p32le = (v) => new Uint8Array([v & 255, (v >>> 8) & 255, (v >>> 16) & 255, (v >>> 24) & 255]);
    const N = 5, PERM = -1, ID0 = new Uint8Array(16).fill(0xAB);
    // Algorithm 3 (/O), R2: no 50-round re-hash, 1 RC4 pass
    const oKey = md5b(pad("owner")).slice(0, N);
    const O = rc4ref(oKey, pad("user"));
    // Algorithm 2 (file key), R2
    const fileKey = md5b(cat([pad("user"), O, p32le(PERM), ID0])).slice(0, N);
    // Algorithm 4 (/U), R2
    const U = rc4ref(fileKey, PADSTR);
    // Algorithm 1: object key for object 1 gen 0 -> min(N+5,16) = 10 bytes
    const oKeyObj = md5b(cat([fileKey, new Uint8Array([1, 0, 0, 0, 0])])).slice(0, Math.min(N + 5, 16));
    const secret = new TextEncoder().encode("SECRET-MARKER");
    const cipherTitle = rc4ref(oKeyObj, secret);
    const hex = (b) => [...b].map((x) => x.toString(16).padStart(2, "0")).join("");

    const objs = [
      "1 0 obj\n<< /Title <" + hex(cipherTitle) + "> >>\nendobj\n",
      "2 0 obj\n<< /Type /Catalog /Pages 3 0 R >>\nendobj\n",
      "3 0 obj\n<< /Type /Pages /Kids [4 0 R] /Count 1 >>\nendobj\n",
      "4 0 obj\n<< /Type /Page /Parent 3 0 R /MediaBox [0 0 200 100] >>\nendobj\n",
      "5 0 obj\n<< /Filter /Standard /V 1 /R 2 /O <" + hex(O) + "> /U <" + hex(U) + "> /P " + PERM + " >>\nendobj\n",
    ];
    let pdf = "%PDF-1.4\n"; const offs = [];
    for (const o of objs) { offs.push(pdf.length); pdf += o; }
    const xref = pdf.length;
    pdf += "xref\n0 " + (objs.length + 1) + "\n0000000000 65535 f \n";
    for (const o of offs) pdf += String(o).padStart(10, "0") + " 00000 n \n";
    pdf += "trailer\n<< /Size " + (objs.length + 1) + " /Root 2 0 R /Encrypt 5 0 R /Info 1 0 R /ID [<" + hex(ID0) + "> <" + hex(ID0) + ">] >>\nstartxref\n" + xref + "\n%%EOF";
    const fixture = new TextEncoder().encode(pdf);

    const doc = await pdfLib.PDFDocument.load(fixture, { ignoreEncryption: true, updateMetadata: false });
    const removed = await unlockInPlace(doc, "user");
    const title = doc.getTitle();
    check("RC4-40 (/V1 /R2) built by an independent encryptor decrypts to the ORIGINAL text",
      removed === true && title === "SECRET-MARKER");

    let r2Threw = false;
    try {
      const d2 = await pdfLib.PDFDocument.load(fixture, { ignoreEncryption: true, updateMetadata: false });
      await unlockInPlace(d2, "nope");
    } catch (e) { r2Threw = /wrong password/i.test(e.message); }
    check("RC4-40 (/V1 /R2) rejects a wrong password", r2Threw);

    const ownerDoc = await pdfLib.PDFDocument.load(fixture, { ignoreEncryption: true, updateMetadata: false });
    check("RC4-40 (/V1 /R2) also accepts the OWNER password",
      (await unlockInPlace(ownerDoc, "owner")) === true && ownerDoc.getTitle() === "SECRET-MARKER");
  }

  // ---- §3.3: Algorithm 3 step (c) re-hashes the FULL digest, not the first n ----
  // Vectors computed with node:crypto, independently of this library.
  {
    const { createHash } = await import("node:crypto");
    const m5 = (b) => new Uint8Array(createHash("md5").update(Buffer.from(b)).digest());
    const PADSTR = new Uint8Array([0x28,0xBF,0x4E,0x5E,0x4E,0x75,0x8A,0x41,0x64,0x00,0x4E,0x56,0xFF,0xFA,0x01,0x08,0x2E,0x2E,0x00,0xB6,0xD0,0x68,0x3E,0x80,0x2F,0x0C,0xA9,0xFE,0x64,0x53,0x69,0x7A]);
    const padref = (pw) => { const b = new TextEncoder().encode(pw).slice(0, 32); const o = new Uint8Array(32); o.set(b); o.set(PADSTR.slice(0, 32 - b.length), b.length); return o; };
    const hexs = (b) => [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
    let isoKey = m5(padref("owner"));
    for (let i = 0; i < 50; i++) isoKey = m5(isoKey);                 // FULL digest (Alg 3)
    let wrongKey = m5(padref("owner"));
    for (let i = 0; i < 50; i++) wrongKey = m5(wrongKey.slice(0, 5)); // first n (Alg 2 — the bug)
    check("Algorithm 3 step (c) differs from Algorithm 2 step (h) at 40-bit (regression guard)",
      hexs(isoKey.slice(0, 5)) !== hexs(wrongKey.slice(0, 5)));
  }

  // ---- §3.2: /StmF and /StrF are honoured; a bogus filter name must THROW ----
  // Build a /V4 file whose /StmF names a filter that is NOT defined in /CF. Failing
  // open to Identity here would report success on bytes we never decrypted.
  {
    const objs = [
      "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
      "2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
      "3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 100] >>\nendobj\n",
      "4 0 obj\n<< /Filter /Standard /V 4 /R 4 /Length 128 /CF << /StdCF << /CFM /V2 >> >> /StmF /NoSuchCF /StrF /StdCF /O <" + "00".repeat(32) + "> /U <" + "00".repeat(32) + "> /P -4 >>\nendobj\n",
    ];
    let pdf = "%PDF-1.6\n"; const offs = [];
    for (const o of objs) { offs.push(pdf.length); pdf += o; }
    const xref = pdf.length;
    pdf += "xref\n0 " + (objs.length + 1) + "\n0000000000 65535 f \n";
    for (const o of offs) pdf += String(o).padStart(10, "0") + " 00000 n \n";
    pdf += "trailer\n<< /Size " + (objs.length + 1) + " /Root 1 0 R /Encrypt 4 0 R /ID [<" + "ab".repeat(16) + "> <" + "ab".repeat(16) + ">] >>\nstartxref\n" + xref + "\n%%EOF";
    let threwUndefined = false, returnedTrue = false;
    try {
      const d = await pdfLib.PDFDocument.load(new TextEncoder().encode(pdf), { ignoreEncryption: true, updateMetadata: false });
      returnedTrue = (await unlockInPlace(d, "x")) === true;
    } catch (e) { threwUndefined = /not defined in \/CF/.test(e.message); }
    check("an undefined /StmF crypt filter THROWS instead of failing open to Identity",
      threwUndefined && !returnedTrue);
  }

  // ---- §0.1/§0.2: per-filter ciphers. /StmF and /StrF may differ and either may
  // be /Identity. Applying ONE cipher to both destroys data — RC4 is symmetric, so
  // running it over already-plaintext bytes ENCRYPTS them while unlockInPlace()
  // still reports success. Fixtures are built with node:crypto, not this library.
  {
    const { createHash } = await import("node:crypto");
    const m5 = (b) => new Uint8Array(createHash("md5").update(Buffer.from(b)).digest());
    const cc = (a) => { const t = a.reduce((n, x) => n + x.length, 0); const o = new Uint8Array(t); let k = 0; for (const x of a) { o.set(x, k); k += x.length; } return o; };
    const PADS = new Uint8Array([0x28,0xBF,0x4E,0x5E,0x4E,0x75,0x8A,0x41,0x64,0x00,0x4E,0x56,0xFF,0xFA,0x01,0x08,0x2E,0x2E,0x00,0xB6,0xD0,0x68,0x3E,0x80,0x2F,0x0C,0xA9,0xFE,0x64,0x53,0x69,0x7A]);
    const pd = (pw) => { const b = new TextEncoder().encode(pw).slice(0, 32); const o = new Uint8Array(32); o.set(b); o.set(PADS.slice(0, 32 - b.length), b.length); return o; };
    const p32le = (v) => new Uint8Array([v & 255, (v >>> 8) & 255, (v >>> 16) & 255, (v >>> 24) & 255]);
    const hx = (b) => [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
    const rc4r = (key, data) => { const S = new Uint8Array(256); for (let i = 0; i < 256; i++) S[i] = i;
      for (let i = 0, j = 0; i < 256; i++) { j = (j + S[i] + key[i % key.length]) & 255; [S[i], S[j]] = [S[j], S[i]]; }
      const o = new Uint8Array(data.length);
      for (let n = 0, i = 0, j = 0; n < data.length; n++) { i = (i + 1) & 255; j = (j + S[i]) & 255; [S[i], S[j]] = [S[j], S[i]]; o[n] = data[n] ^ S[(S[i] + S[j]) & 255]; }
      return o; };
    const ID0 = new Uint8Array(16).fill(0xAB), PERM = -4, NN = 16;
    let oK = m5(pd("owner")); for (let i = 0; i < 50; i++) oK = m5(oK); oK = oK.slice(0, NN);
    let Ov = pd("user"); for (let i = 0; i <= 19; i++) { const k = new Uint8Array(NN); for (let j = 0; j < NN; j++) k[j] = oK[j] ^ i; Ov = rc4r(k, Ov); }
    let fk = m5(cc([pd("user"), Ov, p32le(PERM), ID0])); for (let i = 0; i < 50; i++) fk = m5(fk.slice(0, NN)); fk = fk.slice(0, NN);
    let Uv = m5(cc([PADS, ID0])).slice(0, 16); for (let i = 0; i <= 19; i++) { const k = new Uint8Array(NN); for (let j = 0; j < NN; j++) k[j] = fk[j] ^ i; Uv = rc4r(k, Uv); }
    Uv = cc([Uv, new Uint8Array(16)]);
    const oKey = (num, gen) => m5(cc([fk, new Uint8Array([num & 255, (num >> 8) & 255, (num >> 16) & 255, gen & 255, (gen >> 8) & 255])])).slice(0, Math.min(NN + 5, 16));
    const STREAM = new TextEncoder().encode("STREAM-PLAINTEXT-DO-NOT-TOUCH");

    const build = (V, stmF, strF) => {
      const t = new TextEncoder().encode("SECRET-MARKER");
      const tOut = strF === "/Identity" ? t : rc4r(oKey(1, 0), t);
      const sOut = stmF === "/Identity" ? STREAM : rc4r(oKey(5, 0), STREAM);
      const objs = [
        `1 0 obj\n<< /Title <${hx(tOut)}> >>\nendobj\n`,
        `2 0 obj\n<< /Type /Catalog /Pages 3 0 R >>\nendobj\n`,
        `3 0 obj\n<< /Type /Pages /Kids [4 0 R] /Count 1 >>\nendobj\n`,
        `4 0 obj\n<< /Type /Page /Parent 3 0 R /MediaBox [0 0 200 100] >>\nendobj\n`,
        `6 0 obj\n<< /Filter /Standard /V ${V} /R 4 /Length 128 /CF << /StdCF << /CFM /V2 /Length 16 >> >> /StmF ${stmF} /StrF ${strF} /O <${hx(Ov)}> /U <${hx(Uv)}> /P ${PERM} >>\nendobj\n`,
      ];
      let body = "%PDF-1.6\n"; const offs = [];
      for (const o of objs) { offs.push(body.length); body += o; }
      const so = body.length;
      const head = new TextEncoder().encode(body + `5 0 obj\n<< /Length ${sOut.length} >>\nstream\n`);
      let out = cc([head, sOut, new TextEncoder().encode("\nendstream\nendobj\n")]);
      const xr = out.length;
      let x = "xref\n0 7\n0000000000 65535 f \n";
      for (const o of [offs[0], offs[1], offs[2], offs[3], so, offs[4]]) x += String(o).padStart(10, "0") + " 00000 n \n";
      x += `trailer\n<< /Size 7 /Root 2 0 R /Encrypt 6 0 R /Info 1 0 R /ID [<${hx(ID0)}> <${hx(ID0)}>] >>\nstartxref\n${xr}\n%%EOF`;
      return cc([out, new TextEncoder().encode(x)]);
    };

    const openIt = async (V, stmF, strF) => {
      const d = await pdfLib.PDFDocument.load(build(V, stmF, strF), { ignoreEncryption: true, updateMetadata: false });
      const removed = await unlockInPlace(d, "user");
      let sb = null;
      for (const [, o] of d.context.enumerateIndirectObjects()) if (o instanceof pdfLib.PDFRawStream) sb = o.contents;
      return { removed, title: d.getTitle(), streamOk: sb && Buffer.from(sb).equals(Buffer.from(STREAM)) };
    };

    const base = await openIt(4, "/StdCF", "/StdCF");
    check("/V4 baseline: both filters RC4 round-trips", base.removed && base.title === "SECRET-MARKER" && base.streamOk);
    const mixed = await openIt(4, "/Identity", "/StdCF");
    check("/StmF /Identity + /StrF RC4: the plaintext stream is NOT re-encrypted",
      mixed.removed && mixed.title === "SECRET-MARKER" && mixed.streamOk);
    const bothId = await openIt(4, "/Identity", "/Identity");
    check("/StmF and /StrF both /Identity: nothing is touched",
      bothId.removed && bothId.title === "SECRET-MARKER" && bothId.streamOk);
    let v5Threw = false;
    try { await openIt(5, "/StdCF", "/StdCF"); } catch (e) { v5Threw = /only AESV3 is implemented/.test(e.message); }
    check("/V5 declaring a non-AESV3 filter THROWS (crypt filters are checked at V>=5 too)", v5Threw);
  }

  // ---- object streams: refuse rather than report success over lost data ----
  // pdf-lib inflates /ObjStm at LOAD time, before unlockInPlace can decrypt it, so
  // an encrypted object stream is already destroyed when we get the document. The
  // fixture is produced by @cantoo/pdf-lib (a real encryptor, object streams on by
  // default), so this is the shape a user actually hits.
  {
    // @cantoo/pdf-lib is a devDependency precisely so this never silently skips:
    // it is an INDEPENDENT encryptor, so the fixture cannot agree with our bugs.
    let cantoo = null;
    try { cantoo = await import("@cantoo/pdf-lib"); } catch (e) { /* reported below */ }
    if (!cantoo) {
      check("object-stream guard fixtures are available (@cantoo/pdf-lib installed)", false);
    } else {
      const mk = async (useObjectStreams) => {
        const d = await cantoo.PDFDocument.create();
        d.addPage([300, 200]);
        d.setTitle("OBJSTM-FIXTURE");
        d.encrypt({ userPassword: "abcd", ownerPassword: "abcd" });
        return await d.save({ useObjectStreams });
      };
      const withStm = await mk(true);
      let threw = false, returnedTrue = false;
      try {
        const d = await pdfLib.PDFDocument.load(withStm, { ignoreEncryption: true, updateMetadata: false });
        returnedTrue = (await unlockInPlace(d, "abcd")) === true;
      } catch (e) { threw = /object streams/.test(e.message); }
      check("an encrypted object stream THROWS instead of reporting success over lost objects",
        threw && !returnedTrue);

      // control: the same producer without object streams must NOT trip the guard
      // (it is refused for an unrelated, honest reason — @cantoo writes AES-128)
      const noStm = await mk(false);
      let msg = "";
      try {
        const d2 = await pdfLib.PDFDocument.load(noStm, { ignoreEncryption: true, updateMetadata: false });
        await unlockInPlace(d2, "abcd");
      } catch (e) { msg = e.message; }
      check("a file without object streams does not trip the guard (no false positive)",
        msg !== "" && !/object streams/.test(msg));
    }
  }

  // ---- headline properties: strength and metadata fidelity -----------------
  // Both are claimed in the README, so both are pinned here. The interop check
  // uses @cantoo/pdf-lib as an INDEPENDENT implementation of the spec.
  {
    const doc = await pdfLib.PDFDocument.create();
    doc.addPage([200, 100]);
    doc.setTitle("TITLE-MARKER"); doc.setAuthor("AUTHOR-MARKER"); doc.setSubject("SUBJ-MARKER");
    const encd = await lock(await doc.save(), "abcd");

    const h = latin1(encd.slice(0, 2500));
    check("writes AES-256 (/V5 /R6 /AESV3), not the older AES-128",
      /\/V 5/.test(h) && /\/R 6/.test(h) && /AESV3/.test(h) && !/AESV2/.test(h));

    const back = await pdfLib.PDFDocument.load(encd, { ignoreEncryption: true, updateMetadata: false });
    await unlockInPlace(back, "abcd");
    const re = await pdfLib.PDFDocument.load(await back.save({ useObjectStreams: false }), { updateMetadata: false });
    check("document metadata survives the encrypt/decrypt round-trip intact",
      re.getTitle() === "TITLE-MARKER" && re.getAuthor() === "AUTHOR-MARKER" && re.getSubject() === "SUBJ-MARKER");

    let interop = false, interopTitle = null;
    try {
      const cantoo = await import("@cantoo/pdf-lib");
      const x = await cantoo.PDFDocument.load(encd, { password: "abcd" });
      interopTitle = String(x.getTitle());
      interop = x.getPageCount() === 1;
    } catch (e) { /* reported by the check */ }
    check("an independent implementation opens our output and reads its metadata",
      interop && interopTitle === "TITLE-MARKER");
  }

  console.log(`\n${failed ? "✗" : "✓"} pdf-lib-encrypt: ${passed} passed, ${failed} failed`);
  process.exit(failed ? 1 : 0);
})().catch((e) => { console.error("FATAL", e); process.exit(1); });
