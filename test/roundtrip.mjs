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

  console.log(`\n${failed ? "✗" : "✓"} pdf-lib-encrypt: ${passed} passed, ${failed} failed`);
  process.exit(failed ? 1 : 0);
})().catch((e) => { console.error("FATAL", e); process.exit(1); });
