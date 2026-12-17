import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import os from "node:os";
import path from "node:path";
import zlib from "node:zlib";

const REPO_ROOT = path.resolve(import.meta.dir, "..");
const RUL_BIN =
  process.env.RUL_BIN ||
  Bun.which("rul") ||
  path.join(os.homedir(), ".cargo", "bin", "rul");
const RUL_STDLIB_DIR =
  process.env.RUL_STDLIB_DIR || path.resolve(REPO_ROOT, "..", "rul", "stdlib");

let tmpDir = "";
let binPath = "";

// Reference implementations (1:1 zca-js v2.2.0 & zca-rs v0.1.0 semantics)
function refMd5Hex(data: Buffer | string): string {
  return crypto.createHash("md5").update(data).digest("hex");
}

function refGetSignKey(type: string, params: Record<string, unknown>): string {
  const keys = Object.keys(params).sort();
  let s = "zsecure" + type;
  for (const k of keys) {
    const v = params[k];
    if (v === null || v === undefined) continue;
    s += typeof v === "object" ? JSON.stringify(v) : String(v);
  }
  return refMd5Hex(s);
}

function refAesCbcEncrypt(key: Buffer, iv: Buffer, plain: Buffer): Buffer {
  const algo = key.length === 16 ? "aes-128-cbc" : "aes-256-cbc";
  const cipher = crypto.createCipheriv(algo, key, iv);
  return Buffer.concat([cipher.update(plain), cipher.final()]);
}

function refAesCbcDecrypt(key: Buffer, iv: Buffer, ct: Buffer): Buffer {
  const algo = key.length === 16 ? "aes-128-cbc" : "aes-256-cbc";
  const decipher = crypto.createDecipheriv(algo, key, iv);
  return Buffer.concat([decipher.update(ct), decipher.final()]);
}

function refAesGcmEncrypt16(
  key: Buffer,
  iv16: Buffer,
  aad: Buffer,
  plain: Buffer,
): Buffer {
  const algo = key.length === 16 ? "aes-128-gcm" : "aes-256-gcm";
  const cipher = crypto.createCipheriv(algo, key, iv16, { authTagLength: 16 });
  if (aad.length > 0) cipher.setAAD(aad);
  const ct = Buffer.concat([cipher.update(plain), cipher.final()]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([ct, tag]);
}

function refEncodeAes(secretKeyB64OrRaw: string, plain: Buffer): string {
  const decoded = Buffer.from(secretKeyB64OrRaw, "base64");
  const key =
    decoded.length === 16 || decoded.length === 32
      ? decoded
      : Buffer.from(secretKeyB64OrRaw, "utf8");
  const iv = Buffer.alloc(16, 0);
  return refAesCbcEncrypt(key, iv, plain).toString("base64");
}

function refParamsEncryptor(
  apiType: number,
  imei: string,
  tsMs: number,
  zcidExt: string,
  plainJson: string,
) {
  const msg = `${apiType},${imei},${tsMs}`;
  const zcidKey = Buffer.from("3FC4F0D2AB50057BCE0D90D9187A22B1", "utf8");
  const iv = Buffer.alloc(16, 0);
  const zcid = refAesCbcEncrypt(zcidKey, iv, Buffer.from(msg, "utf8"))
    .toString("hex")
    .toUpperCase();
  const n = refMd5Hex(zcidExt).toUpperCase();
  const splitEvenOdd = (s: string) => {
    const even: string[] = [];
    const odd: string[] = [];
    for (let i = 0; i < s.length; i++) {
      (i % 2 === 0 ? even : odd).push(s[i]);
    }
    return { even, odd };
  };
  const { even: nEven } = splitEvenOdd(n);
  const { even: zEven, odd: zOdd } = splitEvenOdd(zcid);
  const encryptKey =
    nEven.slice(0, 8).join("") +
    zEven.slice(0, 12).join("") +
    zOdd.reverse().slice(0, 12).join("");
  const paramsB64 = refAesCbcEncrypt(
    Buffer.from(encryptKey, "utf8"),
    iv,
    Buffer.from(plainJson, "utf8"),
  ).toString("base64");
  return { zcid, zcidExt, encryptKey, paramsB64 };
}

async function runHarnessAsync(args: string[], stdin?: Buffer | string) {
  const proc = Bun.spawn([binPath, ...args], {
    stdin:
      stdin === undefined
        ? "ignore"
        : typeof stdin === "string"
          ? new Response(Buffer.from(stdin, "utf8"))
          : new Response(stdin),
    stdout: "pipe",
    stderr: "pipe",
  });
  const [exitCode, stdoutArr, stderrArr] = await Promise.all([
    proc.exited,
    new Response(proc.stdout).arrayBuffer(),
    new Response(proc.stderr).arrayBuffer(),
  ]);
  const stdoutBuf = Buffer.from(stdoutArr);
  return {
    exitCode,
    stdoutBuf,
    stdout: stdoutBuf.toString("utf8"),
    stderr: Buffer.from(stderrArr).toString("utf8"),
  };
}

function runHarness(args: string[], stdin?: Buffer | string) {
  const res = Bun.spawnSync([binPath, ...args], {
    stdin:
      stdin === undefined
        ? undefined
        : typeof stdin === "string"
          ? Buffer.from(stdin, "utf8")
          : stdin,
    stdout: "pipe",
    stderr: "pipe",
  });
  return {
    exitCode: res.exitCode,
    stdoutBuf: Buffer.from(res.stdout),
    stdout: Buffer.from(res.stdout).toString("utf8"),
    stderr: Buffer.from(res.stderr).toString("utf8"),
  };
}

beforeAll(() => {
  tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "zca-rl-m1-test-"));
  const rlPath = path.join(tmpDir, "m1_harness.rl");
  binPath = path.join(tmpDir, "m1_harness");

  const linkRes = Bun.spawnSync(
    [
      RUL_BIN,
      "link",
      "-O",
      path.join(RUL_STDLIB_DIR, "tls.rul"),
      path.join(RUL_STDLIB_DIR, "http_client.rul"),
      path.join(REPO_ROOT, "src", "zca_crypto.rul"),
      path.join(REPO_ROOT, "src", "zca_context.rul"),
      path.join(REPO_ROOT, "src", "zca_http.rul"),
      path.join(REPO_ROOT, "tests", "m1_harness.rul"),
      "--entry",
      "m1_harness::main",
      "-o",
      rlPath,
    ],
    { stdout: "pipe", stderr: "pipe" },
  );
  if (linkRes.exitCode !== 0) {
    throw new Error(
      `rul link failed: ${Buffer.from(linkRes.stderr).toString("utf8")}`,
    );
  }

  const buildRes = Bun.spawnSync(
    [RUL_BIN, "build", "-O", "-o", binPath, rlPath],
    { stdout: "pipe", stderr: "pipe" },
  );
  if (buildRes.exitCode !== 0) {
    throw new Error(
      `rul build failed: ${Buffer.from(buildRes.stderr).toString("utf8")}`,
    );
  }
});

afterAll(() => {
  if (tmpDir && fs.existsSync(tmpDir)) {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

describe("M1.1 zca_crypto 1:1 parity vs zca-js & zca-rs", () => {
  test("md5_hex matches empty, ASCII, UTF-8, and binary bytes", () => {
    const cases: (string | Buffer)[] = [
      "",
      "hello",
      "Xin chào thế giới Zalo 123!",
      Buffer.from([0, 1, 2, 127, 128, 254, 255]),
    ];
    for (const c of cases) {
      const r = runHarness(["md5"], c);
      expect(r.exitCode).toBe(0);
      expect(r.stdout).toBe(refMd5Hex(c));
    }
  });

  test("get_sign_key matches zca-js & zca-rs byte-for-byte", () => {
    const vectors: Array<{ type: string; params: Record<string, unknown> }> = [
      {
        type: "getserverinfo",
        params: {
          imei: "00000000-0000-4000-8000-000000000001-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
          type: 30,
          client_version: 645,
          computer_name: "Web",
        },
      },
      {
        type: "getlogininfo",
        params: {
          zcid: "ABCDEF0123456789",
          zcid_ext: "a1b2c3d4",
          enc_ver: "v2",
          params: "SGVsbG8+V29ybGQ/PT0=",
          type: 30,
          client_version: 645,
          flag: true,
          empty_val: null,
        },
      },
      {
        type: "custom",
        params: {
          z_key: 'line1\n"quoted"\\slash',
          a_key: 42,
          m_key: "Xin ch\u00e0o",
        },
      },
    ];
    for (const v of vectors) {
      const r = runHarness(["signkey", v.type], JSON.stringify(v.params));
      expect(r.exitCode).toBe(0);
      expect(r.stdout).toBe(refGetSignKey(v.type, v.params));
    }
  });

  test("generate_zalo_uuid matches <uuidv4>-<md5(ua)> format & uniqueness", () => {
    const ua = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36";
    const expectedMd5 = refMd5Hex(ua);
    const r1 = runHarness(["uuid"], ua);
    const r2 = runHarness(["uuid"], ua);
    expect(r1.exitCode).toBe(0);
    expect(r2.exitCode).toBe(0);
    expect(r1.stdout.length).toBe(69);
    expect(r1.stdout).toMatch(
      /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}-[0-9a-f]{32}$/,
    );
    expect(r1.stdout.endsWith("-" + expectedMd5)).toBe(true);
    expect(r1.stdout).not.toBe(r2.stdout);
  });

  test("url_encode & url_decode preserve '+' and match RFC 3986", () => {
    const raw = "abc+def/ghi=jkl&m=1 2%3~-_.!*'()";
    const enc = runHarness(["urlencode"], raw);
    expect(enc.exitCode).toBe(0);
    expect(enc.stdout).toBe(
      "abc%2Bdef%2Fghi%3Djkl%26m%3D1%202%253~-_.%21%2A%27%28%29",
    );
    const dec = runHarness(["urldecode"], enc.stdout);
    expect(dec.exitCode).toBe(0);
    expect(dec.stdout).toBe(raw);
    // '+' in Base64 MUST NOT become space
    const plusDec = runHarness(["urldecode"], "AB+CD%2BEF%2FGH%3D%3D");
    expect(plusDec.exitCode).toBe(0);
    expect(plusDec.stdout).toBe("AB+CD+EF/GH==");
  });

  test("AES-128-CBC & AES-256-CBC encrypt/decrypt parity + key zeroize + bad padding fail", () => {
    const iv = crypto.randomBytes(16);
    for (const keyLen of [16, 32]) {
      const key = crypto.randomBytes(keyLen);
      for (const plain of [
        Buffer.alloc(0),
        Buffer.from("0123456789abcdef"),
        Buffer.from("Hello Zalo AES-CBC PKCS7 parity test! 1234567890"),
      ]) {
        const expectedCt = refAesCbcEncrypt(key, iv, plain);
        const enc = runHarness(
          ["cbc_enc", key.toString("hex"), iv.toString("hex")],
          plain,
        );
        expect(enc.exitCode).toBe(0);
        expect(enc.stdoutBuf.equals(expectedCt)).toBe(true);

        const dec = runHarness(
          ["cbc_dec", key.toString("hex"), iv.toString("hex")],
          expectedCt,
        );
        expect(dec.exitCode).toBe(0);
        expect(dec.stdoutBuf.equals(plain)).toBe(true);
      }

      // Corrupt last byte -> padding failure (-3 -> exit 3)
      const ct = refAesCbcEncrypt(key, iv, Buffer.from("padding-check"));
      const bad = Buffer.from(ct);
      bad[bad.length - 1] ^= 0xff;
      const badDec = runHarness(
        ["cbc_dec", key.toString("hex"), iv.toString("hex")],
        bad,
      );
      expect(badDec.exitCode).toBe(3);
    }
  });

  test("AES-128-GCM & AES-256-GCM (16-byte IV + 16-byte AAD) parity + tamper rejection + key zeroize", () => {
    const iv16 = crypto.randomBytes(16);
    const aad16 = crypto.randomBytes(16);
    for (const keyLen of [16, 32]) {
      const key = crypto.randomBytes(keyLen);
      const plain = Buffer.from('{"msgs":[{"msgId":"999","content":"Xin chao"}]}');
      const expected = refAesGcmEncrypt16(key, iv16, aad16, plain);

      const enc = runHarness(
        [
          "gcm_enc",
          key.toString("hex"),
          iv16.toString("hex"),
          aad16.toString("hex"),
        ],
        plain,
      );
      expect(enc.exitCode).toBe(0);
      expect(enc.stdoutBuf.equals(expected)).toBe(true);

      const dec = runHarness(
        [
          "gcm_dec",
          key.toString("hex"),
          iv16.toString("hex"),
          aad16.toString("hex"),
        ],
        expected,
      );
      expect(dec.exitCode).toBe(0);
      expect(dec.stdoutBuf.equals(plain)).toBe(true);

      // Tamper ciphertext byte -> must fail with ZCA_ERR_CRYPTO (3)
      const tamperCt = Buffer.from(expected);
      tamperCt[0] ^= 0x01;
      expect(
        runHarness(
          [
            "gcm_dec",
            key.toString("hex"),
            iv16.toString("hex"),
            aad16.toString("hex"),
          ],
          tamperCt,
        ).exitCode,
      ).toBe(3);

      // Tamper AAD -> must fail with 3
      const tamperAad = Buffer.from(aad16);
      tamperAad[5] ^= 0x80;
      expect(
        runHarness(
          [
            "gcm_dec",
            key.toString("hex"),
            iv16.toString("hex"),
            tamperAad.toString("hex"),
          ],
          expected,
        ).exitCode,
      ).toBe(3);

      // Tamper tag -> must fail with 3
      const tamperTag = Buffer.from(expected);
      tamperTag[tamperTag.length - 1] ^= 0x40;
      expect(
        runHarness(
          [
            "gcm_dec",
            key.toString("hex"),
            iv16.toString("hex"),
            aad16.toString("hex"),
          ],
          tamperTag,
        ).exitCode,
      ).toBe(3);
    }
  });

  test("zlib_inflate raw (-15), zlib (15), gzip (31), auto (0), and zip-bomb cap", () => {
    const payload = Buffer.from("zalo-history-payload-".repeat(200), "utf8");
    const rawDef = zlib.deflateRawSync(payload);
    const zlbDef = zlib.deflateSync(payload);
    const gzDef = zlib.gzipSync(payload);

    expect(runHarness(["inflate", "1", "65536"], rawDef).stdoutBuf.equals(payload)).toBe(true);
    expect(runHarness(["inflate", "2", "65536"], zlbDef).stdoutBuf.equals(payload)).toBe(true);
    expect(runHarness(["inflate", "3", "65536"], gzDef).stdoutBuf.equals(payload)).toBe(true);

    // mode=0 auto-detects all 3 formats (1:1 zca-rs zlib_decompress)
    for (const buf of [rawDef, zlbDef, gzDef]) {
      const r = runHarness(["inflate", "0", "65536"], buf);
      expect(r.exitCode).toBe(0);
      expect(r.stdoutBuf.equals(payload)).toBe(true);
    }

    // Zip-bomb cap enforcement: 200 KiB zeros compressed to ~200B, capped at max_out=1024 -> ZCA_ERR_INFLATE (4)
    const bomb = zlib.deflateSync(Buffer.alloc(200 * 1024, 0x41));
    const bombRes = runHarness(["inflate", "2", "1024"], bomb);
    expect(bombRes.exitCode).toBe(4);
  });

  test("encode_aes_b64 & decode_aes_b64 parity (Base64 key, raw key, hex out, URL-encoded ciphertext)", () => {
    const secretKeyB64 = crypto.randomBytes(32).toString("base64");
    const plain = '{"computer_name":"Web","language":"vi","msg":"Xin chào"}';
    const expectedB64 = refEncodeAes(secretKeyB64, Buffer.from(plain, "utf8"));

    const enc = runHarness(["encode_aes", secretKeyB64, "0"], plain);
    expect(enc.exitCode).toBe(0);
    expect(enc.stdout).toBe(expectedB64);

    // Hex output mode
    const encHex = runHarness(["encode_aes", secretKeyB64, "1"], plain);
    expect(encHex.exitCode).toBe(0);
    expect(encHex.stdout).toBe(Buffer.from(expectedB64, "base64").toString("hex"));

    // Decode standard Base64 AND URL-encoded Base64
    const dec1 = runHarness(["decode_aes", secretKeyB64], expectedB64);
    expect(dec1.exitCode).toBe(0);
    expect(dec1.stdout).toBe(plain);

    const dec2 = runHarness(
      ["decode_aes", secretKeyB64],
      encodeURIComponent(expectedB64),
    );
    expect(dec2.exitCode).toBe(0);
    expect(dec2.stdout).toBe(plain);
  });

  test("params_encrypt_v2 1:1 parity with ParamsEncryptor (short IMEI, 69-char UUID IMEI, CSPRNG, zeroize)", () => {
    const vectors = [
      {
        type: 30,
        ts: 1700000000123,
        imei: "short-imei-01",
        ext: "a1b2c3d4",
        json: '{"computer_name":"Web","imei":"short-imei-01","language":"vi","ts":1700000000123}',
      },
      {
        type: 30,
        ts: 1765700000456,
        imei: "11111111-2222-4333-8444-555555555555-0123456789abcdef0123456789abcdef",
        ext: "deadbeef12",
        json: '{"computer_name":"Web","imei":"11111111-2222-4333-8444-555555555555-0123456789abcdef0123456789abcdef","language":"vi","ts":1765700000456}',
      },
    ];
    for (const v of vectors) {
      const ref = refParamsEncryptor(v.type, v.imei, v.ts, v.ext, v.json);
      const r = runHarness(
        ["params_v2", String(v.type), String(v.ts), v.imei, v.ext],
        v.json,
      );
      expect(r.exitCode).toBe(0);
      const [zcid, zcidExt, encKey, paramsB64] = r.stdout.trimEnd().split("\n");
      expect(zcid).toBe(ref.zcid);
      expect(zcidExt).toBe(ref.zcidExt);
      expect(encKey).toBe(ref.encryptKey);
      expect(paramsB64).toBe(ref.paramsB64);
    }

    // CSPRNG zcid_ext mode ("-")
    const imei = "11111111-2222-4333-8444-555555555555-0123456789abcdef0123456789abcdef";
    const json = '{"hello":"world"}';
    const rng = runHarness(["params_v2", "30", "1700000000999", imei, "-"], json);
    expect(rng.exitCode).toBe(0);
    const [zcid, ext, encKey, paramsB64] = rng.stdout.trimEnd().split("\n");
    expect(ext).toMatch(/^[0-9a-f]{6,12}$/);
    const ref = refParamsEncryptor(30, imei, 1700000000999, ext, json);
    expect(zcid).toBe(ref.zcid);
    expect(encKey).toBe(ref.encryptKey);
    expect(paramsB64).toBe(ref.paramsB64);
  });

  test("decrypt_ws_data 1:1 parity across encrypt_type 0, 1, 2, 3 + tamper fail", () => {
    const key = crypto.randomBytes(32);
    const keyB64 = key.toString("base64");
    const iv16 = crypto.randomBytes(16);
    const aad16 = crypto.randomBytes(16);
    const eventJson = '{"data":{"msgs":[{"msgId":"1001","content":"Hello WS!"}]}}';

    // encrypt_type = 0 (plaintext)
    const r0 = runHarness(["ws_decrypt", "0", keyB64], eventJson);
    expect(r0.exitCode).toBe(0);
    expect(r0.stdout).toBe(eventJson);

    // encrypt_type = 1 (base64 + zlib)
    const d1 = zlib.deflateSync(Buffer.from(eventJson, "utf8")).toString("base64");
    const r1 = runHarness(["ws_decrypt", "1", keyB64], d1);
    expect(r1.exitCode).toBe(0);
    expect(r1.stdout).toBe(eventJson);

    // encrypt_type = 2 (url-encoded base64 of iv16 || aad16 || gcm(zlib(json)))
    const zbuf = zlib.deflateSync(Buffer.from(eventJson, "utf8"));
    const ct2 = refAesGcmEncrypt16(key, iv16, aad16, zbuf);
    const d2 = encodeURIComponent(Buffer.concat([iv16, aad16, ct2]).toString("base64"));
    const r2 = runHarness(["ws_decrypt", "2", keyB64], d2);
    expect(r2.exitCode).toBe(0);
    expect(r2.stdout).toBe(eventJson);

    // encrypt_type = 3 (url-encoded base64 of iv16 || aad16 || gcm(raw_json))
    const ct3 = refAesGcmEncrypt16(key, iv16, aad16, Buffer.from(eventJson, "utf8"));
    const d3 = encodeURIComponent(Buffer.concat([iv16, aad16, ct3]).toString("base64"));
    const r3 = runHarness(["ws_decrypt", "3", keyB64], d3);
    expect(r3.exitCode).toBe(0);
    expect(r3.stdout).toBe(eventJson);

    // Tampered encrypt_type = 2 must fail with ZCA_ERR_CRYPTO (3)
    const badBuf = Buffer.concat([iv16, aad16, ct2]);
    badBuf[badBuf.length - 1] ^= 0xff;
    const rBad = runHarness(["ws_decrypt", "2", keyB64], badBuf.toString("base64"));
    expect(rBad.exitCode).toBe(3);
  });
});

describe("M1.2 zca_context session, Cookie Jar, service_map & WS rotation", () => {
  test("session defaults, set/get_field, and reset secret zeroization", () => {
    const r = runHarness(["ctx_fields"]);
    expect(r.exitCode).toBe(0);
    expect(r.stdout.trim()).toBe("OK");
  });

  test("combined Set-Cookie header with Expires commas & quoted values matches zca-rs", () => {
    const hdr =
      'sess_id=id-value; Path=/; Expires=Wed, 18 Mar 2026 10:00:00 GMT, auth_tok=session-value; Domain=.example.test; Path=/; HttpOnly, quoted_ck="a, b=c"; Domain=api.example.test; Path=/v1';
    const r = runHarness(
      ["ctx_cookies", "id.example.test", "api.example.test", "/v1/send"],
      hdr,
    );
    expect(r.exitCode).toBe(0);
    const [countLine, cookieHdr, dumpJson] = r.stdout.trimEnd().split("\n");
    expect(Number(countLine)).toBe(3);
    // api.example.test/v1/send matches auth_tok (.example.test, /) and quoted_ck (api.example.test, /v1), NOT sess_id (id.example.test)
    expect(cookieHdr).toBe('auth_tok=session-value; quoted_ck="a, b=c"');
    const parsed = JSON.parse(dumpJson);
    expect(parsed.map((c: { name: string }) => c.name).sort()).toEqual([
      "auth_tok",
      "quoted_ck",
      "sess_id",
    ]);
  });

  test("cookie_load_json accepts both zca-rs array and zca-js {url, cookies} formats", () => {
    // zca-rs array format
    const rsJson = JSON.stringify([
      { name: "ck_a", value: "val1", domain: ".example.test", path: "/" },
      { name: "ck_b", value: "val2", domain: "chat.example.test", path: "/api" },
      { name: "ck_a", value: "val1_updated", domain: "example.test", path: "/" },
    ]);
    const r1 = runHarness(
      ["ctx_cookie_json", "chat.example.test", "/api/send"],
      rsJson,
    );
    expect(r1.exitCode).toBe(0);
    const [cnt1, hdr1] = r1.stdout.trimEnd().split("\n");
    expect(Number(cnt1)).toBe(2); // ck_a upserted!
    expect(hdr1).toBe("ck_a=val1_updated; ck_b=val2");

    // zca-js {url, cookies} format using "key"
    const jsJson = JSON.stringify({
      url: "https://chat.example.test/",
      cookies: [
        { key: "sid_js", value: "abc123", domain: ".example.test", path: "/" },
        { key: "local_only", value: "xyz", path: "/" },
      ],
    });
    const r2 = runHarness(
      ["ctx_cookie_json", "chat.example.test", "/"],
      jsJson,
    );
    expect(r2.exitCode).toBe(0);
    const [cnt2, hdr2] = r2.stdout.trimEnd().split("\n");
    expect(Number(cnt2)).toBe(2);
    expect(hdr2).toBe("sid_js=abc123; local_only=xyz");
  });

  test("service_map_load_json & ws_next_url round-robin rotation", () => {
    const smapJson = JSON.stringify({
      zpw_service_map_v3: {
        chat: ["https://tt-chat1.example.test"],
        file: ["https://tt-files.example.test"],
        group_poll: ["https://tt-poll.example.test"],
      },
      zpw_ws: [
        "wss://ws1.example.test/ws",
        "wss://ws2.example.test/ws",
      ],
    });
    const r = runHarness(["ctx_smap"], smapJson);
    expect(r.exitCode).toBe(0);
    const lines = r.stdout.trimEnd().split("\n");
    expect(Number(lines[0])).toBe(5); // 3 services + 2 ws
    expect(lines[1]).toBe("https://tt-chat1.example.test");
    expect(lines[2]).toBe("https://tt-files.example.test");
    expect(lines[3]).toBe("https://tt-poll.example.test");
    expect(lines[4]).toBe("https://wpa.chat.zalo.me"); // default login_wpa preserved
    expect(lines[5]).toBe("wss://ws1.example.test/ws");
    expect(lines[6]).toBe("wss://ws2.example.test/ws");
    expect(lines[7]).toBe("wss://ws1.example.test/ws"); // wraps around!
  });
});

describe("M1.3 zca_http loopback HTTP/HTTPS, encrypted requests, cookies & multipart upload", () => {
  let httpServer: http.Server;
  let httpPort = 0;
  let httpsServer: https.Server;
  let httpsPort = 0;
  const sessionKeyB64 = crypto.randomBytes(32).toString("base64");

  beforeAll(async () => {
    const handler = (req: http.IncomingMessage, res: http.ServerResponse) => {
      const chunks: Buffer[] = [];
      req.on("data", (c: Buffer) => chunks.push(c));
      req.on("end", () => {
        const body = Buffer.concat(chunks);
        const urlObj = new URL(req.url || "/", "http://127.0.0.1");

        if (urlObj.pathname === "/redir-rel") {
          res.statusCode = 302;
          res.setHeader("Location", "/account/landing?x=1");
          res.end("");
          return;
        }
        if (urlObj.pathname === "/redir-protorel") {
          res.statusCode = 302;
          res.setHeader("Location", "//127.0.0.1:1/stolen");
          res.end("");
          return;
        }
        if (
          urlObj.pathname === "/raw-echo" ||
          urlObj.pathname.startsWith("/account/") ||
          urlObj.pathname === "/account"
        ) {
          res.setHeader("Set-Cookie", [
            "s_a=alpha; Path=/; Expires=Wed, 18 Mar 2026 10:00:00 GMT",
            "s_b=beta; Path=/; HttpOnly",
          ]);
          res.setHeader("Content-Type", "application/json");
          res.end(
            JSON.stringify({
              method: req.method,
              ua: req.headers["user-agent"],
              origin: req.headers["origin"],
              referer: req.headers["referer"],
              body: body.toString("utf8"),
            }),
          );
          return;
        }

        if (urlObj.pathname === "/api/enc-session") {
          const zpwVer = urlObj.searchParams.get("zpw_ver");
          const zpwType = urlObj.searchParams.get("zpw_type");
          let encParam = urlObj.searchParams.get("params") || "";
          if (req.method === "POST") {
            const form = new URLSearchParams(body.toString("utf8"));
            encParam = form.get("params") || "";
          }
          const key = Buffer.from(sessionKeyB64, "base64");
          const decJson = refAesCbcDecrypt(
            key,
            Buffer.alloc(16, 0),
            Buffer.from(encParam, "base64"),
          ).toString("utf8");
          const respInner = JSON.stringify({
            ok: true,
            echo: JSON.parse(decJson),
            zpwVer,
            zpwType,
            cookie: req.headers["cookie"] || "",
          });
          const encResp = refEncodeAes(
            sessionKeyB64,
            Buffer.from(respInner, "utf8"),
          );
          res.setHeader("Set-Cookie", "resp_ck=ok123; Path=/");
          res.setHeader("Content-Type", "application/json");
          res.end(
            JSON.stringify({
              error_code: 0,
              error_message: "Successful.",
              data: encResp,
            }),
          );
          return;
        }

        if (urlObj.pathname === "/api/enc-zcid") {
          const zcid = urlObj.searchParams.get("zcid") || "";
          const zcidExt = urlObj.searchParams.get("zcid_ext") || "";
          const encVer = urlObj.searchParams.get("enc_ver") || "";
          const paramsB64 = urlObj.searchParams.get("params") || "";
          const signkey = urlObj.searchParams.get("signkey") || "";
          const typeVal = Number(urlObj.searchParams.get("type") || "0");
          const clientVer = Number(urlObj.searchParams.get("client_version") || "0");
          const nretry = urlObj.searchParams.get("nretry");
          // Derive encryptKey identically to zca-js/zca-rs
          const n = refMd5Hex(zcidExt).toUpperCase();
          const nEven = [...n].filter((_, idx) => idx % 2 === 0);
          const zEven = [...zcid].filter((_, idx) => idx % 2 === 0);
          const zOdd = [...zcid].filter((_, idx) => idx % 2 === 1);
          const encKey =
            nEven.slice(0, 8).join("") +
            zEven.slice(0, 12).join("") +
            zOdd.reverse().slice(0, 12).join("");
          const pt = refAesCbcDecrypt(
            Buffer.from(encKey, "utf8"),
            Buffer.alloc(16, 0),
            Buffer.from(paramsB64, "base64"),
          ).toString("utf8");
          // Canonical zca-js v2.2.0 outer signkey over 6 encrypted fields
          const expectedSign = refGetSignKey("getlogininfo", {
            client_version: clientVer,
            enc_ver: encVer,
            params: paramsB64,
            type: typeVal,
            zcid,
            zcid_ext: zcidExt,
          });
          const inner = JSON.stringify({
            encVer,
            typeVal,
            clientVer,
            nretry,
            signValid: signkey === expectedSign,
            echo: JSON.parse(pt),
          });
          const encData = refAesCbcEncrypt(
            Buffer.from(encKey, "utf8"),
            Buffer.alloc(16, 0),
            Buffer.from(inner, "utf8"),
          ).toString("base64");
          res.setHeader("Content-Type", "application/json");
          res.end(JSON.stringify({ error_code: 0, data: encData }));
          return;
        }

        if (urlObj.pathname === "/api/zalo-err") {
          res.setHeader("Content-Type", "application/json");
          res.end(
            JSON.stringify({
              error_code: 216,
              error_message: "Session expired",
              data: "",
            }),
          );
          return;
        }

        if (urlObj.pathname === "/api/upload") {
          const ct = req.headers["content-type"] || "";
          const m = ct.match(/boundary=([^\s;]+)/);
          const boundary = m ? m[1] : "";
          const bodyStr = body.toString("latin1");
          const hasField = bodyStr.includes('name="chunkContent"');
          const hasFile = bodyStr.includes('filename="sample.bin"');
          const headerSep = "\r\n\r\n";
          const startIdx = bodyStr.indexOf(headerSep) + headerSep.length;
          const endMarker = `\r\n--${boundary}--`;
          const endIdx = bodyStr.indexOf(endMarker, startIdx);
          const chunkHex = Buffer.from(
            bodyStr.slice(startIdx, endIdx),
            "latin1",
          ).toString("hex");
          const inner = JSON.stringify({
            hasField,
            hasFile,
            chunkHex,
            finished: 1,
          });
          const encData = refEncodeAes(
            sessionKeyB64,
            Buffer.from(inner, "utf8"),
          );
          res.setHeader("Content-Type", "application/json");
          res.end(JSON.stringify({ error_code: 0, data: encData }));
          return;
        }

        res.statusCode = 404;
        res.end("not found");
      });
    };

    httpServer = http.createServer(handler);
    await new Promise<void>((resolve) =>
      httpServer.listen(0, "127.0.0.1", () => resolve()),
    );
    const addr = httpServer.address();
    httpPort = typeof addr === "object" && addr ? addr.port : 0;

    // Generate ephemeral self-signed cert in tmpDir for loopback HTTPS test
    const keyPem = path.join(tmpDir, "key.pem");
    const certPem = path.join(tmpDir, "cert.pem");
    const sslRes = Bun.spawnSync(
      [
        "openssl",
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-keyout",
        keyPem,
        "-out",
        certPem,
        "-days",
        "1",
        "-nodes",
        "-subj",
        "/CN=127.0.0.1",
      ],
      { stdout: "pipe", stderr: "pipe" },
    );
    if (sslRes.exitCode !== 0) {
      throw new Error("openssl self-signed cert generation failed");
    }
    httpsServer = https.createServer(
      { key: fs.readFileSync(keyPem), cert: fs.readFileSync(certPem) },
      handler,
    );
    await new Promise<void>((resolve) =>
      httpsServer.listen(0, "127.0.0.1", () => resolve()),
    );
    const saddr = httpsServer.address();
    httpsPort = typeof saddr === "object" && saddr ? saddr.port : 0;
  });

  afterAll(async () => {
    await new Promise<void>((resolve) => httpServer.close(() => resolve()));
    await new Promise<void>((resolve) => httpsServer.close(() => resolve()));
  });

  test("rejects plaintext http:// when loopback test flag zcactx.idx[6] == 0 (fail-closed)", async () => {
    const r = await runHarnessAsync([
      "http_raw",
      "1",
      `http://127.0.0.1:${httpPort}/raw-echo`,
      "0",
      "0",
    ]);
    expect(r.exitCode).toBe(0);
    const [rc] = r.stdout.split("\n");
    expect(Number(rc)).toBe(-7); // ZCA_ERR_TLS
  });

  test("request_raw loopback HTTP & HTTPS attach Zalo headers and ingest multiple Set-Cookie headers", async () => {
    for (const baseUrl of [
      `http://127.0.0.1:${httpPort}`,
      `https://127.0.0.1:${httpsPort}`,
    ]) {
      const r = await runHarnessAsync(
        ["http_raw", "2", `${baseUrl}/raw-echo`, "2", "1"],
        '{"ping":1}',
      );
      expect(r.exitCode).toBe(0);
      const lines = r.stdout.split("\n");
      const rc = Number(lines[0]);
      const status = Number(lines[1]);
      const cookies = JSON.parse(lines[2]);
      const body = JSON.parse(lines.slice(3).join("\n"));
      expect(rc).toBeGreaterThan(0);
      expect(status).toBe(200);
      expect(body.method).toBe("POST");
      expect(body.ua).toBe("ZcaRlTestAgent/1.0");
      expect(body.origin).toBe("https://chat.zalo.me");
      expect(body.referer).toBe("https://chat.zalo.me/");
      expect(body.body).toBe('{"ping":1}');
      expect(cookies.map((c: { name: string }) => c.name).sort()).toEqual([
        "s_a",
        "s_b",
      ]);
    }
  });

  test("RS #418: Origin/Referer https://id.zalo.me on /account/* (loopback), chat.zalo.me elsewhere", async () => {
    for (const baseUrl of [
      `http://127.0.0.1:${httpPort}`,
      `https://127.0.0.1:${httpsPort}`,
    ]) {
      for (const p of ["/account/login?x=1", "/account?continue=a"]) {
        const r = await runHarnessAsync(
          ["http_raw", "1", `${baseUrl}${p}`, "2", "1"],
        );
        expect(r.exitCode).toBe(0);
        const lines = r.stdout.split("\n");
        expect(Number(lines[1])).toBe(200);
        const body = JSON.parse(lines.slice(3).join("\n"));
        expect(body.origin).toBe("https://id.zalo.me");
        expect(body.referer).toBe(
          "https://id.zalo.me/account?continue=https%3A%2F%2Fchat.zalo.me%2F",
        );
      }
      const r2 = await runHarnessAsync(
        ["http_raw", "1", `${baseUrl}/raw-echo`, "2", "1"],
      );
      const b2 = JSON.parse(r2.stdout.split("\n").slice(3).join("\n"));
      expect(b2.origin).toBe("https://chat.zalo.me");
      expect(b2.referer).toBe("https://chat.zalo.me/");
    }
  });

  test("RS #418: relative Location redirect is followed; //host protocol-relative is refused", async () => {
    const r = await runHarnessAsync([
      "http_raw",
      "1",
      `http://127.0.0.1:${httpPort}/redir-rel`,
      "2",
      "1",
    ]);
    expect(r.exitCode).toBe(0);
    const lines = r.stdout.split("\n");
    expect(Number(lines[1])).toBe(200);
    const body = JSON.parse(lines.slice(3).join("\n"));
    expect(body.origin).toBe("https://id.zalo.me");

    const r2 = await runHarnessAsync([
      "http_raw",
      "1",
      `http://127.0.0.1:${httpPort}/redir-protorel`,
      "2",
      "1",
    ]);
    expect(r2.exitCode).toBe(0);
    expect(Number(r2.stdout.split("\n")[0])).toBeLessThan(0);
  });

  test("request_encrypted session secret_key (GET & POST over HTTPS), cookie round-trip & key zeroize", async () => {
    const payload = { msg: "Hello Zalo HTTPS", threadId: "987654321" };
    for (const method of ["1", "2"]) {
      const r = await runHarnessAsync(
        [
          "http_enc",
          method,
          `https://127.0.0.1:${httpsPort}/api/enc-session`,
          "0",
          sessionKeyB64,
          "-",
          "-",
          "pre_ck=hello_jar; Path=/",
        ],
        JSON.stringify(payload),
      );
      expect(r.exitCode).toBe(0);
      const lines = r.stdout.split("\n");
      const rc = Number(lines[0]);
      const status = Number(lines[1]);
      const zaloEc = Number(lines[2]);
      const cookies = JSON.parse(lines[3]);
      const body = JSON.parse(lines.slice(4).join("\n"));
      expect(rc).toBeGreaterThan(0);
      expect(status).toBe(200);
      expect(zaloEc).toBe(0);
      expect(body.ok).toBe(true);
      expect(body.echo).toEqual(payload);
      expect(body.zpwVer).toBe("645");
      expect(body.zpwType).toBe("30");
      expect(body.cookie).toContain("pre_ck=hello_jar");
      expect(cookies.some((c: { name: string }) => c.name === "resp_ck")).toBe(
        true,
      );
    }
  });

  test("request_encrypted zcid ParamsEncryptor v2 + signkey (flags=0x03) over HTTPS + key zeroize", async () => {
    const imei =
      "11111111-2222-4333-8444-555555555555-0123456789abcdef0123456789abcdef";
    const payload = { computer_name: "Web", imei, language: "vi" };
    const r = await runHarnessAsync(
      [
        "http_enc",
        "1",
        `https://127.0.0.1:${httpsPort}/api/enc-zcid`,
        "3",
        "-",
        imei,
        "getlogininfo",
        "-",
      ],
      JSON.stringify(payload),
    );
    expect(r.exitCode).toBe(0);
    const lines = r.stdout.split("\n");
    const rc = Number(lines[0]);
    const status = Number(lines[1]);
    const zaloEc = Number(lines[2]);
    const body = JSON.parse(lines.slice(4).join("\n"));
    expect(rc).toBeGreaterThan(0);
    expect(status).toBe(200);
    expect(zaloEc).toBe(0);
    expect(body.encVer).toBe("v2");
    expect(body.signValid).toBe(true);
    expect(body.echo).toEqual(payload);
  });

  test("request_encrypted surfaces Zalo error_code != 0 as ZCA_ERR_API (-9)", async () => {
    const r = await runHarnessAsync(
      [
        "http_enc",
        "1",
        `http://127.0.0.1:${httpPort}/api/zalo-err`,
        "0",
        sessionKeyB64,
        "-",
        "-",
        "-",
      ],
      '{"a":1}',
    );
    expect(r.exitCode).toBe(0);
    const lines = r.stdout.split("\n");
    expect(Number(lines[0])).toBe(-9); // ZCA_ERR_API
    expect(Number(lines[1])).toBe(200);
    expect(Number(lines[2])).toBe(216); // zcah.meta[1] = zalo_error_code
  });

  test("upload_chunk_multipart sends exact binary chunk (incl. NUL & 0xFF) & decrypts response", async () => {
    const chunk = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x00, 0x0d, 0x0a, 0xff, 0x42, 0x00, 0x99]);
    const r = await runHarnessAsync(
      [
        "http_upload",
        `https://127.0.0.1:${httpsPort}/api/upload`,
        "chunkContent",
        "sample.bin",
        sessionKeyB64,
      ],
      chunk,
    );
    expect(r.exitCode).toBe(0);
    const lines = r.stdout.split("\n");
    const rc = Number(lines[0]);
    const status = Number(lines[1]);
    const zaloEc = Number(lines[2]);
    const body = JSON.parse(lines.slice(3).join("\n"));
    expect(rc).toBeGreaterThan(0);
    expect(status).toBe(200);
    expect(zaloEc).toBe(0);
    expect(body.hasField).toBe(true);
    expect(body.hasFile).toBe(true);
    expect(body.chunkHex).toBe(chunk.toString("hex"));
    expect(body.finished).toBe(1);
  });
});
