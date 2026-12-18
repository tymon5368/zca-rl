import { describe, test, expect, beforeAll, afterAll } from "bun:test";
import { spawnSync } from "node:child_process";
import { createCipheriv, createHash, randomBytes } from "node:crypto";
import { deflateSync } from "node:zlib";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join, resolve } from "node:path";

const REPO_ROOT = resolve(import.meta.dir, "..");
let tmpDir = "";
let harnessBin = "";

function findRulBin(): string {
  if (process.env.RUL_BIN && existsSync(process.env.RUL_BIN)) {
    return process.env.RUL_BIN;
  }
  const which = spawnSync("which", ["rul"], { encoding: "utf8" });
  if (which.status === 0 && which.stdout.trim()) {
    return which.stdout.trim();
  }
  const cargoBin = join(homedir(), ".cargo", "bin", "rul");
  if (existsSync(cargoBin)) return cargoBin;
  throw new Error("rul toolchain binary not found; set RUL_BIN");
}

function findStdlibDir(): string {
  const candidates = [
    process.env.RUL_STDLIB_DIR,
    resolve(REPO_ROOT, "..", "rul", "stdlib"),
    join(homedir(), "Project", "rul", "stdlib"),
  ].filter((p): p is string => Boolean(p));
  for (const dir of candidates) {
    if (existsSync(join(dir, "ws_frame.rul")) && existsSync(join(dir, "tls.rul"))) {
      return dir;
    }
  }
  throw new Error("Rul stdlib directory not found; set RUL_STDLIB_DIR");
}

async function runHarness(args: string[]): Promise<{ status: number; stdout: string; stderr: string }> {
  const proc = Bun.spawn([harnessBin, ...args], {
    stdout: "pipe",
    stderr: "pipe",
  });
  const [stdout, stderr, status] = await Promise.all([
    new Response(proc.stdout).text(),
    new Response(proc.stderr).text(),
    proc.exited,
  ]);
  return { status, stdout, stderr };
}

function encodeZaloFrame(version: number, cmd: number, subCmd: number, payload: unknown): Buffer {
  const body = Buffer.from(JSON.stringify(payload), "utf8");
  const hdr = Buffer.alloc(4);
  hdr[0] = version & 0xff;
  hdr[1] = cmd & 0xff;
  hdr[2] = (cmd >> 8) & 0xff;
  hdr[3] = subCmd & 0xff;
  return Buffer.concat([hdr, body]);
}

function decodeZaloFrame(buf: Buffer): { version: number; cmd: number; subCmd: number; json: any } {
  const version = buf[0]!;
  const cmd = buf[1]! | (buf[2]! << 8);
  const subCmd = buf[3]!;
  const json = JSON.parse(buf.subarray(4).toString("utf8"));
  return { version, cmd, subCmd, json };
}

function deriveParamsEncryptKey(zcid: string, zcidExt: string): Buffer {
  const n = createHash("md5").update(zcidExt).digest("hex").toUpperCase();
  const nEven = [...n].filter((_, idx) => idx % 2 === 0);
  const zEven = [...zcid].filter((_, idx) => idx % 2 === 0);
  const zOdd = [...zcid].filter((_, idx) => idx % 2 === 1);
  const keyStr =
    nEven.slice(0, 8).join("") +
    zEven.slice(0, 12).join("") +
    zOdd.reverse().slice(0, 12).join("");
  return Buffer.from(keyStr, "utf8");
}

function encryptLoginResp(zcid: string, zcidExt: string, innerObj: unknown): string {
  const key = deriveParamsEncryptKey(zcid, zcidExt);
  const iv = Buffer.alloc(16, 0);
  const cipher = createCipheriv("aes-256-cbc", key, iv);
  const pt = Buffer.from(JSON.stringify(innerObj), "utf8");
  return Buffer.concat([cipher.update(pt), cipher.final()]).toString("base64");
}

function makeEncryptedWsPayload(
  encType: 0 | 1 | 2 | 3,
  keyBytes: Buffer,
  innerObj: unknown,
): { encrypt: number; data: string } {
  const plainUtf8 = Buffer.from(JSON.stringify(innerObj), "utf8");
  if (encType === 0) {
    return { encrypt: 0, data: plainUtf8.toString("utf8") };
  }
  if (encType === 1) {
    const deflated = deflateSync(plainUtf8);
    return { encrypt: 1, data: deflated.toString("base64") };
  }
  // Real zca-js v2.2.0 & zca-rs v0.1.0 protocol:
  // encType === 2: URL-encoded Base64(16B IV || 16B AAD || AES-GCM(deflate(plain)) || 16B tag)
  // encType === 3: URL-encoded Base64(16B IV || 16B AAD || AES-GCM(plain) || 16B tag)
  const payload = encType === 2 ? deflateSync(plainUtf8) : plainUtf8;
  const iv = randomBytes(16);
  const aad = randomBytes(16);
  const cipher = createCipheriv("aes-256-gcm", keyBytes, iv);
  cipher.setAAD(aad);
  const ct = Buffer.concat([cipher.update(payload), cipher.final()]);
  const tag = cipher.getAuthTag();
  const raw = Buffer.concat([iv, aad, ct, tag]).toString("base64");
  return { encrypt: encType, data: encodeURIComponent(raw) };
}

beforeAll(() => {
  const rul = findRulBin();
  const stdlib = findStdlibDir();
  tmpDir = mkdtempSync(join(tmpdir(), "zca-rl-m6-"));
  const rlPath = join(tmpDir, "m6_harness.rl");
  harnessBin = join(tmpDir, "m6_harness");

  // Verify M2 modules independently first
  for (const mod of ["src/zca_auth.rul", "src/zca_ws.rul"]) {
    const chk = spawnSync(rul, ["check", "--module", join(REPO_ROOT, mod)], { encoding: "utf8" });
    if (chk.status !== 0) {
      throw new Error(`rul check --module ${mod} failed:\n${chk.stdout}\n${chk.stderr}`);
    }
  }

  // Link real stdlib + real M1 (0 stubs) + real M2 + harness
  const linkArgs = [
    "link",
    "-O",
    join(stdlib, "io.rul"),
    join(stdlib, "hex.rul"),
    join(stdlib, "base64.rul"),
    join(stdlib, "json_tape.rul"),
    join(stdlib, "tls.rul"),
    join(stdlib, "http_client.rul"),
    join(stdlib, "ws_frame.rul"),
    join(REPO_ROOT, "src/zca_crypto.rul"),
    join(REPO_ROOT, "src/zca_context.rul"),
    join(REPO_ROOT, "src/zca_http.rul"),
    join(REPO_ROOT, "src/zca_auth.rul"),
    join(REPO_ROOT, "src/zca_ws.rul"),
    join(REPO_ROOT, "tests/stubs/m2_harness.rul"),
    "-o",
    rlPath,
    "--entry",
    "m2_harness::main",
  ];
  const lnk = spawnSync(rul, linkArgs, { encoding: "utf8" });
  if (lnk.status !== 0) {
    throw new Error(`rul link failed:\n${lnk.stdout}\n${lnk.stderr}`);
  }
  const bld = spawnSync(rul, ["build", rlPath, "-o", harnessBin], { encoding: "utf8" });
  if (bld.status !== 0) {
    throw new Error(`rul build failed:\n${bld.stdout}\n${bld.stderr}`);
  }
});

afterAll(() => {
  if (tmpDir) {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});


// ==========================================================================================================
// RS #434: zca-js v2.4.0 parity — dynamic apiVersion, pre/post getServerInfo, loginQR v2.4.0
// ==========================================================================================================
const CONT = "continue=https%3A%2F%2Fchat.zalo.me%2F";
const signOf = (type: string, params: Record<string, string>) => {
  let raw = `zsecure${type}`;
  for (const k of Object.keys(params).sort()) raw += params[k];
  return createHash("md5").update(raw, "utf8").digest("hex");
};
const lineOf = (stdout: string, prefix: string) => stdout.split("\n").find((l) => l.startsWith(prefix)) ?? "";
const pollsOf = (stdout: string) =>
  stdout
    .split("\n")
    .filter((l) => l.startsWith("POLL rc="))
    .map((l) => {
      const m = l.match(/^POLL rc=(-?\d+) ?(.*)$/)!;
      let json: any = null;
      try {
        json = m[2] ? JSON.parse(m[2]) : null;
      } catch {}
      return { rc: Number(m[1]), json };
    });

type Opts = {
  rootStatus?: number;
  rootHtml?: string;
  bundleJs?: string;
  bundleName?: string; // value of window.__ZaBUNDLENAME__
  scan?: (n: number, body: string) => Response | null; // override waiting-scan reply
  confirm?: (n: number, body: string) => Response | null;
  confirmUrl?: string | null; // data.url in the waiting-confirm success reply
  userinfo?: Response | null; // null => 404
  serverInfoData?: any;
  serverInfoRaw?: string;
  loginPage?: string;
};

function v240Server(o: Opts = {}) {
  const log = {
    paths: [] as string[],
    generateBody: "",
    logininfoBody: "",
    verifyClient: 0,
    scanBodies: [] as string[],
    confirmBodies: [] as string[],
    checksessionUrls: [] as string[],
    userinfoReferer: [] as string[],
    root: 0,
    bundle: 0,
    pre: [] as Record<string, string>[],
    post: [] as Record<string, string>[],
    preCookies: [] as string[],
    preSignOk: [] as boolean[],
    postSignOk: [] as boolean[],
  };
  let scanN = 0;
  let confirmN = 0;
  const server = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    async fetch(req) {
      const url = new URL(req.url);
      log.paths.push(url.pathname);
      if (url.pathname === "/") {
        log.root++;
        if (o.rootStatus && o.rootStatus !== 200) return new Response("err", { status: o.rootStatus });
        if (o.rootHtml !== undefined) return new Response(o.rootHtml, { headers: { "content-type": "text/html" } });
        const bn = o.bundleName ?? "embed";
        return new Response(
          `<html><head><script>window.__ZaBUNDLENAME__ = "${bn}";</script>` +
            `<script src="https://zalo-chat-static.zadn.vn/v1/lazy/vendor.aaaa11.js"></script>` +
            `<script src="https://zalo-chat-static.zadn.vn/v1/lazy/default-embed-render.bbbb22.js"></script>` +
            `<script src="https://evil.example.com/x.js"></script></head></html>`,
          { headers: { "content-type": "text/html" } },
        );
      }
      if (url.pathname === "/v1/lazy/default-embed-render.bbbb22.js" || url.pathname === "/v1/lazy/ok.js") {
        log.bundle++;
        return new Response(o.bundleJs ?? `var a={apiVersion:700,apiType:"embed"===__ZaBUNDLENAME__?31:30,x:1};`, { headers: { "content-type": "application/javascript" } });
      }
      if (url.pathname.startsWith("/v1/lazy/")) return new Response(`var b={};`);
      if (url.pathname === "/account") return new Response(o.loginPage ?? `<html><script src="https://stc-zlogin.zdn.vn/main-2.4.9.js"></script></html>`, { headers: { "content-type": "text/html" } });
      if (url.pathname === "/account/logininfo") {
        log.logininfoBody = await req.text();
        return Response.json({ error_code: 0, data: {} });
      }
      if (url.pathname === "/account/verify-client") {
        log.verifyClient++;
        return Response.json({ error_code: 0, data: {} });
      }
      if (url.pathname === "/account/authen/qr/generate") {
        log.generateBody = await req.text();
        return Response.json({ error_code: 0, data: { code: "QR1", image: "data:image/png;base64,iVBORw0KGgoAAAANSUhEUg==", token: "tok1" } });
      }
      if (url.pathname === "/account/authen/qr/waiting-scan") {
        const body = await req.text();
        log.scanBodies.push(body);
        scanN++;
        const ov = o.scan?.(scanN, body);
        if (ov) return ov;
        return Response.json({ error_code: 0, data: { avatar: "https://cdn.example.invalid/a.jpg", display_name: "Bob" } });
      }
      if (url.pathname === "/account/authen/qr/waiting-confirm") {
        const body = await req.text();
        log.confirmBodies.push(body);
        confirmN++;
        const ov = o.confirm?.(confirmN, body);
        if (ov) return ov;
        return Response.json({ error_code: 0, data: o.confirmUrl ? { url: o.confirmUrl } : null });
      }
      if (url.pathname === "/account/checksession") {
        log.checksessionUrls.push(url.pathname + url.search);
        return new Response("", { status: 200, headers: { "set-cookie": "zpw_sek=sess_v240; Path=/" } });
      }
      if (url.pathname === "/jr/userinfo") {
        log.userinfoReferer.push(req.headers.get("referer") ?? "");
        return o.userinfo ?? new Response("nf", { status: 404 });
      }
      if (url.pathname === "/api/login/getLoginInfo") {
        const zcid = url.searchParams.get("zcid") ?? "";
        const ext = url.searchParams.get("zcid_ext") ?? "";
        return Response.json({
          error_code: 0,
          data: encryptLoginResp(zcid, ext, { uid: "777", zpw_enk: "MOCK_ENK_V240", viewerkey: "VK_ABC", zpw_service_map_v3: { chat: ["https://tt-chat1-wpa.chat.zalo.me"] }, zpw_ws: ["wss://ws1.example.invalid"] }),
        });
      }
      if (url.pathname === "/api/login/getServerInfo") {
        const params: Record<string, string> = {};
        for (const [k, v] of url.searchParams.entries()) if (k !== "signkey") params[k] = v;
        const ok = url.searchParams.get("signkey") === signOf("getserverinfo", params);
        const isPost = url.searchParams.has("floatMenuPos");
        if (isPost) {
          log.post.push(params);
          log.postSignOk.push(ok);
        } else {
          log.pre.push(params);
          log.preCookies.push(req.headers.get("cookie") ?? "");
          log.preSignOk.push(ok);
        }
        if (!ok) return Response.json({ error_code: 18022, error_message: "Invalid Signature", data: null });
        if (o.serverInfoRaw !== undefined) {
          return new Response(o.serverInfoRaw, { headers: { "content-type": "application/json" } });
        }
        return Response.json({
          error_code: 0,
          data: o.serverInfoData ?? {
            setttings: {
              features: {
                dr_config: { supportMaintenance: 0, bucketId: 3 },
                socket: { ping_interval: 15000, close_and_retry_codes: [3010, 3011], rotate_error_codes: [3020] },
                sharefile: { chunk_size_file: 1048576 },
              },
            },
            extra_ver: { phiên: 1 },
          },
        });
      }
      return new Response("not found", { status: 404 });
    },
  });
  return { server, log };
}

describe("RS #434 zca-js v2.4.0 parity: apiVersion detect + pre/post getServerInfo + loginQR", () => {
  test("A. happy path: live apiVersion/apiType, pre+post getServerInfo (signkey, sp_mtn/bkt, viewerKey), settings parsed, cliGenQR=0, no verify-client, data.url, jr/userinfo", async () => {
    const { server, log } = v240Server({ confirmUrl: "/account/checksession?from=confirm", userinfo: Response.json({ error_code: 0, data: { logged: true } }) });
    try {
      const res = await runHarness(["qr_full", `http://127.0.0.1:${server.port}`]);
      expect(res.status).toBe(0);
      const polls = pollsOf(res.stdout);
      expect(polls.at(-1)!.rc).toBe(4);
      // loginQR v2.4.0
      expect(log.generateBody).toContain("cliGenQR=0");
      expect(log.generateBody).toContain(CONT);
      expect(log.logininfoBody).toContain(CONT);
      expect(log.scanBodies[0]).toContain(CONT);
      expect(log.confirmBodies[0]).toContain(CONT);
      expect(log.verifyClient).toBe(0);
      // dynamic checkSession URL (relative /account/... allowed) + userinfo
      expect(log.checksessionUrls).toEqual(["/account/checksession?from=confirm"]);
      expect(log.userinfoReferer[0]).toBe("https://chat.zalo.me/");
      // apiVersion detection: one root GET + one bundle GET (only the zalo-chat-static candidates; evil host never fetched)
      expect(log.root).toBe(1);
      expect(log.bundle).toBe(1);
      // pre-session getServerInfo: anonymous, signed, defaults sp_mtn/bkt -1, no floatMenuPos
      expect(log.pre.length).toBe(1);
      const pre = log.pre[0]!;
      expect(pre.type).toBe("31");
      expect(pre.client_version).toBe("700");
      expect(pre.computer_name).toBe("Web");
      expect(pre.sp_mtn).toBe("-1");
      expect(pre.bkt).toBe("-1");
      expect(pre.imei?.length).toBeGreaterThan(8);
      expect(pre.zpw_ver).toBeUndefined();
      expect(log.preSignOk).toEqual([true]);
      // post-login getServerInfo: floatMenuPos=null + sp_mtn/bkt from pre result, signed over all params
      expect(log.post.length).toBe(1);
      const post = log.post[0]!;
      expect(post.floatMenuPos).toBe("null");
      expect(post.sp_mtn).toBe("0");
      expect(post.bkt).toBe("3");
      expect(post.type).toBe("31");
      expect(post.client_version).toBe("700");
      expect(post.viewerKey).toBeUndefined();
      expect(log.postSignOk).toEqual([true]);
      // settings from getServerInfo
      const ctx = lineOf(res.stdout, "CTX ");
      expect(ctx).toContain("zpw_ver=700");
      const set = lineOf(res.stdout, "SET ");
      expect(set).toContain("ping=15000");
      expect(set).toContain("chunk=1048576");
      expect(set).toContain("nretry=2 retry0=3010");
      expect(set).toContain("nrotate=1 rotate0=3020");
      expect(set).toContain("type=31");
      expect(set).toContain("vklen=6"); // loginInfo.viewerkey remembered for the next pre-session call
      expect(res.stdout).not.toContain("MOCK_ENK_V240");
      expect(res.stdout).not.toContain("sess_v240");
    } finally {
      server.stop(true);
    }
  }, 60000);

  test("B. apiVersion fallback: root 500 / bundle without a positive apiVersion / bundle name 'WEB' -> 695/30, login still succeeds", async () => {
    for (const [name, o] of [
      ["root 500", { rootStatus: 500 }],
      ["apiVersion:0", { bundleJs: `var a={apiVersion:0,apiType:"embed"===__ZaBUNDLENAME__?31:30};` }],
      ["non-embed bundle name", { bundleName: "WEB", bundleJs: `var a={apiVersion:701,apiType:"embed"===__ZaBUNDLENAME__?31:30};` }],
    ] as Array<[string, Opts]>) {
      const { server, log } = v240Server(o);
      try {
        const res = await runHarness(["qr_full", `http://127.0.0.1:${server.port}`]);
        expect(res.status).toBe(0);
        expect(pollsOf(res.stdout).at(-1)!.rc).toBe(4);
        const ctx = lineOf(res.stdout, "CTX ");
        if (name === "non-embed bundle name") {
          expect(ctx).toContain("zpw_ver=701");
          expect(lineOf(res.stdout, "SET ")).toContain("type=30");
        } else {
          expect(ctx).toContain("zpw_ver=695");
          expect(lineOf(res.stdout, "SET ")).toContain("type=30");
        }
        expect(log.pre.length).toBe(1);
      } finally {
        server.stop(true);
      }
    }
  }, 120000);

  test("C. checkSession data.url SSRF guard: foreign / look-alike hosts and odd paths fall back to the default URL", async () => {
    const bad = [
      "https://evil.example.com/account/checksession?from=evil",
      "https://zalo.me.evil.com/account/checksession?from=evil",
      "https://evilzalo.me/account/checksession?from=evil",
      "https://user@id.zalo.me.evil.com/account/checksession?from=evil",
      "//evil.com/account/checksession?from=evil",
      "/other/path?from=evil",
      "ftp://id.zalo.me/account/checksession?from=evil",
      "https://id.zalo.me/account/checksession?from=evil\r\nX: y",
    ];
    for (const u of bad) {
      const { server, log } = v240Server({ confirmUrl: u });
      try {
        const res = await runHarness(["qr_full", `http://127.0.0.1:${server.port}`]);
        expect(pollsOf(res.stdout).at(-1)!.rc).toBe(4);
        expect(log.checksessionUrls.length).toBe(1);
        expect(log.checksessionUrls[0]).not.toContain("from=evil");
        expect(log.checksessionUrls[0]).toContain("continue=https%3A%2F%2Fchat.zalo.me%2Findex.html");
      } finally {
        server.stop(true);
      }
    }
    // allowed: absolute https://*.zalo.me (mock rewrites the host)
    const { server, log } = v240Server({ confirmUrl: "https://id.zalo.me/account/checksession?from=abs" });
    try {
      const res = await runHarness(["qr_full", `http://127.0.0.1:${server.port}`]);
      expect(pollsOf(res.stdout).at(-1)!.rc).toBe(4);
      expect(log.checksessionUrls).toEqual(["/account/checksession?from=abs"]);
    } finally {
      server.stop(true);
    }
  }, 120000);

  test("D. jr/userinfo: logged:true ok, 404/unparseable ignored, explicit logged:false fails the login", async () => {
    {
      const { server } = v240Server({ userinfo: Response.json({ error_code: 0, data: { logged: true } }) });
      try {
        const res = await runHarness(["qr_full", `http://127.0.0.1:${server.port}`]);
        expect(pollsOf(res.stdout).at(-1)!.rc).toBe(4);
      } finally {
        server.stop(true);
      }
    }
    {
      const { server } = v240Server({ userinfo: new Response("<html>", { status: 200 }) });
      try {
        const res = await runHarness(["qr_full", `http://127.0.0.1:${server.port}`]);
        expect(pollsOf(res.stdout).at(-1)!.rc).toBe(4);
      } finally {
        server.stop(true);
      }
    }
    {
      const { server, log } = v240Server({ userinfo: Response.json({ error_code: 0, data: { logged: false } }) });
      try {
        const res = await runHarness(["qr_full", `http://127.0.0.1:${server.port}`]);
        const last = pollsOf(res.stdout).at(-1)!;
        expect(last.rc).toBeLessThan(0);
        expect(log.post.length).toBe(0); // never reached getLoginInfo/getServerInfo
      } finally {
        server.stop(true);
      }
    }
  }, 120000);

  test("E. 2-layer QR: waiting-scan data.status=4 refreshes code/token/image (second_scan) and keeps polling with the new code", async () => {
    const { server, log } = v240Server({
      scan: (n) => {
        if (n === 1) return Response.json({ error_code: 0, data: { status: 4, code: "QR2+x/y", token: "tok2", image: "data:image/png;base64,QUJDREVGRw==" } });
        return null;
      },
    });
    try {
      const res = await runHarness(["qr_full", `http://127.0.0.1:${server.port}`]);
      const polls = pollsOf(res.stdout);
      expect(polls[0]!.rc).toBe(2); // stays QR_GENERATED
      expect(polls[0]!.json.second_scan).toBe(true);
      expect(polls[0]!.json.code).toBe("QR2+x/y");
      expect(polls[0]!.json.imageBase64).toBe("QUJDREVGRw=="); // data: prefix stripped
      expect(polls[0]!.json.state).toBe("Generated");
      expect(polls[0]!.json.token).toBeUndefined(); // token never leaves the module
      expect(log.scanBodies[0]).toContain("code=QR1");
      expect(log.scanBodies[1]).toContain("code=QR2%2Bx%2Fy"); // next poll uses the NEW code
      expect(polls.at(-1)!.rc).toBe(4);
    } finally {
      server.stop(true);
    }
  }, 60000);

  test("F. waiting-scan data.status=5 is a clear error (no Scanned state); malformed status=4 payload is rejected without partial commit", async () => {
    {
      const { server } = v240Server({ scan: () => Response.json({ error_code: 0, data: { status: 5 } }) });
      try {
        const res = await runHarness(["qr_full", `http://127.0.0.1:${server.port}`]);
        const polls = pollsOf(res.stdout);
        expect(polls[0]!.rc).toBeLessThan(0);
        expect(res.stdout).not.toContain('"state":"Scanned"');
      } finally {
        server.stop(true);
      }
    }
    {
      const { server } = v240Server({ scan: () => Response.json({ error_code: 0, data: { status: 4, code: "QRX", image: "data:image/png;base64,QQ==" } }) }); // no token
      try {
        const res = await runHarness(["qr_full", `http://127.0.0.1:${server.port}`]);
        expect(pollsOf(res.stdout)[0]!.rc).toBeLessThan(0);
      } finally {
        server.stop(true);
      }
    }
  }, 120000);

  test("G. HTTP 502/504 on waiting-scan and waiting-confirm keep polling like error_code 8", async () => {
    const { server } = v240Server({
      scan: (n) => (n === 1 ? new Response("bad gateway", { status: 502 }) : n === 2 ? new Response("gw timeout", { status: 504 }) : null),
      confirm: (n) => (n === 1 ? new Response("bad gateway", { status: 502 }) : n === 2 ? new Response("gw timeout", { status: 504 }) : null),
    });
    try {
      const res = await runHarness(["qr_full", `http://127.0.0.1:${server.port}`]);
      const polls = pollsOf(res.stdout);
      expect(polls.at(-1)!.rc).toBe(4);
      expect(polls.filter((p) => p.rc < 0).length).toBe(0);
      expect(polls.length).toBeGreaterThanOrEqual(6);
    } finally {
      server.stop(true);
    }
  }, 60000);

  test("H. [B1] <script src> SSRF guard blocks foreign domains, userinfo @, ports, ?/# in authority, backslash & control chars; allows .zadn.vn/.zdn.vn/.zalo.me", async () => {
    const evilScripts = [
      "https://zalo-chat-static.evil.com/v1/lazy/default-embed-render.bbbb22.js",
      "https://zalo-chat-static.zadn.vn.evil.com/v1/lazy/default-embed-render.bbbb22.js",
      "https://zalo-chat-static.evilzadn.vn/v1/lazy/default-embed-render.bbbb22.js",
      "https://zalo-chat-static.zadn.vn@evil.com/v1/lazy/default-embed-render.bbbb22.js",
      "https://zalo-chat-static.zadn.vn:8443/v1/lazy/default-embed-render.bbbb22.js",
      "https://zalo-chat-static.zadn.vn?x=/v1/lazy/default-embed-render.bbbb22.js",
      "https://zalo-chat-static.zadn.vn#x=/v1/lazy/default-embed-render.bbbb22.js",
      "https://zalo-chat-static.zadn.vn\\@evil.com/v1/lazy/default-embed-render.bbbb22.js",
      "https://zalo-chat-static.zadn.vn/v1/lazy/bad\tctrl.js",
      "https://zalo-chat-static.zadn.vn/v1/lazy/bad\ncrlf.js",
      "https://zalo-chat-static.zadn.vn/v1/lazy/bad space.js",
      "https://zalo-chat-static.zadn.vn/v1/lazy/bad\x7fdel.js",
      "https://zalo-chat-static.zadn.vn.js",
    ];
    const html = `<html><head>${evilScripts.map((u) => `<script src="${u}"></script>`).join("")}</head></html>`;
    {
      const { server, log } = v240Server({ rootHtml: html });
      try {
        const res = await runHarness(["qr_full", `http://127.0.0.1:${server.port}`]);
        expect(res.status).toBe(0);
        expect(pollsOf(res.stdout).at(-1)!.rc).toBe(4);
        expect(log.bundle).toBe(0);
        expect(log.paths.filter((p) => p.includes("/v1/lazy/"))).toEqual([]);
        expect(lineOf(res.stdout, "CTX ")).toContain("zpw_ver=695");
        expect(lineOf(res.stdout, "SET ")).toContain("type=30");
      } finally {
        server.stop(true);
      }
    }
    // Allowed hosts: .zdn.vn, .zalo.me, case-insensitive .zadn.vn
    for (const goodUrl of [
      "https://zalo-chat-static.zdn.vn/v1/lazy/ok.js",
      "https://zalo-chat-static.zalo.me/v1/lazy/ok.js",
      "HTTPS://ZALO-CHAT-STATIC.ZADN.VN/v1/lazy/ok.js",
    ]) {
      const { server, log } = v240Server({ rootHtml: `<html><script src="${goodUrl}"></script></html>` });
      try {
        const res = await runHarness(["qr_full", `http://127.0.0.1:${server.port}`]);
        expect(pollsOf(res.stdout).at(-1)!.rc).toBe(4);
        expect(log.bundle).toBe(1);
        expect(lineOf(res.stdout, "CTX ")).toContain("zpw_ver=700");
      } finally {
        server.stop(true);
      }
    }
  }, 120000);

  test("I. [B2] getServerInfo rejects boolean true->1 and out-of-range chunk_size_file (0, -1, 1, 65535, 8388609, 1 TiB, i64::MAX); accepts [65536..8388608]", async () => {
    const badRaws = [
      `{"error_code":0,"data":{"setttings":{"features":{"socket":{"ping_interval":true},"sharefile":{"chunk_size_file":true}}}}}`,
      `{"error_code":0,"data":{"setttings":{"features":{"sharefile":{"chunk_size_file":0}}}}}`,
      `{"error_code":0,"data":{"setttings":{"features":{"sharefile":{"chunk_size_file":-1}}}}}`,
      `{"error_code":0,"data":{"setttings":{"features":{"sharefile":{"chunk_size_file":1}}}}}`,
      `{"error_code":0,"data":{"setttings":{"features":{"sharefile":{"chunk_size_file":65535}}}}}`,
      `{"error_code":0,"data":{"setttings":{"features":{"sharefile":{"chunk_size_file":8388609}}}}}`,
      `{"error_code":0,"data":{"setttings":{"features":{"sharefile":{"chunk_size_file":1099511627776}}}}}`,
      `{"error_code":0,"data":{"setttings":{"features":{"sharefile":{"chunk_size_file":9223372036854775807}}}}}`,
    ];
    for (const raw of badRaws) {
      const { server } = v240Server({ serverInfoRaw: raw });
      try {
        const res = await runHarness(["qr_full", `http://127.0.0.1:${server.port}`]);
        expect(pollsOf(res.stdout).at(-1)!.rc).toBe(4);
        const set = lineOf(res.stdout, "SET ");
        expect(set).toContain("chunk=0");
        expect(set).toContain("ping=0");
      } finally {
        server.stop(true);
      }
    }
    for (const okChunk of [65536, 8388608]) {
      const { server } = v240Server({
        serverInfoData: { setttings: { features: { sharefile: { chunk_size_file: okChunk } } } },
      });
      try {
        const res = await runHarness(["qr_full", `http://127.0.0.1:${server.port}`]);
        expect(pollsOf(res.stdout).at(-1)!.rc).toBe(4);
        expect(lineOf(res.stdout, "SET ")).toContain(`chunk=${okChunk}`);
      } finally {
        server.stop(true);
      }
    }
  }, 120000);

  test("J. [N1/N2/N6] CAND_MAX=16 + preferred embed slot beyond 16; apiVersion/apiType range [100..99999]/[1..999]; loopback_ok blocks '@' in authority", async () => {
    // N1: 18 non-preferred scripts before default-embed-render
    const many = Array.from({ length: 18 }, (_, i) => `<script src="https://zalo-chat-static.zadn.vn/v1/lazy/chunk-${i}.js"></script>`).join("");
    const htmlN1 = `<html><head><script>window.__ZaBUNDLENAME__="embed";</script>${many}<script src="https://zalo-chat-static.zadn.vn/v1/lazy/default-embed-render.bbbb22.js"></script></head></html>`;
    {
      const { server, log } = v240Server({ rootHtml: htmlN1 });
      try {
        const res = await runHarness(["qr_full", `http://127.0.0.1:${server.port}`]);
        expect(pollsOf(res.stdout).at(-1)!.rc).toBe(4);
        expect(log.bundle).toBe(1);
        expect(lineOf(res.stdout, "CTX ")).toContain("zpw_ver=700");
        expect(lineOf(res.stdout, "SET ")).toContain("type=31");
      } finally {
        server.stop(true);
      }
    }
    // N2: out-of-range apiVersion / apiType fall back to 695/30; edges [100,1] and [99999,999] accepted
    for (const badJs of [
      `var a={apiVersion:99,apiType:30};`,
      `var a={apiVersion:100000,apiType:30};`,
      `var a={apiVersion:700,apiType:1000};`,
    ]) {
      const { server } = v240Server({ bundleJs: badJs });
      try {
        const res = await runHarness(["qr_full", `http://127.0.0.1:${server.port}`]);
        expect(pollsOf(res.stdout).at(-1)!.rc).toBe(4);
        expect(lineOf(res.stdout, "CTX ")).toContain("zpw_ver=695");
        expect(lineOf(res.stdout, "SET ")).toContain("type=30");
      } finally {
        server.stop(true);
      }
    }
    for (const [ver, typ] of [
      [100, 1],
      [99999, 999],
    ] as const) {
      const { server } = v240Server({ bundleJs: `var a={apiVersion:${ver},apiType:${typ}};` });
      try {
        const res = await runHarness(["qr_full", `http://127.0.0.1:${server.port}`]);
        expect(pollsOf(res.stdout).at(-1)!.rc).toBe(4);
        expect(lineOf(res.stdout, "CTX ")).toContain(`zpw_ver=${ver}`);
        expect(lineOf(res.stdout, "SET ")).toContain(`type=${typ}`);
      } finally {
        server.stop(true);
      }
    }
    // N6: loopback_ok blocks '@' in authority even after ':'
    for (const badLb of [
      "http://127.0.0.1:80@evil.com/account/checksession?from=evil",
      "http://127.0.0.1:pass@evil.com/account/checksession?from=evil",
      "http://localhost:80@evil.com/account/checksession?from=evil",
    ]) {
      const { server, log } = v240Server({ confirmUrl: badLb });
      try {
        const res = await runHarness(["qr_full", `http://127.0.0.1:${server.port}`]);
        expect(pollsOf(res.stdout).at(-1)!.rc).toBe(4);
        expect(log.checksessionUrls.length).toBe(1);
        expect(log.checksessionUrls[0]).not.toContain("from=evil");
        expect(log.checksessionUrls[0]).toContain("continue=https%3A%2F%2Fchat.zalo.me%2Findex.html");
      } finally {
        server.stop(true);
      }
    }
  }, 120000);
});
