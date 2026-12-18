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
  tmpDir = mkdtempSync(join(tmpdir(), "zca-rl-m2-"));
  const rlPath = join(tmpDir, "m2_harness.rl");
  harnessBin = join(tmpDir, "m2_harness");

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

describe("zca-rl M2: QR Login & Cookie Restore (src/zca_auth.rul)", () => {
  test("QR state machine: Generated -> waiting(8) -> Scanned -> waiting(8) -> Confirmed -> getLoginInfo/getServerInfo", async () => {
    let scanPolls = 0;
    let confirmPolls = 0;
    const seenPaths: string[] = [];
    const seenCookies: string[] = [];
    const mockSecret = "MOCK_SESSION_SECRET_KEY_BASE64_VALUE==";

    const server = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      async fetch(req) {
        const url = new URL(req.url);
        seenPaths.push(url.pathname);
        seenCookies.push(req.headers.get("cookie") ?? "");

        if (url.pathname === "/account") {
          return new Response(
            `<html><script src="https://stc-zlogin.zdn.vn/main-2.4.9.js"></script><script>zpw_ver=645</script></html>`,
            {
              headers: {
                "content-type": "text/html",
                "set-cookie": "zlogin_sid=boot123; Path=/; HttpOnly",
              },
            },
          );
        }
        if (url.pathname === "/account/logininfo") {
          const body = await req.text();
          expect(body).toContain("v=2.4.9");
          return Response.json({ error_code: 0, data: {} });
        }
        if (url.pathname === "/account/verify-client") {
          const body = await req.text();
          expect(body).toContain("type=device");
          expect(body).toContain("v=2.4.9");
          return Response.json({ error_code: 0, data: { verified: true } });
        }
        if (url.pathname === "/account/authen/qr/generate") {
          return Response.json({
            error_code: 0,
            error_message: "",
            data: {
              code: "QR_CODE+TEST/123",
              image: "data:image/png;base64,iVBORw0KGgoAAAANSUhEUg==",
              token: "tok_999",
            },
          });
        }
        if (url.pathname === "/account/authen/qr/waiting-scan") {
          const body = await req.text();
          expect(body).toContain("code=QR_CODE%2BTEST%2F123");
          scanPolls++;
          if (scanPolls === 1) {
            return Response.json({ error_code: 8, error_message: "waiting" });
          }
          return Response.json({
            error_code: 0,
            data: {
              avatar: "https://cdn.example.invalid/avatar.jpg",
              display_name: "Alice Nguyen",
            },
          });
        }
        if (url.pathname === "/account/authen/qr/waiting-confirm") {
          const body = await req.text();
          expect(body).toContain("gAction=CONFIRM_QR");
          confirmPolls++;
          if (confirmPolls === 1) {
            return Response.json({ error_code: 8, error_message: "waiting_confirm" });
          }
          return Response.json({ error_code: 0, data: null });
        }
        if (url.pathname === "/account/checksession") {
          return new Response("", {
            status: 200,
            headers: { "set-cookie": "zpw_sek=sess_abc_999; Path=/" },
          });
        }
        if (url.pathname === "/api/login/getLoginInfo") {
          const zcid = url.searchParams.get("zcid") ?? "";
          const zcidExt = url.searchParams.get("zcid_ext") ?? "";
          expect(zcid.length).toBeGreaterThan(0);
          expect(zcidExt.length).toBeGreaterThan(0);
          expect(url.searchParams.get("enc_ver")).toBe("v2");
          expect(url.searchParams.get("signkey")).toBeTruthy();
          const encData = encryptLoginResp(zcid, zcidExt, {
            uid: "9876543210",
            zpw_enk: mockSecret,
            zpw_service_map_v3: {
              chat: ["https://tt-chat1-wpa.chat.zalo.me"],
            },
            zpw_ws: ["wss://ws1.example.invalid", "wss://ws2.example.invalid"],
          });
          return Response.json({
            error_code: 0,
            data: encData,
          });
        }
        if (url.pathname === "/api/login/getServerInfo") {
          expect(url.searchParams.get("signkey")).toBeTruthy();
          return Response.json({
            error_code: 0,
            data: {
              setttings: { features: { socket: { ping_interval: 20000 } } },
            },
          });
        }
        return new Response("not found", { status: 404 });
      },
    });

    try {
      const baseUrl = `http://127.0.0.1:${server.port}`;
      const res = await runHarness(["qr_full", baseUrl]);
      expect(res.status).toBe(0);

      const lines = res.stdout.trim().split("\n");
      const startLine = lines.find((l) => l.startsWith("START rc="))!;
      expect(startLine).toBeTruthy();
      const startJson = JSON.parse(startLine.replace(/^START rc=\d+ /, ""));
      expect(startJson.state).toBe("Generated");
      expect(startJson.code).toBe("QR_CODE+TEST/123");
      // data:image/png;base64, prefix stripped
      expect(startJson.imageBase64).toBe("iVBORw0KGgoAAAANSUhEUg==");

      const pollLines = lines.filter((l) => l.startsWith("POLL rc="));
      expect(pollLines.length).toBe(4);
      // Poll 1: waiting scan (rc=2)
      expect(pollLines[0]).toMatch(/^POLL rc=2 /);
      expect(JSON.parse(pollLines[0]!.replace(/^POLL rc=\d+ /, ""))).toEqual({
        state: "Generated",
        waiting: true,
      });
      // Poll 2: Scanned (rc=3)
      expect(pollLines[1]).toMatch(/^POLL rc=3 /);
      expect(JSON.parse(pollLines[1]!.replace(/^POLL rc=\d+ /, ""))).toEqual({
        state: "Scanned",
        avatar: "https://cdn.example.invalid/avatar.jpg",
        display_name: "Alice Nguyen",
      });
      // Poll 3: waiting confirm (rc=3)
      expect(pollLines[2]).toMatch(/^POLL rc=3 /);
      expect(JSON.parse(pollLines[2]!.replace(/^POLL rc=\d+ /, "")).waiting).toBe(true);
      // Poll 4: Confirmed (rc=4)
      expect(pollLines[3]).toMatch(/^POLL rc=4 /);
      const confJson = JSON.parse(pollLines[3]!.replace(/^POLL rc=\d+ /, ""));
      expect(confJson.state).toBe("Confirmed");
      expect(confJson.uid).toBe("9876543210");
      expect(confJson.logged_in).toBe(true);
      expect(confJson.ws_count).toBe(2);
      expect(confJson.display_name).toBe("Alice Nguyen");
      // Zero-secret hygiene: never leak secret_key or cookies into output JSON
      expect(res.stdout).not.toContain(mockSecret);
      expect(res.stdout).not.toContain("sess_abc_999");

      const ctxLine = lines.find((l) => l.startsWith("CTX "))!;
      expect(ctxLine).toContain("logged_in=1");
      expect(ctxLine).toContain("ws_count=2");
      expect(ctxLine).toContain("has_sk=1");
      expect(ctxLine).toContain("uid=9876543210");
      expect(ctxLine).toContain("zpw_ver=645") // parsed from the mock login page;

      // Cookies propagated from checkSession to getLoginInfo
      const loginIdx = seenPaths.indexOf("/api/login/getLoginInfo");
      expect(loginIdx).toBeGreaterThan(0);
      expect(seenCookies[loginIdx]).toContain("zpw_sek=sess_abc_999");
    } finally {
      server.stop(true);
    }
  });

  test("QR Expired (server error_code=-14 and local TTL expiry -> -11)", async () => {
    const server = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      fetch(req) {
        const url = new URL(req.url);
        if (url.pathname === "/account") return new Response("<html>no-ver</html>");
        if (url.pathname === "/account/authen/qr/generate") {
          return Response.json({
            error_code: 0,
            data: { code: "EXP_CODE", image: "QUJD" },
          });
        }
        if (url.pathname === "/account/authen/qr/waiting-scan") {
          return Response.json({ error_code: -14, error_message: "QR expired" });
        }
        return Response.json({ error_code: 0, data: {} });
      },
    });

    try {
      const baseUrl = `http://127.0.0.1:${server.port}`;
      // Server-side expiration
      const r1 = await runHarness(["qr_full", baseUrl]);
      expect(r1.status).toBe(0);
      expect(r1.stdout).toContain('POLL rc=-11 {"state":"Expired"}');
      expect(r1.stdout).toContain("logged_in=0");

      // Local TTL expiration
      const r2 = await runHarness(["qr_expired_local", baseUrl]);
      expect(r2.status).toBe(0);
      expect(r2.stdout).toContain('POLL rc=-11 {"state":"Expired"}');
    } finally {
      server.stop(true);
    }
  });

  test("RS #418: qr_poll_step treats a long-poll that outlives the socket timeout (-6) as still waiting, not an error", async () => {
    let scanCalls = 0;
    let confirmCalls = 0;
    const server = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      idleTimeout: 30,
      async fetch(req) {
        const url = new URL(req.url);
        if (url.pathname === "/account") return new Response("<html>no-ver</html>");
        if (url.pathname === "/account/authen/qr/generate") {
          return Response.json({
            error_code: 0,
            data: { code: "SLOW_CODE", image: "QUJD" },
          });
        }
        if (url.pathname === "/account/authen/qr/waiting-scan") {
          scanCalls++;
          // harness polls with a 5000ms socket timeout; outlive it once
          if (scanCalls === 1) await Bun.sleep(6000);
          return Response.json({
            error_code: 0,
            data: { avatar: "https://cdn.example.invalid/a.jpg", display_name: "Bob" },
          });
        }
        if (url.pathname === "/account/authen/qr/waiting-confirm") {
          confirmCalls++;
          if (confirmCalls === 1) await Bun.sleep(6000);
          return Response.json({ error_code: -13, error_message: "declined" });
        }
        return Response.json({ error_code: 0, data: {} });
      },
    });

    try {
      const res = await runHarness(["qr_full", `http://127.0.0.1:${server.port}`]);
      expect(res.status).toBe(0);
      const rcs = res.stdout
        .split("\n")
        .filter((l) => l.startsWith("POLL rc="))
        .map((l) => Number(l.match(/^POLL rc=(-?\d+)/)![1]));
      // waiting-scan timeout -> 2 (waiting), scanned -> 3,
      // waiting-confirm timeout -> 3 (waiting), declined -> -12
      expect(rcs).toEqual([2, 3, 3, -12]);
      expect(rcs).not.toContain(-6);
      expect(scanCalls).toBeGreaterThanOrEqual(2);
      expect(confirmCalls).toBeGreaterThanOrEqual(2);
    } finally {
      server.stop(true);
    }
  }, 60000);

  test("QR Declined (waiting-confirm error_code=-13 -> -12) and QR Aborted (qr_abort -> -13)", async () => {
    const server = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      fetch(req) {
        const url = new URL(req.url);
        if (url.pathname === "/account") return new Response("<html></html>");
        if (url.pathname === "/account/authen/qr/generate") {
          return Response.json({
            error_code: 0,
            data: { code: "DEC_CODE", image: "QUJD" },
          });
        }
        if (url.pathname === "/account/authen/qr/waiting-scan") {
          return Response.json({
            error_code: 0,
            data: { avatar: "https://av.test/1", display_name: "Bob" },
          });
        }
        if (url.pathname === "/account/authen/qr/waiting-confirm") {
          return Response.json({ error_code: -13, error_message: "Declined" });
        }
        return Response.json({ error_code: 0, data: {} });
      },
    });

    try {
      const baseUrl = `http://127.0.0.1:${server.port}`;
      const dec = await runHarness(["qr_full", baseUrl]);
      expect(dec.status).toBe(0);
      expect(dec.stdout).toContain('POLL rc=-12 {"state":"Declined","code":"DEC_CODE"}');
      expect(dec.stdout).toContain("logged_in=0");

      const ab = await runHarness(["qr_abort", baseUrl]);
      expect(ab.status).toBe(0);
      expect(ab.stdout).toContain('POLL rc=-13 {"state":"Aborted"}');
    } finally {
      server.stop(true);
    }
  });

  test("login_cookie restores session and rejects missing cookies (-10)", async () => {
    const server = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      fetch(req) {
        const url = new URL(req.url);
        if (url.pathname === "/api/login/getLoginInfo") {
          expect(req.headers.get("cookie")).toContain("zpw_sek=test_cookie_session");
          const zcid = url.searchParams.get("zcid") ?? "";
          const zcidExt = url.searchParams.get("zcid_ext") ?? "";
          const encData = encryptLoginResp(zcid, zcidExt, {
            uid: "555000111",
            zpw_enk: "COOKIE_RESTORED_SECRET_KEY==",
            zpw_ws: ["wss://ws-a.example.invalid"],
          });
          return Response.json({
            error_code: 0,
            data: encData,
          });
        }
        if (url.pathname === "/api/login/getServerInfo") {
          return Response.json({ error_code: 0, data: { settings: {} } });
        }
        return new Response("not found", { status: 404 });
      },
    });

    try {
      const baseUrl = `http://127.0.0.1:${server.port}`;
      const ok = await runHarness(["login_cookie", baseUrl]);
      expect(ok.status).toBe(0);
      const line = ok.stdout.split("\n").find((l) => l.startsWith("LOGIN rc="))!;
      const m = line.match(/^LOGIN rc=(\d+) (.+)$/);
      expect(m).toBeTruthy();
      const j = JSON.parse(m![2]!);
      expect(j.state).toBe("LoggedIn");
      expect(j.uid).toBe("555000111");
      expect(j.logged_in).toBe(true);
      expect(j.ws_count).toBe(1);
      expect(ok.stdout).toContain("logged_in=1");
      expect(ok.stdout).toContain("has_sk=1");
      expect(ok.stdout).not.toContain("COOKIE_RESTORED_SECRET_KEY==");

      const bad = await runHarness(["login_cookie", baseUrl, "nocookie"]);
      expect(bad.status).toBe(0);
      expect(bad.stdout).toContain("LOGIN rc=-10");
      expect(bad.stdout).toContain("logged_in=0");
    } finally {
      server.stop(true);
    }
  });
});

describe("zca-rl M2: Real-Time WSS Listener (src/zca_ws.rul)", () => {
  test("Binary frames, encrypt_type 0..3 (plain/zlib/AES-CBC/AES-GCM), PING/PONG, heartbeat, old sync & close codes", async () => {
    const cipherKeyBytes = randomBytes(32);
    const cipherKeyB64 = cipherKeyBytes.toString("base64");
    const receivedFrames: Array<{ version: number; cmd: number; subCmd: number; json: any }> = [];
    let gotRfcPong = false;
    let upgradeUrl = "";
    let upgradeOrigin = "";
    let upgradeCookie = "";
    let upgradeUa = "";

    const server = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      fetch(req, srv) {
        upgradeUrl = req.url;
        upgradeOrigin = req.headers.get("origin") ?? "";
        upgradeCookie = req.headers.get("cookie") ?? "";
        upgradeUa = req.headers.get("user-agent") ?? "";
        if (srv.upgrade(req)) return undefined as any;
        return new Response("upgrade required", { status: 426 });
      },
      websocket: {
        open(ws) {
          // 1. Handshake cipher key (cmd=1, sub_cmd=1)
          ws.send(encodeZaloFrame(1, 1, 1, { key: cipherKeyB64 }));
          // 2. RFC 6455 PING (client must auto-reply PONG)
          ws.ping(Buffer.from("hb_ping_payload"));
          // 3. encrypt_type=0 (plain): 1-1 message (cmd=501) + undo (cmd=501 deleteMsg)
          ws.send(
            encodeZaloFrame(
              1,
              501,
              0,
              makeEncryptedWsPayload(0, cipherKeyBytes, {
                data: { msgs: [{ msgId: "m1", content: "hello plain" }] },
              }),
            ),
          );
          ws.send(
            encodeZaloFrame(
              1,
              501,
              0,
              makeEncryptedWsPayload(0, cipherKeyBytes, {
                data: { msgs: [{ msgId: "m2", content: { deleteMsg: { globalMsgId: "m1" } } }] },
              }),
            ),
          );
          // 4. encrypt_type=1 (base64 + zlib): group message (cmd=521)
          ws.send(
            encodeZaloFrame(
              1,
              521,
              0,
              makeEncryptedWsPayload(1, cipherKeyBytes, {
                data: { groupMsgs: [{ msgId: "gm1", content: "hello group zlib" }] },
              }),
            ),
          );
          // 5. encrypt_type=2 (AES-256-GCM 16B IV + 16B AAD + zlib): reaction (cmd=612) & typing (cmd=602)
          ws.send(
            encodeZaloFrame(
              1,
              612,
              0,
              makeEncryptedWsPayload(2, cipherKeyBytes, {
                data: { reacts: [{ msgId: "m1", rIcon: "/-heart" }] },
              }),
            ),
          );
          ws.send(
            encodeZaloFrame(
              1,
              602,
              0,
              makeEncryptedWsPayload(2, cipherKeyBytes, {
                data: { actions: [{ act_type: "typing", act: "typing", data: "\"uid\":\"42\"" }] },
              }),
            ),
          );
          // 6. encrypt_type=3 (AES-256-GCM 16B IV + 16B AAD raw UTF-8): friend (cmd=601)
          ws.send(
            encodeZaloFrame(
              1,
              601,
              0,
              makeEncryptedWsPayload(3, cipherKeyBytes, {
                data: { controls: [{ content: { act_type: "fr", act: "add", data: { uid: "99" } } }] },
              }),
            ),
          );
          // 7. seen (cmd=502) & delivered (cmd=522)
          ws.send(
            encodeZaloFrame(
              1,
              502,
              0,
              makeEncryptedWsPayload(0, cipherKeyBytes, { seens: [{ idTo: "11", msgId: "m1" }] }),
            ),
          );
          ws.send(
            encodeZaloFrame(
              1,
              522,
              0,
              makeEncryptedWsPayload(0, cipherKeyBytes, { delivereds: [{ msgId: "gm1" }] }),
            ),
          );
        },
        pong(ws, data) {
          if (Buffer.from(data).toString("utf8") === "hb_ping_payload") {
            gotRfcPong = true;
          }
        },
        message(ws, msg) {
          if (msg instanceof Uint8Array || Buffer.isBuffer(msg)) {
            const f = decodeZaloFrame(Buffer.from(msg));
            receivedFrames.push(f);
            // Respond to request_old_messages (510/511) and request_old_reactions (610/611)
            if (f.cmd === 510 && f.subCmd === 1) {
              ws.send(
                encodeZaloFrame(
                  1,
                  510,
                  1,
                  makeEncryptedWsPayload(2, cipherKeyBytes, {
                    data: { msgs: [{ msgId: "old_u1", content: "synced_user" }] },
                  }),
                ),
              );
            } else if (f.cmd === 511 && f.subCmd === 1) {
              ws.send(
                encodeZaloFrame(
                  1,
                  511,
                  1,
                  makeEncryptedWsPayload(3, cipherKeyBytes, {
                    data: { groupMsgs: [{ msgId: "old_g1", content: "synced_group" }] },
                  }),
                ),
              );
            } else if (f.cmd === 610 && f.subCmd === 1) {
              ws.send(
                encodeZaloFrame(
                  1,
                  610,
                  1,
                  makeEncryptedWsPayload(1, cipherKeyBytes, {
                    data: { reacts: [{ msgId: "old_u1", rIcon: "/-strong" }] },
                  }),
                ),
              );
            } else if (f.cmd === 2 && f.subCmd === 1) {
              // Once heartbeat binary ping arrives, close normally with 1000
              ws.close(1000, "done");
            }
          }
        },
      },
    });

    try {
      const wsUrl = `ws://127.0.0.1:${server.port}/ws`;
      const res = await runHarness(["ws_session", wsUrl]);
      expect(res.status).toBe(0);

      // Verify WebSocket upgrade query & headers
      expect(upgradeUrl).toContain("zpw_ver=695");
      expect(upgradeUrl).toContain("zpw_type=30");
      expect(upgradeUrl).toContain("t=");
      expect(upgradeOrigin).toBe("https://chat.zalo.me");
      expect(upgradeUa).toBe("zca-rl-test/1.0");
      expect(upgradeCookie).toContain("zpw_sek=test_cookie_session");

      // Verify RFC 6455 PONG & Zalo binary heartbeat ping + old sync frames
      expect(gotRfcPong).toBe(true);
      expect(receivedFrames.some((f) => f.cmd === 2 && f.subCmd === 1 && typeof f.json.eventId === "number")).toBe(true);
      expect(receivedFrames.some((f) => f.cmd === 510 && f.subCmd === 1 && f.json.req_id === "req_1")).toBe(true);
      expect(
        receivedFrames.some((f) => f.cmd === 511 && f.subCmd === 1 && f.json.req_id === "custom_grp_req_42"),
      ).toBe(true);
      expect(receivedFrames.some((f) => f.cmd === 610 && f.subCmd === 1)).toBe(true);
      expect(receivedFrames.some((f) => f.cmd === 611 && f.subCmd === 1)).toBe(true);

      // Parse all emitted normalized events
      const events = res.stdout
        .split("\n")
        .filter((l) => l.startsWith("EV "))
        .map((l) => JSON.parse(l.slice(3)));

      expect(events.some((e) => e.type === "cipher_key" && e.ready === true)).toBe(true);
      // Zero-secret: cipher key is never echoed into output events
      expect(res.stdout).not.toContain(cipherKeyB64);

      expect(events.some((e) => e.type === "message" && e.cmd === 501 && e.data.msgs?.[0]?.content === "hello plain")).toBe(true);
      expect(events.some((e) => e.type === "undo" && e.cmd === 501)).toBe(true);
      expect(events.some((e) => e.type === "group_message" && e.cmd === 521 && e.data.groupMsgs?.[0]?.content === "hello group zlib")).toBe(true);
      expect(events.some((e) => e.type === "reaction" && e.cmd === 612 && e.data.reacts?.[0]?.rIcon === "/-heart")).toBe(true);
      expect(events.some((e) => e.type === "typing" && e.cmd === 602)).toBe(true);
      expect(events.some((e) => e.type === "friend" && e.cmd === 601)).toBe(true);
      expect(events.some((e) => e.type === "seen" && e.cmd === 502)).toBe(true);
      expect(events.some((e) => e.type === "delivered" && e.cmd === 522)).toBe(true);
      expect(events.some((e) => e.type === "old_messages" && e.cmd === 510 && e.data.msgs?.[0]?.msgId === "old_u1")).toBe(true);
      expect(events.some((e) => e.type === "old_messages" && e.cmd === 511 && e.data.groupMsgs?.[0]?.msgId === "old_g1")).toBe(true);
      expect(events.some((e) => e.type === "old_reactions" && e.cmd === 610)).toBe(true);

      // Normal close 1000
      expect(res.stdout).toContain('CLOSED code=1000 retry=0 {"type":"closed","code":1000,"reason":"normal","retryable":false,"rotate":false}');
    } finally {
      server.stop(true);
    }
  });

  test("Endpoint rotation on 3003, retry on 1006 EOF, and fatal stop on 3000 duplicate connection", async () => {
    const visits: string[] = [];
    let s1Count = 0;

    // Server 1: first connection -> closes with 3003 (kick/rotate); second connection -> sends binary cmd=3000 duplicate!
    const srv1 = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      fetch(req, srv) {
        if (srv.upgrade(req)) return undefined as any;
        return new Response("upgrade", { status: 426 });
      },
      websocket: {
        open(ws) {
          s1Count++;
          visits.push(`srv1#${s1Count}`);
          if (s1Count === 1) {
            ws.close(3003, "server_restart");
          } else {
            ws.send(encodeZaloFrame(1, 3000, 0, { reason: "duplicate" }));
          }
        },
        message() {},
      },
    });

    // Server 2: abruptly terminates socket (1006 abnormal drop) to trigger retry back to srv1
    const srv2 = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      fetch(req, srv) {
        if (srv.upgrade(req)) return undefined as any;
        return new Response("upgrade", { status: 426 });
      },
      websocket: {
        open(ws) {
          visits.push("srv2#1");
          setTimeout(() => ws.terminate(), 15);
        },
        message() {},
      },
    });

    try {
      const res = await runHarness([
        "ws_session",
        `ws://127.0.0.1:${srv1.port}/ep1`,
        `ws://127.0.0.1:${srv2.port}/ep2`,
      ]);
      expect(res.status).toBe(0);
      expect(visits).toEqual(["srv1#1", "srv2#1", "srv1#2"]);
      expect(res.stdout).toContain('CLOSED code=3003 retry=1 {"type":"closed","code":3003,"reason":"kick","retryable":true,"rotate":true}');
      expect(res.stdout).toContain('CLOSED code=1006 retry=2 {"type":"closed","code":1006,"reason":"abnormal","retryable":true,"rotate":false}');
      expect(res.stdout).toContain('CLOSED code=3000 retry=2 {"type":"closed","code":3000,"reason":"duplicate","retryable":false,"rotate":false}');
    } finally {
      srv1.stop(true);
      srv2.stop(true);
    }
  });

  test("Real TLS wss://127.0.0.1 over OpenSSL 3 Memory BIOs (stdlib/tls.rul) + security gate for plaintext ws://", async () => {
    // 1. Plaintext ws:// rejected with ZCA_ERR_TLS (-7) when loopback flag is 0
    const blocked = await runHarness(["ws_session", "ws://127.0.0.1:1/ws", "", "no_loopback_flag"]);
    expect(blocked.status).toBe(0);
    expect(blocked.stdout).toContain("CONNECT rc=-7");

    // 2. Non-loopback ws:// rejected even when loopback flag is 1
    const nonLoop = await runHarness(["ws_session", "ws://example.invalid:80/ws"]);
    expect(nonLoop.status).toBe(0);
    expect(nonLoop.stdout).toContain("CONNECT rc=-7");

    // 3. Real TLS wss://127.0.0.1:<port> handshake + encrypted event round-trip
    const keyPath = join(tmpDir, "tls.key");
    const certPath = join(tmpDir, "tls.crt");
    const gen = spawnSync(
      "openssl",
      [
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-keyout",
        keyPath,
        "-out",
        certPath,
        "-days",
        "1",
        "-nodes",
        "-subj",
        "/CN=127.0.0.1",
      ],
      { encoding: "utf8" },
    );
    expect(gen.status).toBe(0);

    const cipherKeyBytes = randomBytes(32);
    const cipherKeyB64 = cipherKeyBytes.toString("base64");

    const tlsSrv = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      tls: {
        key: readFileSync(keyPath),
        cert: readFileSync(certPath),
      },
      fetch(req, srv) {
        if (srv.upgrade(req)) return undefined as any;
        return new Response("upgrade", { status: 426 });
      },
      websocket: {
        open(ws) {
          ws.send(encodeZaloFrame(1, 1, 1, { key: cipherKeyB64 }));
          ws.send(
            encodeZaloFrame(
              1,
              501,
              0,
              makeEncryptedWsPayload(3, cipherKeyBytes, {
                data: { msgs: [{ msgId: "tls_1", content: "hello_over_real_wss_tls" }] },
              }),
            ),
          );
          setTimeout(() => ws.close(1000, "tls_done"), 80);
        },
        message() {},
      },
    });

    try {
      const res = await runHarness(["ws_session", `wss://127.0.0.1:${tlsSrv.port}/wss`]);
      expect(res.status).toBe(0);
      expect(res.stdout).toContain("hello_over_real_wss_tls");
      expect(res.stdout).toContain('CLOSED code=1000 retry=0');
    } finally {
      tlsSrv.stop(true);
    }
  });

  test("request_old_messages_since & request_old_reactions_since: lastId null and non-null with JSON escaping for cmds 510, 511, 610, 611", async () => {
    const cipherKeyBytes = randomBytes(32);
    const cipherKeyB64 = cipherKeyBytes.toString("base64");
    const receivedFrames: Array<{ version: number; cmd: number; subCmd: number; json: any }> = [];

    const srv = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      fetch(req, s) {
        if (s.upgrade(req)) return undefined as any;
        return new Response("upgrade required", { status: 426 });
      },
      websocket: {
        open(ws) {
          ws.send(encodeZaloFrame(1, 1, 1, { key: cipherKeyB64 }));
        },
        message(ws, msg) {
          if (msg instanceof Uint8Array || Buffer.isBuffer(msg)) {
            const f = decodeZaloFrame(Buffer.from(msg));
            if (f.cmd === 2 && f.subCmd === 1) return; // ignore heartbeat ping
            receivedFrames.push(f);
            if (f.cmd === 510 && f.json.lastId === "100500") {
              ws.send(
                encodeZaloFrame(
                  1,
                  510,
                  1,
                  makeEncryptedWsPayload(2, cipherKeyBytes, {
                    data: { msgs: [{ msgId: "100501", content: "since_u_ok" }] },
                  }),
                ),
              );
            } else if (f.cmd === 511 && typeof f.json.lastId === "string") {
              ws.send(
                encodeZaloFrame(
                  1,
                  511,
                  1,
                  makeEncryptedWsPayload(2, cipherKeyBytes, {
                    data: { groupMsgs: [{ msgId: "200501", content: "since_g_ok" }] },
                  }),
                ),
              );
            } else if (f.cmd === 610 && f.json.lastId === "react_u_42") {
              ws.send(
                encodeZaloFrame(
                  1,
                  610,
                  1,
                  makeEncryptedWsPayload(2, cipherKeyBytes, {
                    data: { reacts: [{ msgId: "100501", rIcon: "/-heart" }] },
                  }),
                ),
              );
            } else if (f.cmd === 611 && f.json.lastId === "react_g_77") {
              ws.send(
                encodeZaloFrame(
                  1,
                  611,
                  1,
                  makeEncryptedWsPayload(2, cipherKeyBytes, {
                    data: { reactGroups: [{ msgId: "200501", rIcon: "/-strong" }] },
                  }),
                ),
              );
              setTimeout(() => ws.close(1000, "since_done"), 20);
            }
          }
        },
      },
    });

    try {
      const res = await runHarness(["ws_old_since", `ws://127.0.0.1:${srv.port}/ws`]);
      expect(res.status).toBe(0);

      // Verify all 8 frames (4 with lastId: null, 4 with explicit lastId) across cmds 510, 511, 610, 611
      const findFrame = (cmd: number, lastId: string | null) =>
        receivedFrames.find((f) => f.version === 1 && f.cmd === cmd && f.subCmd === 1 && f.json.lastId === lastId);

      // 1..4: lastId === null
      for (const [cmd, idx] of [
        [510, 1],
        [511, 2],
        [610, 3],
        [611, 4],
      ] as const) {
        const f = findFrame(cmd, null);
        expect(f).toBeTruthy();
        expect(f!.json).toEqual({
          first: true,
          lastId: null,
          preIds: [],
          req_id: `req_${idx}`,
        });
      }

      // 5..8: explicit lastId (including JSON escaping for quotes, backslash, newline)
      expect(findFrame(510, "100500")?.json).toEqual({
        first: true,
        lastId: "100500",
        preIds: [],
        req_id: "req_u_msg",
      });
      expect(findFrame(511, 'grp"cur\\9\n')?.json).toEqual({
        first: true,
        lastId: 'grp"cur\\9\n',
        preIds: [],
        req_id: "req_g_msg",
      });
      expect(findFrame(610, "react_u_42")?.json).toEqual({
        first: true,
        lastId: "react_u_42",
        preIds: [],
        req_id: "req_u_rx",
      });
      expect(findFrame(611, "react_g_77")?.json).toEqual({
        first: true,
        lastId: "react_g_77",
        preIds: [],
        req_id: "req_g_rx",
      });

      // Verify decrypted responses & error codes
      const events = res.stdout
        .split("\n")
        .filter((l) => l.startsWith("EV "))
        .map((l) => JSON.parse(l.slice(3)));
      expect(events.some((e) => e.type === "old_messages" && e.cmd === 510 && e.data.msgs?.[0]?.msgId === "100501")).toBe(true);
      expect(events.some((e) => e.type === "old_messages" && e.cmd === 511 && e.data.groupMsgs?.[0]?.msgId === "200501")).toBe(true);
      expect(events.some((e) => e.type === "old_reactions" && e.cmd === 610 && e.data.reacts?.[0]?.rIcon === "/-heart")).toBe(true);
      expect(events.some((e) => e.type === "old_reactions" && e.cmd === 611 && e.data.reactGroups?.[0]?.rIcon === "/-strong")).toBe(true);

      expect(res.stdout).toContain("BAD_ARG rc=-1");
      expect(res.stdout).toContain("CLOSED_CALL rc=-14");
    } finally {
      srv.stop(true);
    }
  });

  // ---- RS #420: post-confirm failure (getServerInfo 18022, cookie jar RFC 6265, zpw_sek multi-domain) ----
  function rs420Server(opts: { sek: Array<[string, string]>; goodSek: string | null; bigCookies?: number }) {
    const log = { loginCookies: [] as string[], serverInfoQueries: [] as string[], serverInfoCookies: [] as string[], serverInfoReplies: [] as number[], preQueries: [] as string[] };
    const pad = (i: number) => `PAD${i}_` + "p".repeat(1480);
    const sign = (type: string, params: Record<string, string>) => {
      let raw = `zsecure${type}`;
      for (const k of Object.keys(params).sort()) raw += params[k];
      return createHash("md5").update(raw, "utf8").digest("hex");
    };
    const sekOf = (c: string) => [...c.matchAll(/(?:^|; )zpw_sek=([^;]*)/g)].map((m) => m[1]);
    const server = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      async fetch(req) {
        const url = new URL(req.url);
        const ck = req.headers.get("cookie") ?? "";
        if (url.pathname === "/account") return new Response("<html><script>zpw_ver=645</script></html>", { headers: { "content-type": "text/html" } });
        if (url.pathname === "/account/logininfo") return Response.json({ error_code: 0, data: {} });
        if (url.pathname === "/account/verify-client") return Response.json({ error_code: 0, data: { verified: true } });
        if (url.pathname === "/account/authen/qr/generate") return Response.json({ error_code: 0, data: { code: "QR420", image: "data:image/png;base64,iVBORw0KGgoAAAANSUhEUg==", token: "t" } });
        if (url.pathname === "/account/authen/qr/waiting-scan") return Response.json({ error_code: 0, data: { avatar: "https://cdn.example.invalid/a.jpg", display_name: "Bob" } });
        if (url.pathname === "/account/authen/qr/waiting-confirm") return Response.json({ error_code: 0, data: null });
        if (url.pathname === "/account/checksession") {
          const h = new Headers({ location: "/index.html" });
          h.append("set-cookie", "zlogtype=EXPIRED; Path=/; Domain=127.0.0.1; Expires=Thu, 01-Jan-1970 00:00:00 GMT; Max-Age=0");
          for (const [dom, val] of opts.sek) h.append("set-cookie", `zpw_sek=${val}; Path=/; Domain=${dom}; HttpOnly`);
          for (let i = 0; i < (opts.bigCookies ?? 0); i++) h.append("set-cookie", `big${i}=${pad(i)}; Path=/; Domain=127.0.0.1`);
          return new Response(null, { status: 302, headers: h });
        }
        if (url.pathname === "/index.html") return new Response("ok");
        if (url.pathname === "/api/login/getLoginInfo") {
          log.loginCookies.push(ck);
          const zcid = url.searchParams.get("zcid") ?? "";
          const ext = url.searchParams.get("zcid_ext") ?? "";
          const v = sekOf(ck);
          if (opts.goodSek === null || v.length !== 1 || v[0] !== opts.goodSek) {
            return Response.json({ error_code: 0, data: encryptLoginResp(zcid, ext, { error_code: 102, error_message: "Invalid session" }) });
          }
          return Response.json({ error_code: 0, data: encryptLoginResp(zcid, ext, { error_code: 0, error_message: "OK", data: { uid: "420420", zpw_enk: "MOCK_KEY_420", zpw_service_map_v3: {}, zpw_ws: ["wss://ws1.example.invalid"] } }) });
        }
        if (url.pathname === "/api/login/getServerInfo") {
          // RS #434: anonymous pre-session getServerInfo (zca-js v2.4.0): signed, no cookies, no floatMenuPos
          if (!url.searchParams.has("floatMenuPos")) {
            log.preQueries.push(url.search);
            return Response.json({ error_code: 0, error_message: "Success", data: { setttings: { features: { dr_config: { supportMaintenance: 0, bucketId: 3 } } } } });
          }
          log.serverInfoQueries.push(url.search);
          log.serverInfoCookies.push(ck);
          const params: Record<string, string> = {};
          for (const [k, v] of url.searchParams.entries()) if (k !== "signkey") params[k] = v;
          const hasZpw = url.searchParams.has("zpw_ver") || url.searchParams.has("zpw_type");
          const v = sekOf(ck);
          const cookieOk = opts.goodSek !== null && v.length === 1 && v[0] === opts.goodSek;
          if (hasZpw || url.searchParams.get("signkey") !== sign("getserverinfo", params) || !cookieOk) {
            log.serverInfoReplies.push(18022);
            return Response.json({ error_code: 18022, error_message: "Invalid Signature", data: null });
          }
          log.serverInfoReplies.push(0);
          return Response.json({ error_code: 0, error_message: "Success", data: { settings: { features: { pad: "s".repeat(46000) } } } });
        }
        return new Response("not found", { status: 404 });
      },
    });
    return { server, log, pad };
  }
  const rcsOf = (stdout: string) => stdout.split("\n").filter((l) => l.startsWith("POLL rc=")).map((l) => Number(l.match(/^POLL rc=(-?\d+)/)![1]));

  test("RS #420 A: getServerInfo has no zpw_ver/zpw_type (no 18022), 46KB reply, best zpw_sek first, Expires/Max-Age=0 cookie evicted", async () => {
    const { server, log } = rs420Server({ sek: [["0.0.1", "STALE_420"], ["127.0.0.1", "GOOD_420"]], goodSek: "GOOD_420" });
    try {
      const res = await runHarness(["qr_full", `http://127.0.0.1:${server.port}`]);
      expect(res.status).toBe(0);
      expect(rcsOf(res.stdout).at(-1)).toBe(4);
      expect(log.loginCookies.length).toBe(1);
      expect(log.loginCookies[0]).toContain("zpw_sek=GOOD_420");
      expect(log.loginCookies[0]).not.toContain("STALE_420");
      expect(log.loginCookies[0]).not.toContain("zlogtype");
      expect(log.serverInfoQueries[0]).not.toContain("zpw_ver");
      expect(log.serverInfoQueries[0]).not.toContain("zpw_type");
      expect(log.serverInfoReplies).toEqual([0]);
      expect(res.stdout).not.toContain("GOOD_420");
    } finally {
      server.stop(true);
    }
  }, 60000);

  test("RS #420 B: error_code 102 on the first zpw_sek candidate -> retry with the next one; getServerInfo uses the winner", async () => {
    const { server, log } = rs420Server({ sek: [["127.0.0.1", "STALE_420"], ["0.0.1", "GOOD_420"]], goodSek: "GOOD_420" });
    try {
      const res = await runHarness(["qr_full", `http://127.0.0.1:${server.port}`]);
      expect(res.status).toBe(0);
      expect(rcsOf(res.stdout).at(-1)).toBe(4);
      expect(log.loginCookies.length).toBe(2);
      expect(log.loginCookies[0]).toContain("zpw_sek=STALE_420");
      expect(log.loginCookies[1]).toContain("zpw_sek=GOOD_420");
      for (const c of log.loginCookies) expect((c.match(/zpw_sek=/g) ?? []).length).toBe(1);
      expect(log.serverInfoCookies[0]).toContain("zpw_sek=GOOD_420");
      expect(log.serverInfoReplies).toEqual([0]);
    } finally {
      server.stop(true);
    }
  }, 60000);

  test("RS #420 C: a Cookie header over 4096 bytes (~7.5KB) is sent intact", async () => {
    const { server, log, pad } = rs420Server({ sek: [["127.0.0.1", "GOOD_420"]], goodSek: "GOOD_420", bigCookies: 5 });
    try {
      const res = await runHarness(["qr_full", `http://127.0.0.1:${server.port}`]);
      expect(res.status).toBe(0);
      expect(rcsOf(res.stdout).at(-1)).toBe(4);
      expect(log.loginCookies[0]!.length).toBeGreaterThan(6000);
      for (let i = 0; i < 5; i++) expect(log.loginCookies[0]).toContain(pad(i));
      expect(log.serverInfoCookies[0]!.length).toBeGreaterThan(6000);
      expect(log.serverInfoReplies).toEqual([0]);
    } finally {
      server.stop(true);
    }
  }, 60000);

  test("RS #420 D: every zpw_sek rejected (102) -> -9 after trying each candidate once; getServerInfo never called", async () => {
    const { server, log } = rs420Server({ sek: [["127.0.0.1", "SECRET_AAA420"], ["0.0.1", "SECRET_BBB420"]], goodSek: null });
    try {
      const res = await runHarness(["qr_full", `http://127.0.0.1:${server.port}`]);
      expect(rcsOf(res.stdout).at(-1)).toBe(-9);
      expect(log.loginCookies.length).toBe(2);
      expect(log.serverInfoQueries.length).toBe(0);
      expect(log.preQueries.length).toBe(1); // RS #434: best-effort pre-session call happens before getLoginInfo
      expect(res.stdout + res.stderr).not.toContain("SECRET_AAA420");
      expect(res.stdout + res.stderr).not.toContain("SECRET_BBB420");
    } finally {
      server.stop(true);
    }
  }, 60000);
});
