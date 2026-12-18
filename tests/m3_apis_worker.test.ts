import { describe, test, expect, beforeAll, afterAll } from "bun:test";
import { createCipheriv, createDecipheriv, createHash, randomBytes } from "node:crypto";
import { deflateSync } from "node:zlib";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

const REPO_ROOT = resolve(import.meta.dir, "..");

// ---------------------------------------------------------------------------
// Real Zalo crypto & binary frame helpers (1:1 with zca-js v2.2.0 & zca-rs v0.1.0)
// ---------------------------------------------------------------------------

const SESSION_KEY_BYTES = Buffer.from("0123456789abcdef0123456789abcdef", "utf8"); // 32B AES-256 key
const SESSION_KEY_B64 = SESSION_KEY_BYTES.toString("base64");
const ZERO_IV = Buffer.alloc(16, 0);

function aesCbcEncryptB64(key: Buffer, plain: string): string {
  const cipher = createCipheriv(key.length === 16 ? "aes-128-cbc" : "aes-256-cbc", key, ZERO_IV);
  return Buffer.concat([cipher.update(Buffer.from(plain, "utf8")), cipher.final()]).toString("base64");
}

function aesCbcDecryptUtf8(key: Buffer, b64: string): string {
  const decipher = createDecipheriv(key.length === 16 ? "aes-128-cbc" : "aes-256-cbc", key, ZERO_IV);
  return Buffer.concat([decipher.update(Buffer.from(b64, "base64")), decipher.final()]).toString("utf8");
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

function makeEncryptedWsPayload(
  encType: 0 | 1 | 2 | 3,
  keyBytes: Buffer,
  innerObj: unknown,
): { encrypt: number; data: string } {
  const plainUtf8 = Buffer.from(JSON.stringify(innerObj), "utf8");
  if (encType === 0) return { encrypt: 0, data: plainUtf8.toString("utf8") };
  if (encType === 1) return { encrypt: 1, data: deflateSync(plainUtf8).toString("base64") };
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

function makeFullServiceMap(httpBase: string, wsUrl: string): Record<string, string[]> {
  return {
    chat: [httpBase],
    group: [httpBase],
    group_board: [httpBase],
    group_cloud_message: [httpBase],
    group_poll: [httpBase],
    friend: [httpBase],
    friend_board: [httpBase],
    file: [httpBase],
    sticker: [httpBase],
    profile: [httpBase],
    catalog: [httpBase],
    reminder: [httpBase],
    auto_reply: [httpBase],
    quick_message: [httpBase],
    label: [httpBase],
    zimsg: [httpBase],
    login_wpa: [httpBase],
    zpw_ws: [wsUrl],
  };
}

// ---------------------------------------------------------------------------
// Test harness state (100% REAL linked M1 + M2 + M3 zca-worker ELF64, 0 stubs)
// ---------------------------------------------------------------------------

interface RecordedReq {
  origMethod: string;
  pathname: string;
  search: string;
  zpwVer: string | null;
  zpwType: string | null;
  params: Record<string, any> | null;
  body?: string;
  queryParamsRaw?: string | null;
  multipart?: {
    fieldName: string;
    fileName: string;
    bytesLen: number;
    md5: string;
  };
}

let tempDir = "";
let workerBin = "";
let mockServer: ReturnType<typeof Bun.serve> | null = null;
let mockBaseUrl = "";
let mockWsServer: ReturnType<typeof Bun.serve> | null = null;
let mockWsUrl = "";
let wsCipherKeyBytes: Buffer = randomBytes(32);
let wsReceivedFrames: Array<{ version: number; cmd: number; subCmd: number; json: any }> = [];
let recorded: RecordedReq[] = [];
let nextErrorCode = 0;
let activeSessionKey: Buffer = SESSION_KEY_BYTES;

function createMinimalPng(width: number, height: number): Uint8Array {
  const buf = new Uint8Array(33);
  buf.set([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a], 0);
  buf.set([0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52], 8);
  const dv = new DataView(buf.buffer);
  dv.setUint32(16, width, false);
  dv.setUint32(20, height, false);
  buf.set([8, 2, 0, 0, 0, 0, 0, 0, 0], 24);
  return buf;
}

function lastReq(): RecordedReq {
  expect(recorded.length).toBeGreaterThan(0);
  return recorded[recorded.length - 1]!;
}

class StdioWorkerClient {
  proc: ReturnType<typeof Bun.spawn>;
  private pending: Array<(line: string) => void> = [];
  private lines: string[] = [];
  private events: any[] = [];

  constructor(binPath: string, args: string[] = ["--stdio"]) {
    this.proc = Bun.spawn([binPath, ...args], {
      stdin: "pipe",
      stdout: "pipe",
      stderr: "pipe",
    });
    this.readLoop();
  }

  private async readLoop() {
    const reader = (this.proc.stdout as ReadableStream<Uint8Array>).getReader();
    const decoder = new TextDecoder();
    let carry = "";
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      carry += decoder.decode(value, { stream: true });
      let nl: number;
      while ((nl = carry.indexOf("\n")) !== -1) {
        const line = carry.slice(0, nl).trim();
        carry = carry.slice(nl + 1);
        if (!line) continue;
        const parsed = JSON.parse(line);
        if (parsed && typeof parsed === "object" && "event" in parsed) {
          this.events.push(parsed);
          continue;
        }
        const waiter = this.pending.shift();
        if (waiter) waiter(line);
        else this.lines.push(line);
      }
    }
  }

  async rpc(id: number | string, op: string, args: Record<string, any> = {}): Promise<any> {
    return this.rpcRaw(JSON.stringify({ id, op, args }), op);
  }

  async rpcRaw(jsonLine: string, label = "raw"): Promise<any> {
    (this.proc.stdin as any).write(jsonLine + "\n");
    if (this.lines.length > 0) {
      return JSON.parse(this.lines.shift()!);
    }
    const line = await new Promise<string>((resolveLine, rejectLine) => {
      const timer = setTimeout(() => rejectLine(new Error(`RPC timeout for op=${label}`)), 5000);
      this.pending.push((l) => {
        clearTimeout(timer);
        resolveLine(l);
      });
    });
    return JSON.parse(line);
  }

  async waitForEvent(predicate: (ev: any) => boolean, timeoutMs = 4000): Promise<any> {
    const start = Date.now();
    while (Date.now() - start < timeoutMs) {
      const idx = this.events.findIndex(predicate);
      if (idx !== -1) {
        return this.events.splice(idx, 1)[0];
      }
      await Bun.sleep(15);
    }
    throw new Error(`Timed out waiting for WS event (have ${this.events.length} events)`);
  }

  async closeEof(): Promise<number> {
    (this.proc.stdin as any).end();
    return await this.proc.exited;
  }
}

beforeAll(async () => {
  tempDir = mkdtempSync(join(tmpdir(), "zca-rl-m3-real-"));
  const outDir = join(tempDir, "out");
  await Bun.$`mkdir -p ${outDir}`;

  // Build 100% REAL native zca-worker ELF64 using scripts/build.sh (0 stubs!)
  const buildProc = Bun.spawn(["bash", join(REPO_ROOT, "scripts/build.sh")], {
    env: {
      ...process.env,
      ZCA_RL_OUT: outDir,
    },
    stdout: "pipe",
    stderr: "pipe",
  });
  const buildExit = await buildProc.exited;
  const buildOut = await new Response(buildProc.stdout).text();
  const buildErr = await new Response(buildProc.stderr).text();
  if (buildExit !== 0) {
    throw new Error(`scripts/build.sh failed (${buildExit}):\n${buildOut}\n${buildErr}`);
  }
  workerBin = join(outDir, "zca-worker");

  // Real RFC 6455 WebSocket server speaking Zalo binary frames + AES-256-GCM encryption
  wsCipherKeyBytes = randomBytes(32);
  mockWsServer = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    fetch(req, srv) {
      if (srv.upgrade(req)) return undefined as any;
      return new Response("upgrade required", { status: 426 });
    },
    websocket: {
      open(ws) {
        ws.send(encodeZaloFrame(1, 1, 1, { key: wsCipherKeyBytes.toString("base64") }));
        ws.send(
          encodeZaloFrame(
            1,
            501,
            0,
            makeEncryptedWsPayload(2, wsCipherKeyBytes, {
              data: { msgs: [{ msgId: "m_live_1", content: "hello live aes-gcm-zlib ws" }] },
            }),
          ),
        );
        ws.send(
          encodeZaloFrame(
            1,
            521,
            0,
            makeEncryptedWsPayload(3, wsCipherKeyBytes, {
              data: { groupMsgs: [{ msgId: "gm_live_1", content: "hello live group aes-gcm" }] },
            }),
          ),
        );
      },
      message(ws, msg) {
        if (msg instanceof Uint8Array || Buffer.isBuffer(msg)) {
          const f = decodeZaloFrame(Buffer.from(msg));
          wsReceivedFrames.push(f);
          if (f.cmd === 510 && f.subCmd === 1) {
            ws.send(
              encodeZaloFrame(
                1,
                510,
                1,
                makeEncryptedWsPayload(2, wsCipherKeyBytes, {
                  data: { msgs: [{ msgId: "old_msg_1", content: "synced" }] },
                }),
              ),
            );
          }
        }
      },
    },
  });
  mockWsUrl = `ws://127.0.0.1:${mockWsServer.port}/ws`;

  // Real encrypted loopback mock Zalo HTTP server (QR auth + ParamsEncryptor + AES-256-CBC APIs + Multipart)
  mockServer = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    async fetch(req) {
      const url = new URL(req.url);
      const ct = req.headers.get("content-type") || "";

      // QR Auth & Login endpoints
      if (url.pathname === "/account") {
        return new Response(
          `<html><script src="https://stc-zlogin.zdn.vn/main-2.4.9.js"></script><script>zpw_ver=645</script></html>`,
          {
            headers: {
              "content-type": "text/html",
              "set-cookie": "zlogin_sid=boot_e2e_1; Path=/; HttpOnly",
            },
          },
        );
      }
      if (url.pathname === "/account/logininfo" || url.pathname === "/account/verify-client") {
        return Response.json({ error_code: 0, data: {} });
      }
      if (url.pathname === "/account/authen/qr/generate") {
        return Response.json({
          error_code: 0,
          data: { code: "QR_E2E_CODE_1", image: "data:image/png;base64,iVBORw0KGgo=", token: "tok_e2e" },
        });
      }
      if (url.pathname === "/account/authen/qr/waiting-scan") {
        return Response.json({
          error_code: 0,
          data: { avatar: "https://cdn.example.invalid/e2e.png", display_name: "E2E Tester" },
        });
      }
      if (url.pathname === "/account/authen/qr/waiting-confirm") {
        return Response.json({ error_code: 0, data: null });
      }
      if (url.pathname === "/account/checksession") {
        return new Response("", {
          status: 200,
          headers: { "set-cookie": "zpw_sek=e2e_sess_cookie_val; Path=/" },
        });
      }
      if (url.pathname === "/api/login/getLoginInfo") {
        const zcid = url.searchParams.get("zcid") ?? "";
        const zcidExt = url.searchParams.get("zcid_ext") ?? "";
        const encKey = deriveParamsEncryptKey(zcid, zcidExt);
        const loginPayload = {
          uid: "10001",
          zpw_enk: activeSessionKey.toString("base64"),
          zpw_service_map_v3: makeFullServiceMap(mockBaseUrl, mockWsUrl),
          zpw_ws: [mockWsUrl],
        };
        return Response.json({
          error_code: 0,
          data: aesCbcEncryptB64(encKey, JSON.stringify(loginPayload)),
        });
      }
      if (url.pathname === "/api/login/getServerInfo") {
        return Response.json({
          error_code: 0,
          data: { settings: { features: { socket: { ping_interval: 20000 } } } },
        });
      }

      // Simulated Zalo API error_code != 0
      if (nextErrorCode !== 0) {
        const ec = nextErrorCode;
        nextErrorCode = 0;
        return Response.json({ error_code: ec, error_message: "mock error", data: "" });
      }

      const wrapEnc = (obj: unknown) =>
        Response.json({
          error_code: 0,
          error_message: "Successful.",
          data: aesCbcEncryptB64(activeSessionKey, JSON.stringify(obj)),
        });

      // Multipart chunk upload
      if (ct.includes("multipart/form-data")) {
        const rawBytes = new Uint8Array(await req.arrayBuffer());
        const rawStr = new TextDecoder("latin1").decode(rawBytes);
        const nameMatch = rawStr.match(/name="([^"]+)"/);
        const fnMatch = rawStr.match(/filename="([^"]+)"/);
        const bMatch = ct.match(/boundary=([^\s;]+)/);
        const boundary = bMatch ? bMatch[1]! : "";
        const sep = "\r\n\r\n";
        const bodyStart = rawStr.indexOf(sep) + sep.length;
        const endMarker = `\r\n--${boundary}--`;
        const bodyEnd = rawStr.indexOf(endMarker, bodyStart);
        const chunkSlice = rawBytes.slice(bodyStart, bodyEnd);
        const md5 = createHash("md5").update(chunkSlice).digest("hex");
        const encParams = url.searchParams.get("params");
        const parsedParams = encParams ? JSON.parse(aesCbcDecryptUtf8(activeSessionKey, encParams)) : null;
        recorded.push({
          origMethod: "POST",
          pathname: url.pathname,
          search: url.search,
          zpwVer: url.searchParams.get("zpw_ver"),
          zpwType: url.searchParams.get("zpw_type"),
          params: parsedParams,
          multipart: {
            fieldName: nameMatch?.[1] ?? "",
            fileName: fnMatch?.[1] ?? "",
            bytesLen: chunkSlice.length,
            md5,
          },
        });
        if (url.pathname.includes("photo_original/upload")) {
          return wrapEnc({
            finished: 1,
            chunkId: parsedParams?.chunkId ?? 1,
            photoId: "99887766",
            normalUrl: "https://mock.zalo.local/img/normal.png",
            hdUrl: "https://mock.zalo.local/img/hd.png",
            thumbUrl: "https://mock.zalo.local/img/thumb.png",
          });
        }
        return wrapEnc({
          finished: 1,
          chunkId: parsedParams?.chunkId ?? 1,
          fileId: "file_554433",
          fileUrl: "https://mock.zalo.local/files/doc.bin",
        });
      }

      // Standard encrypted GET/POST Zalo API
      let encParam: string | null = null;
      let bodyText = "";
      const queryParamsRaw = url.searchParams.get("params");
      if (req.method === "GET") {
        encParam = queryParamsRaw;
      } else {
        bodyText = await req.text();
        encParam = new URLSearchParams(bodyText).get("params") ?? queryParamsRaw;
      }
      const params = encParam ? JSON.parse(aesCbcDecryptUtf8(activeSessionKey, encParam)) : null;

      recorded.push({
        origMethod: req.method,
        pathname: url.pathname,
        search: url.search,
        zpwVer: url.searchParams.get("zpw_ver"),
        zpwType: url.searchParams.get("zpw_type"),
        params,
        body: bodyText,
        queryParamsRaw,
      });

      if (url.pathname === "/keepalive") {
        return Response.json({ error_code: 0, data: { config_vesion: 42 } });
      }
      if (url.pathname === "/api/message/sticker/sticker_detail") {
        return wrapEnc({ id: params?.sid, cateId: 10, type: 1 });
      }
      if (url.pathname === "/api/friend/profile/get") {
        return wrapEnc({ uid: "84901234567_uid", displayName: "Nguyen Van A", phone: params?.phone });
      }
      if (url.pathname === "/api/friend/sendreq") {
        return wrapEnc({ sent: true, toid: params?.toid });
      }
      return wrapEnc({ ok: true, endpoint: url.pathname, echo: params });
    },
  });
  mockBaseUrl = `http://127.0.0.1:${mockServer.port}`;
});

afterAll(() => {
  mockServer?.stop(true);
  mockWsServer?.stop(true);
  if (tempDir) {
    rmSync(tempDir, { recursive: true, force: true });
  }
});

describe("zca-rl M3 CLI modes (--version, --json) on real linked ELF64", () => {
  test("--version prints zca-rl 0.1.0 and exits 0", async () => {
    const proc = Bun.spawn([workerBin, "--version"], { stdout: "pipe", stderr: "pipe" });
    const code = await proc.exited;
    const out = await new Response(proc.stdout).text();
    expect(code).toBe(0);
    expect(out).toBe("zca-rl 0.1.0\n");
  });

  test("--json executes single op and returns structured JSON", async () => {
    const proc = Bun.spawn([workerBin, "--json", "auth.qrAbort", "{}"], { stdout: "pipe", stderr: "pipe" });
    const code = await proc.exited;
    const out = await new Response(proc.stdout).text();
    expect(code).toBe(0);
    const parsed = JSON.parse(out.trim());
    expect(parsed.ok).toBe(true);
    expect(parsed.data.aborted).toBe(true);
  });

  test("--json returns exit 1 and error envelope for invalid op", async () => {
    const proc = Bun.spawn([workerBin, "--json", "zca.nonexistent_op", "{}"], { stdout: "pipe", stderr: "pipe" });
    const code = await proc.exited;
    const out = await new Response(proc.stdout).text();
    expect(code).toBe(1);
    const parsed = JSON.parse(out.trim());
    expect(parsed.ok).toBe(false);
    expect(parsed.code).toBe(-1);
  });
});

describe("zca-rl M3 --stdio NDJSON worker, real AES-CBC/GCM crypto, WS streaming & full Zalo API surface", () => {
  let client: StdioWorkerClient;

  beforeAll(async () => {
    recorded = [];
    wsReceivedFrames = [];
    activeSessionKey = SESSION_KEY_BYTES;
    client = new StdioWorkerClient(workerBin, ["--stdio"]);
    const cfgRes = await client.rpc(1, "ctx.configure", {
      imei: "test-imei-0001",
      userAgent: "Mozilla/5.0 Test",
      language: "vi",
      uid: "10001",
      secretKey: SESSION_KEY_B64,
      baseUrl: mockBaseUrl,
      tlsInsecureLoopback: true,
      cookies: [
        { name: "zpw_sek", value: "demo_val", domain: "127.0.0.1", path: "/" },
        { name: "zpw_sek", value: "demo_val", domain: ".zalo.me", path: "/" },
      ],
      serviceMap: makeFullServiceMap(mockBaseUrl, mockWsUrl),
    });
    expect(cfgRes).toEqual({ id: 1, ok: true, data: { configured: true } });
  });

  afterAll(async () => {
    if (client) {
      const exitCode = await client.closeEof();
      expect(exitCode).toBe(0);
    }
  });

  test("session, real QR/cookie auth, cookies, and live encrypted WS event multiplexing over poll()", async () => {
    const ckRes = await client.rpc(2, "ctx.getCookies");
    expect(ckRes.ok).toBe(true);
    expect(Array.isArray(ckRes.data)).toBe(true);
    expect(ckRes.data.some((c: any) => c.name === "zpw_sek")).toBe(true);

    const qrStart = await client.rpc(3, "auth.qrStart");
    expect(qrStart.ok).toBe(true);
    expect(qrStart.data.state).toBe("Generated");
    expect(qrStart.data.code).toBe("QR_E2E_CODE_1");

    const qrScan = await client.rpc(4, "auth.qrPoll", { timeoutMs: 500 });
    expect(qrScan.ok).toBe(true);
    expect(qrScan.data.state).toBe(3); // Scanned
    expect(qrScan.data.info.display_name).toBe("E2E Tester");

    const qrConfirm = await client.rpc(5, "auth.qrPoll", { timeoutMs: 500 });
    expect(qrConfirm.ok).toBe(true);
    expect(qrConfirm.data.state).toBe(4); // Confirmed
    expect(qrConfirm.data.info.uid).toBe("10001");
    expect(qrConfirm.data.info.logged_in).toBe(true);

    const qrAbort = await client.rpc(6, "auth.qrAbort");
    expect(qrAbort.ok).toBe(true);
    expect(qrAbort.data.aborted).toBe(true);

    const loginCk = await client.rpc(7, "auth.loginCookie");
    expect(loginCk.ok).toBe(true);
    expect(loginCk.data.state).toBe("LoggedIn");
    expect(loginCk.data.logged_in).toBe(true);
    expect(loginCk.data.uid).toBe("10001");

    // Connect real RFC 6455 WS socket and verify real AES-256-GCM decrypted push events!
    const wsConn = await client.rpc(8, "ws.connect");
    expect(wsConn.ok).toBe(true);
    expect(wsConn.data.connected).toBe(true);

    const keyEv = await client.waitForEvent((ev) => ev.event === "zalo.ws" && ev.data?.type === "cipher_key");
    expect(keyEv.data.ready).toBe(true);

    const liveMsg = await client.waitForEvent(
      (ev) => ev.event === "zalo.ws" && ev.data?.type === "message" && ev.data?.data?.msgs?.[0]?.msgId === "m_live_1",
    );
    expect(liveMsg.data.data.msgs[0].content).toBe("hello live aes-gcm-zlib ws");

    const liveGrp = await client.waitForEvent(
      (ev) => ev.event === "zalo.ws" && ev.data?.type === "group_message" && ev.data?.data?.groupMsgs?.[0]?.msgId === "gm_live_1",
    );
    expect(liveGrp.data.data.groupMsgs[0].content).toBe("hello live group aes-gcm");

    const oldMsg = await client.rpc(9, "ws.requestOldMessages", { threadType: 0, reqId: "req_1" });
    expect(oldMsg.ok).toBe(true);
    const syncedEv = await client.waitForEvent(
      (ev) => ev.event === "zalo.ws" && ev.data?.type === "old_messages",
    );
    expect(syncedEv.data.data.msgs[0].msgId).toBe("old_msg_1");

    const oldReact = await client.rpc(10, "ws.requestOldReactions", { threadType: 0, reqId: "req_2" });
    expect(oldReact.ok).toBe(true);
    expect(wsReceivedFrames.some((f) => f.cmd === 510 && f.json.req_id === "req_1")).toBe(true);
    expect(wsReceivedFrames.some((f) => f.cmd === 610 && f.json.req_id === "req_2")).toBe(true);

    // RS #434: worker ws.requestOld* honor lastMsgId / last_msg_id (zca-js requestOldMessages(threadType, lastMsgId))
    const oldSince = await client.rpc(12, "ws.requestOldMessages", { threadType: 0, reqId: "req_3", lastMsgId: "9001" });
    expect(oldSince.ok).toBe(true);
    const oldSinceG = await client.rpc(13, "ws.requestOldMessages", { threadType: 1, reqId: "req_4", last_msg_id: "9002" });
    expect(oldSinceG.ok).toBe(true);
    const oldReactSince = await client.rpc(14, "ws.requestOldReactions", { threadType: 0, reqId: "req_5", lastMsgId: "9003" });
    expect(oldReactSince.ok).toBe(true);
    await Bun.sleep(150);
    expect(wsReceivedFrames.some((f) => f.cmd === 510 && f.json.lastId === "9001")).toBe(true);
    expect(wsReceivedFrames.some((f) => f.cmd === 511 && f.json.lastId === "9002")).toBe(true);
    expect(wsReceivedFrames.some((f) => f.cmd === 610 && f.json.lastId === "9003")).toBe(true);

    const wsDisc = await client.rpc(11, "ws.disconnect", { code: 1000 });
    expect(wsDisc.ok).toBe(true);
  });

  test("Messaging: send_message (1-1 text, styles, group @mentions, quote, image & file attachments)", async () => {
    // 1-1 text with styles & ttl
    const r1 = await client.rpc("m1", "zca.send_message", {
      threadId: "20002",
      threadType: 0,
      msg: "Xin chao Zalo!",
      ttl: 60000,
      styles: [{ start: 0, len: 8, st: "b" }],
      urgency: 1,
    });
    expect(r1.id).toBe("m1");
    expect(r1.ok).toBe(true);
    expect(lastReq().origMethod).toBe("POST");
    expect(lastReq().pathname).toBe("/api/message/sms");
    expect(lastReq().search).toContain("nretry=0");
    expect(lastReq().zpwVer).toBe("645");
    expect(lastReq().zpwType).toBe("30");
    expect(lastReq().params?.toid).toBe("20002");
    expect(lastReq().params?.message).toBe("Xin chao Zalo!");
    expect(lastReq().params?.ttl).toBe(60000);
    expect(lastReq().params?.imei).toBe("test-imei-0001");
    expect(JSON.parse(lastReq().params?.textProperties)).toEqual({ styles: [{ start: 0, len: 8, st: "b" }], ver: 0 });
    expect(lastReq().params?.metaData).toEqual({ urgency: 1 });

    // Group @mentions -> /api/group/mention
    const r2 = await client.rpc("m2", "zca.send_message", {
      threadId: "g_9001",
      threadType: 1,
      msg: "@All hop team!",
      mentions: [{ pos: 0, len: 4, uid: "-1" }],
    });
    expect(r2.ok).toBe(true);
    expect(lastReq().pathname).toBe("/api/group/mention");
    expect(lastReq().params?.grid).toBe("g_9001");
    expect(JSON.parse(lastReq().params?.mentionInfo)).toEqual([{ pos: 0, uid: "-1", len: 4, type: 1 }]);

    // Quote reply -> /api/message/quote
    const r3 = await client.rpc("m3", "zca.send_message", {
      threadId: "20002",
      threadType: 0,
      msg: "Dong y!",
      quote: { uidFrom: "20002", msgId: "555111", cliMsgId: "555110", ts: 1700000000, ttl: 0, content: "Chot don nhe" },
    });
    expect(r3.ok).toBe(true);
    expect(lastReq().pathname).toBe("/api/message/quote");
    expect(lastReq().params?.qmsgOwner).toBe("20002");
    expect(lastReq().params?.qmsgId).toBe(555111);
    expect(lastReq().params?.qmsg).toBe("Chot don nhe");

    // Pre-uploaded image attachment -> /api/message/photo_original/send
    const r4 = await client.rpc("m4", "zca.send_message", {
      threadId: "20002",
      threadType: 0,
      msg: "Anh san pham",
      attachment: {
        fileType: "image",
        photoId: "99887766",
        normalUrl: "https://mock.zalo.local/img/normal.png",
        hdUrl: "https://mock.zalo.local/img/hd.png",
        thumbUrl: "https://mock.zalo.local/img/thumb.png",
        width: 800,
        height: 600,
        hdSize: 12345,
      },
    });
    expect(r4.ok).toBe(true);
    expect(lastReq().pathname).toBe("/api/message/photo_original/send");
    expect(lastReq().params?.photoId).toBe("99887766");
    expect(lastReq().params?.desc).toBe("Anh san pham");

    // Pre-uploaded file attachment in group -> /api/group/asyncfile/msg
    const r5 = await client.rpc("m5", "zca.send_message", {
      threadId: "g_9001",
      threadType: 1,
      attachment: {
        fileType: "others",
        fileId: "file_554433",
        fileUrl: "https://mock.zalo.local/files/doc.bin",
        checksum: "d41d8cd98f00b204e9800998ecf8427e",
        fileName: "bao_gia.pdf",
        extention: "pdf",
        totalSize: 4096,
      },
    });
    expect(r5.ok).toBe(true);
    expect(lastReq().pathname).toBe("/api/group/asyncfile/msg");
    expect(lastReq().params?.fileId).toBe("file_554433");
  });

  test("RS #434 quote: qmsgType per zca-js getClientMessageType + qmsgAttach per prepareQMSGAttach (group only)", async () => {
    const typeCases: Array<[string, number]> = [
      ["webchat", 1],
      ["chat.voice", 31],
      ["chat.photo", 32],
      ["chat.sticker", 36],
      ["chat.doodle", 37],
      ["chat.recommended", 38],
      ["chat.link", 38],
      ["chat.location.new", 43],
      ["chat.video.msg", 44],
      ["share.file", 46],
      ["chat.gif", 49],
    ];
    for (const [msgType, code] of typeCases) {
      const r = await client.rpc(`qt_${msgType}`, "zca.send_message", {
        threadId: "20002",
        threadType: 0,
        msg: "re",
        quote: { uidFrom: "20002", msgId: "555111", cliMsgId: "555110", ts: 1700000000, ttl: 0, msgType, content: "x" },
      });
      expect(r.ok).toBe(true);
      expect(lastReq().pathname).toBe("/api/message/quote");
      expect(lastReq().params?.qmsgType).toBe(code);
      expect(lastReq().params?.qmsgAttach).toBeUndefined(); // 1-1 quotes never carry qmsgAttach
    }
    const grp = (quote: Record<string, any>) =>
      client.rpc("qg", "zca.send_message", { threadId: "g_9001", threadType: 1, msg: "re", quote: { uidFrom: "20002", msgId: "555111", cliMsgId: "555110", ts: 1700000000, ttl: 0, ...quote } });

    // string content + propertyExt -> raw propertyExt
    expect((await grp({ msgType: "webchat", content: "hi", propertyExt: { color: 0, size: 0 } })).ok).toBe(true);
    expect(lastReq().pathname).toBe("/api/group/quote");
    expect(JSON.parse(lastReq().params?.qmsgAttach)).toEqual({ color: 0, size: 0 });
    expect(lastReq().params?.qmsgType).toBe(1);
    // string content without propertyExt -> omitted
    expect((await grp({ msgType: "webchat", content: "hi" })).ok).toBe(true);
    expect(lastReq().params?.qmsgAttach).toBeUndefined();
    // chat.todo -> fixed properties object
    expect((await grp({ msgType: "chat.todo", content: { title: "t" } })).ok).toBe(true);
    expect(JSON.parse(lastReq().params?.qmsgAttach)).toEqual({
      properties: { color: 0, size: 0, type: 0, subType: 0, ext: '{"shouldParseLinkOrContact":0}' },
    });
    // media object -> content + thumbUrl(thumb) / oriUrl,normalUrl(href)
    expect((await grp({ msgType: "chat.photo", content: { title: "pic", thumb: "https://t/x.jpg", href: "https://h/x.jpg" } })).ok).toBe(true);
    expect(lastReq().params?.qmsgType).toBe(32);
    expect(JSON.parse(lastReq().params?.qmsgAttach)).toEqual({
      title: "pic",
      thumb: "https://t/x.jpg",
      href: "https://h/x.jpg",
      thumbUrl: "https://t/x.jpg",
      oriUrl: "https://h/x.jpg",
      normalUrl: "https://h/x.jpg",
    });
    // numeric / non-object content -> "[]"
    expect((await grp({ msgType: "chat.sticker", content: 7 })).ok).toBe(true);
    expect(lastReq().params?.qmsgAttach).toBe("[]");
  });

  test("RS #434 [B3] create_group sends POST with encrypted params on URL query string and empty body", async () => {
    const r = await client.rpc("cg1", "zca.create_group", { name: "Nhom Sales", members: ["30001", "30002"] });
    expect(r.ok).toBe(true);
    expect(lastReq().pathname).toBe("/api/group/create/v2");
    expect(lastReq().origMethod).toBe("POST");
    expect(lastReq().queryParamsRaw).toBeTruthy();
    expect(lastReq().body).toBe("");
    expect(lastReq().params?.gname).toBe("Nhom Sales");
    expect(lastReq().params?.gdesc).toBeNull();
    expect(lastReq().params?.members).toEqual(["30001", "30002"]);
    expect(lastReq().params?.membersTypes).toEqual([-1, -1]);
    expect(lastReq().params?.nameChanged).toBe(1);
    expect(lastReq().params?.createLink).toBe(1);
    expect(lastReq().params?.clientLang).toBeDefined();
    expect(lastReq().params?.imei).toBeDefined();
    expect(lastReq().params?.zsource).toBe(601);
    expect(lastReq().params?.clientId).toBeDefined();
  });

  test("Media: upload_attachment reads local PNG & 3-chunk binary file with real AES-256-CBC, zpw_ver/zpw_type, MD5 & PNG dimensions", async () => {
    const pngPath = join(tempDir, "sample.png");
    const pngBytes = createMinimalPng(640, 480);
    writeFileSync(pngPath, pngBytes);
    const expectedPngMd5 = createHash("md5").update(pngBytes).digest("hex");

    const upImg = await client.rpc(20, "zca.upload_attachment", {
      threadId: "20002",
      threadType: 0,
      filePath: pngPath,
    });
    expect(upImg.ok).toBe(true);
    expect(upImg.data.fileType).toBe("image");
    expect(upImg.data.photoId).toBe("99887766");
    expect(upImg.data.checksum).toBe(expectedPngMd5);
    expect(upImg.data.width).toBe(640);
    expect(upImg.data.height).toBe(480);
    expect(upImg.data.totalSize).toBe(pngBytes.length);
    expect(lastReq().pathname).toBe("/api/message/photo_original/upload");
    expect(lastReq().zpwVer).toBe("645");
    expect(lastReq().zpwType).toBe("30");
    expect(lastReq().multipart?.fieldName).toBe("chunkContent");
    expect(lastReq().multipart?.fileName).toBe("sample.png");
    expect(lastReq().multipart?.md5).toBe(expectedPngMd5);

    // Multi-chunk binary file upload (chunkSize = 65536, 140 KiB file -> 3 chunks with real AES key reload & zeroize!)
    const binPath = join(tempDir, "contract.pdf");
    const binBytes = new Uint8Array(143360); // 140 KiB = 65536 + 65536 + 12288
    for (let i = 0; i < binBytes.length; i++) binBytes[i] = (i * 37) & 0xff;
    writeFileSync(binPath, binBytes);
    const expectedBinMd5 = createHash("md5").update(binBytes).digest("hex");

    const beforeCount = recorded.length;
    const upFile = await client.rpc(21, "zca.upload_attachment", {
      threadId: "g_9001",
      threadType: 1,
      filePath: binPath,
      chunkSize: 65536,
    });
    expect(upFile.ok).toBe(true);
    expect(upFile.data.fileType).toBe("others");
    expect(upFile.data.fileId).toBe("file_554433");
    expect(upFile.data.fileUrl).toBe("https://mock.zalo.local/files/doc.bin");
    expect(upFile.data.checksum).toBe(expectedBinMd5);
    expect(upFile.data.totalChunks).toBe(3);
    expect(recorded.length - beforeCount).toBe(3);
    expect(recorded[beforeCount]!.pathname).toBe("/api/group/asyncfile/upload");
    expect(recorded[beforeCount]!.zpwVer).toBe("645");
    expect(recorded[beforeCount]!.params?.chunkId).toBe(1);
    expect(recorded[beforeCount + 1]!.params?.chunkId).toBe(2);
    expect(recorded[beforeCount + 2]!.params?.chunkId).toBe(3);
    expect(recorded[beforeCount]!.multipart?.bytesLen).toBe(65536);
    expect(recorded[beforeCount + 1]!.multipart?.bytesLen).toBe(65536);
    expect(recorded[beforeCount + 2]!.multipart?.bytesLen).toBe(12288);

    // [B2] Out-of-range / non-number RPC chunkSize falls back to 2 MiB (no 250-req storm, no i64 overflow)
    const edgePath = join(tempDir, "edge.bin");
    const edgeBytes = new Uint8Array(250);
    for (let i = 0; i < edgeBytes.length; i++) edgeBytes[i] = (i * 17) & 0xff;
    writeFileSync(edgePath, edgeBytes);
    const rawCases = ["0", "-1", "1", "true", `"100"`, "65535", "8388609", "1099511627776", "9223372036854775807"];
    for (let idx = 0; idx < rawCases.length; idx++) {
      const cVal = rawCases[idx]!;
      const b0 = recorded.length;
      const line = `{"id":"b2_${idx}","op":"zca.upload_attachment","args":{"threadId":"g_9001","threadType":1,"filePath":${JSON.stringify(edgePath)},"chunkSize":${cVal}}}`;
      const res = await client.rpcRaw(line, `upload_b2_${cVal}`);
      expect(res.ok).toBe(true);
      expect(res.data.fileId).toBe("file_554433");
      expect(res.data.totalChunks).toBe(1);
      expect(recorded.length - b0).toBe(1);
      expect(recorded[b0]!.multipart?.bytesLen).toBe(250);
    }
  });

  test("Messaging ops: forward_message, undo, delete_message, set_reaction/add_reaction, send_seen, send_typing, stickers, parse_link", async () => {
    const fw = await client.rpc(30, "zca.forward_message", {
      message: "Chuyen tiep don hang",
      threadIds: ["20002", "20003"],
      threadType: 0,
    });
    expect(fw.ok).toBe(true);
    expect(lastReq().pathname).toBe("/api/message/mforward");
    expect(lastReq().params?.totalIds).toBe(2);

    const un1 = await client.rpc(31, "zca.undo", { msgId: "12345", cliMsgId: "12344", threadId: "20002", threadType: 0 });
    expect(un1.ok).toBe(true);
    expect(lastReq().pathname).toBe("/api/message/undo");
    expect(lastReq().params?.msgId).toBe(12345);

    const un2 = await client.rpc(32, "zca.undo", { msgId: "12346", cliMsgId: "12345", threadId: "g_9001", threadType: 1 });
    expect(un2.ok).toBe(true);
    expect(lastReq().pathname).toBe("/api/group/undomsg");
    expect(lastReq().params?.grid).toBe("g_9001");

    const del = await client.rpc(33, "zca.delete_message", {
      msgId: "12345",
      cliMsgId: "12344",
      uidFrom: "10001",
      threadId: "20002",
      threadType: 0,
      onlyMe: true,
    });
    expect(del.ok).toBe(true);
    expect(lastReq().pathname).toBe("/api/message/delete");
    expect(lastReq().params?.onlyMe).toBe(1);

    const react = await client.rpc(34, "zca.set_reaction", {
      icon: "/-heart",
      msgId: "777",
      cliMsgId: "776",
      threadId: "20002",
      threadType: 0,
    });
    expect(react.ok).toBe(true);
    expect(lastReq().pathname).toBe("/api/message/reaction");
    const reactInner = JSON.parse(lastReq().params?.react_list[0].message);
    expect(reactInner.rIcon).toBe("/-heart");
    expect(reactInner.rType).toBe(5);
    expect(reactInner.source).toBe(6);

    const reactAlias = await client.rpc(35, "zca.add_reaction", {
      icon: "like",
      msgId: "778",
      cliMsgId: "777",
      threadId: "g_9001",
      threadType: 1,
    });
    expect(reactAlias.ok).toBe(true);
    expect(lastReq().pathname).toBe("/api/group/reaction");
    const reactInner2 = JSON.parse(lastReq().params?.react_list[0].message);
    expect(reactInner2.rIcon).toBe("/-strong");
    expect(reactInner2.rType).toBe(3);

    const seen = await client.rpc(36, "zca.send_seen", {
      threadId: "20002",
      threadType: 0,
      messages: [{ msgId: "11", cliMsgId: "10", uidFrom: "20002", idTo: "10001", msgType: "webchat", st: 0, at: 0, cmd: 0, ts: 1700000000 }],
    });
    expect(seen.ok).toBe(true);
    expect(lastReq().pathname).toBe("/api/message/seenv2");

    const typ = await client.rpc(37, "zca.send_typing", { threadId: "20002", threadType: 0 });
    expect(typ.ok).toBe(true);
    expect(lastReq().pathname).toBe("/api/message/typing");

    const stk = await client.rpc(38, "zca.get_stickers", { keyword: "hello" });
    expect(stk.ok).toBe(true);
    expect(lastReq().origMethod).toBe("GET");
    expect(lastReq().pathname).toBe("/api/message/sticker/suggest/stickers");

    const stkDet = await client.rpc(39, "zca.get_stickers_detail", { stickerIds: [101, 202] });
    expect(stkDet.ok).toBe(true);
    expect(Array.isArray(stkDet.data)).toBe(true);
    expect(stkDet.data.map((x: any) => x.id)).toEqual([101, 202]);

    const plink = await client.rpc(40, "zca.parse_link", { link: "https://example.com" });
    expect(plink.ok).toBe(true);
    expect(lastReq().pathname).toBe("/api/message/parselink");
  });

  test("Friends & Profile: find_user (0->84), get_user_info (_0), send_friend_request (/api/friend/sendreq), accept/reject/undo/alias/block", async () => {
    const fu = await client.rpc(50, "zca.find_user", { phone: "0901234567" });
    expect(fu.ok).toBe(true);
    expect(lastReq().origMethod).toBe("GET");
    expect(lastReq().pathname).toBe("/api/friend/profile/get");
    expect(lastReq().params?.phone).toBe("84901234567");

    const ui = await client.rpc(51, "zca.get_user_info", { userIds: ["30001", "30002_0"] });
    expect(ui.ok).toBe(true);
    expect(lastReq().origMethod).toBe("POST");
    expect(lastReq().pathname).toBe("/api/social/friend/getprofiles/v2");
    expect(lastReq().params?.friend_pversion_map).toEqual(["30001_0", "30002_0"]);

    const me = await client.rpc(52, "zca.fetch_account_info");
    expect(me.ok).toBe(true);
    expect(lastReq().pathname).toBe("/api/social/profile/me-v2");

    const allFr = await client.rpc(53, "zca.get_all_friends", { page: 1, count: 500 });
    expect(allFr.ok).toBe(true);
    expect(lastReq().pathname).toBe("/api/social/friend/getfriends");

    // Critical endpoint for "Ket ban Zalo" button: /api/friend/sendreq
    const sfr = await client.rpc(54, "zca.send_friend_request", {
      toid: "84901234567_uid",
      msg: "Chao anh/chi, ket ban Zalo nhe!",
    });
    expect(sfr.ok).toBe(true);
    expect(lastReq().origMethod).toBe("POST");
    expect(lastReq().pathname).toBe("/api/friend/sendreq");
    expect(lastReq().params?.toid).toBe("84901234567_uid");
    expect(lastReq().params?.msg).toBe("Chao anh/chi, ket ban Zalo nhe!");
    expect(lastReq().params?.reqsrc).toBe(30);
    expect(lastReq().params?.imei).toBe("test-imei-0001");
    expect(JSON.parse(lastReq().params?.srcParams)).toEqual({ uidTo: "84901234567_uid" });

    const ops: Array<[string, Record<string, any>, string, string]> = [
      ["accept_friend_request", { friendId: "30001" }, "POST", "/api/friend/accept"],
      ["reject_friend_request", { friendId: "30001" }, "POST", "/api/friend/reject"],
      ["undo_friend_request", { friendId: "30001" }, "POST", "/api/friend/undo"],
      ["get_sent_friend_request", {}, "GET", "/api/friend/requested/list"],
      ["get_friend_request_status", { friendId: "30001" }, "GET", "/api/friend/reqstatus"],
      ["remove_friend", { friendId: "30001" }, "POST", "/api/friend/remove"],
      ["change_friend_alias", { friendId: "30001", alias: "Khach VIP" }, "GET", "/api/alias/update"],
      ["remove_friend_alias", { friendId: "30001" }, "GET", "/api/alias/remove"],
      ["get_alias_list", { page: 1, count: 50 }, "GET", "/api/alias/list"],
      ["block_user", { userId: "30001" }, "POST", "/api/friend/block"],
      ["unblock_user", { userId: "30001" }, "POST", "/api/friend/unblock"],
      ["block_view_feed", { userId: "30001", isBlockFeed: true }, "POST", "/api/friend/feed/block"],
    ];
    for (let i = 0; i < ops.length; i++) {
      const [op, args, meth, path] = ops[i]!;
      const res = await client.rpc(60 + i, `zca.${op}`, args);
      expect(res.ok).toBe(true);
      expect(lastReq().origMethod).toBe(meth);
      expect(lastReq().pathname).toBe(path);
    }
  });

  test("Groups, Admin, Boards, Notes, Polls, Reminders, Catalogs, KeepAlive & Custom", async () => {
    const gi = await client.rpc(100, "zca.get_group_info", { groupIds: ["g_1", "g_2"] });
    expect(gi.ok).toBe(true);
    expect(lastReq().pathname).toBe("/api/group/getmg-v2");
    expect(JSON.parse(lastReq().params?.gridVerMap)).toEqual({ g_1: 0, g_2: 0 });

    const gm = await client.rpc(101, "zca.get_group_members_info", { memberIds: ["40001", "40002_0"] });
    expect(gm.ok).toBe(true);
    expect(lastReq().pathname).toBe("/api/social/group/members");
    expect(lastReq().params?.friend_pversion_map).toEqual(["40001_0", "40002_0"]);

    const gh = await client.rpc(102, "zca.get_group_chat_history", { groupId: "g_1", count: 25, lastActionId: "cursor_9" });
    expect(gh.ok).toBe(true);
    // RS #432: history is now `get_cloud_message` (service group_cloud_message, /api/cm/getrecentv2|getoldv2?nretry=0)
    expect(lastReq().pathname).toBe("/api/cm/getrecentv2");
    expect(lastReq().search).toContain("nretry=0");
    expect(lastReq().params?.groupId).toBe("_1"); // leading 'g' stripped
    expect(lastReq().params?.count).toBe(25);
    expect(lastReq().params?.globalMsgId).toBe("cursor_9");
    expect(lastReq().params?.src).toBe(3);

    const table: Array<[string, Record<string, any>, string, string]> = [
      ["get_all_groups", {}, "GET", "/api/group/getlg/v4"],
      ["create_group", { name: "Nhom Sales", members: ["30001", "30002"] }, "POST", "/api/group/create/v2"],
      ["add_user_to_group", { groupId: "g_1", members: ["30003"] }, "POST", "/api/group/invite/v2"],
      ["remove_user_from_group", { groupId: "g_1", members: ["30003"] }, "POST", "/api/group/kickout"],
      ["change_group_name", { groupId: "g_1", name: "Nhom Sales V2" }, "POST", "/api/group/updateinfo"],
      ["add_group_deputy", { groupId: "g_1", members: ["30002"] }, "GET", "/api/group/admins/add"],
      ["remove_group_deputy", { groupId: "g_1", members: ["30002"] }, "GET", "/api/group/admins/remove"],
      ["change_group_owner", { groupId: "g_1", memberId: "30002" }, "GET", "/api/group/change-owner"],
      ["enable_group_link", { groupId: "g_1" }, "GET", "/api/group/link/new"],
      ["disable_group_link", { groupId: "g_1" }, "GET", "/api/group/link/disable"],
      ["get_group_link_detail", { groupId: "g_1" }, "GET", "/api/group/link/detail"],
      ["get_pending_group_members", { groupId: "g_1" }, "GET", "/api/group/pending-mems/list"],
      ["review_pending_member_request", { groupId: "g_1", members: ["30004"], approve: true }, "GET", "/api/group/pending-mems/review"],
      ["get_group_blocked_member", { groupId: "g_1", page: 1, count: 20 }, "GET", "/api/group/blockedmems/list"],
      ["add_group_blocked_member", { groupId: "g_1", members: ["30005"] }, "GET", "/api/group/blockedmems/add"],
      ["remove_group_blocked_member", { groupId: "g_1", members: ["30005"] }, "GET", "/api/group/blockedmems/remove"],
      ["update_group_settings", { groupId: "g_1", lockSendMsg: true, joinAppr: false }, "GET", "/api/group/setting/update"],
      ["leave_group", { groupId: "g_1", silent: true }, "POST", "/api/group/leave"],
      ["disperse_group", { groupId: "g_1" }, "POST", "/api/group/disperse"],
      ["get_list_board", { groupId: "g_1", page: 1, count: 10 }, "GET", "/api/board/list"],
      ["create_note", { groupId: "g_1", title: "Ghi chu quan trong", pinAct: true }, "POST", "/api/board/topic/createv2"],
      ["edit_note", { groupId: "g_1", topicId: "t_1", title: "Ghi chu da sua", pinAct: false }, "POST", "/api/board/topic/updatev2"],
      ["create_poll", { groupId: "g_1", question: "An gi?", options: ["Pho", "Bun"], allowMultiChoices: true }, "POST", "/api/poll/create"],
      ["get_poll_detail", { pollId: 888 }, "POST", "/api/poll/detail"],
      ["vote_poll", { pollId: 888, optionIds: [1] }, "GET", "/api/poll/vote"],
      ["lock_poll", { pollId: 888 }, "POST", "/api/poll/end"],
      ["create_reminder", { threadId: "20002", threadType: 0, title: "Goi lai khach" }, "POST", "/api/board/oneone/create"],
      ["create_reminder", { threadId: "g_1", threadType: 1, title: "Hop tuan" }, "POST", "/api/board/topic/createv2"],
      ["edit_reminder", { threadId: "20002", threadType: 0, reminderId: "r_1", title: "Goi 15h" }, "POST", "/api/board/oneone/update"],
      ["edit_reminder", { threadId: "g_1", threadType: 1, topicId: "r_2", title: "Hop 16h" }, "POST", "/api/board/topic/updatev2"],
      ["remove_reminder", { threadId: "20002", threadType: 0, reminderId: "r_1" }, "POST", "/api/board/oneone/remove"],
      ["remove_reminder", { threadId: "g_1", threadType: 1, reminderId: "r_2" }, "POST", "/api/board/topic/remove"],
      ["get_reminder", { reminderId: "r_2" }, "GET", "/api/board/topic/getReminder"],
      ["get_list_reminder", { threadId: "20002", threadType: 0 }, "GET", "/api/board/oneone/list"],
      ["get_list_reminder", { threadId: "g_1", threadType: 1 }, "GET", "/api/board/listReminder"],
      ["get_reminder_responses", { reminderId: "r_2" }, "GET", "/api/board/topic/listResponseEvent"],
      ["get_catalog_list", { limit: 20, page: 0 }, "POST", "/api/prodcatalog/catalog/list"],
      ["create_catalog", { catalogName: "San pham moi" }, "POST", "/api/prodcatalog/catalog/create"],
      ["update_catalog", { catalogId: "cat_1", catalogName: "San pham hot" }, "POST", "/api/prodcatalog/catalog/update"],
      ["delete_catalog", { catalogId: "cat_1" }, "POST", "/api/prodcatalog/catalog/delete"],
      ["get_product_catalog_list", { catalogId: "cat_1", limit: 50 }, "POST", "/api/prodcatalog/product/list"],
      ["create_product_catalog", { catalogId: "cat_1", productName: "Goi Pro", price: "500000", description: "CRM" }, "POST", "/api/prodcatalog/product/create"],
      ["update_product_catalog", { catalogId: "cat_1", productId: "p_1", productName: "Goi Pro+", price: "600000", createTime: 1700000000 }, "POST", "/api/prodcatalog/product/update"],
      ["delete_product_catalog", { catalogId: "cat_1", productIds: ["p_1"] }, "POST", "/api/prodcatalog/product/mdelete"],
      ["keep_alive", {}, "GET", "/keepalive"],
      ["custom", { method: "POST", service: "profile", path: "/api/custom/ping", params: { hello: "world" } }, "POST", "/api/custom/ping"],
    ];

    for (let i = 0; i < table.length; i++) {
      const [op, args, meth, path] = table[i]!;
      const res = await client.rpc(110 + i, `zca.${op}`, args);
      expect(res.ok).toBe(true);
      expect(lastReq().origMethod).toBe(meth);
      expect(lastReq().pathname).toBe(path);
    }
  });

  test("RS #443: get_group_link_info GET /api/group/link/ginfo (default mpage=1, memberPage/mpage pagination, invalid link)", async () => {
    const def = await client.rpc(190, "zca.get_group_link_info", { link: "https://zalo.me/g/abc123" });
    expect(def.ok).toBe(true);
    expect(lastReq().origMethod).toBe("GET");
    expect(lastReq().pathname).toBe("/api/group/link/ginfo");
    expect(lastReq().params).toEqual({
      link: "https://zalo.me/g/abc123",
      avatar_size: 120,
      member_avatar_size: 120,
      mpage: 1,
    });

    const pg2 = await client.rpc(191, "zca.get_group_link_info", { link: "https://zalo.me/g/abc123", memberPage: 2 });
    expect(pg2.ok).toBe(true);
    expect(lastReq().origMethod).toBe("GET");
    expect(lastReq().pathname).toBe("/api/group/link/ginfo");
    expect(lastReq().params).toEqual({
      link: "https://zalo.me/g/abc123",
      avatar_size: 120,
      member_avatar_size: 120,
      mpage: 2,
    });

    const pg3 = await client.rpc(192, "zca.get_group_link_info", { link: "  https://zalo.me/g/abc123  ", mpage: 3 });
    expect(pg3.ok).toBe(true);
    expect(lastReq().origMethod).toBe("GET");
    expect(lastReq().pathname).toBe("/api/group/link/ginfo");
    expect(lastReq().params).toEqual({
      link: "https://zalo.me/g/abc123",
      avatar_size: 120,
      member_avatar_size: 120,
      mpage: 3,
    });

    const pgZero = await client.rpc(193, "zca.get_group_link_info", { link: "https://zalo.me/g/abc123", memberPage: 0 });
    expect(pgZero.ok).toBe(true);
    expect(lastReq().params?.mpage).toBe(1);

    const missing = await client.rpc(194, "zca.get_group_link_info", {});
    expect(missing.ok).toBe(false);
    expect(missing.code).toBe(-1);

    const empty = await client.rpc(195, "zca.get_group_link_info", { link: "" });
    expect(empty.ok).toBe(false);
    expect(empty.code).toBe(-1);

    const blank = await client.rpc(196, "zca.get_group_link_info", { link: "   \t " });
    expect(blank.ok).toBe(false);
    expect(blank.code).toBe(-1);
  });

  test("Zalo API error_code != 0 propagates code=-9 and zaloCode in NDJSON envelope", async () => {
    nextErrorCode = 225;
    const res = await client.rpc(200, "zca.send_friend_request", { toid: "already_friend", msg: "hi" });
    expect(res.id).toBe(200);
    expect(res.ok).toBe(false);
    expect(res.code).toBe(-9);
    expect(res.zaloCode).toBe(225);
  });

  test("Full E2E cold-start workflow on real linked zca-worker: QR login -> WS AES-GCM -> sendFriendRequest -> sendMessage", async () => {
    const e2eKey = randomBytes(32);
    activeSessionKey = e2eKey;
    const e2eClient = new StdioWorkerClient(workerBin, ["--stdio"]);
    try {
      // Cold start: ONLY baseUrl + tlsInsecureLoopback (NO pre-seeded secretKey/uid/serviceMap!)
      const cfg = await e2eClient.rpc("e1", "ctx.configure", {
        baseUrl: mockBaseUrl,
        tlsInsecureLoopback: true,
      });
      expect(cfg.ok).toBe(true);

      // 1. Full QR login populates imei, cookies, uid, secretKey, serviceMap, zpw_ws from server!
      const s = await e2eClient.rpc("e2", "auth.qrStart");
      expect(s.ok).toBe(true);
      expect(s.data.state).toBe("Generated");

      const p1 = await e2eClient.rpc("e3", "auth.qrPoll", { timeoutMs: 500 });
      expect(p1.ok).toBe(true);
      expect(p1.data.state).toBe(3);

      const p2 = await e2eClient.rpc("e4", "auth.qrPoll", { timeoutMs: 500 });
      expect(p2.ok).toBe(true);
      expect(p2.data.state).toBe(4);
      expect(p2.data.info.uid).toBe("10001");
      expect(p2.data.info.ws_count).toBe(1);

      // 2. Connect WS using zpw_ws discovered by getLoginInfo & receive real AES-256-GCM frames
      const wc = await e2eClient.rpc("e5", "ws.connect");
      expect(wc.ok).toBe(true);
      const ev = await e2eClient.waitForEvent(
        (e) => e.event === "zalo.ws" && e.data?.type === "message" && e.data?.data?.msgs?.[0]?.msgId === "m_live_1",
      );
      expect(ev.data.data.msgs[0].content).toBe("hello live aes-gcm-zlib ws");

      // 3. Call zca.send_friend_request encrypted with the dynamically obtained e2eKey!
      const fr = await e2eClient.rpc("e6", "zca.send_friend_request", {
        toid: "e2e_target_uid",
        msg: "Ket ban E2E tu zca-rl!",
      });
      expect(fr.ok).toBe(true);
      expect(fr.data.sent).toBe(true);
      expect(fr.data.toid).toBe("e2e_target_uid");

      // 4. Call zca.send_message encrypted with the dynamically obtained e2eKey!
      const sm = await e2eClient.rpc("e7", "zca.send_message", {
        threadId: "e2e_target_uid",
        threadType: 0,
        msg: "Tin nhan E2E thuan Rul!",
      });
      expect(sm.ok).toBe(true);
      expect(sm.data.echo.message).toBe("Tin nhan E2E thuan Rul!");

      // 5. Disconnect WS & clean exit
      const wd = await e2eClient.rpc("e8", "ws.disconnect", { code: 1000 });
      expect(wd.ok).toBe(true);
    } finally {
      activeSessionKey = SESSION_KEY_BYTES;
      const code = await e2eClient.closeEof();
      expect(code).toBe(0);
    }
  });

  test("HTTPS loopback (https://127.0.0.1) directly via zca-worker --stdio verifies TLS survival & canonical getLoginInfo outer signkey", async () => {
    const keyPath = join(tempDir, "tls_loopback.key");
    const certPath = join(tempDir, "tls_loopback.crt");
    const gen = Bun.spawnSync([
      "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
      "-keyout", keyPath, "-out", certPath, "-days", "1",
      "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1",
    ], { stdout: "pipe", stderr: "pipe" });
    expect(gen.exitCode).toBe(0);

    const tlsKey = randomBytes(32);
    let capturedLoginQuery: Record<string, string> | null = null;
    let tlsServer: ReturnType<typeof Bun.serve> | null = null;
    const tlsClient = new StdioWorkerClient(workerBin, ["--stdio"]);
    try {
      tlsServer = Bun.serve({
        hostname: "127.0.0.1",
        port: 0,
        tls: {
          key: Bun.file(keyPath),
          cert: Bun.file(certPath),
        },
        async fetch(req) {
          const url = new URL(req.url);
          const origin = `https://127.0.0.1:${url.port}`;
          if (url.pathname === "/api/login/getLoginInfo") {
            capturedLoginQuery = Object.fromEntries(url.searchParams.entries());
            const zcid = url.searchParams.get("zcid")!;
            const zcidExt = url.searchParams.get("zcid_ext")!;
            const encKey = deriveParamsEncryptKey(zcid, zcidExt);
            const infoPayload = {
              uid: "77701",
              zpw_enk: tlsKey.toString("base64"),
              zpw_ws: [],
              zpw_service_map_v3: { chat: [origin] },
            };
            return Response.json({
              error_code: 0,
              error_message: "Successful.",
              data: aesCbcEncryptB64(encKey, JSON.stringify(infoPayload)),
            });
          }
          if (url.pathname === "/api/login/getServerInfo") {
            return Response.json({ error_code: 0, data: { settings: {} } });
          }
          if (url.pathname === "/api/message/sms") {
            const rawBody = await req.text();
            const form = new URLSearchParams(rawBody);
            const dec = JSON.parse(aesCbcDecryptUtf8(tlsKey, form.get("params")!));
            return Response.json({
              error_code: 0,
              data: aesCbcEncryptB64(tlsKey, JSON.stringify({ msgId: "tls_msg_1", echo: dec.message })),
            });
          }
          return Response.json({ error_code: 0, data: "{}" });
        },
      });

      const httpsBase = `https://127.0.0.1:${tlsServer.port}`;
      const cfg = await tlsClient.rpc("t1", "ctx.configure", {
        imei: "11111111-2222-4333-8444-555555555555-abcdef0123456789abcdef0123456789",
        userAgent: "ZcaRlTlsTest/1.0",
        baseUrl: httpsBase,
        tlsInsecureLoopback: true,
        cookies: [{ name: "zpw_sek", value: "test_tls_cookie_ok", domain: "127.0.0.1", path: "/" }],
      });
      expect(cfg.ok).toBe(true);

      const lg = await tlsClient.rpc("t2", "auth.loginCookie");
      expect(lg.ok).toBe(true);
      expect(lg.data.uid).toBe("77701");

      // Verify GA-B4 canonical 6-field outer signkey + query params
      expect(capturedLoginQuery).not.toBeNull();
      const q = capturedLoginQuery!;
      expect(q.enc_ver).toBe("v2");
      expect(q.type).toBe("30");
      expect(q.client_version).toBe("695");
      expect(q.nretry).toBe("0");
      const expectedSign = createHash("md5")
        .update("zsecuregetlogininfo" + q.client_version + q.enc_ver + q.params + q.type + q.zcid + q.zcid_ext)
        .digest("hex");
      expect(q.signkey).toBe(expectedSign);

      // Verify GA-B5 encrypted API call over real HTTPS through zca-worker --stdio
      const sm = await tlsClient.rpc("t3", "zca.send_message", {
        threadId: "88801",
        threadType: 0,
        msg: "HTTPS loopback OK!",
      });
      expect(sm.ok).toBe(true);
      expect(sm.data.msgId).toBe("tls_msg_1");
      expect(sm.data.echo).toBe("HTTPS loopback OK!");
    } finally {
      const code = await tlsClient.closeEof();
      expect(code).toBe(0);
      if (tlsServer) tlsServer.stop(true);
    }
  });

  test("SIGTERM triggers clean shutdown with exit code 0", async () => {
    const termClient = new StdioWorkerClient(workerBin, ["--stdio"]);
    const ping = await termClient.rpc(1, "auth.qrAbort");
    expect(ping.ok).toBe(true);
    termClient.proc.kill("SIGTERM");
    const exitCode = await termClient.proc.exited;
    expect(exitCode).toBe(0);
  });
});
