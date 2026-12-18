// RS #432: RFC 6455 fragmentation + cmd 521 groupMsgs / mixed-undo / double-wrapped unwrap against the REAL linked zca-worker.
// The mock server is a raw TCP RFC 6455 server (Bun.serve cannot emit FIN=0 / CONT frames or a PING between fragments).
// (c) "decrypt/parse failure exposes numeric cmd/sub_cmd": WS_ST_CMD / WS_ST_SUB_CMD live in zcaws.state and are NOT reachable from the
// zca-worker RPC surface (no diag op/event), so that part is covered by the RustSale worker E2E suite (`zw diag`), not here.
import { describe, test, expect, beforeAll, afterAll } from "bun:test";
import { createHash } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

const REPO_ROOT = resolve(import.meta.dir, "..");
const SESSION_KEY_B64 = Buffer.from("0123456789abcdef0123456789abcdef", "utf8").toString("base64");
let tempDir = "";
let workerBin = "";

function encodeZaloFrame(version: number, cmd: number, subCmd: number, payload: unknown): Buffer {
  const body = Buffer.from(JSON.stringify(payload), "utf8");
  const hdr = Buffer.from([version & 0xff, cmd & 0xff, (cmd >> 8) & 0xff, subCmd & 0xff]);
  return Buffer.concat([hdr, body]);
}

/** Plain (encrypt=0) push frame: {encrypt:0, data:"<json>"} */
function pushFrame(cmd: number, inner: unknown, subCmd = 0): Buffer {
  return encodeZaloFrame(1, cmd, subCmd, { encrypt: 0, data: JSON.stringify(inner) });
}

// ---- raw RFC 6455 server -------------------------------------------------------------------------------------------
interface ClientFrame { op: number; fin: boolean; payload: Buffer }
class RawWs {
  buf = Buffer.alloc(0);
  upgraded = false;
  frames: ClientFrame[] = [];
  closed = false;
  constructor(public sock: any) {}
  send(op: number, payload: Buffer, fin = true) {
    let hdr: Buffer;
    const b0 = (fin ? 0x80 : 0) | op;
    if (payload.length < 126) hdr = Buffer.from([b0, payload.length]);
    else if (payload.length < 65536) { hdr = Buffer.alloc(4); hdr[0] = b0; hdr[1] = 126; hdr.writeUInt16BE(payload.length, 2); }
    else { hdr = Buffer.alloc(10); hdr[0] = b0; hdr[1] = 127; hdr.writeBigUInt64BE(BigInt(payload.length), 2); }
    this.sock.write(Buffer.concat([hdr, payload]));
  }
  onData(data: Buffer) {
    this.buf = Buffer.concat([this.buf, data]);
    if (!this.upgraded) {
      const end = this.buf.indexOf("\r\n\r\n");
      if (end < 0) return;
      const head = this.buf.subarray(0, end).toString("utf8");
      this.buf = this.buf.subarray(end + 4);
      const key = /sec-websocket-key:\s*(\S+)/i.exec(head)?.[1] ?? "";
      const accept = createHash("sha1").update(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest("base64");
      this.sock.write(`HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`);
      this.upgraded = true;
      onUpgrade?.(this);
    }
    // parse masked client frames
    for (;;) {
      if (this.buf.length < 2) return;
      const fin = (this.buf[0]! & 0x80) !== 0;
      const op = this.buf[0]! & 0x0f;
      const masked = (this.buf[1]! & 0x80) !== 0;
      let len = this.buf[1]! & 0x7f;
      let off = 2;
      if (len === 126) { if (this.buf.length < 4) return; len = this.buf.readUInt16BE(2); off = 4; }
      else if (len === 127) { if (this.buf.length < 10) return; len = Number(this.buf.readBigUInt64BE(2)); off = 10; }
      const mlen = masked ? 4 : 0;
      if (this.buf.length < off + mlen + len) return;
      const mask = masked ? this.buf.subarray(off, off + 4) : null;
      const pl = Buffer.from(this.buf.subarray(off + mlen, off + mlen + len));
      if (mask) for (let i = 0; i < pl.length; i++) pl[i] = pl[i]! ^ mask[i & 3]!;
      this.buf = this.buf.subarray(off + mlen + len);
      this.frames.push({ op, fin, payload: pl });
    }
  }
}
let onUpgrade: ((c: RawWs) => void) | null = null;
let server: ReturnType<typeof Bun.listen> | null = null;
let conns: RawWs[] = [];
let wsUrl = "";

class Client {
  proc: ReturnType<typeof Bun.spawn>;
  events: any[] = [];
  private pending: Array<(l: string) => void> = [];
  private lines: string[] = [];
  constructor() {
    this.proc = Bun.spawn([workerBin, "--stdio"], { stdin: "pipe", stdout: "pipe", stderr: "pipe" });
    void this.readLoop();
  }
  private async readLoop() {
    const reader = (this.proc.stdout as ReadableStream<Uint8Array>).getReader();
    const dec = new TextDecoder();
    let carry = "";
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      carry += dec.decode(value, { stream: true });
      let nl: number;
      while ((nl = carry.indexOf("\n")) !== -1) {
        const line = carry.slice(0, nl).trim();
        carry = carry.slice(nl + 1);
        if (!line) continue;
        const p = JSON.parse(line);
        if (p && typeof p === "object" && "event" in p) { this.events.push(p); continue; }
        const w = this.pending.shift();
        if (w) w(line); else this.lines.push(line);
      }
    }
  }
  async rpc(id: number, op: string, args: Record<string, any> = {}): Promise<any> {
    (this.proc.stdin as any).write(JSON.stringify({ id, op, args }) + "\n");
    if (this.lines.length) return JSON.parse(this.lines.shift()!);
    const line = await new Promise<string>((res, rej) => {
      const t = setTimeout(() => rej(new Error(`RPC timeout ${op}`)), 8000);
      this.pending.push((l) => { clearTimeout(t); res(l); });
    });
    return JSON.parse(line);
  }
  async until<T>(fn: () => T | undefined | false, ms = 5000, what = "condition"): Promise<T> {
    const start = Date.now();
    while (Date.now() - start < ms) {
      const v = fn();
      if (v) return v as T;
      await Bun.sleep(15);
    }
    throw new Error(`timeout waiting for ${what}; events=${JSON.stringify(this.events.map((e) => e.data?.type)).slice(0, 300)}`);
  }
  ev(pred: (d: any) => boolean) { return this.events.filter((e) => e.event === "zalo.ws" && pred(e.data)); }
  async stop() {
    try { (this.proc.stdin as any).end(); await this.proc.exited; } catch { /* ignore */ }
  }
}

async function newClient(): Promise<Client> {
  const c = new Client();
  const r = await c.rpc(1, "ctx.configure", {
    imei: "test-imei-m5", userAgent: "UA", language: "vi", uid: "10001", secretKey: SESSION_KEY_B64,
    baseUrl: "http://127.0.0.1:1", tlsInsecureLoopback: true,
    cookies: [{ name: "zpw_sek", value: "v", domain: "127.0.0.1", path: "/" }],
    serviceMap: { chat: ["http://127.0.0.1:1"], zpw_ws: [wsUrl] },
  });
  expect(r.ok).toBe(true);
  return c;
}

/** Connect the worker and return the fresh server-side connection once the client handshake is done. */
async function connect(c: Client, id: number): Promise<RawWs> {
  const before = conns.length;
  const r = await c.rpc(id, "ws.connect");
  expect(r.ok).toBe(true);
  const conn = await c.until(() => conns.length > before && conns[conns.length - 1]!.upgraded && conns[conns.length - 1], 5000, "ws upgrade");
  conn.send(2, encodeZaloFrame(1, 1, 1, { key: Buffer.alloc(32, 7).toString("base64") }));
  await c.until(() => c.ev((d) => d.type === "cipher_key").length > 0, 5000, "cipher_key");
  return conn;
}

beforeAll(async () => {
  tempDir = mkdtempSync(join(tmpdir(), "zca-rl-m5-"));
  const outDir = join(tempDir, "out");
  const bp = Bun.spawn(["bash", join(REPO_ROOT, "scripts/build.sh")], { env: { ...process.env, ZCA_RL_OUT: outDir }, stdout: "pipe", stderr: "pipe" });
  if ((await bp.exited) !== 0) throw new Error("scripts/build.sh failed: " + (await new Response(bp.stderr).text()));
  workerBin = join(outDir, "zca-worker");
  server = Bun.listen({
    hostname: "127.0.0.1",
    port: 0,
    socket: {
      open(sock) { const c = new RawWs(sock); (sock as any).data = c; conns.push(c); },
      data(sock, d) { ((sock as any).data as RawWs).onData(Buffer.from(d)); },
      close(sock) { ((sock as any).data as RawWs).closed = true; },
      error() { /* ignore */ },
    },
  });
  wsUrl = `ws://127.0.0.1:${server.port}/ws`;
});
afterAll(() => {
  server?.stop(true);
  if (tempDir) rmSync(tempDir, { recursive: true, force: true });
});

const textMsgs = (c: Client, id: string) =>
  c.ev((d) => d.type === "message" && d.data?.msgs?.some((m: any) => m.msgId === id));

describe("zca-rl M5: RFC 6455 fragmentation (zca_ws.rul poll_step)", () => {
  test("BIN FIN=0 + CONT + CONT FIN=1 delivers exactly ONE event; PING between fragments is answered with PONG", async () => {
    const c = await newClient();
    try {
      const conn = await connect(c, 2);
      const whole = pushFrame(501, { msgs: [{ msgId: "frag_1", content: "x".repeat(300) }] });
      const a = whole.subarray(0, 50), b = whole.subarray(50, 200), d = whole.subarray(200);
      conn.send(2, a, false);
      conn.send(9, Buffer.from("hb_mid"), true); // PING in the middle of the message
      conn.send(0, b, false);
      conn.send(0, d, true);
      await c.until(() => textMsgs(c, "frag_1").length > 0, 5000, "reassembled event");
      await Bun.sleep(200);
      expect(textMsgs(c, "frag_1").length).toBe(1);
      expect(textMsgs(c, "frag_1")[0].data.data.msgs[0].content).toBe("x".repeat(300));
      const pong = conn.frames.find((f) => f.op === 10);
      expect(pong).toBeDefined();
      expect(pong!.payload.toString()).toBe("hb_mid");
      expect(conn.frames.some((f) => f.op === 8)).toBe(false); // no close
    } finally { await c.stop(); }
  });

  test("TEXT FIN=0 + CONT FIN=1 (text opcode start) also reassembles", async () => {
    const c = await newClient();
    try {
      const conn = await connect(c, 2);
      const whole = encodeZaloFrame(1, 501, 0, { encrypt: 0, data: JSON.stringify({ msgs: [{ msgId: "frag_t", content: "hi" }] }) });
      conn.send(1, whole.subarray(0, 10), false);
      conn.send(0, whole.subarray(10), true);
      await c.until(() => textMsgs(c, "frag_t").length > 0, 5000, "event");
      expect(textMsgs(c, "frag_t").length).toBe(1);
    } finally { await c.stop(); }
  });

  test("stray CONT (no message in progress) -> close 1002, worker survives and reconnects", async () => {
    const c = await newClient();
    try {
      const conn = await connect(c, 2);
      conn.send(0, Buffer.from("stray"), true);
      const closeFrame = await c.until(() => conn.frames.find((f) => f.op === 8), 5000, "client close");
      expect(closeFrame.payload.readUInt16BE(0)).toBe(1002);
      await c.until(() => c.ev((d) => d.type === "closed").length > 0, 5000, "closed event");
      const ping = await c.rpc(3, "ctx.getCookies");
      expect(ping.ok).toBe(true);
      const conn2 = await connect(c, 4);
      conn2.send(2, pushFrame(501, { msgs: [{ msgId: "after_1002", content: "ok" }] }));
      await c.until(() => textMsgs(c, "after_1002").length > 0, 5000, "event after reconnect");
    } finally { await c.stop(); }
  });

  test("new data frame while a message is being assembled -> close 1002, nothing delivered", async () => {
    const c = await newClient();
    try {
      const conn = await connect(c, 2);
      const whole = pushFrame(501, { msgs: [{ msgId: "never", content: "n" }] });
      conn.send(2, whole.subarray(0, 20), false);
      conn.send(2, pushFrame(501, { msgs: [{ msgId: "intruder", content: "i" }] }), true);
      const closeFrame = await c.until(() => conn.frames.find((f) => f.op === 8), 5000, "client close");
      expect(closeFrame.payload.readUInt16BE(0)).toBe(1002);
      expect(textMsgs(c, "never").length).toBe(0);
      expect(textMsgs(c, "intruder").length).toBe(0);
      expect((await c.rpc(3, "ctx.getCookies")).ok).toBe(true);
    } finally { await c.stop(); }
  });

  test("oversize fragmented message (> ~1 MiB) -> close 1009, worker survives, next connection still works", async () => {
    const c = await newClient();
    try {
      const conn = await connect(c, 2);
      const chunk = Buffer.alloc(256 * 1024, 0x61);
      conn.send(2, chunk, false);
      for (let i = 0; i < 4; i++) conn.send(0, chunk, false); // 5 * 256 KiB = 1.25 MiB > limit
      conn.send(0, chunk, true);
      const closeFrame = await c.until(() => conn.frames.find((f) => f.op === 8), 8000, "client close");
      expect(closeFrame.payload.readUInt16BE(0)).toBe(1009);
      expect((await c.rpc(3, "ctx.getCookies")).ok).toBe(true);
      const conn2 = await connect(c, 4);
      conn2.send(2, pushFrame(501, { msgs: [{ msgId: "after_1009", content: "ok" }] }));
      await c.until(() => textMsgs(c, "after_1009").length > 0, 5000, "event after reconnect");
    } finally { await c.stop(); }
  });
});

describe("zca-rl M5: cmd 521 groupMsgs, mixed undo, double-wrapped data (zca_ws.rul func 58)", () => {
  test("cmd 521 {msgs:[], groupMsgs:[...]} -> group_message event carrying groupMsgs (plain and fragmented)", async () => {
    const c = await newClient();
    try {
      const conn = await connect(c, 2);
      conn.send(2, pushFrame(521, { msgs: [], groupMsgs: [{ msgId: "g_plain", idTo: "555", uidFrom: "u1", content: "hello group" }] }));
      const f = pushFrame(521, { msgs: [], groupMsgs: [{ msgId: "g_frag", idTo: "555", uidFrom: "u1", content: "hello frag" }] });
      conn.send(2, f.subarray(0, 30), false);
      conn.send(0, f.subarray(30), true);
      const isG = (id: string) => c.ev((d) => d.type === "group_message" && d.cmd === 521 && d.data?.groupMsgs?.[0]?.msgId === id);
      await c.until(() => isG("g_plain").length && isG("g_frag").length, 5000, "group events");
      expect(isG("g_plain")[0].data.data.groupMsgs[0].content).toBe("hello group");
      expect(isG("g_plain")[0].data.data.msgs).toEqual([]);
      expect(isG("g_frag")[0].data.data.groupMsgs[0].content).toBe("hello frag");
    } finally { await c.stop(); }
  });

  test("undo only when EVERY element has content.deleteMsg; mixed [deleteMsg, normalMsg] stays a message", async () => {
    const c = await newClient();
    try {
      const conn = await connect(c, 2);
      const del = (id: string) => ({ msgId: id, content: { deleteMsg: { globalMsgId: id } } });
      conn.send(2, pushFrame(501, { msgs: [del("d1"), { msgId: "n1", content: "normal" }] }));
      conn.send(2, pushFrame(501, { msgs: [del("d2"), del("d3")] }));
      await c.until(() => c.ev((d) => d.type === "undo").length > 0 && textMsgs(c, "n1").length > 0, 5000, "events");
      const undos = c.ev((d) => d.type === "undo");
      expect(undos.length).toBe(1); // only the all-delete batch
      expect(undos[0].data.data.msgs.map((m: any) => m.msgId)).toEqual(["d2", "d3"]);
      expect(textMsgs(c, "n1").length).toBe(1); // the mixed batch is a plain message event
      expect(c.ev((d) => d.type === "undo" && d.data?.msgs?.some((m: any) => m.msgId === "d1")).length).toBe(0);
    } finally { await c.stop(); }
  });

  test("double-wrapped {data:{data:{...}}} is unwrapped to the same event", async () => {
    const c = await newClient();
    try {
      const conn = await connect(c, 2);
      conn.send(2, pushFrame(501, { data: { data: { msgs: [{ msgId: "dw_1", content: "double" }] } } }));
      conn.send(2, pushFrame(521, { data: { groupMsgs: [{ msgId: "dw_g", content: "single" }] } }));
      await c.until(() => textMsgs(c, "dw_1").length > 0 && c.ev((d) => d.type === "group_message" && d.data?.groupMsgs?.[0]?.msgId === "dw_g").length > 0, 5000, "events");
      expect(textMsgs(c, "dw_1")[0].data.data.msgs[0].content).toBe("double");
    } finally { await c.stop(); }
  });
});
