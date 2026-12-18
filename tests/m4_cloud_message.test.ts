// RS #432: get_cloud_message (group_cloud_message ID 19, /api/cm/getrecentv2|getoldv2?nretry=0) against the REAL linked zca-worker.
import { describe, test, expect, beforeAll, afterAll } from "bun:test";
import { createCipheriv, createDecipheriv } from "node:crypto";
const KEY = Buffer.from("0123456789abcdef0123456789abcdef", "utf8");
const IV = Buffer.alloc(16, 0);
const enc = (o: string) => { const c = createCipheriv("aes-256-cbc", KEY, IV); return Buffer.concat([c.update(Buffer.from(o)), c.final()]).toString("base64"); };
const dec = (b: string) => { const d = createDecipheriv("aes-256-cbc", KEY, IV); return Buffer.concat([d.update(Buffer.from(b, "base64")), d.final()]).toString("utf8"); };
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
const REPO_ROOT = resolve(import.meta.dir, "..");
let tempDir = "";
let BIN = "";
let mode = "obj"; let rec: any[] = []; let srv: any; let base = "";
const page = { groupMsgs: [{ msgId: "1", content: "a \"q\" \\ \n x" }, { msgId: "2", content: "éạ" }], hasMore: true, lastMsgId: "777", isOld: true, isFiltered: false };
beforeAll(async () => {
  tempDir = mkdtempSync(join(tmpdir(), "zca-rl-m4-cm-"));
  const outDir = join(tempDir, "out");
  const bp = Bun.spawn(["bash", join(REPO_ROOT, "scripts/build.sh")], { env: { ...process.env, ZCA_RL_OUT: outDir }, stdout: "pipe", stderr: "pipe" });
  if ((await bp.exited) !== 0) throw new Error("scripts/build.sh failed: " + (await new Response(bp.stderr).text()));
  BIN = join(outDir, "zca-worker");
  srv = Bun.serve({ hostname: "127.0.0.1", port: 0, fetch(req) {
    const u = new URL(req.url);
    const p = u.searchParams.get("params");
    const params = p ? JSON.parse(dec(p)) : null;
    rec.push({ method: req.method, path: u.pathname, search: u.search, params });
    if (mode === "m69") return Response.json({ error_code: -69, error_message: "stop", data: "" });
    if (mode === "inner69") return Response.json({ error_code: 0, data: enc(JSON.stringify({ error_code: -69, error_message: "x", data: null })) });
    const data = mode === "str" ? JSON.stringify(page) : page;
    return Response.json({ error_code: 0, error_message: "ok", data: enc(JSON.stringify({ error_code: 0, error_message: "ok", data })) });
  }});
  base = "http://127.0.0.1:" + srv.port;
});
afterAll(() => { srv?.stop(true); if (tempDir) rmSync(tempDir, { recursive: true, force: true }); });
async function run(op: string, args: any) {
  const proc = Bun.spawn([BIN, "--stdio"], { stdin: "pipe", stdout: "pipe", stderr: "pipe" });
  const sm: any = { chat: [base], group: [base], group_cloud_message: [base] };
  const w = (o: any) => (proc.stdin as any).write(JSON.stringify(o) + "\n");
  w({ id: 1, op: "ctx.configure", args: { imei: "imei-xyz", userAgent: "UA", language: "vi", uid: "10001", secretKey: KEY.toString("base64"), baseUrl: base, tlsInsecureLoopback: true, cookies: [{ name: "zpw_sek", value: "v", domain: "127.0.0.1", path: "/" }], serviceMap: sm } });
  w({ id: 2, op, args });
  (proc.stdin as any).end();
  const out = await new Response(proc.stdout).text();
  const lines = out.trim().split("\n").map((l) => JSON.parse(l));
  return lines.find((l: any) => l.id === 2);
}
describe("cm", () => {
  for (const m of ["obj", "str"]) {
    test("recent " + m, async () => {
      mode = m; rec = [];
      const r = await run("zca.get_cloud_message", { groupId: "g12345" });
      expect(r.ok).toBe(true);
      expect(r.data.groupMsgs.length).toBe(2);
      expect(r.data.groupMsgs[0].content).toBe(page.groupMsgs[0].content);
      expect(r.data.groupMsgs[1].content).toBe("éạ");
      expect(r.data.lastMsgId).toBe("777");
      const q = rec[0];
      expect(q.method).toBe("GET"); expect(q.path).toBe("/api/cm/getrecentv2");
      expect(q.search).toContain("nretry=0"); expect(q.search).toContain("zpw_ver");
      expect(q.params).toEqual({ groupId: "12345", globalMsgId: "0", count: 50, msgIds: [], imei: "imei-xyz", src: 1 });
    });
  }
  test("old + cursor + alias + isOA + msgIds + count", async () => {
    mode = "obj"; rec = [];
    const r = await run("zca.get_group_chat_history", { groupId: "999", lastActionId: "555", count: 20, isOld: true, isOA: true, msgIds: ["a","b"] });
    expect(r.ok).toBe(true);
    const q = rec[0];
    expect(q.path).toBe("/api/cm/getoldv2");
    expect(q.params).toEqual({ groupId: "999", globalMsgId: "555", count: 20, msgIds: ["a","b"], imei: "imei-xyz", isOA: 1, src: 3 });
  });
  test("lastMsgId number & isOld=1 & count clamp", async () => {
    mode = "obj"; rec = [];
    const r = await run("zca.get_cloud_message", { group_id: "gx9", lastMsgId: 123456789012, isOld: 1, count: 999 });
    expect(r.ok).toBe(true);
    expect(rec[0].path).toBe("/api/cm/getoldv2");
    expect(rec[0].params.globalMsgId).toBe("123456789012");
    expect(rec[0].params.count).toBe(50);
    expect(rec[0].params.groupId).toBe("x9");
  });
  test("lastMsgId '0' => src 1", async () => {
    mode = "obj"; rec = [];
    const r = await run("zca.get_cloud_message", { groupId: "5", lastMsgId: "0" });
    expect(r.ok).toBe(true);
    expect(rec[0].params.src).toBe(1);
  });
  for (const m of ["m69", "inner69"]) {
    test("error -69 => clean empty " + m, async () => {
      mode = m; rec = [];
      const r = await run("zca.get_cloud_message", { groupId: "5", lastMsgId: "9" });
      expect(r.ok).toBe(true);
      expect(r.data).toEqual({ groupMsgs: [], hasMore: false, isOld: false });
    });
  }
  test("missing groupId => error", async () => {
    mode = "obj";
    const r = await run("zca.get_cloud_message", {});
    expect(r.ok).toBe(false);
  });
});
