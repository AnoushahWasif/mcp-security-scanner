import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createClient, tone, type Report, type WorkerLike } from "./scanner";

const report: Report = {
  items: 1,
  configured_servers: 0,
  findings: [],
  skipped: [],
  unread: [],
  errors: [],
  verdict: "NOTHING FOUND",
};

class FakeWorker implements WorkerLike {
  onmessage: WorkerLike["onmessage"] = null;
  onerror: WorkerLike["onerror"] = null;
  postMessage = vi.fn();
  terminate = vi.fn();
  say(data: unknown) {
    this.onmessage?.call(this as unknown as Worker, { data } as MessageEvent);
  }
  crash(message: string) {
    this.onerror?.call(this as unknown as Worker, { message } as ErrorEvent);
  }
}

let workers: FakeWorker[];
const start = () => {
  const worker = new FakeWorker();
  workers.push(worker);
  return worker;
};
const settle = () => vi.advanceTimersByTimeAsync(0);

beforeEach(() => {
  workers = [];
  vi.useFakeTimers();
});
afterEach(() => vi.useRealTimers());

describe("tone", () => {
  it.each([
    ["DO NOT CONNECT: a definition tries to steer the model", "high"],
    ["DO NOT CONNECT until reviewed: definitions changed", "high"],
    ["FIX FIRST: the config has a high-severity problem", "high"],
    ["INCOMPLETE: part of the input couldn't be read", "medium"],
    ["REVIEW: nothing that fails the run", "medium"],
    ["NOTHING FOUND: no known pattern matched", "low"],
    ["something a later version says", "medium"],
  ])("%s is %s", (verdict, expected) => expect(tone(verdict)).toBe(expected));
});

describe("createClient", () => {
  it("can load ahead of the first scan", async () => {
    const client = createClient(start);
    client.load();
    const scan = client.scan("json", "{}");
    expect(workers).toHaveLength(1);
    workers[0].say({ type: "ready" });
    await settle();
    workers[0].say({ type: "report", id: 0, report });
    await expect(scan).resolves.toEqual(report);
  });

  it("starts no worker until the first scan, then keeps it", async () => {
    const client = createClient(start);
    expect(workers).toHaveLength(0);
    for (const id of [0, 1]) {
      const scan = client.scan("json", "{}");
      workers[0].say({ type: "ready" });
      await settle();
      expect(workers[0].postMessage).toHaveBeenLastCalledWith({ id, kind: "json", text: "{}" });
      workers[0].say({ type: "report", id, report });
      await expect(scan).resolves.toEqual(report);
    }
    expect(workers).toHaveLength(1);
  });

  it("kills a scan that runs too long and starts fresh next time", async () => {
    const client = createClient(start, 5);
    const slow = client.scan("json", "{}");
    const stopped = expect(slow).rejects.toThrow("longer than 5 seconds");
    workers[0].say({ type: "ready" });
    await vi.advanceTimersByTimeAsync(5000);
    await stopped;
    expect(workers[0].terminate).toHaveBeenCalled();

    const next = client.scan("json", "{}");
    workers[1].say({ type: "ready" });
    await settle();
    workers[1].say({ type: "report", id: 1, report });
    await expect(next).resolves.toEqual(report);
  });

  it("doesn't count loading time against the scan", async () => {
    const client = createClient(start, 5);
    const scan = client.scan("json", "{}");
    await vi.advanceTimersByTimeAsync(60_000);
    workers[0].say({ type: "ready" });
    await settle();
    workers[0].say({ type: "report", id: 0, report });
    await expect(scan).resolves.toEqual(report);
  });

  it("reports a failed load and can try again", async () => {
    const client = createClient(start);
    const failed = expect(client.scan("json", "{}")).rejects.toThrow("HTTP 404");
    workers[0].say({ type: "failed", message: "HTTP 404" });
    await failed;
    client.scan("json", "{}");
    expect(workers).toHaveLength(2);
  });

  it("gives up on a download that stalls, and can try again", async () => {
    const client = createClient(start, 5, 30);
    const stalled = expect(client.scan("json", "{}")).rejects.toThrow("nothing after 30 seconds");
    await vi.advanceTimersByTimeAsync(30_000);
    await stalled;
    expect(workers[0].terminate).toHaveBeenCalled();
    client.scan("json", "{}");
    expect(workers).toHaveLength(2);
  });

  it("drops the loading limit once Python is ready", async () => {
    const client = createClient(start, 5, 30);
    const load = client.load();
    workers[0].say({ type: "ready" });
    await load;
    await vi.advanceTimersByTimeAsync(60_000);
    expect(workers[0].terminate).not.toHaveBeenCalled();
  });

  it("reports a crash in the middle of a scan", async () => {
    const client = createClient(start);
    const crashed = expect(client.scan("json", "{}")).rejects.toThrow("out of memory");
    workers[0].say({ type: "ready" });
    await settle();
    workers[0].crash("out of memory");
    await crashed;
  });

  it("passes on an error from the scan and ignores replies to an older one", async () => {
    const client = createClient(start);
    const scan = client.scan("json", "{}");
    const failed = expect(scan).rejects.toThrow("bad input");
    workers[0].say({ type: "ready" });
    await settle();
    workers[0].say({ type: "report", id: 99, report });
    workers[0].say({ type: "error", id: 0, message: "bad input" });
    await failed;
    expect(workers[0].terminate).toHaveBeenCalled();
  });
});
