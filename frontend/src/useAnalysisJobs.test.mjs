import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { runInNewContext } from "node:vm";

const source = readFileSync(new URL("./useAnalysisJobs.js", import.meta.url), "utf8")
  .replace(/^import .* from "react";\n/, "")
  .replace("export default function", "function");
const storageKey = "netra-analysis-session:";
const owner = "fixture-session";
const submissionId = "180de876-7f83-48ea-b837-304f284a9e8c";
const file = { name: "capture.csv", size: 64, lastModified: 3000 };
const result = { analysis_id: "fixture-job" };

function response(data, status = 200) {
  return { ok: status < 400, status, json: async () => data };
}

function ownerStorage({ jobId, pendingSubmission } = {}) {
  return new Map([[storageKey, JSON.stringify({ token: owner, jobId, pendingSubmission })]]);
}

function mount({ fetch, upload, storage = new Map() }) {
  const slots = [];
  const lane = new Map();
  const completed = [];
  const onComplete = (data) => completed.push(data);
  let slot = 0;
  let nextTimer = 0;
  let scheduled;

  function unchanged(mem, deps) {
    return mem && deps.every((item, index) => item === mem.deps[index]);
  }

  const hook = runInNewContext(`${source}\nuseAnalysisJobs`, {
    AbortController, AbortSignal, DOMException, crypto, fetch, document: { hidden: false },
    setTimeout(callback) { lane.set(++nextTimer, callback); return nextTimer; },
    clearTimeout(id) { lane.delete(id); },
    sessionStorage: {
      getItem(key) { return storage.get(key) ?? null; },
      setItem(key, value) { storage.set(key, value); },
      removeItem(key) { storage.delete(key); },
    },
    XMLHttpRequest: class {
      headers = {};
      upload = {};
      open(_method, url) { this.url = url; }
      setRequestHeader(key, value) { this.headers[key] = value; }
      send(capture) { upload(this, capture); }
      abort() { this.onabort(); }
    },
    useState(initial) {
      const index = slot++;
      slots[index] ??= { value: typeof initial === "function" ? initial() : initial };
      return [slots[index].value, (value) => { slots[index].value = value; }];
    },
    useRef(initial) { return slots[slot++] ??= { current: initial }; },
    useCallback(callback, deps) {
      const index = slot++;
      if (!unchanged(slots[index], deps)) slots[index] = { callback, deps };
      return slots[index].callback;
    },
    useEffect(effect, deps) {
      const index = slot++;
      if (!unchanged(slots[index], deps)) scheduled.push(() => {
        slots[index]?.cleanup?.();
        slots[index] = { deps, cleanup: effect() };
      });
    },
  });

  const browser = {
    completed,
    stored: () => JSON.parse(storage.get(storageKey) ?? "null"),
    render() {
      slot = 0;
      scheduled = [];
      this.jobs = hook({ apiUrl: "", onComplete });
      for (const effect of scheduled) effect();
    },
    beginPoll() {
      const entry = lane.entries().next().value;
      assert.ok(entry, "an analysis poll was scheduled");
      lane.delete(entry[0]);
      return entry[1]();
    },
    async poll() {
      await this.beginPoll();
      await new Promise(setImmediate);
      this.render();
    },
    unmount() { for (const value of slots) value.cleanup?.(); },
  };
  browser.render();
  return browser;
}

test("an upload whose acceptance response is lost recovers the existing job without resubmitting", async () => {
  let key;
  let uploads = 0;
  let checks = 0;
  const browser = mount({
    upload(xhr) {
      uploads += 1;
      key = new URL(xhr.url, "http://fixture.test").searchParams.get("submission_id");
      assert.equal(browser.stored().pendingSubmission.id, key);
      assert.equal(xhr.headers.Authorization, `Bearer ${owner}`);
      xhr.onerror();
    },
    async fetch(url, options) {
      if (url === "/jobs/session") return response({ token: owner });
      assert.equal(options.headers.Authorization, `Bearer ${owner}`);
      if (url === `/jobs/submissions/${key}`) {
        checks += 1;
        return checks === 1 ? response({}, 404) : response({ id: result.analysis_id, state: "queued", upload_committed: true });
      }
      assert.equal(url, `/jobs/${result.analysis_id}`);
      return response({ id: result.analysis_id, state: "completed", result });
    },
  });
  await browser.jobs.submit(file);
  browser.render();
  assert.equal(browser.jobs.job.state, "reconnecting");
  await browser.poll();
  assert.equal(browser.jobs.job.state, "reconnecting");
  await browser.poll();
  assert.equal(browser.jobs.job.id, result.analysis_id);
  assert.equal(browser.stored().pendingSubmission, null);
  await browser.poll();
  assert.deepEqual(browser.completed, [result]);
  assert.equal(uploads, 1);
  browser.unmount();
});

test("refresh recovers a pending sample and ignores the response from the unmounted app", async () => {
  const storage = ownerStorage();
  let resolvePost;
  let key;
  const before = mount({ storage, fetch(url) {
    key = new URL(url, "http://fixture.test").searchParams.get("submission_id");
    return new Promise((resolve) => { resolvePost = resolve; });
  } });
  const firstPost = before.jobs.submitSample("benign", "Sample");
  assert.equal(before.stored().pendingSubmission.id, key);
  before.unmount();

  let lookups = 0;
  const after = mount({ storage, async fetch(url, options) {
    assert.equal(url, `/jobs/submissions/${key}`);
    assert.equal(options.headers.Authorization, `Bearer ${owner}`);
    lookups += 1;
    return lookups === 1
      ? response({ id: result.analysis_id, state: "uploading", upload_committed: false })
      : response({ id: result.analysis_id, state: "completed", upload_committed: true, result });
  } });
  await after.poll();
  assert.equal(after.jobs.job.state, "reconnecting");
  await after.poll();
  assert.deepEqual(after.completed, [result]);
  resolvePost(response({ id: "stale", state: "completed", result: { analysis_id: "stale" } }));
  await firstPost;
  assert.deepEqual(before.completed, []);
  assert.equal(after.stored().jobId, result.analysis_id);
  after.unmount();
});

test("a missing reconciliation leaves a same-file retry on the existing key", async () => {
  const storage = ownerStorage({ pendingSubmission: {
    id: submissionId, filename: file.name, route: "/jobs?filename=capture.csv", fileSignature: "64:3000",
  } });
  const browser = mount({ storage, async fetch() { return response({}, 404); }, upload(xhr) {
    const url = new URL(xhr.url, "http://fixture.test");
    assert.equal(url.searchParams.get("submission_id"), submissionId);
    xhr.status = 202;
    xhr.response = { id: result.analysis_id, state: "queued", upload_committed: true };
    xhr.onload();
  } });
  await browser.poll();
  await browser.poll();
  assert.equal(browser.jobs.job.state, "failed");
  assert.match(browser.jobs.error.message, /Select the same capture/);
  assert.equal(browser.stored().pendingSubmission.id, submissionId);
  await browser.jobs.submit(file);
  browser.render();
  assert.equal(browser.jobs.job.id, result.analysis_id);
  assert.equal(browser.stored().pendingSubmission, null);
  browser.unmount();
});

test("canceling a reconciled upload uses the known job ID and ignores an older poll", async () => {
  const storage = ownerStorage({ pendingSubmission: {
    id: submissionId, filename: file.name, route: "/jobs?filename=capture.csv",
  } });
  let replyToOlderPoll;
  const browser = mount({ storage, fetch(url, options) {
    if (url === `/jobs/submissions/${submissionId}`) {
      return response({ id: result.analysis_id, state: "queued", upload_committed: true });
    }
    assert.equal(url, `/jobs/${result.analysis_id}`);
    if (options.method === "DELETE") return response({ id: result.analysis_id, state: "canceled" });
    return new Promise((resolve) => { replyToOlderPoll = resolve; });
  } });
  await browser.poll();
  const olderPoll = browser.beginPoll();
  browser.jobs.cancel();
  await new Promise(setImmediate);
  replyToOlderPoll(response({ id: result.analysis_id, state: "completed", result }));
  await olderPoll;
  browser.render();
  assert.equal(browser.jobs.job.state, "canceled");
  assert.equal(browser.stored().jobId, null);
  assert.deepEqual(browser.completed, []);
  browser.unmount();
});

test("cancellation survives a refresh before the job ID is known", async () => {
  const storage = ownerStorage({ pendingSubmission: {
    id: submissionId, filename: file.name, route: "/jobs?filename=capture.csv",
  } });
  const before = mount({ storage });
  before.jobs.cancel();
  assert.equal(before.stored().pendingSubmission.cancelRequested, true);
  before.unmount();

  let deletes = 0;
  const after = mount({ storage, async fetch(url, options) {
    if (url === `/jobs/submissions/${submissionId}`) {
      return response({ id: result.analysis_id, state: "uploading", upload_committed: false });
    }
    assert.equal(url, `/jobs/${result.analysis_id}`);
    assert.equal(options.method, "DELETE");
    deletes += 1;
    return response({ id: result.analysis_id, state: "canceled" });
  } });
  await after.poll();
  assert.equal(deletes, 1);
  assert.equal(after.jobs.job.state, "canceled");
  assert.equal(after.stored().pendingSubmission, null);
  after.unmount();
});

test("an interrupted durable upload becomes retryable with the same tab owner and submission", async () => {
  const route = "/jobs?filename=capture.csv";
  const storage = ownerStorage({ pendingSubmission: {
    id: submissionId, filename: file.name, route, fileSignature: "64:3000",
  } });
  let uploads = 0;
  const browser = mount({ storage, async fetch(url, options) {
    assert.equal(options.headers.Authorization, "Bearer " + owner);
    if (url === "/jobs/submissions/" + submissionId) return response({
      id: result.analysis_id, filename: file.name, state: "interrupted", stage: "upload_interrupted",
      submission_source: "upload", submission_id: submissionId, upload_committed: false,
    });
    assert.equal(url, "/jobs/" + result.analysis_id);
    return response({ id: result.analysis_id, filename: file.name, state: "completed", result });
  }, upload(xhr) {
    uploads += 1;
    assert.equal(xhr.headers.Authorization, "Bearer " + owner);
    assert.equal(new URL(xhr.url, "http://fixture.test").searchParams.get("submission_id"), submissionId);
    xhr.status = 202;
    xhr.response = { id: result.analysis_id, filename: file.name, state: "queued", upload_committed: true };
    xhr.onload();
  } });
  await browser.poll();
  assert.equal(browser.jobs.job.state, "interrupted");
  assert.equal(browser.jobs.busy, false);
  assert.equal(browser.stored().pendingSubmission.id, submissionId);
  const interrupted = browser.jobs.job;
  await browser.jobs.submit({ ...file, name: "other.csv" }, interrupted);
  assert.equal(uploads, 0);
  await browser.jobs.submit(file, interrupted);
  browser.render();
  assert.equal(browser.stored().pendingSubmission, null);
  await browser.poll();
  assert.deepEqual(browser.completed, [result]);
  assert.equal(uploads, 1);
  browser.unmount();
});

test("history requests reuse the private session and accept a response without a body", async () => {
  const requests = [];
  const browser = mount({ storage: ownerStorage(), async fetch(url, options) {
    assert.equal(options.headers.Authorization, "Bearer " + owner);
    requests.push([url, options.method ?? "GET"]);
    return url === "/jobs" ? response({}, 405) : {
      ok: true, status: 204, json: async () => { throw new Error("A 204 reply has no JSON body."); },
    };
  } });
  await assert.rejects(() => browser.jobs.historyRequest("/jobs"), { status: 405 });
  assert.equal(browser.stored().token, owner);
  assert.equal(await browser.jobs.historyRequest("/jobs/" + result.analysis_id + "/result", {
    method: "DELETE",
  }), null);
  assert.deepEqual(requests, [["/jobs", "GET"], ["/jobs/" + result.analysis_id + "/result", "DELETE"]]);
  browser.unmount();
});

test("Casebook requests share one fresh private session and keep the current revision on a conflict", async () => {
  let finishSession;
  let sessionRequests = 0;
  const current = { id: "case-fixture", revision: 2 };
  const detail = { message: "Another reviewer updated this case.", current };
  const browser = mount({ async fetch(url, options) {
    if (url === "/jobs/session") {
      sessionRequests += 1;
      return new Promise((resolve) => { finishSession = () => resolve(response({ token: owner })); });
    }
    assert.equal(options.headers.Authorization, "Bearer " + owner);
    return url === "/cases" ? response({ cases: [] }) : response({ detail }, 409);
  } });

  const first = browser.jobs.casebookRequest("/cases");
  const second = browser.jobs.casebookRequest("/cases/case-fixture", { method: "PATCH" });
  assert.equal(sessionRequests, 1);
  const conflict = assert.rejects(second, (error) => error.status === 409 &&
    error.detail.current === current && error.message === detail.message);
  finishSession();
  assert.deepEqual(await first, { cases: [] });
  await conflict;
  assert.equal(browser.stored().token, owner);
  browser.unmount();
});

test("Casebook package requests read binary responses with private access and preserve API errors", async () => {
  const path = "/cases/case-fixture/revisions/1/evidence-package";
  const packageResponse = new Response("fixture", { headers: {
    "Content-Type": "application/zip", "X-Evidence-SHA256": "a".repeat(64),
  } });
  const browser = mount({ storage: ownerStorage(), async fetch(url, options) {
    assert.equal(options.headers.Authorization, `Bearer ${owner}`);
    return url === path ? packageResponse : response({ detail: "The source capture has expired." }, 410);
  } });

  const readPackage = async (reply) => [reply.headers.get("X-Evidence-SHA256"), await (await reply.blob()).text()];
  assert.deepEqual(await browser.jobs.casebookRequest(path, {}, readPackage), ["a".repeat(64), "fixture"]);
  await assert.rejects(browser.jobs.casebookRequest(path + "/expired", {}, readPackage), {
    status: 410, message: "The source capture has expired.",
  });
  browser.unmount();
});
