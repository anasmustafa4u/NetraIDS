import { deepEqual, equal, match } from 'node:assert/strict';
import { test } from 'node:test';
import { createLaunchHandler } from '../lib/launch.js';

const launchUrl = 'https://netraids.example/api/launch';
const sandboxUrl = 'https://test-sandbox.vercel.run';

function formRequest(key, headers = {}) {
  return new Request(launchUrl, {
    method: 'POST',
    headers: { Origin: new URL(launchUrl).origin, ...headers },
    body: new URLSearchParams({ accessKey: key }),
  });
}

function fixture(t, readiness = [true]) {
  const calls = [];
  const priorKey = process.env.NETRA_HOST_ACCESS_KEY;
  process.env.NETRA_HOST_ACCESS_KEY = 'test-launch-key';
  t.after(() => {
    if (priorKey === undefined) delete process.env.NETRA_HOST_ACCESS_KEY;
    else process.env.NETRA_HOST_ACCESS_KEY = priorKey;
  });
  const handler = createLaunchHandler({
    async getSandbox(options) {
      calls.push(['get', options]);
      return {
        domain(port) {
          calls.push(['domain', port]);
          return sandboxUrl;
        },
        async runCommand(options) {
          calls.push(['command', options]);
        },
      };
    },
    async checkReady(ingress) {
      calls.push(['ready', ingress.origin]);
      return readiness.shift();
    },
    async pause() {},
  });
  return { handler, calls };
}

test('method, origin, and access key checks run before Sandbox API calls', async (t) => {
  const { handler, calls } = fixture(t);
  const get = await handler(new Request(launchUrl));
  equal(get.status, 405);
  equal(get.headers.get('Allow'), 'POST');
  equal((await handler(formRequest('test-launch-key', { Origin: 'https://other.example' }))).status, 403);
  equal((await handler(formRequest('test-launch-key', { Origin: 'null', 'Sec-Fetch-Site': 'cross-site' }))).status, 403);
  equal((await handler(formRequest('test-launch-key', { Origin: 'null' }))).status, 403);
  equal((await handler(formRequest('wrong-key'))).status, 403);
  deepEqual(calls, []);
});

test('a same-origin browser form can submit when its Origin is suppressed', async (t) => {
  const { handler } = fixture(t);
  const response = await handler(formRequest('test-launch-key', { Origin: 'null', 'Sec-Fetch-Site': 'same-origin' }));
  equal(response.status, 303);
});

test('an already ready backend redirects without launching a second process', async (t) => {
  const { handler, calls } = fixture(t);
  const result = await handler(formRequest('test-launch-key'));
  equal(result.status, 303);
  equal(result.headers.get('Location'), `${sandboxUrl}/`);
  equal(result.headers.get('Cache-Control'), 'no-store');
  deepEqual(calls, [
    ['get', { name: 'netraids-live', resume: true }],
    ['domain', 8000],
    ['ready', sandboxUrl],
  ]);
});

test('a resumed backend starts detached and only redirects after it becomes ready', async (t) => {
  const { handler, calls } = fixture(t, [false, false, true]);
  const result = await handler(formRequest('test-launch-key'));
  equal(result.status, 303);
  deepEqual(calls, [
    ['get', { name: 'netraids-live', resume: true }],
    ['domain', 8000],
    ['ready', sandboxUrl],
    ['command', { cmd: 'bash', args: ['/vercel/sandbox/netraids/start.sh'], detached: true }],
    ['ready', sandboxUrl],
    ['ready', sandboxUrl],
  ]);
});

test('malformed form requests and an oversized key never resume the backend', async (t) => {
  const { handler, calls } = fixture(t);
  const wrongType = await handler(new Request(launchUrl, { method: 'POST', body: 'test-launch-key' }));
  equal(wrongType.status, 415);
  const oversized = await handler(formRequest('x'.repeat(2049)));
  equal(oversized.status, 413);
  match(await oversized.text(), /launch request is too large/);
  deepEqual(calls, []);
});
