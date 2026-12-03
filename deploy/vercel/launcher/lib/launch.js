import { createHash, timingSafeEqual } from 'node:crypto';
import { setTimeout as delay } from 'node:timers/promises';

const NAME = 'netraids-live';
const PORT = 8000;
const START_SCRIPT = '/vercel/sandbox/netraids/start.sh';
const MAX_FORM_BYTES = 2048;
const NO_STORE = { 'Cache-Control': 'no-store', 'Referrer-Policy': 'no-referrer' };

function matchesKey(actual, expected) {
  const hash = (value) => createHash('sha256').update(value, 'utf8').digest();
  return timingSafeEqual(hash(actual), hash(expected));
}

function errorPage(status, message, extraHeaders = {}) {
  return new Response(`<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Open NetraIDS</title>
  <link rel="stylesheet" href="/launcher.css">
</head>
<body>
  <main>
    <h1>NetraIDS</h1>
    <p>${message}</p>
    <a href="/">Back to NetraIDS</a>
  </main>
</body>
</html>`, {
    status,
    headers: { ...NO_STORE, 'Content-Type': 'text/html; charset=utf-8', ...extraHeaders },
  });
}

async function isReady(ingress) {
  try {
    const response = await fetch(new URL('/_host/ready', ingress), {
      redirect: 'error',
      signal: AbortSignal.timeout(3_000),
    });
    await response.body?.cancel();
    return response.ok;
  } catch {
    return false;
  }
}

export function createLaunchHandler({ getSandbox, checkReady = isReady, pause = delay }) {
  return async function launch(request) {
    if (request.method !== 'POST') {
      return errorPage(405, 'Return to the launcher to open the analysis workspace.', { Allow: 'POST' });
    }
    const origin = request.headers.get('Origin');
    const fetchSite = request.headers.get('Sec-Fetch-Site');
    const sameOriginForm = origin === 'null' && fetchSite === 'same-origin';
    if ((fetchSite && fetchSite !== 'same-origin') ||
        (origin && origin !== new URL(request.url).origin && !sameOriginForm)) {
      return errorPage(403, 'Open the analysis workspace from the NetraIDS launcher.');
    }

    const accessKey = process.env.NETRA_HOST_ACCESS_KEY;
    if (!accessKey) {
      return errorPage(503, 'The workspace launch key has not been configured.');
    }
    const contentType = request.headers.get('Content-Type')?.split(';', 1)[0].trim().toLowerCase();
    if (contentType !== 'application/x-www-form-urlencoded') {
      return errorPage(415, 'Submit the access key using the NetraIDS launcher.');
    }
    let form;
    try {
      const body = await request.text();
      if (Buffer.byteLength(body) > MAX_FORM_BYTES) {
        return errorPage(413, 'The launch request is too large.');
      }
      form = new URLSearchParams(body);
    } catch {
      return errorPage(400, 'The launch request could not be read.');
    }
    const keys = form.getAll('accessKey');
    if (keys.length !== 1 || !matchesKey(keys[0], accessKey)) {
      return errorPage(403, 'The access key was rejected.');
    }

    try {
      const sandbox = await getSandbox({ name: NAME, resume: true });
      const ingress = new URL(sandbox.domain(PORT));
      if (ingress.protocol !== 'https:' || ingress.username || ingress.password) {
        return errorPage(503, 'The analysis workspace does not have a secure URL.');
      }
      if (!await checkReady(ingress)) {
        await sandbox.runCommand({ cmd: 'bash', args: [START_SCRIPT], detached: true });
        const deadline = Date.now() + 45_000;
        while (!await checkReady(ingress)) {
          if (Date.now() >= deadline) {
            return errorPage(503, 'The backend is still starting. Return to the launcher and try again.');
          }
          await pause(1_000);
        }
      }
      return new Response(null, {
        status: 303,
        headers: { ...NO_STORE, Location: new URL('/', ingress).href },
      });
    } catch (error) {
      console.error('NetraIDS host launch failed', error instanceof Error ? error.name : 'UnknownError');
      return errorPage(503, 'The analysis workspace is temporarily unavailable. Return to the launcher to retry.');
    }
  };
}
