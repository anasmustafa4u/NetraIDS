import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { constants } from "node:fs";
import { access, mkdtemp, readFile, rm, stat } from "node:fs/promises";
import { cpus, release, tmpdir } from "node:os";
import { basename, delimiter, join, resolve } from "node:path";
import { StringDecoder } from "node:string_decoder";
import { setTimeout as delay } from "node:timers/promises";
import { parseArgs } from "node:util";

const usage = "Usage: node scripts/browser_smoke.mjs --url http://127.0.0.1:8000 --capture capture.csv " +
  "[--chrome executable] [--measure] [--phase22] [--phase24] [--phase36-workflow] [--phase38]";

async function chromeExecutable(configured) {
  if (configured) return configured;
  const candidates = ["/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"];
  for (const folder of (process.env.PATH ?? "").split(delimiter).filter(Boolean)) {
    for (const name of ["google-chrome", "google-chrome-stable", "chromium", "chromium-browser"]) {
      candidates.push(join(folder, name));
    }
  }
  const accessible = await Promise.all(candidates.map((candidate) => access(candidate, constants.X_OK).then(() => true, () => false)));
  const index = accessible.indexOf(true);
  assert(index >= 0, "Chrome executable not found. Set CHROME_BIN or pass --chrome.");
  return candidates[index];
}

function startChrome(executable, profile) {
  const args = [
    "--headless=new", "--remote-debugging-pipe", "--no-first-run", "--no-default-browser-check",
    "--disable-background-networking", "--window-size=1440,1000", `--user-data-dir=${profile}`,
  ];
  if (process.env.CHROME_NO_SANDBOX === "1") args.push("--no-sandbox");
  const child = spawn(executable, args, { stdio: ["ignore", "ignore", "pipe", "pipe", "pipe"] });
  const pending = new Map();
  const pageExceptions = [];
  let nextId = 0;
  let stderr = "";
  let failure;
  let output = "";
  const decoder = new StringDecoder();

  function fail(error) {
    failure = error;
    for (const { reject, timer } of pending.values()) {
      clearTimeout(timer);
      reject(error);
    }
    pending.clear();
  }

  child.on("error", fail);
  child.stdio[3].on("error", fail);
  child.stdio[4].on("error", fail);
  child.stderr.on("data", (chunk) => { stderr = (stderr + chunk).slice(-4000); });
  const closed = new Promise((done) => child.once("close", (code, signal) => {
    fail(new Error(`Chrome exited (${code ?? signal})${stderr ? `\n${stderr.trim()}` : ""}`));
    done();
  }));
  child.stdio[4].on("data", (chunk) => {
    const messages = (output + decoder.write(chunk)).split("\0");
    output = messages.pop();
    for (const json of messages) {
      if (!json) continue;
      let message;
      try {
        message = JSON.parse(json);
      } catch (error) {
        fail(new Error("Chrome returned an invalid DevTools response", { cause: error }));
        return;
      }
      if (message.method === "Runtime.exceptionThrown") {
        const detail = message.params.exceptionDetails;
        if (pageExceptions.length < 5) pageExceptions.push(detail.exception?.description ?? detail.text);
      }
      const request = pending.get(message.id);
      if (!request) continue;
      pending.delete(message.id);
      clearTimeout(request.timer);
      if (message.error) request.reject(new Error(`${request.method}: ${message.error.message}`));
      else request.resolve(message.result);
    }
  });

  function send(method, params = {}, sessionId) {
    if (failure) return Promise.reject(failure);
    const id = ++nextId;
    return new Promise((resolveRequest, reject) => {
      const timer = setTimeout(() => {
        pending.delete(id);
        reject(new Error(`Chrome did not answer ${method} within 10 seconds${stderr ? `\n${stderr.trim()}` : ""}`));
      }, 10000);
      pending.set(id, { method, resolve: resolveRequest, reject, timer });
      child.stdio[3].write(`${JSON.stringify({ id, method, params, sessionId })}\0`);
    });
  }

  return { send, pageExceptions, async close() {
    // The browser may close its side of the pipe before acknowledging Browser.close.
    const closeRequest = send("Browser.close").catch(() => {});
    await Promise.race([closed, delay(2000, undefined, { ref: false })]);
    if (child.exitCode === null && child.signalCode === null) child.kill("SIGKILL");
    await closed;
    await closeRequest;
  } };
}

async function waitFor(description, read, { timeout = 20000, diagnostics } = {}) {
  const deadline = Date.now() + timeout;
  while (Date.now() < deadline) {
    const result = await read();
    if (result) return result;
    await delay(100);
  }
  const detail = await diagnostics?.();
  throw new Error(`Timed out waiting for ${description}${detail ? `\n${detail}` : ""}`);
}

function requireAX(nodes, role, name) {
  assert(nodes.some((node) => !node.ignored && node.role?.value === role && name.test(node.name?.value ?? "")),
    `Accessibility tree is missing ${role} named ${name}`);
}

const keys = { Tab: 9, Enter: 13, Escape: 27, End: 35, ArrowLeft: 37, ArrowRight: 39 };

const storyChapters = ["capture", "detection", "evidence", "incident", "replay"];
const motionMedia = (reduced) => ({ features: [{ name: "prefers-reduced-motion", value: reduced ? "reduce" : "no-preference" }] });

async function checkStory({ query, send, key, focus, navigate, ax }) {
  const selector = (chapter) => `.pipeline-scene-nav button[aria-controls="pipeline-${chapter}"]`;
  const isActive = (chapter) => query((chapter) => {
    const stage = document.querySelector(".pipeline-story-stage");
    const button = stage?.querySelector('.pipeline-scene-nav [aria-current="step"]');
    const active = stage?.querySelectorAll('.pipeline-chapter[data-active="true"]');
    return stage?.dataset.scene === chapter && button?.getAttribute("aria-controls") === `pipeline-${chapter}` &&
      active?.length === 1 && active[0].id === `pipeline-${chapter}`;
  }, chapter);

  const follow = async (hash) => {
    assert(await focus(`a[href="${hash}"]`), `Keyboard could not focus the jump to ${hash}`);
    await key("Enter");
    await waitFor(`the anchored region ${hash} below the sticky header`, () => query((hash) => {
      const target = document.querySelector(hash);
      const top = target?.getBoundingClientRect().top;
      return location.hash === hash && document.activeElement === target &&
        top >= document.querySelector(".topbar").getBoundingClientRect().bottom - 1 && top < innerHeight / 2;
    }, hash));
  };

  await follow("#capture-upload");
  await follow("#pipeline-story");
  const storyAX = await ax();
  requireAX(storyAX, "navigation", /^Pipeline chapters$/);
  requireAX(storyAX, "slider", /^Example minute$/);
  for (const chapter of storyChapters) {
    assert(await focus(selector(chapter)), `Keyboard could not focus the ${chapter} chapter control`);
    const before = await query(() => scrollY);
    await key("Enter");
    await waitFor(`static ${chapter} chapter selection`, () => isActive(chapter));
    assert.equal(await query(() => scrollY), before, "Chapter selection should stay at the user's location in reduced-motion mode");
  }
  const example = "#pipeline-replay-minute";
  assert(await focus(example), "The example replay minute could not receive focus");
  const initial = await query((selector) => ({
    utc: document.querySelector(selector).getAttribute("aria-valuetext"),
    context: document.querySelector(".pipeline-replay-slider [role=status]").textContent,
  }), example);
  await key("ArrowRight");
  await waitFor("an updated example UTC minute and its context", () => query((selector, previous) => {
    const time = document.querySelector(selector).getAttribute("aria-valuetext");
    const context = document.querySelector(".pipeline-replay-slider [role=status]").textContent;
    return time !== previous.utc && time.endsWith(" UTC") && context !== previous.context &&
      document.querySelector(".pipeline-visual-caption").textContent.includes(time);
  }, example, initial));

  await send("Emulation.setEmulatedMedia", motionMedia(false));
  for (const chapter of storyChapters) {
    await query((chapter) => {
      document.getElementById(`pipeline-${chapter}`).scrollIntoView({ block: "center", behavior: "instant" });
    }, chapter);
    await waitFor(`scroll to select the ${chapter} chapter`, () => isActive(chapter));
  }
  assert(await focus(selector("detection")), "The detection chapter button could not receive focus");
  await key("Enter");
  await waitFor("keyboard chapter jump to bring Detection into view", async () => (await isActive("detection")) &&
    query(() => {
      const title = document.getElementById("pipeline-detection-title").getBoundingClientRect();
      const header = document.querySelector(".topbar").getBoundingClientRect();
      return title.top >= header.bottom - 1 && title.bottom <= innerHeight;
    }));

  await send("Emulation.setDeviceMetricsOverride", { width: 960, height: 480, deviceScaleFactor: 1, mobile: false });
  await waitFor("the short viewport to leave the story illustration unpinned", () => query(() =>
    innerHeight === 480 && getComputedStyle(document.querySelector(".pipeline-visual")).position !== "sticky"));
  await send("Emulation.setDeviceMetricsOverride", { width: 1440, height: 900, deviceScaleFactor: 1, mobile: false });
  await send("Emulation.setEmulatedMedia", motionMedia(true));
  const destinations = [
    ["detection", "Detection pipeline"],
    ["evidence", "Flow evidence"],
    ["incident", "Incidents"],
    ["replay", "Replay"],
  ];
  for (const [chapter, workspace] of destinations) {
    assert(await focus(`#pipeline-${chapter} .pipeline-story-action`), `The ${chapter} story action could not receive focus`);
    await key("Enter");
    await waitFor(`the story action to open ${workspace} and focus its main content`, () => query((label) =>
      document.querySelector('nav[aria-label="Workspace"] [aria-current="page"]')?.textContent.trim() === label &&
      document.activeElement === document.querySelector("main") && scrollY === 0, workspace));
    await navigate("Captures");
  }
  console.log("✓ Story anchors, five chapters, example replay and workspace actions support keyboard navigation and focus");
}

async function checkMotionFallbacks({ query, send, key, navigate, mouse }) {
  const radar = ".radar-canvas";
  const observeRadar = () => query((selector) => {
    const context = document.querySelector(selector)?.getContext("2d");
    if (!context) return false;
    const clear = context.clearRect;
    const probe = { frames: 0, stop: () => { context.clearRect = clear; } };
    context.clearRect = function (...bounds) {
      probe.frames += 1;
      clear.apply(this, bounds);
    };
    window.__netraRadarProbe = probe;
    return true;
  }, radar);
  const radarFrames = () => query(() => window.__netraRadarProbe.frames);
  const stopObservingRadar = () => query(() => {
    window.__netraRadarProbe.stop();
    delete window.__netraRadarProbe;
  });
  await query(() => { window.scrollTo({ top: 0, behavior: "instant" }); });
  await waitFor("the visible reduced-motion radar at the desktop viewport", () => query((selector) => {
    const canvas = document.querySelector(selector);
    const { top, bottom } = canvas.getBoundingClientRect();
    return matchMedia("(prefers-reduced-motion: reduce)").matches && innerWidth === 1440 &&
      top >= 0 && bottom <= innerHeight && canvas.width > 100 && canvas.height > 100;
  }, radar));
  await query(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(() => resolve(true)))));
  assert(await observeRadar(), "The reduced-motion radar should have a drawable canvas");
  await delay(180);
  assert(await radarFrames() <= 1, "Reduced motion should keep the illustrated radar frame static after resizing");
  await stopObservingRadar();

  await navigate("Detection pipeline");
  await send("Emulation.setEmulatedMedia", motionMedia(false));
  await navigate("Captures");
  await query(() => { window.scrollTo({ top: 0, behavior: "instant" }); });
  await waitFor("the normal-motion radar", observeRadar);
  await waitFor("the visible radar sweep to draw several frames", async () => (await radarFrames()) > 3);
  await query(() => document.getElementById("pipeline-story").scrollIntoView({ block: "start", behavior: "instant" }));
  await delay(180);
  const offscreen = await radarFrames();
  await delay(180);
  assert.equal(await radarFrames(), offscreen, "An offscreen radar should stop drawing new frames");
  await stopObservingRadar();

  await query(() => { window.scrollTo({ top: 0, behavior: "instant" }); });
  const finePointer = await query(() => matchMedia("(any-hover: hover) and (any-pointer: fine)").matches);
  const hiddenCursor = () => query(() => getComputedStyle(document.querySelector(".signal-cursor")).display === "none");
  if (finePointer) {
    const captureLink = 'a[href="#capture-upload"]';
    await mouse(captureLink);
    await waitFor("the mouse cursor to show an Analyze reticle", () => query(() =>
      document.querySelector('.signal-cursor[data-mode="scan"] .signal-cursor-label')?.textContent === "Analyze" &&
      document.documentElement.hasAttribute("data-signal-cursor")));
    await mouse(".hero-subtitle");
    await waitFor("the native text cursor in selectable copy", hiddenCursor);
    await mouse(captureLink);
    await key("Tab");
    await waitFor("the native cursor after keyboard input", hiddenCursor);
    await mouse(captureLink);
    await send("Emulation.setEmulatedMedia", { features: [
      ...motionMedia(false).features, { name: "forced-colors", value: "active" },
    ] });
    await waitFor("the native cursor in forced colors", hiddenCursor);
    console.log("✓ Fine-pointer reticle restores the native cursor for text, keyboard input and forced colors");
  } else {
    assert(await hiddenCursor(), "A browser without a fine pointer should retain its native cursor");
    console.log("○ Chrome reports no fine pointer and retains its native cursor");
  }
  await send("Emulation.setEmulatedMedia", motionMedia(true));
  console.log("✓ Visible radar frames animate and remain still offscreen or with reduced motion");
}

function sampleStats(values) {
  const ascending = [...values].sort((left, right) => left - right);
  const percentile = (fraction) => Number(ascending[Math.ceil(ascending.length * fraction) - 1].toFixed(2));
  return { samples: ascending.length, p50_ms: percentile(0.50), p95_ms: percentile(0.95), max_ms: percentile(1) };
}

async function measureBrowser({ browser, send, query, key, focus, navigate, capture, scrubber, replayWindow, lastIndex }) {
  const sweep = (duration, reverse) => query((duration, reverse) => {
    const story = document.querySelector("#pipeline-story");
    const chapters = story.querySelector(".pipeline-chapters");
    const center = (element) => {
      const bounds = element.getBoundingClientRect();
      return window.scrollY + bounds.top + bounds.height / 2 - window.innerHeight * 0.54;
    };
    const first = center(chapters.firstElementChild);
    const last = center(chapters.lastElementChild);
    const from = reverse ? last : first;
    const to = reverse ? first : last;
    window.scrollTo({ top: from, behavior: "instant" });
    const deltas = [];
    const scenes = new Set();
    return new Promise((resolve) => {
      requestAnimationFrame((started) => {
        let previous = started;
        const frame = (now) => {
          deltas.push(now - previous);
          previous = now;
          const scene = story.querySelector("[data-scene]")?.dataset.scene;
          if (scene) scenes.add(scene);
          const progress = Math.min(1, (now - started) / duration);
          window.scrollTo({ top: from + (to - from) * progress, behavior: "instant" });
          if (progress < 1) requestAnimationFrame(frame);
          else resolve({ deltas, scenes: [...scenes], distance_px: Math.round(Math.abs(to - from)) });
        };
        requestAnimationFrame(frame);
      });
    });
  }, duration, reverse);

  await send("Emulation.setEmulatedMedia", motionMedia(false));
  await navigate("Captures");
  await waitFor("pipeline story for measurement", () => query(() => Boolean(document.querySelector("#pipeline-story .pipeline-chapters"))));
  await query(async () => { await document.fonts.ready; return true; });
  const idle = await query(() => new Promise((resolve) => {
    const deltas = [];
    let previous;
    const frame = (now) => {
      if (previous !== undefined) deltas.push(now - previous);
      previous = now;
      if (deltas.length < 30) requestAnimationFrame(frame);
      else resolve(deltas);
    };
    requestAnimationFrame(frame);
  }));
  const duration = 2400;
  await sweep(duration, false);
  await send("Performance.enable");
  const performanceMetrics = async () => Object.fromEntries((await send("Performance.getMetrics")).metrics
    .map(({ name, value }) => [name, value]));
  const beforeSweeps = await performanceMetrics();
  const sweeps = [];
  for (let index = 0; index < 4; index += 1) {
    sweeps.push(await sweep(duration, index % 2 === 0));
  }
  const afterSweeps = await performanceMetrics();
  await send("Performance.disable");
  const elapsedMetric = (name) => {
    const milliseconds = (afterSweeps[name] - beforeSweeps[name]) * 1000;
    assert(Number.isFinite(milliseconds), `Chrome omitted the ${name} performance counter`);
    return Number(milliseconds.toFixed(2));
  };
  const scrollDeltas = sweeps.flatMap((round) => round.deltas);
  const baseline = sampleStats(idle).p50_ms;
  const slowThreshold = baseline * 1.5;

  await navigate("Replay");
  await waitFor("the replay slider for measurement", () => focus(scrubber));
  await key("End");
  await waitFor("the final replay window for measurement", () => replayWindow(lastIndex));
  const final = await replayWindow(lastIndex);
  await key("ArrowLeft");
  const penultimate = await waitFor("the penultimate replay window for measurement", () => replayWindow(lastIndex - 1));
  assert(final.flows.length && penultimate.flows.length, "Both measured replay windows need visible flows");
  const timedFlows = await query(() =>
    Number(document.querySelector('[aria-label="Replay coverage"] dd')?.textContent.replaceAll(/\D/g, "")));
  const latencies = [];
  for (let index = 0; index < 24; index += 1) {
    const right = index % 2 === 0;
    const expected = right ? final : penultimate;
    await query((selector, startIso, firstFlow, count) => {
      const element = document.querySelector(selector);
      window.__netraReplayTiming = new Promise((resolve) => {
        let observer;
        const timeout = setTimeout(() => {
          observer?.disconnect();
          resolve(null);
        }, 5000);
        element.addEventListener("keydown", () => {
          const started = performance.now();
          observer = new MutationObserver(() => {
            const start = document.querySelector(".replay-window-time time");
            const flow = document.querySelector('.replay-evidence button[aria-label^="Inspect Flow "]');
            const flowCount = document.querySelector('[aria-label="Window findings"] dd');
            if (start?.dateTime !== startIso || flow?.getAttribute("aria-label") !== firstFlow ||
                flowCount?.textContent !== count) return;
            observer.disconnect();
            requestAnimationFrame(() => requestAnimationFrame(() => {
              clearTimeout(timeout);
              resolve(performance.now() - started);
            }));
          });
          observer.observe(document.querySelector("main"), { subtree: true, childList: true, characterData: true, attributes: true });
        }, { capture: true, once: true });
      });
    }, scrubber, expected.times[0].iso, expected.flows[0], expected.counts[0]);
    await key(right ? "ArrowRight" : "ArrowLeft");
    const elapsed = await query(() => window.__netraReplayTiming);
    assert(Number.isFinite(elapsed), "Replay latency measurement timed out waiting for synchronized evidence to paint");
    if (index >= 4) latencies.push(elapsed);
  }
  await query(() => { delete window.__netraReplayTiming; });

  const { product, protocolVersion, jsVersion } = await browser.send("Browser.getVersion");
  const viewport = await query(() => ({
    width: innerWidth, height: innerHeight, device_pixel_ratio: devicePixelRatio,
    reduced_motion: matchMedia("(prefers-reduced-motion: reduce)").matches,
  }));
  const assets = await query(() => [...document.querySelectorAll('script[type="module"][src], link[rel="stylesheet"][href]')]
    .map((element) => new URL(element.src ?? element.href).pathname));
  console.log(JSON.stringify({
    kind: "netra_browser_motion_measurement", schema_version: 1,
    environment: {
      product, protocol_version: protocolVersion, js_version: jsVersion, node_version: process.version, mode: "headless",
      platform: process.platform, os_release: release(), architecture: process.arch, cpu: cpus()[0]?.model, viewport,
    },
    dashboard_assets: assets,
    capture: { name: basename(capture), sha256: createHash("sha256").update(await readFile(capture)).digest("hex"),
      replay_windows: lastIndex + 1, timed_flows: timedFlows },
    story_scroll: {
      method: "RAF-driven scroll between first and last chapter centers; one warmup then four alternating sweeps",
      sweep_duration_ms: duration, idle_p50_ms: baseline, slow_frame_threshold_ms: Number(slowThreshold.toFixed(2)),
      slow_frames: scrollDeltas.filter((delta) => delta > slowThreshold).length,
      ...sampleStats(scrollDeltas),
      main_thread: {
        task_ms: elapsedMetric("TaskDuration"), script_ms: elapsedMetric("ScriptDuration"),
        layout_ms: elapsedMetric("LayoutDuration"), recalc_style_ms: elapsedMetric("RecalcStyleDuration"),
      },
      sweeps: sweeps.map(({ deltas, scenes, distance_px }) => ({ ...sampleStats(deltas), scenes, distance_px })),
    },
    replay_seek: {
      method: "Native ArrowLeft/ArrowRight keydown to synchronized timestamp, flow count and first flow plus two RAF callbacks",
      warmup_seeks: 4, ...sampleStats(latencies),
    },
  }));
  await send("Emulation.setEmulatedMedia", motionMedia(true));
}

async function checkInvestigation({ query, send, key, focus, navigate, ax }) {
  const inspection = '.incident-flow-evidence button[aria-label^="Inspect Flow "]';
  const trace = ".incident-trace-button";
  const trailAction = async (label) => {
    await waitFor(`the enabled ${label} action`, () => query((target) => {
      const button = [...document.querySelectorAll(".investigation-trail button:enabled")]
        .find((item) => (item.querySelector("strong")?.textContent ?? item.textContent).trim() === target);
      button?.focus();
      return button === document.activeElement;
    }, label));
    await key("Enter");
  };
  const atFlow = (scope, expectedNumber) => waitFor(`the exact tracked flow in ${scope}`, () =>
    query((scope, number) => {
      const row = document.querySelector(`${scope} tr[data-tracked="true"][data-flow-number="${number}"]`);
      const inspect = row?.querySelector('button[aria-label^="Inspect Flow "]');
      const trail = document.querySelector(".investigation-trail");
      if (!inspect || inspect !== document.activeElement || Number(trail?.dataset.flowNumber) !== number) return null;
      return {
        label: inspect.getAttribute("aria-label").replace(/^Inspect /, ""),
        start: document.querySelector(".replay-window-time time")?.dateTime ?? null,
        windowIndex: document.querySelector(".replay-evidence")?.dataset.windowIndex ?? null,
        counts: [...document.querySelectorAll('[aria-label="Window findings"] dd')].map((item) => item.textContent),
      };
    }, scope, expectedNumber));

  await send("Emulation.setDeviceMetricsOverride", { width: 1440, height: 900, deviceScaleFactor: 1, mobile: false });
  await send("Emulation.setTouchEmulationEnabled", { enabled: false });
  await send("Emulation.setEmulatedMedia", motionMedia(false));
  await navigate("Incidents");
  await waitFor("the correlated incident to trace", () => focus(".incident-list button.incident-item"));
  await key("Enter");
  const origin = await waitFor("a timed linked flow and its trace action", () => query((inspection, trace) => {
    const button = document.querySelector(inspection);
    const row = button?.closest("tr");
    const timestamp = Date.parse(row?.querySelector(".evidence-table-meta")?.textContent);
    const flowNumber = Number(row?.dataset.flowNumber);
    const label = button?.getAttribute("aria-label").replace(/^Inspect /, "");
    const traceLabel = document.querySelector(trace)?.getAttribute("aria-label");
    const incidentId = document.querySelector("#incident-detail")?.dataset.incidentId;
    if (!incidentId || !flowNumber || !traceLabel?.includes(label) || !Number.isFinite(timestamp)) return null;
    return { incidentId, flowNumber, label, minute: Math.floor(timestamp / 60000) * 60000 };
  }, inspection, trace));
  assert(await focus(trace), "Trace in Replay could not receive keyboard focus");
  await key("Enter");
  const replay = await atFlow(".replay-evidence", origin.flowNumber);
  assert.equal(replay.label, origin.label, "The Replay row should be the incident's linked flow");
  assert.equal(Date.parse(replay.start), origin.minute, "Replay should open the minute containing the original flow timestamp");
  requireAX(await ax(), "region", /^Investigation trail$/);
  assert(await query(() => {
    const arrival = document.querySelector(".investigation-trail .analyst-evidence-arrival");
    return arrival && getComputedStyle(arrival).animationName === "evidence-arrival";
  }), "The investigation trail should animate when the recorded minute arrives");

  await key("Enter");
  await waitFor("the exact linked flow inspector", () => query((label) =>
    document.querySelector("dialog[open] .evidence-eyebrow")?.textContent.trim() === label, origin.label));
  await key("Escape");
  await atFlow(".replay-evidence", origin.flowNumber);

  const scrubber = ".replay-scrubber";
  const direction = await query((selector) => {
    const slider = document.querySelector(selector);
    return Number(slider.value) < Number(slider.max) ? "ArrowRight" : "ArrowLeft";
  }, scrubber);
  assert(await focus(scrubber), "The linked minute's scrubber could not receive keyboard focus");
  await key(direction);
  await waitFor("manual seeking to keep the scrubber focused", () => query((selector, previous) => {
    const minute = document.querySelector(".replay-evidence")?.dataset.windowIndex;
    return Boolean(minute) && minute !== previous &&
      document.activeElement === document.querySelector(selector) &&
      !document.querySelector('.replay-evidence tr[data-tracked="true"]');
  }, scrubber, replay.windowIndex));
  await trailAction("Show linked minute");
  assert.deepEqual(await atFlow(".replay-evidence", origin.flowNumber), replay,
    "Reopening the linked minute should restore the same row, time and counts");

  await send("Emulation.setDeviceMetricsOverride", { width: 390, height: 844, deviceScaleFactor: 1, mobile: true });
  await send("Emulation.setTouchEmulationEnabled", { enabled: true });
  await send("Emulation.setEmulatedMedia", motionMedia(true));
  await waitFor("a compact investigation with reduced motion", () => query(() => {
    const arrival = document.querySelector(".investigation-trail .analyst-evidence-arrival");
    const { clientWidth, scrollWidth } = document.documentElement;
    return clientWidth === 390 && scrollWidth <= clientWidth + 1 && arrival &&
      matchMedia("(prefers-reduced-motion: reduce)").matches && getComputedStyle(arrival).display === "none";
  }));
  await trailAction("Show linked minute");
  assert.deepEqual(await atFlow(".replay-evidence", origin.flowNumber), replay,
    "The 390 px reduced-motion Replay should show the same row, time and counts");
  await trailAction("View linked flow");
  const flow = await atFlow(".evidence-flow-section", origin.flowNumber);
  assert.equal(flow.label, origin.label, "Flow evidence should open the original row");
  await trailAction("Return to incident");
  await atFlow(".incident-flow-evidence", origin.flowNumber);
  assert.equal(await query(() => document.querySelector("#incident-detail")?.dataset.incidentId), origin.incidentId,
    "Returning should restore the original incident");
  await trailAction("Clear trace");
  await waitFor("clear trace to remove the trail and row highlight", () => query(() =>
    !document.querySelector('.investigation-trail, tr[data-tracked="true"]') &&
    document.activeElement === document.querySelector("main")));
  console.log(`✓ Phase 24 traces ${origin.label} from incident to exact UTC minute and flow and back, including 390 px reduced motion`);
}

function workflowObservation(task, expected, observed, started) {
  const elapsed = Number((performance.now() - started).toFixed(1));
  const completed = expected === observed;
  return {
    task,
    expected_flow: expected,
    observed_flow: observed,
    completed,
    incorrect_selections: completed ? 0 : 1,
    time_to_correct_flow_ms: completed ? elapsed : null,
  };
}

async function checkCursorPaging({ query, key, focus, navigate }) {
  await navigate("Flow evidence");
  const firstRow = (flowNumber) => query((number) =>
    document.querySelector('[aria-label="Flow matches"] tbody tr')?.dataset.flowNumber === String(number), flowNumber);
  const next = '[aria-label="Next flows page"]';
  const previous = '[aria-label="Previous flows page"]';
  await waitFor("the first flow on page one", () => firstRow(1));
  for (const [selector, number] of [[next, 26], [next, 51], [previous, 26], [previous, 1]]) {
    assert(await focus(selector), "Flow paging control could not receive focus");
    await key("Enter");
    await waitFor(`flow ${number} at the start of the cursor page`, () => firstRow(number));
  }
  assert(await focus(".evidence-search input"), "Flow search could not receive focus");
  await query(() => {
    const input = document.activeElement;
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set.call(input, "synthetic-performance-100000");
    input.dispatchEvent(new Event("input", { bubbles: true }));
  });
  await key("Enter");
  await waitFor("the exact flow after a search resets the cursor", () => firstRow(100000));
  console.log("✓ Flow evidence pages forward, back and resets its cursor for a new filter");
}

async function runSmoke(browser, url, capture, { measure, phase22, phase24, "phase36-workflow": workflow, phase38 }) {
  const { targetId } = await browser.send("Target.createTarget", { url: "about:blank" });
  const { sessionId } = await browser.send("Target.attachToTarget", { targetId, flatten: true });
  const send = (method, params) => browser.send(method, params, sessionId);
  const query = async (callback, ...args) => {
    const expression = `(${callback.toString()})(...${JSON.stringify(args)})`;
    const response = await send("Runtime.evaluate", { expression, returnByValue: true, awaitPromise: true });
    if (response.exceptionDetails) {
      const { exception, text } = response.exceptionDetails;
      throw new Error(exception?.description ?? text);
    }
    return response.result.value;
  };
  const key = async (value) => {
    const params = { key: value, code: value, windowsVirtualKeyCode: keys[value] };
    const press = value === "Enter" ? { type: "keyDown", text: "\r", unmodifiedText: "\r" } : { type: "rawKeyDown" };
    await send("Input.dispatchKeyEvent", { ...params, ...press });
    await send("Input.dispatchKeyEvent", { ...params, type: "keyUp" });
  };
  const focus = (selector) => query((target) => {
    const element = document.querySelector(target);
    element?.focus();
    return element === document.activeElement;
  }, selector);
  const navigate = async (name) => {
    assert(await query((label) => {
      const button = Array.from(document.querySelectorAll('nav[aria-label="Workspace"] button'))
        .find((element) => element.textContent.trim() === label);
      button?.focus();
      return button === document.activeElement;
    }, name), `Could not focus the ${name} workspace button`);
    await key("Enter");
    await waitFor(`${name} workspace selection`, () => query((label) =>
      document.querySelector('nav[aria-label="Workspace"] [aria-current="page"]')?.textContent.trim() === label, name));
  };
  const ax = async () => (await send("Accessibility.getFullAXTree")).nodes;
  const controlPoint = async (selector) => {
    const point = await query((selector) => {
      const button = document.querySelector(selector);
      if (!button || !button.getClientRects().length) return null;
      button.scrollIntoView({ block: "center", inline: "center", behavior: "instant" });
      const { left, top, width, height } = button.getBoundingClientRect();
      const x = left + width / 2;
      const y = top + height / 2;
      return button.contains(document.elementFromPoint(x, y)) ? { x, y } : null;
    }, selector);
    assert(point, `The pointer target ${selector} is not visible or is covered`);
    return point;
  };
  const mouse = async (selector) => {
    const point = await controlPoint(selector);
    await send("Input.dispatchMouseEvent", { type: "mouseMoved", ...point });
  };
  const touch = async (selector) => {
    const point = await controlPoint(selector);
    await send("Input.dispatchTouchEvent", { type: "touchStart", touchPoints: [point] });
    await send("Input.dispatchTouchEvent", { type: "touchEnd", touchPoints: [] });
  };

  await send("Page.enable");
  await send("Runtime.enable");
  await send("Page.bringToFront");
  if (measure || phase22 || workflow) {
    await send("Emulation.setDeviceMetricsOverride", { width: 1440, height: 900, deviceScaleFactor: 1, mobile: false });
  }
  await send("Emulation.setEmulatedMedia", motionMedia(true));
  const page = await send("Page.navigate", { url });
  assert(!page.errorText && !page.isDownload, `Dashboard could not load: ${page.errorText ?? "unexpected download"}`);
  await waitFor("the served dashboard to connect to the detector", () => query(() =>
    document.querySelector(".api-status-pill")?.textContent.includes("Detector ready")), {
    diagnostics: async () => (await query(() => document.querySelector(".api-status-pill")?.textContent)) ?? "Dashboard did not render",
  });

  const landing = await ax();
  requireAX(landing, "navigation", /^Workspace$/);
  requireAX(landing, "button", /^Captures$/);
  requireAX(landing, "button", /^Choose a network capture\b/);
  requireAX(landing, "button", /^Run analysis$/);
  requireAX(landing, "button", /^Use (light|dark) theme$/);
  assert(await query(() => {
    const panel = document.querySelector("main .panel-enter");
    return panel && matchMedia("(prefers-reduced-motion: reduce)").matches &&
      getComputedStyle(panel).animationName === "none" && getComputedStyle(panel).transitionDuration === "0s";
  }), "Reduced motion should disable workspace entrance animations and transitions");
  console.log("✓ Dashboard connects to the detector and names upload controls in Chrome’s accessibility tree");
  if (phase22) {
    await checkStory({ query, send, key, focus, navigate, ax });
    await checkMotionFallbacks({ query, send, key, navigate, mouse });
  }

  const fileInput = 'input[type="file"][aria-label="Choose a network capture"]';
  const { root } = await send("DOM.getDocument");
  const { nodeId } = await send("DOM.querySelector", { nodeId: root.nodeId, selector: fileInput });
  assert(nodeId, "The capture input could not be found");
  await send("DOM.setFileInputFiles", { nodeId, files: [capture] });
  await waitFor("the selected fixture and enabled analysis button", () => query((file) =>
    document.querySelector(".dropzone-title")?.textContent === file &&
    document.querySelector(".run-detection-btn:enabled") !== null, basename(capture)));
  assert(await focus(fileInput), "The capture input could not receive keyboard focus");
  await key("Tab");
  assert(await query(() => document.activeElement?.matches(".run-detection-btn:enabled")),
    "Tab from the capture input should focus Run analysis");
  await key("Enter");
  await waitFor("capture analysis and findings", () => query((file) => {
    const error = document.querySelector(".threat-verdict-card[role=alert]")?.textContent.trim();
    if (error) throw new Error(error);
    return document.querySelector('.analysis-job-progress[data-status="completed"]') !== null &&
      document.querySelector("#capture-findings strong")?.textContent === file;
  }, basename(capture)), { timeout: 90000,
    diagnostics: () => query(() => document.querySelector(".analysis-job-progress")?.innerText) });
  console.log("✓ Keyboard activation runs a real capture and renders its findings");

  const incidentStarted = performance.now();
  await navigate("Incidents");
  const incident = ".incident-list button.incident-item";
  await waitFor("a correlated incident", () => focus(incident));
  await key("Enter");
  await waitFor("focus to move to the selected incident details", () => query(() =>
    document.activeElement?.id === "incident-detail"));
  const inspection = '.incident-flow-evidence button[aria-label^="Inspect Flow "]';
  const evidence = await waitFor("linked flow evidence and a grouping reason", () => query((selector) => {
    const reason = document.querySelector(".incident-reasons li")?.textContent.trim();
    const button = document.querySelector(selector);
    if (!reason || !button) return null;
    const endpoints = button.closest("tr").cells[1];
    return {
      label: button.getAttribute("aria-label").replace(/^Inspect /, ""),
      endpoints: [endpoints.querySelector("code").textContent, endpoints.querySelector("span").textContent.replace(/^To /, "")],
    };
  }, inspection));
  const incidentAX = await ax();
  requireAX(incidentAX, "heading", /^Why these flows were grouped$/);
  requireAX(incidentAX, "combobox", /^Review outcome$/);
  requireAX(incidentAX, "textbox", /^Review note/);

  assert(await focus(inspection), "The linked flow inspection button could not receive focus");
  await key("Enter");
  await waitFor("the flow evidence modal", () => query(() => document.querySelector("dialog[open]") !== null));
  const openedIncidentFlow = await query(() => ({
    label: document.querySelector("dialog[open] .evidence-eyebrow")?.textContent.trim(),
    endpoints: [...document.querySelectorAll("dialog[open] .evidence-endpoints code")].map((endpoint) => endpoint.textContent),
  }));
  const incidentObservation = workflow
    ? workflowObservation("incident_first_flow", "Flow 1", openedIncidentFlow.label, incidentStarted) : null;
  assert.deepEqual(openedIncidentFlow, evidence, "The evidence dialog should match the linked flow number and both observed endpoints");
  const modalAX = await ax();
  requireAX(modalAX, "dialog", /^Flow evidence$/);
  requireAX(modalAX, "button", /^Close flow evidence$/);
  assert(await query(() => Boolean(document.activeElement?.closest("dialog[open]"))), "Keyboard focus should move into the flow dialog");
  if (phase22) {
    assert(await query((selector) => document.querySelector(selector)?.closest("tr")?.dataset.inspected === "true", inspection),
      "The selected source row should stay visibly marked while its evidence is open");
  }
  await key("Escape");
  await waitFor("Escape to close the dialog and return focus to the flow", () => query((selector) =>
    !document.querySelector("dialog[open]") && document.activeElement === document.querySelector(selector), inspection));
  console.log("✓ Incident grouping and the exact linked flow are available through keyboard-accessible evidence");

  const replayStarted = performance.now();
  await navigate("Replay");
  const scrubber = 'input[type="range"][aria-label="Seek to a recorded UTC minute"]';
  const replayWindow = (index) => query((selector, expectedIndex) => {
    const slider = document.querySelector(selector);
    const times = [...document.querySelectorAll(".replay-window-time time")];
    const start = times[0];
    if (Number(slider?.value) !== expectedIndex || times.length !== 2 ||
        !slider.getAttribute("aria-valuetext")?.includes(start.textContent)) return null;
    return {
      times: times.map((time) => ({ iso: time.dateTime, label: time.textContent })),
      counts: [...document.querySelectorAll('[aria-label="Window findings"] dd')].map((count) => count.textContent),
      flows: [...document.querySelectorAll('.replay-evidence button[aria-label^="Inspect Flow "]')]
        .map((button) => button.getAttribute("aria-label")),
    };
  }, scrubber, index);
  const initial = await waitFor("the first replay window and its findings", () => replayWindow(0));
  requireAX(await ax(), "slider", /^Seek to a recorded UTC minute$/);
  assert(initial.times.every(({ label }) => label.endsWith(" UTC")), "Replay windows must display UTC");
  assert.equal(Date.parse(initial.times[1].iso) - Date.parse(initial.times[0].iso), 60000, "Replay windows must span one minute");
  assert(initial.flows.length > 0, "The first replay window should have visible flow evidence");
  if (phase22) {
    await query((selector) => { window.__netraOriginalScrubber = document.querySelector(selector); }, scrubber);
  }
  assert(await focus(scrubber), "The replay slider could not receive keyboard focus");
  await key("ArrowRight");
  const next = await waitFor("the next recorded UTC window after ArrowRight", () => replayWindow(1));
  assert(Date.parse(next.times[0].iso) > Date.parse(initial.times[0].iso), "Seeking should advance to a later recorded UTC minute");
  assert(next.flows.length > 0 && next.flows.every((flow) => !initial.flows.includes(flow)),
    "Adjacent replay windows should show their own flow evidence");
  if (workflow) {
    const observed = '.replay-evidence button[aria-label^="Inspect Flow "]';
    assert(await focus(observed), "The sought replay window should expose a flow inspection control");
    await key("Enter");
    const label = await waitFor("the replay flow inspection", () => query(() =>
      document.querySelector("dialog[open] .evidence-eyebrow")?.textContent.trim()));
    const replayObservation = workflowObservation("next_minute_first_flow", "Flow 3", label, replayStarted);
    assert.deepEqual(browser.pageExceptions, [], "Chrome recorded an uncaught dashboard exception");
    console.log(JSON.stringify({
      kind: "netra_phase36_scripted_workflow",
      capture_sha256: createHash("sha256").update(await readFile(capture)).digest("hex"),
      browser: (await browser.send("Browser.getVersion")).product,
      viewport: { width: 1440, height: 900, reduced_motion: true },
      observations: [incidentObservation, replayObservation],
    }));
    return;
  }
  if (phase22) {
    assert(await query((selector) => {
      const arrival = document.querySelector(".replay-evidence .analyst-evidence-arrival");
      return window.__netraOriginalScrubber === document.querySelector(selector) &&
        document.activeElement === window.__netraOriginalScrubber &&
        document.querySelector(".replay-evidence")?.dataset.windowIndex === "1" &&
        document.querySelector(".replay-overview")?.dataset.seekDirection === "forward" &&
        arrival?.dataset.direction === "forward" && getComputedStyle(arrival).display === "none";
    }, scrubber), "Replay should retain focus, synchronize the playhead and suppress the decorative animation with reduced motion");
    await query(() => { delete window.__netraOriginalScrubber; });
  }
  assert(await focus(scrubber), "The replay slider could not regain keyboard focus");
  await key("ArrowLeft");
  assert.deepEqual(await waitFor("the first window after seeking back", () => replayWindow(0)), initial,
    "Seeking back to the same UTC minute should reproduce timestamps, counts and flow identifiers");

  const lastIndex = await query((selector) => Number(document.querySelector(selector).max), scrubber);
  assert(Number.isInteger(lastIndex) && lastIndex > 0, "The smoke fixture should have several recorded replay windows");
  assert(await focus(scrubber), "The replay slider could not receive focus before seeking to the end");
  await key("End");
  const last = await waitFor("the final replay window after pressing End", () => replayWindow(lastIndex));
  assert(await focus(scrubber), "The replay slider could not receive focus before playback");
  await key("ArrowLeft");
  await waitFor("the penultimate replay window", () => replayWindow(lastIndex - 1));
  assert(await focus(".replay-play"), "Play could not receive keyboard focus");
  await key("Enter");
  assert.deepEqual(await waitFor("playback to advance to the final recorded window", () => replayWindow(lastIndex)), last,
    "Playing to the same UTC minute should reproduce the final window evidence");
  console.log("✓ Replay keyboard seeking and playback show the same synchronized UTC evidence");

  if (measure) {
    await measureBrowser({ browser, send, query, key, focus, navigate, capture, scrubber, replayWindow, lastIndex });
  }
  if (phase38) await checkCursorPaging({ query, key, focus, navigate });

  await send("Emulation.setDeviceMetricsOverride", { width: 390, height: 844, deviceScaleFactor: 1, mobile: true });
  await send("Emulation.setTouchEmulationEnabled", { enabled: true });
  const mobile = await waitFor("the compact layout", () => query(() => {
    const width = document.documentElement.clientWidth;
    const nav = document.querySelector('nav[aria-label="Workspace"]');
    if (width !== 390 || !nav) return null;
    return { width, pageWidth: document.documentElement.scrollWidth, navWidth: nav.clientWidth, navContent: nav.scrollWidth };
  }));
  assert(mobile.pageWidth <= mobile.width + 1, `Replay layout overflows the mobile viewport (${mobile.pageWidth}px / ${mobile.width}px)`);
  assert(mobile.navWidth > 0 && mobile.navContent > mobile.navWidth, "Workspace navigation should scroll within the compact header");
  if (phase22) {
    assert(await focus(scrubber), "The compact replay slider could not receive focus");
    await key("End");
    await waitFor("the final UTC window before a compact touch seek", () => replayWindow(lastIndex));
    await touch('button[aria-label="Previous recorded minute"]:enabled');
    const previous = await waitFor("touch to seek to the previous UTC window", () => replayWindow(lastIndex - 1));
    assert(Date.parse(previous.times[0].iso) < Date.parse(last.times[0].iso), "A touch seek should select the previous timed evidence");
    await navigate("Captures");
    await touch('.pipeline-scene-nav button[aria-controls="pipeline-evidence"]');
    await waitFor("the selected chapter and a story within the touch viewport", () => query(() =>
      document.querySelector(".pipeline-story-stage")?.dataset.scene === "evidence" &&
      document.querySelector("#pipeline-evidence")?.dataset.active === "true" &&
      getComputedStyle(document.querySelector(".signal-cursor")).display === "none" &&
      document.documentElement.scrollWidth <= document.documentElement.clientWidth + 1));
    await send("Emulation.setEmulatedMedia", motionMedia(false));
    await waitFor("normal motion in the compact layout", () => query(() =>
      matchMedia("(prefers-reduced-motion: no-preference)").matches &&
      getComputedStyle(document.querySelector(".pipeline-visual")).position === "sticky"));
    await query(async () => {
      const paint = () => new Promise((resolve) => requestAnimationFrame(resolve));
      await paint();
      await paint();
      document.getElementById("pipeline-story").scrollIntoView({ block: "start", behavior: "instant" });
    });
    await waitFor("the first compact story chapter after returning to its heading", () => query(() =>
      document.querySelector(".pipeline-story-stage")?.dataset.scene === "capture"));
    await query(() => {
      const visual = document.querySelector(".pipeline-visual");
      const chapter = document.querySelector("#pipeline-incident").getBoundingClientRect();
      const illustrationBottom = parseFloat(getComputedStyle(visual).top) + visual.offsetHeight;
      const readingCenter = (illustrationBottom + innerHeight) / 2;
      window.scrollTo({ top: scrollY + chapter.top + chapter.height / 2 - readingCenter, behavior: "instant" });
    });
    await waitFor("the compact sticky illustration to follow the scrolled chapter", () => query(() =>
      document.querySelector(".pipeline-story-stage")?.dataset.scene === "incident"), {
      diagnostics: () => query(() => JSON.stringify({
        scene: document.querySelector(".pipeline-story-stage")?.dataset.scene,
        viewport: [innerWidth, innerHeight], scrollY,
        story: document.querySelector("#pipeline-story").getBoundingClientRect().toJSON(),
        selectedChapter: document.querySelector("#pipeline-incident").getBoundingClientRect().toJSON(),
      })),
    });
    await touch('.pipeline-scene-nav button[aria-controls="pipeline-replay"]');
    await waitFor("touch to select Replay in the compact animated story", () => query(() =>
      document.querySelector(".pipeline-story-stage")?.dataset.scene === "replay" &&
      getComputedStyle(document.querySelector(".signal-cursor")).display === "none"));
    await send("Emulation.setEmulatedMedia", motionMedia(true));
    console.log("✓ Real touch, viewport fit and a live reduced-to-normal motion switch work in the compact story");
  }
  if (phase24) await checkInvestigation({ query, send, key, focus, navigate, ax });
  assert.deepEqual(browser.pageExceptions, [], "Chrome recorded an uncaught dashboard exception");
  console.log("✓ Reduced motion and a 390 px viewport keep the workspace usable");
}

async function main() {
  const { values } = parseArgs({ options: {
    url: { type: "string" }, capture: { type: "string" }, chrome: { type: "string" }, help: { type: "boolean" },
    measure: { type: "boolean" }, phase22: { type: "boolean" }, phase24: { type: "boolean" },
    "phase36-workflow": { type: "boolean" }, phase38: { type: "boolean" },
  } });
  if (values.help) {
    console.log(usage);
    return;
  }
  assert(values.url && values.capture, usage);
  const url = new URL(values.url);
  assert(["http:", "https:"].includes(url.protocol), "Dashboard URL must use HTTP or HTTPS");
  const capture = resolve(values.capture);
  assert((await stat(capture)).isFile(), "Capture fixture must be a regular file");
  const executable = await chromeExecutable(values.chrome ?? process.env.CHROME_BIN);
  const profile = await mkdtemp(join(tmpdir(), "netra-browser-smoke-"));
  let browser;
  try {
    browser = startChrome(executable, profile);
    await runSmoke(browser, url.href, capture, values);
  } finally {
    try {
      await browser?.close();
    } finally {
      await rm(profile, { recursive: true, force: true });
    }
  }
}

try {
  await main();
} catch (error) {
  console.error(error.stack ?? error);
  process.exitCode = 1;
}
