import { useCallback, useEffect, useRef, useState } from "react";

const FINISHED = new Set(["completed", "failed", "canceled", "expired"]);
const UNAVAILABLE = new Set(["failed", "canceled", "expired"]);
const IDLE = new Set([...FINISHED, "interrupted"]);
const REQUEST_TIMEOUT = 15_000;
const UNCERTAIN_SUBMISSION_STATUS = new Set([408, 409]);
const MISSING_SUBMISSION_CHECKS = 2;

class JobRequestError extends Error {
  constructor(message, status, detail) {
    super(message);
    this.status = status;
    this.detail = detail;
  }
}

function requestError(status, data) {
  const detail = data?.detail;
  const message = typeof detail === "string" ? detail : detail?.message ?? detail?.[0]?.msg;
  return new JobRequestError(message || `The analysis service returned HTTP ${status}.`, status, detail);
}

function loadSession(key) {
  try {
    const stored = JSON.parse(sessionStorage.getItem(key));
    if (typeof stored?.token !== "string") return null;
    const pending = stored.pendingSubmission;
    if (pending && (typeof pending.id !== "string" || typeof pending.filename !== "string" || typeof pending.route !== "string")) {
      delete stored.pendingSubmission;
    }
    return stored;
  } catch {
    return null;
  }
}

function saveSession(key, session) {
  try {
    if (session) sessionStorage.setItem(key, JSON.stringify(session));
    else sessionStorage.removeItem(key);
  } catch {
    // The active tab can still use a session when storage is disabled.
  }
}

function bearer(token) {
  return token ? { Authorization: `Bearer ${token}` } : {};
}

function newSubmissionId() {
  if (crypto.randomUUID) return crypto.randomUUID();
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  bytes[6] = (bytes[6] & 15) | 64;
  bytes[8] = (bytes[8] & 63) | 128;
  const hex = Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

async function request(apiUrl, path, options, readResponse) {
  const timeout = AbortSignal.timeout(REQUEST_TIMEOUT);
  const signal = options.signal ? AbortSignal.any([options.signal, timeout]) : timeout;
  const response = await fetch(`${apiUrl}${path}`, { ...options, signal });
  if (!response.ok) throw requestError(response.status, await response.json().catch(() => null));
  if (response.status === 204) return null;
  return readResponse ? readResponse(response) : response.json();
}

function uploadFile(url, file, token, signal, onProgress, onSent) {
  return new Promise((resolve, reject) => {
    if (signal.aborted) {
      reject(signal.reason);
      return;
    }

    const xhr = new XMLHttpRequest();
    const abort = () => xhr.abort();
    const finish = (callback) => {
      signal.removeEventListener("abort", abort);
      callback();
    };

    xhr.open("POST", url);
    xhr.responseType = "json";
    xhr.timeout = 10 * 60 * 1000;
    xhr.setRequestHeader("Authorization", `Bearer ${token}`);
    xhr.setRequestHeader("Content-Type", "application/octet-stream");
    xhr.upload.onprogress = (event) => {
      if (event.loaded >= file.size) onSent();
      onProgress(Math.min(event.loaded, file.size), file.size);
    };
    xhr.upload.onload = () => {
      onSent();
      onProgress(file.size, file.size);
    };
    xhr.onload = () => finish(() => {
      if (xhr.status >= 200 && xhr.status < 300 && xhr.response?.id) resolve(xhr.response);
      else if (xhr.status >= 200 && xhr.status < 300) reject(new Error("The service returned an unreadable analysis job."));
      else reject(requestError(xhr.status, xhr.response));
    });
    xhr.onerror = () => finish(() => reject(new Error("The upload connection was interrupted.")));
    xhr.ontimeout = () => finish(() => reject(new Error("The upload timed out.")));
    xhr.onabort = () => finish(() => reject(new DOMException("Upload canceled.", "AbortError")));
    signal.addEventListener("abort", abort, { once: true });
    try {
      xhr.send(file);
    } catch (error) {
      finish(() => reject(error));
    }
  });
}

function setupFailure(reason, snapshot) {
  const { state } = snapshot;
  if (state !== "failed" && state !== "expired") return null;
  return {
    name: snapshot.filename || "capture",
    message: typeof snapshot.error === "string" ? snapshot.error : snapshot.error?.message ?? reason,
  };
}

export default function useAnalysisJobs({ apiUrl, readResponse, onComplete }) {
  const storageKey = `netra-analysis-session:${apiUrl}`;
  const [initial] = useState(() => loadSession(storageKey));
  const sessionRef = useRef(initial);
  const sessionCreation = useRef(null);
  const [token, setToken] = useState(initial?.token);
  const [maxUploadBytes, setMaxUploadBytes] = useState(initial?.maxUploadBytes ?? null);
  const [job, setJob] = useState(() => {
    const pending = initial?.pendingSubmission;
    if (pending) return {
      id: null, filename: pending.filename, route: pending.route, submissionId: pending.id,
      state: "reconnecting", stage: "reconnecting",
    };
    if (initial?.jobId) return {
      id: initial.jobId, filename: initial.filename, route: initial.route, state: "reconnecting", stage: "reconnecting",
    };
    return null;
  });
  const [error, setError] = useState(null);
  const [upload, setUpload] = useState(null);
  const [canceling, setCanceling] = useState(Boolean(initial?.pendingSubmission?.cancelRequested));
  const [cancelError, setCancelError] = useState(null);
  const [connectionLost, setConnectionLost] = useState(false);
  const submission = useRef(null);
  const cancellation = useRef(null);
  const revision = useRef(0);
  const currentJob = useRef(job);

  const busy = Boolean(job && !IDLE.has(job.state));
  const pollId = busy ? job.id : null;
  const pollSubmissionId = busy && !pollId && job.state === "reconnecting" ? job.submissionId : null;

  const setSession = useCallback((session) => {
    sessionRef.current = session;
    saveSession(storageKey, session);
    setToken(session?.token);
    setMaxUploadBytes(session?.maxUploadBytes ?? null);
  }, [storageKey]);

  const getAuthHeaders = useCallback(() => bearer(token), [token]);

  const getOrCreateSession = useCallback(async () => {
    if (sessionRef.current) return sessionRef.current;
    if (!sessionCreation.current) {
      sessionCreation.current = request(apiUrl, "/jobs/session", { method: "POST" }, readResponse).then((data) => {
        if (!data?.token || typeof data.token !== "string") {
          throw new Error("The analysis service did not return a session token.");
        }
        if (sessionRef.current) return sessionRef.current;
        const session = { token: data.token, maxUploadBytes: data.max_upload_bytes ?? null };
        setSession(session);
        return session;
      }).finally(() => {
        sessionCreation.current = null;
      });
    }
    return sessionCreation.current;
  }, [apiUrl, readResponse, setSession]);

  const casebookRequest = useCallback(async (path, options = {}, parseResponse = readResponse) => {
    const session = await getOrCreateSession();
    options.signal?.throwIfAborted();
    const data = await request(apiUrl, path, {
      ...options,
      headers: { ...options.headers, ...bearer(session.token) },
    }, parseResponse);
    if (sessionRef.current?.token !== session.token) {
      throw new JobRequestError("This private analysis session is unavailable.", 401);
    }
    return data;
  }, [apiUrl, getOrCreateSession, readResponse]);

  const historyRequest = useCallback(async (path, options = {}) => {
    if (!token || sessionRef.current?.token !== token) {
      throw new JobRequestError("This private analysis session is unavailable.", 401);
    }
    const data = await request(apiUrl, path, {
      ...options,
      headers: { ...options.headers, ...bearer(token) },
    }, readResponse);
    if (sessionRef.current?.token !== token) {
      throw new JobRequestError("This private analysis session is unavailable.", 401);
    }
    return data;
  }, [apiUrl, readResponse, token]);

  const publish = useCallback((snapshot, keepPending = false) => {
    const current = currentJob.current;
    const next = { ...current, ...snapshot };
    currentJob.current = next;
    setJob(next);

    const session = sessionRef.current;
    const jobId = UNAVAILABLE.has(next.state) ? null : next.id;
    if (session && !keepPending && (session.pendingSubmission || session.jobId !== jobId ||
        session.filename !== next.filename || session.route !== next.route)) {
      setSession({
        ...session,
        pendingSubmission: null,
        jobId,
        filename: next.filename,
        route: next.route,
      });
    }

    if (next.state === "completed" && next.result) onComplete(next.result);
    if (IDLE.has(next.state)) {
      setCanceling(false);
      setCancelError(null);
      setConnectionLost(false);
    }
    const failure = setupFailure("Analysis failed.", next);
    if (failure) setError(failure);
  }, [onComplete, setSession]);

  const loseJob = useCallback((failure, snapshot) => {
    if (failure.status === 401) setSession(null);
    publish({
      ...snapshot,
      state: "expired",
      stage: "expired",
      error: failure.status === 401
        ? "This browser session expired. Submit the capture again to start a new analysis."
        : "This analysis is no longer available. Submit the capture again to create new results.",
    });
  }, [publish, setSession]);

  useEffect(() => () => {
    submission.current?.controller.abort();
    cancellation.current?.abort();
  }, []);

  const cancelAccepted = useCallback(async (snapshot) => {
    if (cancellation.current || !snapshot?.id || FINISHED.has(snapshot.state)) return;
    const controller = new AbortController();
    cancellation.current = controller;
    const startRevision = ++revision.current;
    setCanceling(true);
    setCancelError(null);
    try {
      const latest = await request(apiUrl, `/jobs/${encodeURIComponent(snapshot.id)}`, {
        method: "DELETE",
        signal: controller.signal,
        headers: bearer(sessionRef.current?.token),
      }, readResponse);
      if (!controller.signal.aborted && startRevision === revision.current && !FINISHED.has(currentJob.current?.state)) {
        publish(latest);
      }
    } catch (failure) {
      if (!controller.signal.aborted && startRevision === revision.current && !FINISHED.has(currentJob.current?.state)) {
        if (failure.status === 401 || failure.status === 404 || failure.status === 410) loseJob(failure, snapshot);
        else setCancelError(failure.message || "Cancellation could not be requested.");
      }
    } finally {
      if (!controller.signal.aborted && startRevision === revision.current) setCanceling(false);
      if (cancellation.current === controller) cancellation.current = null;
    }
  }, [apiUrl, loseJob, publish, readResponse]);

  useEffect(() => {
    if (!pollId && !pollSubmissionId) return;
    const controller = new AbortController();
    const route = pollId ? `/jobs/${encodeURIComponent(pollId)}` : `/jobs/submissions/${encodeURIComponent(pollSubmissionId)}`;
    let timer;
    let missing = 0;

    function isCurrent() {
      const active = currentJob.current;
      return !controller.signal.aborted && active && !IDLE.has(active.state) && (pollId
        ? active.id === pollId : !active.id && active.submissionId === pollSubmissionId);
    }

    async function refresh() {
      const requestRevision = revision.current;
      try {
        if (cancellation.current) return;
        const snapshot = await request(apiUrl, route, {
          signal: controller.signal,
          headers: bearer(sessionRef.current?.token),
        }, readResponse);
        if (!isCurrent() || requestRevision !== revision.current) return;
        if (!snapshot?.id || (pollSubmissionId && typeof snapshot.upload_committed !== "boolean")) {
          throw new Error("The service returned an unreadable analysis status.");
        }
        missing = 0;
        setConnectionLost(false);
        const cancelPending = pollSubmissionId && sessionRef.current?.pendingSubmission?.cancelRequested;
        const interrupted = snapshot.state === "interrupted";
        if (pollId || snapshot.upload_committed || FINISHED.has(snapshot.state) || interrupted) {
          publish(snapshot, interrupted);
        }
        if (cancelPending) void cancelAccepted(snapshot);
      } catch (failure) {
        if (!isCurrent() || requestRevision !== revision.current) return;
        if (pollSubmissionId && failure.status === 404) {
          // A status request can take a faster path than the original submission.
          if (++missing < MISSING_SUBMISSION_CHECKS) return;
          const canceled = sessionRef.current?.pendingSubmission?.cancelRequested;
          const error = currentJob.current.route.startsWith("/jobs/samples/")
            ? "The service did not confirm this sample. Select it again to retry."
            : "The service did not confirm this upload. Select the same capture and run analysis again.";
          const state = canceled ? "canceled" : "failed";
          publish({ ...currentJob.current, state, stage: state, error }, !canceled);
        } else if ([401, 404, 410].includes(failure.status)) {
          loseJob(failure, currentJob.current);
        } else {
          missing = 0;
          setConnectionLost(true);
        }
      } finally {
        if (isCurrent()) timer = setTimeout(refresh, document.hidden ? 2400 : 850);
      }
    }

    timer = setTimeout(refresh, 0);
    return () => {
      controller.abort();
      clearTimeout(timer);
    };
  }, [apiUrl, cancelAccepted, loseJob, pollId, pollSubmissionId, publish, readResponse]);

  async function begin(filename, route, file, operatorToken, retry) {
    if (submission.current || (currentJob.current && !IDLE.has(currentJob.current.state))) return;
    if (retry && !sessionRef.current?.token) {
      setError({ name: filename, message: "This interrupted upload belongs to an unavailable analysis session." });
      return;
    }
    const controller = new AbortController();
    const operation = { controller, submitted: false, sent: false, cancelRequested: false };
    const previous = sessionRef.current?.pendingSubmission;
    const fileSignature = file ? `${file.size}:${file.lastModified}` : null;
    const keyed = !route.startsWith("/jobs/feeds/");
    const pending = keyed ? {
      id: retry?.submission_id ?? (
        previous?.route === route && previous.fileSignature === fileSignature ? previous.id : newSubmissionId()
      ),
      filename, route, fileSignature,
    } : null;
    const requestRoute = pending ? `${route}${route.includes("?") ? "&" : "?"}submission_id=${encodeURIComponent(pending.id)}` : route;
    submission.current = operation;
    revision.current += 1;
    const local = {
      id: null, filename, route, submissionId: pending?.id,
      state: "submitting", stage: file ? "uploading" : "submitting",
    };
    currentJob.current = local;
    setJob(local);
    setError(null);
    setCancelError(null);
    setConnectionLost(false);
    setUpload(file ? { loaded: 0, total: file.size } : null);

    function send(session) {
      if (file && session.maxUploadBytes != null && file.size > session.maxUploadBytes) {
        const maxMiB = (session.maxUploadBytes / (1024 * 1024)).toLocaleString(undefined, { maximumFractionDigits: 1 });
        throw new Error(`This file exceeds the ${maxMiB} MiB upload limit.`);
      }
      if (pending) setSession({ ...session, pendingSubmission: pending });
      operation.submitted = true;
      if (!file) {
        return request(apiUrl, requestRoute, {
          method: "POST",
          signal: controller.signal,
          headers: {
            ...bearer(session.token),
            ...(operatorToken && { "X-Netra-Integration-Token": operatorToken }),
          },
        }, readResponse);
      }

      return uploadFile(`${apiUrl}${requestRoute}`, file, session.token, controller.signal, (loaded, total) => {
        setUpload({ loaded, total });
      }, () => { operation.sent = true; });
    }

    try {
      let session = sessionRef.current ?? await getOrCreateSession();
      if (operation.cancelRequested || controller.signal.aborted) return;
      let snapshot;
      try {
        snapshot = await send(session);
      } catch (failure) {
        if (failure.status !== 401 || retry || operation.cancelRequested || controller.signal.aborted) throw failure;
        operation.submitted = false;
        operation.sent = false;
        setSession(null);
        session = await getOrCreateSession();
        if (operation.cancelRequested || controller.signal.aborted) return;
        snapshot = await send(session);
      }

      if (controller.signal.aborted) return;
      if (!snapshot?.id || snapshot.upload_committed === false) {
        throw new Error("The analysis service did not confirm the submission.");
      }
      publish(snapshot);
      if (operation.cancelRequested) void cancelAccepted(snapshot);
      return snapshot;
    } catch (failure) {
      if (!controller.signal.aborted) {
        if (pending && operation.submitted && (failure.status == null || failure.status >= 500 ||
            UNCERTAIN_SUBMISSION_STATUS.has(failure.status) || failure.message === "Upload interrupted.")) {
          setConnectionLost(true);
          publish({ ...local, state: "reconnecting", stage: "reconnecting" }, true);
        } else {
          const state = operation.cancelRequested ? "canceled" : "failed";
          publish({ ...local, state, stage: state, error: failure.message });
        }
      }
    } finally {
      if (submission.current === operation) {
        submission.current = null;
        if (!controller.signal.aborted) setUpload(null);
      }
    }
  }

  function submit(file, retry) {
    if (retry && (retry.submission_source !== "upload" || typeof retry.submission_id !== "string" ||
        file.name !== retry.filename)) {
      setError({ name: file.name, message: "Choose the original " + retry.filename + " file to retry this upload." });
      return;
    }
    return begin(file.name, `/jobs?filename=${encodeURIComponent(file.name)}`, file, undefined, retry);
  }

  function submitSample(sampleId, name) {
    return begin(name, `/jobs/samples/${encodeURIComponent(sampleId)}`);
  }

  function submitFeed(snapshot, operatorToken) {
    return begin(snapshot.name, `/jobs/feeds/${encodeURIComponent(snapshot.id)}`, null, operatorToken);
  }

  function cancel() {
    const active = currentJob.current;
    if (!active || FINISHED.has(active.state)) return;
    if (active.id) {
      void cancelAccepted(active);
      return;
    }
    const session = sessionRef.current;
    const pending = session?.pendingSubmission;
    if (active.submissionId && pending?.id === active.submissionId) {
      setSession({ ...session, pendingSubmission: { ...pending, cancelRequested: true } });
      if (active.state === "reconnecting") {
        setCanceling(true);
        return;
      }
    }

    const operation = submission.current;
    if (!operation || operation.cancelRequested) return;
    operation.cancelRequested = true;
    if (!operation.submitted || (active.stage === "uploading" && !operation.sent)) {
      operation.controller.abort();
      setUpload(null);
      if (operation.submitted && pending?.id === active.submissionId) {
        setCanceling(true);
        publish({ ...active, state: "reconnecting", stage: "reconnecting" }, true);
      } else {
        publish({ ...active, state: "canceled", stage: "canceled" });
      }
    } else {
      setCanceling(true);
    }
  }

  function followJob(snapshot) {
    if (submission.current || (currentJob.current && !IDLE.has(currentJob.current.state)) ||
        !snapshot?.id || IDLE.has(snapshot.state)) return;
    setError(null);
    publish({ ...snapshot, route: null, submissionId: null });
  }

  function updateResultRetention(snapshot) {
    if (currentJob.current?.id !== snapshot.id || currentJob.current.state !== "completed") return;
    const next = { ...currentJob.current, expires_at: snapshot.expires_at, retention_seconds: snapshot.retention_seconds };
    currentJob.current = next;
    setJob(next);
  }

  function forgetResult(id) {
    if (currentJob.current?.id === id && IDLE.has(currentJob.current.state)) {
      revision.current += 1;
      currentJob.current = null;
      setJob(null);
    }
    const session = sessionRef.current;
    if (session?.jobId === id) setSession({ ...session, jobId: null });
  }

  const pendingCapture = busy ? { name: job.filename, route: job.route } : null;
  const progress = {
    loaded: upload?.loaded,
    total: upload?.total,
    percent: upload?.total > 0 ? Math.round(upload.loaded / upload.total * 100) : null,
    canceling,
    cancelError,
    connectionLost,
  };
  return {
    job, pendingCapture, busy, progress, error, maxUploadBytes, submit, submitSample, submitFeed, cancel, getAuthHeaders,
    hasSession: Boolean(token), historyRequest, casebookRequest, followJob, updateResultRetention, forgetResult,
  };
}
