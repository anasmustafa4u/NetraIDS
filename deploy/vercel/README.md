# NetraIDS on Vercel

## Open the analysis workspace

1. Open the production launcher. [NetraIDS on Vercel](https://netraids.vercel.app/)
2. Paste the workspace access key and select **Open workspace**. The launcher waits for the backend to be ready before it opens.
3. Paste the same key on the workspace sign-in screen. In **Captures**, upload a file or select a sample to run the detector.

On the owner’s Mac, copy the workspace key from the local checkout before opening the launcher.

```zsh
pbcopy < "$HOME/Desktop/hybrid-nids/.env.vercel-host"
```

To load feed snapshots or publish a redacted export, copy the separate operator key and paste it into the **Operator token** field in **Integrations**.

```zsh
pbcopy < "$HOME/Desktop/hybrid-nids/.env.vercel-operator"
```

## How it runs

The production alias serves the launcher. Its Vercel Function uses project OIDC to resume the `netraids-live` Vercel Sandbox, starts `start.sh` if the worker is unavailable, and redirects to the Sandbox’s HTTPS address after its readiness probe succeeds. The Sandbox serves the compiled frontend and the FastAPI backend together.

Each Hobby Sandbox session can run for up to 45 minutes. If the workspace closes, return to the production launcher to open a new session. Analysis jobs and their results expire when the backend restarts. Re-upload a capture to analyze it in the new session. [Vercel Sandbox limits](https://vercel.com/sandbox)

The hosted feed and outbox use directories inside the Sandbox. **Load snapshots** lists compatible CSV files in `state/feed`, including the labeled release sample. **Publish to SIEM outbox** writes redacted NDJSON into `state/outbox` for collection. **Download redacted NDJSON** saves a copy to your browser’s downloads.
