# Phase 22 frontend motion

Open **Captures → Follow the detection pipeline**. Scroll through Capture, Detection, Evidence, Incident, and Replay. The canvas follows the scroll position and brings packet grouping, model signals, incident links, and recorded time into focus. The chapter controls let you jump directly to any stage. **Example minute** in Replay changes the illustration and its caption. The workspace buttons open the corresponding analyst view and move keyboard focus to its main content.

The radar sweeps on entry and during analysis while it is visible. As the hero scrolls up, the beam aligns with the packet handoff into the story. A completed analysis adds a brief focus cue when the radar is in view. The radar and story stop painting when out of view.

On a completed capture, seek in **Replay** to move the playhead. The arrival cue appears when the evidence for the requested UTC minute is ready. In **Incidents** and **Flow evidence**, the selected incident and the original flow row stay highlighted as you inspect them. Keyboard and touch controls work throughout. With system reduced motion enabled, you can choose story chapters without scrolling and see the same selection and timing information in static states.

## Browser verification

The Chrome smoke test covers desktop and a 390 px touch viewport, short-view layout, standard and reduced motion, keyboard focus and navigation, file upload, incident grouping, evidence inspection, and replay. It checks the story actions, live motion preference changes, and radar activity and pause behavior. [Chrome checks](../scripts/browser_smoke.mjs)

The timing workload uses a deterministic synthetic capture with 10,000 flows across 100 occupied UTC minutes. Generate it with `python scripts/deployment_smoke.py fixture <directory> --browser-benchmark`. Use the fixture's models and an isolated app as described in the deployment checks. Run `node scripts/browser_smoke.mjs --url <app-url> --capture <directory>/capture-performance.csv --measure` for timing, and use `--phase22` with `<directory>/capture.csv` to run the Phase 22 interaction checks. [Fixture generator](../scripts/deployment_smoke.py) · [Deployment checks](../README.md#verify-a-clean-deployment)

## Measured before and after

The comparison on November 30, 2026 used headless Chrome `158.0.8127.38` on an Apple M4, a 1440 × 900 viewport, device pixel ratio 1, and normal motion. The browser ran one warmup and four 2.4-second scroll sweeps, then measured 20 native arrow-key seeks from keydown through synchronized replay evidence and two animation frames. The capture SHA-256 was `74a08801c42c09a02628a3c87048802b99dbe47799d2ee6da62862f43c7956fa`. The Phase 21 baseline used `index-DjAJ5x_U.js` and the final Phase 22 build used `index-BMnLHDOi.js`.

| Measurement | Phase 21 baseline | Phase 22 final |
| --- | ---: | ---: |
| Chapters visited per sweep | 3 | 5 |
| Scroll distance per sweep | 1,440 px | 2,196 px |
| Frame interval, p95 | 16.7 ms | 16.7 ms |
| Frames above 25.05 ms | 0 of 577 | 0 of 579 |
| Renderer task time across four sweeps | 1,246.14 ms | 1,248.28 ms |
| Replay seek to synchronized evidence, p95 | 50.1 ms | 50.0 ms |

The final build passed the Chrome interaction checks in two fresh profiles. These timings describe one machine and workload. The longer story used 2.14 ms more renderer task time across the four sweeps, with no frames above the measured delay threshold in either build.

## Phase 24 investigation trail

Analyze an authorized capture and open **Incidents**. In the incident's **Flow evidence** section, **Trace in Replay** opens the first flow displayed on that page. To trace a different flow, choose **Inspect** in its row and then **Trace in Replay** in the inspector. The trail keeps the incident, recorded UTC minute, and flow number together.

Replay opens the exact evidence page and moves focus to the linked row's **Inspect** control. After browsing another minute, choose **Show linked minute** to restore the original evidence. **View linked flow** opens that record in **Flow evidence**. **Return to incident** restores the incident and flow page. **Clear trace** removes the link. When the timestamp is unavailable, the trail explains why there is no linked replay minute and keeps the flow link available.

The private replay position endpoint uses the same order as the replay table, including rows with equal timestamps. The position gives the recorded minute and the zero-based row offset. Both position and exact-flow lookup use the analysis job's existing access and evidence ownership checks. [Replay endpoint](../api.py) · [Replay position tests](../tests/test_replay_api.py)

### Browser and evidence verification

Run the localhost dashboard with the matching trusted model bundle. Generate the labeled fixture from the pinned publisher CSV using the Phase 23 instructions, then run the browser check with that file and with the benign PCAP. [Demo fixture instructions](../release/phase23/README.md#verify-and-run-the-demo)

```bash
node scripts/browser_smoke.mjs --url http://127.0.0.1:8000 --capture "$labeled_capture" --phase22 --phase24
node scripts/browser_smoke.mjs --url http://127.0.0.1:8000 --capture test_pcaps/benign_only.pcap --phase24
```

The pinned fixtures produced the same flow totals, replay windows, first-window evidence digests, and first incident membership in the frozen Phase 23 build and in Phase 24. Both runs used the same model artifacts with shadow scoring disabled.

| Fixture | Input SHA-256 | Flows / windows / incidents | First incident in Chrome |
| --- | --- | --- | --- |
| Phase 23 labeled CSV | `bcc62fb91cc14ce460eedbec53a1eb09d3111de75b6006b7a353384ce3a1192e` | 4,096 / 3 / 132 | Flow 75 at 03:30 UTC on July 7, 2017 |
| Benign PCAP | `8683eb7e1b4f8d314551a30d61de3643d40edac7c92eeaf3ea253afc48fde92f` | 650 / 3 / 8 | Flow 121 at 22:13 UTC on November 14, 2023 |

For the labeled capture, the 03:30 window contains 1,728 flows. Flow 75 opens on page four of replay evidence. The PCAP fixture opens Flow 121 on page seven. The browser checks the highlighted row and focus, opens that exact inspector, seeks away, and then compares the original row, time, and counts on return. It also tests exact flow lookup and incident restoration at 390 px with reduced motion.

### Matched browser timings

The December 2, 2026 comparison used headless Chrome 158.0.8127.107, Node 22.15.1, and an Apple M4 on Darwin 25.5.0. Both runs used localhost, a 1440 by 900 viewport, device pixel ratio 1, normal motion, and the same pinned synthetic capture of 10,000 flows over 100 recorded minutes. The first four replay seeks warmed up the view. The next 20 timed native arrow-key seeks until the new minute, flow count, and first flow were synchronized and two animation frame callbacks had passed.

| Measurement | Frozen Phase 23 | Phase 24 |
| --- | ---: | ---: |
| Recorded-minute seek to evidence, p95 | 49.3 ms | 50.6 ms |
| Story scroll frame interval, p95 | 16.7 ms | 16.8 ms |
| Story frame intervals above 25.05 ms | 0 of 580 | 0 of 580 |

The Phase 24 build met the local replay budget of 100 ms p95 for this workload. Run the existing browser smoke with the same synthetic fixture and `--measure` to repeat it. The input SHA-256 is `74a08801c42c09a02628a3c87048802b99dbe47799d2ee6da62862f43c7956fa`. The verified Phase 23 build served `index-BMnLHDOi.js`. The Phase 24 build served `index-CK8JpJuq.js` with SHA-256 `39be9dfb5efcf52eea6a45f323960dfc2036bfa0a5871616dd1f564cdf0639cd`. These timings apply to ordinary recorded-minute seeks on the measured local workload.
