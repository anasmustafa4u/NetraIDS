# Matched analyst workflow protocol

The pilot compares the frozen Phase 23 dashboard with the Phase 36 release on the same eight-flow synthetic capture and the same fitted demo models. The tasks use features available in both interfaces. Casebook export is verified separately as a Phase 36 release function.

## Shared tasks and measures

Use a new private browser session for each interface and open the completed demo capture on **Captures** before starting a task. Give the same instructions in both versions. Start timing with the instruction and stop when the correct flow is opened in its evidence dialog. Count each wrong flow dialog as one incorrect evidence selection. For an unsuccessful task, leave time to the correct flow blank and record the reason separately. Use the same three-minute limit in both versions.

| Task prompt | Correct evidence |
| --- | --- |
| Open the earliest incident and inspect its first contributing flow. | Flow 1 in the first incident. |
| Open Replay, advance from the first minute to the next recorded minute, and inspect its first flow. | Flow 3 in the 12:01 UTC window. |

The archived pilot used headless Chrome on one Apple silicon host at 1440 × 900 with reduced motion. It used keyboard actions and fresh profiles in two blocks, first Phase 23 then Phase 36, and then the reverse. The timed scripted interval began before navigation and ended when the evidence dialog exposed the flow label. All eight scripted tasks reached the expected flow. No human participants were enrolled. Script timings include browser automation and polling and describe the exercised paths.

## Human sessions

Recruit consenting operators through the project team's approved process. Assign consecutive participants alternately to the two version orders. Use identical task wording, capture, model files, workstation conditions, and starting screen. Reset the private session between versions. Record relevant experience in coarse categories and note interruptions or accessibility settings that depart from the common setup. Keep participant identities outside the results ledger.

Use one row per participant, interface, and task. Record anonymous participant ID, version order, trial position, task ID, completion, time to the correct flow in milliseconds, incorrect selections, and any departure from the prescribed conditions. Record the browser and display conditions for the session. Count all attempted tasks in completion denominators, with the time statistic restricted to successful attempts. Report the participant count, totals by order, completion counts, median successful time, and incorrect selections by interface and task. Report the paired results for participants who attempted both interfaces and keep the scripted pilot outside the human results.

The same capture is used in both interfaces, so knowledge from the first attempt can carry over. Review results by visit order and document any imbalance, dropped tasks, or setup changes. Measurements from this pilot support evidence traceability claims. Human usability and operational detection performance require their own observations.
