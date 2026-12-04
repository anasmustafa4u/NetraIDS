import sqlite3
import unittest
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import httpx
import pandas as pd

import api
from src.analysis_jobs import AnalysisJobManager
from src.traffic_features import behavioral_flow_metadata
from tests.capture_test_support import analyze_capture, issue_job_session


SOURCE = "192.0.2.1"
DESTINATION = "198.51.100.9"
OTHER = "2001:db8::12"
CAPTURE = (
    "feature_a,Flow ID,Source IP,Destination IP,Destination Port,Timestamp\n"
    f"1,a-to-b-late,{SOURCE},{DESTINATION},443,2020-01-01T00:00:30Z\n"
    f"0,a-to-b-early,{SOURCE},{DESTINATION},80,2020-01-01T00:00:10Z\n"
    f"1,a-to-c,{SOURCE},{OTHER},443,2020-01-01T00:00:20Z\n"
    f"1,b-to-a,{DESTINATION},{SOURCE},443,2020-01-01T00:00:05Z\n"
    f"1,unknown-source,unknown,{DESTINATION},443,2020-01-01T00:00:40Z\n"
    f"1,missing-destination,{SOURCE},,443,2020-01-01T00:00:50Z\n"
    f"1,a-to-b-next,{SOURCE},{DESTINATION},443,2020-01-01T00:03:01Z\n"
    f"1,c-to-b-next,{OTHER},{DESTINATION},443,2020-01-01T00:03:02Z\n"
    f"1,a-to-b-untimed,{SOURCE},{DESTINATION},443,not-recorded\n"
    "1,missing-both,-,none,443,2020-01-01T00:03:03Z\n"
    f"0,a-to-b-next-benign,{SOURCE},{DESTINATION},443,2020-01-01T00:03:04Z\n"
    f"0,a-to-b-next-benign-again,{SOURCE},{DESTINATION},443,2020-01-01T00:03:06Z\n"
).encode()


class FixtureDetector:
    feature_columns = ["feature_a"]

    def predict(self, frame):
        metadata = behavioral_flow_metadata(frame)
        return pd.DataFrame({
            "flow_identifier": frame["Flow ID"],
            "predicted_class": frame["feature_a"].eq(1).map({True: "DDoS", False: "BENIGN"}),
            "source_ip": metadata["source_ip"],
            "destination_ip": metadata["destination_ip"],
            "destination_port": metadata["destination_port"],
            "timestamp": metadata["timestamp"],
        })


class TopologyApiTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.manager = AnalysisJobManager(Path(directory.name) / "jobs", api._process_analysis_job)
        self.addCleanup(self.manager.close)
        override = patch.multiple(api, detector=FixtureDetector(), capture_comparison=None, job_manager=self.manager)
        override.start()
        self.addCleanup(override.stop)
        self.client = httpx.AsyncClient(transport=httpx.ASGITransport(app=api.app), base_url="http://test")
        self.addAsyncCleanup(self.client.aclose)
        self.headers = await issue_job_session(self, self.client)
        self.analysis = await analyze_capture(self, self.client, self.headers, CAPTURE, filename="topology.csv")
        self.base = self.analysis["evidence_base"]
        self.windows = f"{self.base}/replay/windows"

    async def read(self, path, *, params=None, status=200):
        response = await self.client.get(path, headers=self.headers, params=params)
        self.assertEqual(response.status_code, status, response.text)
        return response.json()

    async def test_window_pairs_and_every_exact_flow_page_are_reproducible(self):
        topology = f"{self.windows}/0/topology"
        first = await self.read(topology, params={"limit": 2})
        second = await self.read(topology, params={"limit": 2, "offset": 2})
        self.assertEqual(first["coverage"], {
            "scoped_flows": 6, "mapped_flows": 4, "missing_source": 1, "missing_destination": 1,
            "missing_endpoint": 2, "missing_timestamp": 0, "capture_untimed_flows": 1,
        })
        edges = first["edges"] + second["edges"]
        self.assertEqual(first["total"], second["total"])
        self.assertEqual(edges, [
            {"source": SOURCE, "destination": DESTINATION, "count": 2},
            {"source": SOURCE, "destination": OTHER, "count": 1},
            {"source": DESTINATION, "destination": SOURCE, "count": 1},
        ])
        self.assertEqual(sum(edge["count"] for edge in edges), first["coverage"]["mapped_flows"])
        actual_flows = {}
        replay = (await self.read(f"{self.windows}/0"))["flows"]["rows"]
        for edge in edges:
            pair = {key: edge[key] for key in ("source", "destination")}
            expected = [row for row in replay if (row["source_ip"], row["destination_ip"]) == tuple(pair.values())]
            actual_flows[tuple(pair.values())] = []
            for offset in range(edge["count"]):
                page = await self.read(topology + "/flows", params={**pair, "limit": 1, "offset": offset})
                self.assertEqual(page["total"], edge["count"])
                actual_flows[tuple(pair.values())] += page["rows"]
            self.assertEqual(actual_flows[tuple(pair.values())], expected)
        self.assertEqual([row["flow_number"] for row in actual_flows[SOURCE, DESTINATION]], [2, 1])
        self.assertEqual([row["destination_port"] for row in actual_flows[SOURCE, DESTINATION]], [80, 443])
        self.assertEqual((await self.read(topology, params={"offset": 100}))["total"], 3)
        await self.read(f"{self.windows}/1/topology")
        self.assertEqual(await self.read(topology, params={"limit": 2}), first)

    async def test_compare_windows_uses_independent_filters_and_includes_one_sided_pairs(self):
        compare = f"{self.base}/replay/topology/compare"
        params = {"left_window": 0, "right_window": 1, "left_signal": "all", "right_signal": "known"}
        content = await self.read(compare, params=params)
        self.assertEqual(content["left"]["window"], {
            "index": 0, "start": "2020-01-01T00:00:00+00:00", "end": "2020-01-01T00:01:00+00:00",
        })
        self.assertEqual(content["right"]["window"], {
            "index": 1, "start": "2020-01-01T00:03:00+00:00", "end": "2020-01-01T00:04:00+00:00",
        })
        self.assertEqual((content["left"]["signal"], content["right"]["signal"]), ("all", "known"))
        self.assertEqual(content["right"]["coverage"], {
            "scoped_flows": 3, "mapped_flows": 2, "missing_source": 1, "missing_destination": 1,
            "missing_endpoint": 1, "missing_timestamp": 0, "capture_untimed_flows": 1,
        })
        self.assertEqual(content["total"], 4)
        self.assertEqual(content["edges"], [
            {"source": SOURCE, "destination": DESTINATION, "left_count": 2, "right_count": 1},
            {"source": SOURCE, "destination": OTHER, "left_count": 1, "right_count": 0},
            {"source": DESTINATION, "destination": SOURCE, "left_count": 1, "right_count": 0},
            {"source": OTHER, "destination": DESTINATION, "left_count": 0, "right_count": 1},
        ])
        self.assertEqual((await self.read(compare, params={**params, "limit": 1, "offset": 3}))["edges"], content["edges"][-1:])
        for side in ("left", "right"):
            scope = content[side]
            mapped = await self.read(f"{self.windows}/{scope['window']['index']}/topology", params={"signal": scope["signal"]})
            self.assertEqual(mapped["coverage"], scope["coverage"])
            self.assertEqual(sum(edge[side + "_count"] for edge in content["edges"]), scope["coverage"]["mapped_flows"])
        the_same_window = await self.read(compare, params={**params, "left_window": 1})
        self.assertEqual(the_same_window["edges"][0], {
            "source": SOURCE, "destination": DESTINATION, "left_count": 3, "right_count": 1,
        })

    async def test_incidents_preserve_untimed_flows_and_respect_exact_membership(self):
        incidents = (await self.read(f"{self.base}/incidents"))["incidents"]
        untimed = next(incident for incident in incidents if incident["first_seen"] is None)
        topology = f"{self.base}/incidents/{untimed['incident_id']}/topology"
        result = await self.read(topology)
        self.assertEqual(result["coverage"], {
            "scoped_flows": 1, "mapped_flows": 1, "missing_source": 0, "missing_destination": 0,
            "missing_endpoint": 0, "missing_timestamp": 1, "capture_untimed_flows": 1,
        })
        self.assertEqual(result["edges"], [{"source": SOURCE, "destination": DESTINATION, "count": 1}])
        pair = {"source": SOURCE, "destination": DESTINATION}
        rows = await self.read(topology + "/flows", params=pair)
        self.assertEqual([row["flow_number"] for row in rows["rows"]], [9])
        self.assertEqual((await self.read(topology + "/flows", params={**pair, "signal": "anomaly"}))["rows"], [])
        self.assertEqual((await self.read(topology, params={"signal": "anomaly"}))["coverage"]["scoped_flows"], 0)

        missing_source = next(incident for incident in incidents if incident["source_ip"] is None)
        path = f"{self.base}/incidents/{missing_source['incident_id']}/topology"
        incomplete = await self.read(path)
        self.assertEqual(incomplete["edges"], [])
        self.assertEqual(incomplete["coverage"]["missing_endpoint"], 1)

        token = self.headers["Authorization"].removeprefix("Bearer ")
        with self.manager.result_file(token, self.analysis["job_id"], ".sqlite3") as path:
            with closing(sqlite3.connect(path)) as db, db:
                db.execute("DROP TABLE replay_members")
                db.execute("DROP TABLE replay_windows")
        self.assertEqual(await self.read(topology), result)
        await self.read(f"{self.windows}/0/topology", status=409)

    async def test_topology_routes_are_private_and_validate_bounds(self):
        other = await issue_job_session(self, self.client)
        incident = (await self.read(f"{self.base}/incidents"))["incidents"][0]["incident_id"]
        window = f"{self.windows}/0/topology"
        incident = f"{self.base}/incidents/{incident}/topology"
        compare = f"{self.base}/replay/topology/compare"
        pair = {"source": SOURCE, "destination": DESTINATION}
        for path, params in (
            (window, {}), (incident, {}), (window + "/flows", pair), (incident + "/flows", pair),
            (compare, {"left_window": 0, "right_window": 1}),
        ):
            with self.subTest(path=path):
                self.assertEqual((await self.client.get(path, params=params)).status_code, 401)
                self.assertEqual((await self.client.get(path, params=params, headers=other)).status_code, 404)
                response = await self.client.get(path, params=params, headers=self.headers)
                self.assertEqual(response.status_code, 200, response.text)
                self.assertEqual(response.headers["cache-control"], "no-store")
        for path, params, status in (
            (window, {"signal": "invalid"}, 422), (window, {"limit": 101}, 422), (window, {"offset": -1}, 422),
            (window + "/flows", {"source": SOURCE}, 422), (f"{self.windows}/2/topology", {}, 404),
            (f"{self.base}/incidents/incident-999999/topology", {}, 404),
            (compare, {"left_window": 0, "right_window": 2}, 404),
            (compare, {"left_window": 0, "right_window": 1, "right_signal": "invalid"}, 422),
        ):
            await self.read(path, params=params, status=status)
