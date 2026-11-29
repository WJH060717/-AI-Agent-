import json
import sqlite3
import subprocess
import sys
from contextlib import closing
from pathlib import Path


def test_demo_prepare_preloads_single_and_multiple_source_flood_captures(tmp_path: Path):
    demo = tmp_path / "trace-demo"
    result = subprocess.run(
        [sys.executable, "-m", "scripts.demo_prepare", "--root", str(demo)],
        check=True,
        capture_output=True,
        text=True,
    )
    metadata = json.loads(result.stdout)
    assert metadata["model"] == "disabled"
    with closing(sqlite3.connect(demo / "demo.db")) as db:
        batches = db.execute(
            "SELECT source_type, accepted FROM import_batches "
            "WHERE status = 'succeeded' AND source_type = 'pcap_packet'"
        ).fetchall()
        assert batches == [("pcap_packet", 64), ("pcap_packet", 64)]
        rows = db.execute("SELECT payload FROM findings")
        findings = [json.loads(payload) for (payload,) in rows]

    observations = [
        finding["flood_observation"]
        for finding in findings
        if finding.get("rule_id") == "R19"
        and finding.get("attack_subtype") == "DoS/DDoS-TCP_Flood"
    ]
    assert sorted(item["observed_source_ip_count"] for item in observations) == [1, 4]
    assert {item["campaign_scope"] for item in observations} == {"unknown"}
