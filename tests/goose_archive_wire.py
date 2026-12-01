"""Capture synthetic requests from an installed Goose and LDAP Assistant, using loopback only."""

import argparse
import gzip
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import threading


FIXTURES = Path(__file__).resolve().parent / "fixtures/slow_search"
TOOL = "ldap_archive__investigate_slow_searches"
START = "2026-11-29T18:00:00Z"
END = "2026-11-29T18:10:00Z"
ARGUMENTS = {"server_name": "archive", "start": START, "end": END}
ROTATION = "access.20261129-102000.gz"
RAW_MARKERS = ["SyntheticMapleValue", "dc=example,dc=test"]


class Recorder(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_POST(self):
        if self.path != "/v1/responses":
            self.send_error(404)
            return
        body = self.rfile.read(int(self.headers["Content-Length"]))
        requests = self.server.requests
        requests.append(json.loads(body))
        (self.server.capture / f"request-{len(requests)}.json").write_bytes(body)
        if len(requests) == 1:
            output = [{"type": "function_call", "call_id": "fixture-call", "name": TOOL,
                       "arguments": json.dumps(ARGUMENTS)}]
        else:
            output = [{"type": "message", "id": "m2", "status": "completed", "role": "assistant",
                       "content": [{"type": "output_text", "text": "Fixture complete.", "annotations": []}]}]
        base = {"id": f"response-{len(requests)}", "object": "response", "created_at": 1, "model": "fixture"}
        events = [
            {"type": "response.created", "sequence_number": 1,
             "response": {**base, "status": "in_progress", "output": []}},
            {"type": "response.completed", "sequence_number": 2,
             "response": {**base, "status": "completed", "output": output,
                          "usage": {"input_tokens": 1, "output_tokens": 1, "total_tokens": 2}}},
        ]
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.end_headers()
        for event in events:
            self.wfile.write(f"data: {json.dumps(event)}\n\n".encode())
        self.wfile.write(b"data: [DONE]\n\n")


def capture_case(case, recipe, capture, work):
    # The published synthetic inputs contain both raw markers. Avoid user inventories and profiles.
    fixture = FIXTURES / f"slow-{case}.tar.gz"
    with tarfile.open(fixture) as archive:
        source = next(item for item in archive if item.name.endswith(f"slapd-blue/{ROTATION}"))
        raw = gzip.decompress(archive.extractfile(source).read()).decode()
        assert all(marker in raw for marker in RAW_MARKERS)
    private_label = "operator-only-case-label"
    inventory = {"servers": [{"name": private_label, "is_archive": True, "archive_path": str(fixture),
                              "instance_name": "slapd-blue"}]}
    inventory_path = work / "ldap-archive-case.json"
    inventory_path.write_text(json.dumps(inventory))
    env = {"PATH": os.environ["PATH"], "HOME": str(work), "GOOSE_PATH_ROOT": str(work / "goose"),
           "GOOSE_MODE": "approve", "GOOSE_DISABLE_SESSION_NAMING": "true",
           "GOOSE_TELEMETRY_ENABLED": "false", "OTEL_SDK_DISABLED": "true"}
    config = work / "goose/config"
    providers = config / "custom_providers"
    providers.mkdir(parents=True)
    (config / "permission.yaml").write_text(
        f"user:\n  always_allow: [{TOOL}]\n  ask_before: []\n  never_allow: [load_skill]\n"
    )
    with HTTPServer(("127.0.0.1", 0), Recorder) as recorder:
        recorder.capture = capture
        recorder.requests = []
        provider = {"name": "recorder", "engine": "openai", "display_name": "Fixture",
                    "description": "Local test", "api_key_env": "", "requires_auth": False,
                    "base_url": f"http://127.0.0.1:{recorder.server_port}", "base_path": "v1/responses",
                    "models": [{"name": "fixture", "context_limit": 128000}], "supports_streaming": True}
        (providers / "recorder.json").write_text(json.dumps(provider))
        threading.Thread(target=recorder.serve_forever, daemon=True).start()
        try:
            subprocess.run(["goose", "run", "--recipe", str(recipe), "--no-session", "--provider", "recorder",
                            "--model", "fixture", "--params", f"start={START}", "--params", f"end={END}",
                            "--max-turns", "3"], cwd=work, env=env, timeout=90, check=True)
        finally:
            recorder.shutdown()

    first, second = recorder.requests
    for request in (first, second):
        assert [tool["name"] for tool in request.get("tools", [])] == [TOOL]
        assert request["store"] is False
        for marker in [*RAW_MARKERS, private_label, str(fixture), fixture.name, "slapd-blue"]:
            assert marker not in json.dumps(request), marker
    assert [item.get("role") for item in first["input"]] == ["system", "user"]
    assert START in json.dumps(first["input"][-1]) and END in json.dumps(first["input"][-1])
    assert ROTATION not in json.dumps(first)
    outputs = [item for item in second["input"] if item.get("type") == "function_call_output"]
    assert len(outputs) == 1 and outputs[0]["call_id"] == "fixture-call"
    report = json.loads(outputs[0]["output"])
    # Compare the entire model-visible tool result with the independent CLI entry point.
    cli = subprocess.check_output(["ldap-assistant-mcp", "slow-searches", "--config", str(inventory_path),
                                   "--server", private_label, "--start", START, "--end", END, "--json"],
                                  env=env, cwd=work, text=True)
    assert report == {**json.loads(cli), "server": "archive"}
    assert report["evidence_status"] == "complete" and report["results"]["search"]["timed"] == 3
    assert report["results"]["search"]["slow"] == (2 if case == "search" else 0)
    assert report["results"]["bind"]["slow"] == (0 if case == "search" else 2)
    (capture / "tool-result.json").write_text(json.dumps(report, indent=2) + "\n")
    print(f"{case}: two provider requests, one tool. {report['finding']}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path, help="New directory for complete synthetic request bodies")
    parser.add_argument("--recipe", type=Path, default=Path(sys.prefix) / "share/ldap-assistant-mcp/recipes/"
                        "goose-archive-slow-searches.yaml")
    args = parser.parse_args()
    args.output.mkdir(mode=0o700)
    for case in ("search", "bind"):
        directory = args.output / case
        directory.mkdir()
        with tempfile.TemporaryDirectory() as temp:
            capture_case(case, args.recipe.resolve(), directory, Path(temp))
