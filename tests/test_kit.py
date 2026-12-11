"""Offline regression checks. No real cases, user config or live workers."""
import contextlib
import datetime
import importlib.util
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SKILL = ROOT if (ROOT / "scripts/kit.py").exists() else ROOT / "skills/uncanon"
spec = importlib.util.spec_from_file_location("uncanon_kit", SKILL / "scripts/kit.py")
kit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(kit)


class KitTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / "cases"
        config = Path(tmp.name) / "config.json"
        config.write_text(json.dumps({"cases_root": str(self.root)}), encoding="utf-8")
        env = patch.dict(os.environ, UNCANON_CONFIG=str(config))
        env.start()
        self.addCleanup(env.stop)
        self.init = ["init", "--slug", "demo", "--raw-request", "original request",
                     "--specified-how", "named_method()", "--clean-problem", "reduce latency",
                     "--goal", "fast responses", "--target-env", "Node.js on Windows x86_64"]
        self.case = Path(self.cli(*self.init)["case_dir"])

    def cli(self, *args, status=0):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            try:
                rc = kit.main(list(args))
            except SystemExit as exc:
                self.fail(f"Parser exited with {exc.code}: {args}")
        self.assertEqual(rc, status, out.getvalue()[:200])
        return json.loads(out.getvalue())

    def checkpoint(self, wall, value, *args):
        return self.cli("checkpoint", "--case", str(self.case), "--wall", wall,
                        "--metric", str(value), *args)

    def tomorrow(self):
        now = datetime.datetime.now() + datetime.timedelta(days=1)
        clock = patch.object(kit.dt, "datetime", wraps=datetime.datetime)
        clock.start().now.return_value = now
        self.addCleanup(clock.stop)

    def test_resume_next_day_preserves_history(self):
        self.checkpoint("wall", 3)
        log = self.case / "case.md"
        with log.open("a", encoding="utf-8") as f:
            f.write("record to preserve\n")
        self.tomorrow()
        result = self.cli("init", "--update", "--slug", "demo", "--goal", "new goal")
        self.assertEqual(Path(result["case_dir"]), self.case)
        self.assertTrue(result["updated"])
        self.assertIn("record to preserve", log.read_text(encoding="utf-8"))
        self.assertEqual(self.checkpoint("wall", 2)["runs_on_wall"], 2)

    def test_ambiguous_slug_needs_exact_path(self):
        self.tomorrow()
        other = Path(self.cli(*self.init)["case_dir"])
        old = (other / "brief.json").read_bytes()
        error = self.cli("init", "--slug", "demo", "--update", "--goal", "new", status=2)
        self.assertEqual(error["error_code"], "AMBIGUOUS_CASE")
        self.cli("init", "--update", "--case", str(self.case), "--goal", "first only")
        self.assertEqual((other / "brief.json").read_bytes(), old)
        self.assertEqual(json.loads((self.case / "brief.json").read_text("utf-8"))["goal"], "first only")

    def test_update_never_creates(self):
        self.cli("init", "--update", "--slug", "missing", "--title", "test", status=2)
        self.assertEqual(list(self.root.iterdir()), [self.case])

    def test_explicit_target_is_unambiguous(self):
        args = ["init", "--case", str(self.case)]
        self.cli(*args, "--update", "--slug", "other", status=2)
        self.cli(*args, "--title", "test", status=2)
        self.cli("init", "--update", "--case", str(self.root / "missing"), status=2)

    def test_stdin_update_keeps_verbatim_request(self):
        raw = "  ときどき一瞬だけ詰まる。\n  次の行  \n"
        with patch("sys.stdin", io.StringIO(json.dumps({"raw_request": raw}))):
            self.cli("init", "--update", "--case", str(self.case), "--json-stdin")
        brief = json.loads((self.case / "brief.json").read_text("utf-8"))
        self.assertEqual(brief["raw_request"], raw)
        self.assertEqual(brief["goal"], "fast responses")

    def test_same_day_reuse_still_works(self):
        self.assertEqual(Path(self.cli(*self.init, "--reuse-existing")["case_dir"]), self.case)
        result = self.cli("init", "--update", "--slug", "demo", "--anomaly", "late burst")
        self.assertTrue(result["updated"])

    def test_clean_blind_prompt(self):
        prompt = self.cli("prompt", "--case", str(self.case), "--blind")["copy_paste_prompt"]
        self.assertIn("Node.js on Windows x86_64", prompt)
        for hidden in ("named_method", "original request", self.case.name):
            self.assertNotIn(hidden, prompt)

    def test_check_every_blind_field(self):
        args = ["init", "--update", "--slug", "demo", "--goal", "speed up widget_cache.py",
                "--target-env", "module.test.ts", "--constraint", "keep parse_frame()",
                "--shift-constraint", "skip core::load", "--anomaly", "cache.py is slow",
                "--clean-problem", "reduce latency in render.cpp"]
        report = self.cli(*args)
        warnings = "\n".join(report["blind_hygiene_warnings"])
        for field in ("goal", "target_environment", "known_constraints[0]",
                      "operational_constraint_to_shift", "observed_anomalies[0]", "clean_problem_statement"):
            self.assertIn(field, warnings)
        err = self.cli("prompt", "--case", str(self.case), "--blind", status=2)
        self.assertEqual(err["error_code"], "BLIND_INPUT_INVALID")
        self.assertIn("widget_cache.py", self.cli("prompt", "--case", str(self.case))["copy_paste_prompt"])

    def test_platform_filename_still_blocked(self):
        self.cli("init", "--slug", "demo", "--update", "--target-env", "x86_64.cpp")
        self.cli("prompt", "--case", str(self.case), "--blind", status=2)

    def test_worker_stops_before_job_creation(self):
        self.cli("init", "--slug", "demo", "--update", "--goal", "fix widget_cache.py")
        brief = json.loads((self.case / "brief.json").read_text("utf-8"))
        with patch.object(kit, "_validate_worker_config", return_value=({}, "stub", None)), \
             patch.object(kit, "_run_subprocess_tree_safe", side_effect=AssertionError), \
             patch.object(kit, "_run_openai_compatible_api", side_effect=AssertionError):
            rc, payload = kit._run_worker_once(self.case, {}, brief, "diverge", "test", True)
        self.assertEqual((rc, payload["error_code"]), (2, "BLIND_INPUT_INVALID"))
        self.assertFalse(list((self.case / "jobs").iterdir()))

    def test_critic_inherits_blind_check(self):
        prior = self.case / "jobs" / "first"
        prior.mkdir()
        (prior / "meta.json").write_text('{"ok":true,"status":"completed","blind":true}', encoding="utf-8")
        (prior / "result.json").write_text('{"baseline_zero":{"mechanism":"use private.cpp"}}', encoding="utf-8")
        err = self.cli("prompt", "--case", str(self.case), "--role", "critic", "--from-job", "first", status=2)
        self.assertEqual(err["error_code"], "BLIND_INPUT_INVALID")

    def test_critic_keeps_clean_mechanism_and_removes_pitch(self):
        prior = self.case / "jobs" / "first"
        prior.mkdir()
        (prior / "meta.json").write_text('{"ok":true,"status":"completed","blind":true}', encoding="utf-8")
        candidate = {"kind": "off_frame", "mechanism": "reuse stable observations",
                     "pitch": "trust me", "shifted_premise_or_constraint": "no extra frame"}
        (prior / "result.json").write_text(json.dumps({"candidates": [candidate]}), encoding="utf-8")
        result = self.cli("prompt", "--case", str(self.case), "--role", "critic", "--from-job", "first")
        self.assertTrue(result["blind"])
        self.assertIn(candidate["mechanism"], result["copy_paste_prompt"])
        self.assertNotIn(candidate["pitch"], result["copy_paste_prompt"])

    def test_decimal_threshold_and_exact_target(self):
        self.checkpoint("rate", 0.3)
        result = self.checkpoint("rate", 0.2, "--min-delta", "0.1", "--target", "0.2")
        self.assertTrue(result["improved"])
        self.assertTrue(result["wall_target_met"])
        self.assertFalse(self.checkpoint("rate", 0.2)["improved"])

    def test_metrics_are_unit_independent(self):
        for direction, sign in [("lower", 1), ("higher", -1)]:
            for scale in [1, 1e-10]:
                wall = f"{direction}-{scale}"
                for value in (4, 3, 2):
                    r = self.checkpoint(wall, sign * scale * value, "--target", "0", "--direction", direction)
                    self.assertTrue(r["improved"])
                    self.assertFalse(r["wall_target_met"])
                    if value != 4:
                        self.assertNotEqual(r["delta_vs_best"], 0)
                self.assertTrue(self.checkpoint(wall, 0)["wall_target_met"])

    def test_negative_exponent_target(self):
        r = self.checkpoint("offset", -2e-10, "--target", "-1E-10")
        self.assertTrue(r["wall_target_met"])

    def test_minimum_delta_and_two_stalls(self):
        self.checkpoint("work", 10)
        r = self.checkpoint("work", 9, "--min-delta", "1")
        self.assertTrue(r["improved"])
        self.assertFalse(self.checkpoint("work", 8.5, "--min-delta", "1")["consult_due"])
        self.assertTrue(self.checkpoint("work", 9)["consult_due"])
        self.assertEqual(self.checkpoint("work", 8)["stall_streak"], 0)


if __name__ == "__main__":
    unittest.main()
