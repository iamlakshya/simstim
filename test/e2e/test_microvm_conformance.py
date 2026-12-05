#!/usr/bin/env python3
"""Offline unit tests for the P3.8 microvm conformance suite and parsers."""
from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
import escape
import microvm


class TestMicroVMConformanceParsers(unittest.TestCase):
    def test_reserve_budget_formula(self):
        mib = 1 << 20
        self.assertEqual(microvm.reserve_budget(1024 * mib), 132 * mib)
        self.assertEqual(microvm.reserve_budget(4096 * mib), 144 * mib)
        self.assertEqual(microvm.reserve_budget(256 * mib), 129 * mib)
        self.assertEqual(microvm.reserve_budget(0), 128 * mib)

    def test_percentile(self):
        vals = [1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 9.0, 10.0]
        self.assertEqual(microvm.percentile(vals, 50), 5.0)
        self.assertEqual(microvm.percentile(vals, 95), 10.0)
        self.assertEqual(microvm.percentile([], 50), 0.0)

    def test_parse_memory_stat(self):
        raw = "anon 123456\npagetables 1048576\nsec_pagetables 2097152\nfile 0\n"
        got = microvm.parse_memory_stat(raw)
        self.assertEqual(got["pagetables"], 1048576)
        self.assertEqual(got["sec_pagetables"], 2097152)

    def test_parse_vmm_guest_ram_rss(self):
        smaps = "\n".join([
            "55e000000000-55e000200000 r-xp 00000000 08:01 123 /usr/bin/cloud-hypervisor",
            "Size:               2048 kB",
            "Rss:                1800 kB",
            "7f0000000000-7f0040000000 rw-s 00000000 00:01 456 /memfd:guest-ram",
            "Size:            1048576 kB",
            "Rss:              120000 kB",
            "7f1000000000-7f1000100000 rw-p 00000000 00:00 0",
            "Size:               1024 kB",
            "Rss:                 512 kB",
        ])
        self.assertEqual(microvm.parse_vmm_guest_ram_rss(smaps), 120000 * 1024)

    def test_parse_supervisor_timings(self):
        log = (
            "time=2026-11-28T13:00:00Z level=INFO msg=\"sandbox boot timings\" "
            "sandbox_start_ms=1120 link_ctl_ms=4 holder_ms=42 total_ms=1166 vmm_up_ms=15 guest_init_ms=1105\n"
            "time=2026-11-28T13:01:00Z level=INFO msg=\"sandbox stopped\" kind=stop stop_ms=280\n"
        )
        got = microvm.parse_supervisor_timings(log)
        self.assertEqual(got["vmm_up_ms"], 15)
        self.assertEqual(got["guest_init_ms"], 1105)
        self.assertEqual(got["holder_ms"], 42)
        self.assertEqual(got["total_ms"], 1166)
        self.assertEqual(got["stop_ms"], 280)

    def test_evaluate_memory_budget(self):
        mib = 1 << 20
        ok = microvm.evaluate_memory_budget(1024 * mib, 180 * mib, 120 * mib, 64 * mib)
        self.assertTrue(ok["host_reserve_ok"])
        self.assertTrue(ok["guest_overhead_ok"])
        self.assertEqual(ok["host_reserve_used"], 60 * mib)
        self.assertEqual(ok["host_reserve_budget"], 132 * mib)

        over_guest = microvm.evaluate_memory_budget(1024 * mib, 180 * mib, 120 * mib, 110 * mib)
        self.assertFalse(over_guest["guest_overhead_ok"])

        missing_map = microvm.evaluate_memory_budget(1024 * mib, 180 * mib, 0, 64 * mib)
        self.assertFalse(missing_map["host_reserve_ok"])

    def test_summarize_memory_samples_validates_every_session(self):
        mib = 1 << 20
        s1 = {"id": "s1", **microvm.evaluate_memory_budget(1024 * mib, 150 * mib, 120 * mib, 40 * mib),
              "pagetables": 500_000, "sec_pagetables": 50_000}
        s2_ok = {"id": "s2", **microvm.evaluate_memory_budget(1024 * mib, 160 * mib, 120 * mib, 55 * mib),
                 "pagetables": 700_000, "sec_pagetables": 60_000}
        both_ok = microvm.summarize_memory_samples([s1, s2_ok])
        self.assertTrue(both_ok["ok"])
        self.assertEqual(both_ok["failed_ids"], [])
        self.assertEqual(both_ok["max_host_reserve_used"], 40 * mib)
        self.assertEqual(both_ok["max_guest_overhead_used"], 55 * mib)
        self.assertEqual(both_ok["max_pagetables"], 760_000)

        # Session 2 breaching host reserve must fail the overall check.
        s2_bad_reserve = {"id": "s2", **microvm.evaluate_memory_budget(1024 * mib, 300 * mib, 120 * mib, 40 * mib),
                          "pagetables": 500_000, "sec_pagetables": 50_000}
        bad_res = microvm.summarize_memory_samples([s1, s2_bad_reserve])
        self.assertFalse(bad_res["ok"])
        self.assertEqual(bad_res["failed_ids"], ["s2"])

        # Session 2 breaching inside-guest overhead must fail the overall check.
        s2_bad_guest = {"id": "s2", **microvm.evaluate_memory_budget(1024 * mib, 150 * mib, 120 * mib, 110 * mib),
                        "pagetables": 500_000, "sec_pagetables": 50_000}
        bad_guest = microvm.summarize_memory_samples([s1, s2_bad_guest])
        self.assertFalse(bad_guest["ok"])
        self.assertEqual(bad_guest["failed_ids"], ["s2"])

        self.assertFalse(microvm.summarize_memory_samples([])["ok"])

    def test_check_memory_and_density_fails_if_second_session_breaches_budget(self):
        mib = 1 << 20
        recorded: list[tuple[bool, str]] = []
        created = iter(["sid1", "sid2"])
        samples_by_id = {
            "sid1": {**microvm.evaluate_memory_budget(1024 * mib, 150 * mib, 120 * mib, 40 * mib),
                     "pagetables": 500_000, "sec_pagetables": 50_000},
            "sid2": {**microvm.evaluate_memory_budget(1024 * mib, 300 * mib, 120 * mib, 40 * mib),
                     "pagetables": 500_000, "sec_pagetables": 50_000},
        }
        orig_new = microvm.new_session
        orig_cli = microvm.run_cli
        orig_sample = microvm.sample_session_memory
        try:
            microvm.new_session = lambda ctx, *_a, **_kw: next(created)
            microvm.run_cli = lambda ctx, *_a, **_kw: type("R", (), {"returncode": 0, "stdout": "", "stderr": ""})()
            microvm.sample_session_memory = lambda ctx, sid, _gb: samples_by_id[sid]
            ctx = microvm.Ctx(
                cli="fake", HOST="box", NAME="test", env={},
                ok=lambda c, m: (recorded.append((c, m)) or c),
                host_ssh=lambda _cmd: None, idle_wait=0,
            )
            microvm.check_memory_and_density(ctx, "tok")
        finally:
            microvm.new_session = orig_new
            microvm.run_cli = orig_cli
            microvm.sample_session_memory = orig_sample
        self.assertEqual(len(recorded), 2)
        self.assertFalse(recorded[0][0])
        self.assertIn("sid2", recorded[0][1])
        self.assertTrue(recorded[1][0])

    def test_parse_client_key_echo_ms_and_delta(self):
        lines = [
            json.dumps({"ev": "key", "trace": "t1", "key": 1, "t": 1_000_000}),
            json.dumps({"ev": "echo", "trace": "t1", "key": 1, "recv": 1_200_000}),
            json.dumps({"ev": "key", "trace": "t1", "key": 2, "t": 2_000_000}),
            json.dumps({"ev": "echo", "trace": "t1", "key": 2, "recv": 2_250_000}),
        ]
        samples = microvm.parse_client_key_echo_ms("\n".join(lines))
        self.assertEqual(samples, [0.2, 0.25])

        good = microvm.evaluate_key_latency_delta([10.0, 10.2], [10.1, 10.4])
        self.assertTrue(good["within_target"])
        self.assertTrue(good["within_p99_target"])
        self.assertAlmostEqual(good["added_p50_ms"], 0.1, places=3)

        nested_rtt = microvm.evaluate_key_latency_delta([0.45, 4.10], [1.05, 4.32])
        self.assertFalse(nested_rtt["within_target"])
        self.assertTrue(nested_rtt["within_p99_target"])

        bad = microvm.evaluate_key_latency_delta([10.0, 10.2], [10.8, 13.0])
        self.assertFalse(bad["within_target"])
        self.assertFalse(bad["within_p99_target"])

    def test_density_target_constant_is_fixed_at_two(self):
        # Spec 12 & P3.8: density starts strictly the target count (2), never looping to OOM.
        self.assertEqual(microvm.DENSITY_TARGET_MICROVM, 2)

    def test_escape_parse_args_wall_modes(self):
        a = escape.parse_args([])
        self.assertEqual(a.wall, "process")
        b = escape.parse_args(["--microvm"])
        self.assertEqual(b.wall, "microvm")
        c = escape.parse_args(["--wall", "microvm"])
        self.assertEqual(c.wall, "microvm")

    def test_key_wall_extra_flags_includes_downgrade_for_weaker_walls(self):
        self.assertEqual(microvm.key_wall_extra_flags("microvm", True), ["--memory", "512M"])
        self.assertEqual(microvm.key_wall_extra_flags("none", True), ["--downgrade"])
        self.assertEqual(microvm.key_wall_extra_flags("process", True), ["--downgrade", "--memory", "512M"])
        self.assertEqual(microvm.key_wall_extra_flags("gvisor", True), ["--downgrade", "--memory", "512M"])
        self.assertEqual(microvm.key_wall_extra_flags("process", False), ["--memory", "512M"])

    def test_preflight_skips_cleanly_on_non_kvm_host(self):
        recorded: list[tuple[bool, str]] = []
        with tempfile.TemporaryDirectory() as td:
            fake_cli = os.path.join(td, "cli")
            with open(fake_cli, "w", encoding="utf-8") as f:
                f.write('#!/bin/sh\nprintf \'{"os":"linux","arch":"amd64","sandbox":{"kvm":{"present":false,"usable":false},"walls":[]}}\'\n')
            os.chmod(fake_cli, 0o755)
            ctx = microvm.Ctx(
                cli=fake_cli, HOST="box", NAME="test", env={},
                ok=lambda c, m: (recorded.append((c, m)) or c),
                host_ssh=lambda _cmd: None,
            )
            self.assertFalse(microvm.check_preflight(ctx))
            self.assertEqual(recorded, [])


if __name__ == "__main__":
    unittest.main()
