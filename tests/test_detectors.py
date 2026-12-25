# -*- coding: utf-8 -*-
"""Unit tests for LLM Upstream Radar anti-fraud detectors and storage."""
from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest
from collections import Counter

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

import detectors as d
import storage as st


class RadarDetectorTests(unittest.TestCase):
    def test_multiplicative_inflation_fake_ttft_and_cache_shaving(self) -> None:
        target = {
            "baseUrl": "https://proxy.example.com",
            "keyMask": "sk-xxx...1234",
            "sources": ["suspect-upstream"],
        }
        canaries = [
            {
                "httpStatus": 200, "error": None, "durMs": 4200, "headersMs": 300, "firstSseMs": 350,
                "firstAnyDeltaMs": 400, "firstMeaningfulMs": 2900, "fakeTtftGapMs": 2500, "sseToRealGapMs": 2550,
                "blankDeltaCount": 3, "blankMsgItems": 1, "keepaliveComments": 1,
                "respId": "resp_ft_abc123", "respPrefix": "resp_ft_", "modelEcho": "gpt-5.4",
                "encryptedContentLen": 0, "visibleText": d.EXPECTED_SEQUENCE,
                "inputTokens": 317, "cachedTokens": 0, "outputTokens": 317, "reasoningTokens": 0,
                "totalTokens": 634, "instructionsTokens": 26, "instructionsCachedTokens": 0,
                "nonInstInputTokens": 291, "userMsgInputTokens": 286, "usageAlphaSorted": True, "varyHost": True,
            },
            {
                "httpStatus": 200, "error": None, "durMs": 4100, "headersMs": 310, "firstSseMs": 340,
                "firstAnyDeltaMs": 390, "firstMeaningfulMs": 2800, "fakeTtftGapMs": 2410, "sseToRealGapMs": 2460,
                "blankDeltaCount": 2, "blankMsgItems": 0, "keepaliveComments": 0,
                "respId": "resp_0abc", "respPrefix": "resp_0", "modelEcho": "gpt-5.4",
                "encryptedContentLen": 1200, "visibleText": d.EXPECTED_SEQUENCE,
                "inputTokens": 342, "cachedTokens": 0, "outputTokens": 341, "reasoningTokens": 0,
                "totalTokens": 683, "instructionsTokens": 28, "instructionsCachedTokens": 0,
                "nonInstInputTokens": 314, "userMsgInputTokens": 308, "usageAlphaSorted": True, "varyHost": True,
            },
        ]
        cache_burst = [
            {"httpStatus": 200, "error": None, "inputTokens": 6609, "cachedTokens": 0, "durMs": 2000, "respPrefix": "resp_0"},
            {"httpStatus": 200, "error": None, "inputTokens": 6609, "cachedTokens": 6076, "durMs": 1500, "respPrefix": "resp_0"},
            {"httpStatus": 200, "error": None, "inputTokens": 6609, "cachedTokens": 6072, "durMs": 1500, "respPrefix": "resp_0"},
            {"httpStatus": 200, "error": None, "inputTokens": 6609, "cachedTokens": 6059, "durMs": 1500, "respPrefix": "resp_0"},
        ]
        res = d.evaluate_responses_target(target, "gpt-5.4", canaries, None, cache_burst)
        codes = {a["code"] for a in res["alerts"]}
        self.assertEqual(res["status"], "CRITICAL")
        self.assertIn("USAGE_INSTRUCTIONS_INFLATED", codes)
        self.assertIn("USAGE_USER_INPUT_INFLATED", codes)
        self.assertIn("USAGE_OUTPUT_INFLATED", codes)
        self.assertIn("BLANK_ASSISTANT_MESSAGE_ITEM", codes)
        self.assertIn("FAKE_TTFT_BLANK_DELTA", codes)
        self.assertIn("PROTOCOL_DNA_RESP_FT_SHELL", codes)
        self.assertIn("CACHE_SHAVING_PSEUDORANDOM", codes)

    def test_honest_oauth_wrapper_has_zero_false_criticals(self) -> None:
        target = {
            "baseUrl": "https://honest.example.com",
            "keyMask": "sk-hon...9999",
            "sources": ["honest-upstream"],
        }
        canaries = [
            {
                "httpStatus": 200, "error": None, "durMs": 3200, "headersMs": 1200, "firstSseMs": 1200,
                "firstAnyDeltaMs": 1200, "firstMeaningfulMs": 1200, "fakeTtftGapMs": None, "sseToRealGapMs": 0,
                "blankDeltaCount": 0, "blankMsgItems": 0, "keepaliveComments": 0,
                "respId": "resp_0aaa", "respPrefix": "resp_0", "modelEcho": "gpt-5.4",
                "encryptedContentLen": 3200, "visibleText": d.EXPECTED_SEQUENCE,
                "inputTokens": 3587, "cachedTokens": 3072, "outputTokens": 122, "reasoningTokens": 0,
                "totalTokens": 3709, "instructionsTokens": 3475, "instructionsCachedTokens": 3072,
                "nonInstInputTokens": 112, "userMsgInputTokens": 110, "usageAlphaSorted": False, "varyHost": False,
            },
            {
                "httpStatus": 200, "error": None, "durMs": 3100, "headersMs": 1100, "firstSseMs": 1100,
                "firstAnyDeltaMs": 1100, "firstMeaningfulMs": 1100, "fakeTtftGapMs": None, "sseToRealGapMs": 0,
                "blankDeltaCount": 0, "blankMsgItems": 0, "keepaliveComments": 0,
                "respId": "resp_0bbb", "respPrefix": "resp_0", "modelEcho": "gpt-5.4",
                "encryptedContentLen": 3100, "visibleText": d.EXPECTED_SEQUENCE,
                "inputTokens": 122, "cachedTokens": 0, "outputTokens": 122, "reasoningTokens": 0,
                "totalTokens": 244, "instructionsTokens": 10, "instructionsCachedTokens": 0,
                "nonInstInputTokens": 112, "userMsgInputTokens": 110, "usageAlphaSorted": False, "varyHost": False,
            },
        ]
        res = d.evaluate_responses_target(target, "gpt-5.4", canaries, None, [])
        self.assertEqual(res["status"], "OK")
        self.assertTrue(res["oauthWrapper"])

    def test_uniform_cache_shaving_cliff_detector(self) -> None:
        bins1 = [500, 300, 120, 60, 40, 25, 20, 1200, 1250, 15] + [5] * 21
        sub02 = [0] * 150
        for i in range(35, 45):  # [7.0%, 9.0%)
            sub02[i] = 245
        cliff, floor = d.detect_cache_shaving_from_bins(bins1, sub02, sum(bins1))
        self.assertIsNotNone(cliff)
        self.assertIsNone(floor)
        self.assertEqual(cliff["band"], "[7%, 9%)")
        self.assertGreater(cliff["jumpInRatio"], 30.0)
        self.assertLess(cliff["chi2Df9"], 1.0)

    def test_jsd_and_storage_scrubbing(self) -> None:
        self.assertEqual(d._jsd_base2(Counter({"47": 6}), Counter({"47": 6})), 0.0)
        self.assertEqual(d._jsd_base2(Counter({"47": 6}), Counter({"73": 6})), 1.0)

        db_path = pathlib.Path(tempfile.mkdtemp()) / "radar_test.db"
        store = st.RadarStore(db_path)
        rid = store.start_run("active", "test")
        ev_id = store.save_evidence(rid, "CRITICAL", "test", {"secret": "Bearer sk-1234567890abcdef1234567890"})
        ev = store.get_evidence(ev_id)
        self.assertIsNotNone(ev)
        self.assertNotIn("1234567890abcdef", str(ev))
        store.finish_run(rid, "done", [], {"ok": True})
        self.assertEqual(len(store.list_runs()), 1)


if __name__ == "__main__":
    unittest.main()
