import tempfile
import time
import unittest
from pathlib import Path

from bounty import (
    DuplicateChecker,
    Finding,
    ImpactAmplifier,
    ProgramPolicyParser,
    ProgramReportWriter,
    ProgramScopeWriter,
    HuntState,
    jaccard_similarity,
    token_set,
)
from sentinel_policy import Scope


FIXTURE = Path(__file__).resolve().parent.parent / "fixtures" / "h1_policy.html"


class ProgramWorkflowTests(unittest.TestCase):
    def test_policy_parser_extracts_scope_and_policy_fields(self) -> None:
        policy = ProgramPolicyParser().fetch_and_parse(str(FIXTURE), platform="hackerone")

        self.assertEqual(policy.platform, "hackerone")
        self.assertIn("example.com", policy.in_scope)
        self.assertIn("api.example.com", policy.in_scope)
        self.assertIn("legacy.example.com", policy.out_of_scope)
        self.assertTrue(any("ssrf" in item.lower() for item in policy.vulnerability_classes))
        self.assertTrue(any("critical" in item.lower() for item in policy.payout_ranges))
        self.assertTrue(any("social" in item.lower() for item in policy.prohibited_testing))

    def test_scope_denies_out_of_scope_subdomains(self) -> None:
        scope = Scope.from_policy_assets(
            root_domain="example.com",
            in_scope=["example.com", "*.example.com"],
            out_of_scope=["legacy.example.com"],
            prohibited_testing=["DoS prohibited"],
        )

        self.assertTrue(scope.host_allowed("api.example.com"))
        self.assertFalse(scope.host_allowed("legacy.example.com"))
        self.assertFalse(scope.host_allowed("admin.legacy.example.com"))

    def test_scope_writer_outputs_yaml_like_file(self) -> None:
        policy = ProgramPolicyParser().fetch_and_parse(str(FIXTURE), platform="hackerone")
        with tempfile.TemporaryDirectory() as temp:
            path = ProgramScopeWriter(Path(temp) / "scope.yml").write(policy)
            content = path.read_text()

        self.assertIn("in_scope:", content)
        self.assertIn('"example.com"', content)
        self.assertIn("out_of_scope:", content)

    def test_duplicate_similarity_exact_match_crosses_threshold(self) -> None:
        finding = Finding(
            severity="High",
            title="CORS reflects arbitrary origins with credentials enabled",
            asset="https://api.example.com/",
            evidence="Access-Control-Allow-Credentials true reflected Origin",
            recommendation="Use an allowlist.",
            confidence="high",
            tags=["cors", "web"],
        )
        record = {
            "title": "CORS reflects arbitrary origins with credentials enabled",
            "url": "https://hackerone.com/reports/1",
            "body": "Access-Control-Allow-Credentials true reflected Origin api example cors web",
        }
        best = DuplicateChecker(Path(tempfile.gettempdir()))._best_match(finding, [record])

        self.assertIsNotNone(best)
        self.assertGreater(best.confidence, 0.70)

    def test_duplicate_similarity_different_bug_stays_lower(self) -> None:
        left = token_set("CORS reflects arbitrary origins with credentials enabled api example")
        right = token_set("Stored XSS in markdown renderer profile biography script payload")

        self.assertLess(jaccard_similarity(left, right), 0.70)

    def test_duplicate_cache_refreshes_after_24h(self) -> None:
        class CountingChecker(DuplicateChecker):
            def __init__(self, cache_dir: Path) -> None:
                super().__init__(cache_dir)
                self.calls = 0

            def _fetch_hackerone_reports(self, handle: str):
                self.calls += 1
                return [{"title": "Fresh report", "url": "https://hackerone.com/reports/2", "body": "fresh"}]

        policy = ProgramPolicyParser().fetch_and_parse(str(FIXTURE), platform="hackerone")
        policy.policy_url = "https://hackerone.com/example"
        with tempfile.TemporaryDirectory() as temp:
            checker = CountingChecker(Path(temp))
            self.assertEqual(checker._load_sources(policy)[0]["title"], "Fresh report")
            self.assertEqual(checker.calls, 1)
            self.assertEqual(checker._load_sources(policy)[0]["title"], "Fresh report")
            self.assertEqual(checker.calls, 1)
            cache_file = next(Path(temp).glob("*.json"))
            stale = time.time() - 90000
            cache_file.touch()
            import os

            os.utime(cache_file, (stale, stale))
            self.assertEqual(checker._load_sources(policy)[0]["title"], "Fresh report")
            self.assertEqual(checker.calls, 2)

    def test_amplification_is_evidence_only(self) -> None:
        finding = Finding(
            severity="High",
            title="SSRF in webhook URL",
            asset="https://api.example.com/webhooks",
            evidence="Server fetched a user-supplied URL",
            recommendation="Restrict outbound destinations.",
            confidence="high",
            tags=["ssrf"],
        )
        state = HuntState(target="example.com", findings=[finding])
        ImpactAmplifier().run(state, active_validation=True)
        text = "\n".join(finding.amplification).lower()

        self.assertIn("metadata service roots", text)
        self.assertNotIn("security-credentials", text)
        self.assertNotIn("service-accounts/default/token", text)
        self.assertNotIn("os.system", text)
        self.assertNotIn("subprocess", text)

    def test_program_report_skips_likely_duplicates(self) -> None:
        policy = ProgramPolicyParser().fetch_and_parse(str(FIXTURE), platform="hackerone")
        duplicate = Finding(
            severity="High",
            title="Duplicate CORS",
            asset="https://api.example.com/",
            evidence="evidence",
            recommendation="fix",
            confidence="high",
            likely_duplicate=True,
        )
        original = Finding(
            severity="High",
            title="Original CORS",
            asset="https://api.example.com/",
            evidence="evidence",
            recommendation="fix",
            confidence="high",
        )
        state = HuntState(target="example.com", findings=[duplicate, original])
        with tempfile.TemporaryDirectory() as temp:
            paths = ProgramReportWriter(Path(temp)).write_findings(state, policy)
            content = paths[0].read_text()

        self.assertEqual(len(paths), 1)
        self.assertIn("Original", content)


if __name__ == "__main__":
    unittest.main()
