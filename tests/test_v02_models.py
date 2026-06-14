from __future__ import annotations

from vultriage.dedupe import deduplicate
from vultriage.models import Finding, clamp_cvss


def test_clamp_cvss():
    assert clamp_cvss(11.0) == 10.0
    assert clamp_cvss(-1.0) == 0.0
    assert clamp_cvss(7.5) == 7.5
    assert clamp_cvss(None) is None


def test_normalized_cvss_clamps_out_of_range():
    assert Finding("c", "p", "1", cvss_v3_score=11.0).normalized_cvss == 10.0
    assert Finding("c", "p", "1", cvss_v3_score=-2.0).normalized_cvss == 0.0


def test_cvss_is_fallback():
    assert Finding("c", "p", "1", cvss_v2_score=7.0).cvss_is_fallback is True
    assert Finding("c", "p", "1", cvss_v3_score=7.0, cvss_v2_score=8.0).cvss_is_fallback is False
    assert Finding("c", "p", "1").cvss_is_fallback is False


def test_remediation_text():
    f = Finding("c", "openssl", "1.0", fix_version="1.1")
    assert f.remediation == "Upgrade openssl 1.0 → 1.1"
    assert Finding("c", "p", "1").remediation is None


def test_composite_key_prefers_digest():
    a = Finding("CVE-1", "p", "1", target="img:tagA", image_digest="sha256:abc")
    b = Finding("CVE-1", "p", "1", target="img:tagB", image_digest="sha256:abc")
    assert a.composite_key == b.composite_key  # same digest collapses across tags
    c = Finding("CVE-1", "p", "1", target="img:tagA")
    assert c.composite_key[0] == "img:tagA"  # falls back to target


def test_digest_dedup_collapses_across_tags():
    findings = [
        Finding("CVE-1", "p", "1", target="nginx:1.0", image_digest="sha256:abc"),
        Finding("CVE-1", "p", "1", target="nginx:latest", image_digest="sha256:abc"),
    ]
    result = deduplicate(findings)
    assert result.kept == 1
    assert result.removed == 1
