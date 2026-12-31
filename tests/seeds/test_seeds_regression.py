"""Batería de regresión de los 5 proyectos semilla (Bloque 8.2)."""

from __future__ import annotations

from pathlib import Path

import pytest

from fdc_pydev_mcp.clean_lexicon import analyze_clean_code_and_lexicon
from fdc_pydev_mcp.cpython_matrix import check_cpython_compat
from fdc_pydev_mcp.harmony_graph import scan_harmony_graph
from fdc_pydev_mcp.safe_exec import detect_project_profile
from fdc_pydev_mcp.security_rules import analyze_security_rules

SEEDS_ROOT = Path(__file__).resolve().parent


def _run_all_analyzers(seed_dir: Path) -> tuple[dict, list[dict]]:
    profile = detect_project_profile(seed_dir)
    cpy = check_cpython_compat(seed_dir, target_python=profile["target_python"])
    sec = analyze_security_rules(seed_dir, frameworks=set(profile["frameworks"]))
    harm = scan_harmony_graph(seed_dir)
    cln = analyze_clean_code_and_lexicon(seed_dir)
    return profile, cpy["findings"] + sec["findings"] + harm["findings"] + cln["findings"]


@pytest.mark.parametrize(
    ("seed_name", "expected_tuples"),
    [
        (
            "seed_django",
            {
                ("settings.py", 3, "SEC_FAILOPEN_DEBUG_TRUE"),
                ("settings.py", 4, "DJANGO_CSRF_ORIGIN_SCHEME"),
                ("templates/form.html", 1, "DJANGO_CSRF_TOKEN_EXTERNAL_FORM"),
                ("templates/form.html", 2, "HARM_ORPHAN_CONSUMER_ROUTE"),
                ("views.py", 7, "SEC_BOLA_MISSING_OWNER_FILTER"),
                ("views.py", 9, "DJANGO_SYNC_ORM_IN_ASYNC"),
                ("views.py", 10, "SEC_RAW_ORM_MODEL_TO_DICT"),
            },
        ),
        (
            "seed_fastapi",
            {
                ("app.py", 11, "FASTAPI_MISSING_RESPONSE_MODEL"),
                ("app.py", 11, "SEC_BOLA_MISSING_OWNER_FILTER"),
                ("app.py", 11, "SEC_RAW_ORM_EXPOSURE"),
                ("app.py", 12, "PY_DATETIME_UTCNOW_DEPRECATED"),
                ("app.py", 18, "FASTAPI_FAKE_OAUTH_DCR"),
                ("app.py", 18, "FASTAPI_MISSING_RESPONSE_MODEL"),
                ("factura.dart", 2, "DART_MONEY_DOUBLE_PRECISION"),
                ("factura.dart", 3, "DART_NULLABILITY_MISMATCH"),
                ("factura.dart", 6, "DART_JSON_KEY_MISMATCH"),
                ("factura.dart", 8, "HARM_ORPHAN_CONSUMER_ROUTE"),
                ("schemas.py", 7, "HARM_MONEY_FLOAT_PRECISION"),
            },
        ),
        (
            "seed_flask",
            {
                ("app.py", 6, "FLASK_GLOBAL_MUTABLE_STATE"),
                ("app.py", 10, "FLASK_COMMIT_WITHOUT_ROLLBACK"),
                ("app.py", 10, "SEC_MISSING_TX_LOCK"),
                ("app.py", 14, "FLASK_INSECURE_COOKIE"),
            },
        ),
        (
            "seed_fasthtml",
            {
                ("app.py", 5, "FASTHTML_INSECURE_SESSION_COOKIE"),
                ("app.py", 10, "FASTHTML_NOTSTR_XSS"),
                ("index.html", 2, "HTMX4_HEADERS_JS_SCHEME"),
                ("index.html", 2, "HTMX4_INHERITED_HEADERS"),
                ("index.html", 3, "HARM_ORPHAN_CONSUMER_ROUTE"),
                ("index.html", 3, "HTMX4_DELETE_MISSING_INCLUDE"),
                ("index.html", 5, "HTMX4_LEGACY_V2_EVENT"),
            },
        ),
        (
            "seed_pure_python",
            {
                ("app.py", 3, "FLET_MOBILE_BLOCKED_MODULE"),
                ("app.py", 11, "SEC_SUBPROCESS_SHELL_TRUE"),
                ("app.py", 12, "SEC_AESGCM_MISSING_AAD"),
                ("app.py", 16, "MCP_STDOUT_PRINT"),
                ("app.py", 17, "FLET1_DEPRECATED_PAGE_GO"),
                ("app.py", 18, "FLET1_BUTTON_TEXT_ARG"),
                ("app.py", 22, "FLET1_DEPRECATED_FT_APP"),
            },
        ),
    ],
)
def test_seed_defective_matches_exact_tuples(seed_name: str, expected_tuples: set[tuple[str, int, str]]) -> None:
    """Verifica file, line y rule_id exactos en la variante defectuosa de cada semilla."""
    seed_dir = SEEDS_ROOT / seed_name / "defective"
    _profile, findings = _run_all_analyzers(seed_dir)
    actual = {(item["file"], item["line"], item["rule_id"]) for item in findings}
    assert expected_tuples <= actual


@pytest.mark.parametrize(
    "seed_rel",
    [
        "seed_django/healthy",
        "seed_fastapi/healthy",
        "seed_flask/healthy",
        "seed_fasthtml/healthy",
        "seed_fasthtml/healthy_htmx2",
        "seed_pure_python/healthy",
    ],
)
def test_seed_healthy_has_zero_critical_or_high(seed_rel: str) -> None:
    """Confirma 0 hallazgos critical/high en cada variante sana (incluyendo control HTMX 2.x)."""
    seed_dir = SEEDS_ROOT / seed_rel
    profile, findings = _run_all_analyzers(seed_dir)
    severe = [item for item in findings if item["severity"] in {"critical", "high"}]
    assert severe == [], f"Hallazgos inesperados en {seed_rel}: {severe}"
    if seed_rel == "seed_fasthtml/healthy":
        assert profile["htmx_version"] == "4.x"
    elif seed_rel == "seed_fasthtml/healthy_htmx2":
        assert profile["htmx_version"] == "2.x"
        rules = {item["rule_id"] for item in findings}
        assert "HTMX4_INHERITED_HEADERS" not in rules
