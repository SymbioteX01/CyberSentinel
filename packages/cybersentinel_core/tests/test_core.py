"""Unit tests for cybersentinel_core contracts and security sanitizers."""

import math

import pytest

from cybersentinel_core import (
    FEATURE_SCHEMA_VERSION,
    AttackTaxonomy,
    EvidenceTier,
    FeatureCompatibilityError,
    FeatureProfile,
    ModelApprovalStatus,
    compute_safe_rate,
    evaluate_feature_readiness,
    extract_model_feature_row,
    get_profile_feature_contract,
    normalize_attack_label,
    sanitize_csv_cell,
    sanitize_display_filename,
    sanitize_html_text,
    select_best_profile,
    truncate_untrusted_telemetry,
    validate_contract_compatibility,
)


def _minimal_valid_event() -> dict:
    return {
        "duration_ms": 120.5,
        "fwd_pkts": 10,
        "bwd_pkts": 8,
        "fwd_bytes": 1500,
        "bwd_bytes": 1200,
        "pkt_rate": 149.3,
        "byte_rate": 22406.6,
        "fwd_mean_pkt_len": 150.0,
        "bwd_mean_pkt_len": 150.0,
        "fwd_bwd_pkt_ratio": 1.25,
        "fwd_bwd_byte_ratio": 1.25,
        "protocol": "tcp",
        "conn_state_group": "established",
        "is_unidirectional": False,
    }


def _rich_valid_event() -> dict:
    evt = _minimal_valid_event()
    evt.update(
        {
            "iat_mean_ms": 6.7,
            "iat_std_ms": 1.2,
            "iat_max_ms": 15.0,
            "fwd_pkt_len_std": 20.0,
            "bwd_pkt_len_std": 18.0,
            "syn_flag_ratio": 0.1,
            "ack_flag_ratio": 0.8,
            "rst_flag_ratio": 0.0,
            "fin_flag_ratio": 0.1,
            "psh_flag_ratio": 0.2,
        }
    )
    return evt


def test_five_evidence_tiers_exact():
    assert {t.value for t in EvidenceTier} == {
        "CONFIRMED_RULE_MATCH",
        "ML_SUSPICIOUS_CLASSIFICATION",
        "ANOMALY_REQUIRES_INVESTIGATION",
        "PROBABILISTIC_FORECAST",
        "OUT_OF_DISTRIBUTION",
    }


def test_minimal_profile_rejects_missing_and_nan_without_zero_fill():
    evt = _minimal_valid_event()
    del evt["bwd_pkts"]
    evt["byte_rate"] = float("nan")
    evt["pkt_rate"] = float("inf")

    report = evaluate_feature_readiness(evt, FeatureProfile.MINIMAL)
    assert report.is_eligible is False
    assert "bwd_pkts" in report.missing_features
    assert set(report.invalid_features) == {"byte_rate", "pkt_rate"}


def test_leakage_fields_are_detected():
    evt = _minimal_valid_event()
    evt["src_ip"] = "10.0.0.5"
    evt["sttl"] = 64

    report = evaluate_feature_readiness(evt, FeatureProfile.MINIMAL)
    assert report.is_eligible is True
    assert set(report.leakage_fields_detected) == {"src_ip", "sttl"}


def test_select_best_profile_honors_unidir_and_rich_presence():
    minimal = _minimal_valid_event()
    assert select_best_profile(minimal) == FeatureProfile.MINIMAL

    rich = _rich_valid_event()
    assert select_best_profile(rich) == FeatureProfile.RICH_PCAP

    unidir = {
        "duration_ms": 50.0,
        "fwd_pkts": 5,
        "fwd_bytes": 400,
        "pkt_rate": 100.0,
        "byte_rate": 8000.0,
        "fwd_mean_pkt_len": 80.0,
        "protocol": "udp",
        "fwd_conn_state_group": "one_way",
        "is_unidirectional": True,
    }
    assert select_best_profile(unidir) == FeatureProfile.UNIDIR
    assert select_best_profile({}) is None


def test_compute_safe_rate_avoids_inf_and_rejects_negatives():
    rate = compute_safe_rate(10, 0.0)
    assert math.isfinite(rate) and rate > 0
    with pytest.raises(ValueError):
        compute_safe_rate(1, -5.0)
    with pytest.raises(ValueError):
        compute_safe_rate(-1, 5.0)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("=CMD|' /C calc'!A0", "'=CMD|' /C calc'!A0"),
        ("+SUM(A1:A2)", "'+SUM(A1:A2)"),
        (" -1+1", "' -1+1"),
        ("@HYPERLINK('http://evil')", "'@HYPERLINK('http://evil')"),
        ("benign_value", "benign_value"),
        (None, ""),
    ],
)
def test_sanitize_csv_cell_prevents_formula_injection(raw, expected):
    assert sanitize_csv_cell(raw) == expected


def test_sanitize_html_text_escapes_script_payloads():
    raw = '<script>alert("xss")</script>\x00'
    out = sanitize_html_text(raw)
    assert "<script>" not in out
    assert "&lt;script&gt;" in out
    assert "\x00" not in out


def test_sanitize_display_filename_blocks_traversal():
    assert sanitize_display_filename("../../etc/passwd") == "passwd"
    assert sanitize_display_filename(r"..\..\Windows\System32\evil.pcap") == "evil.pcap"
    assert sanitize_display_filename("../\x00..") == "unnamed_upload"


def test_truncate_untrusted_telemetry_bounds_and_strips_controls():
    s = "abc\x00def" + ("x" * 1000)
    out = truncate_untrusted_telemetry(s, max_len=20)
    assert len(out) == 20
    assert "\x00" not in out


def test_model_feature_contract_and_compatibility_validation():
    contract = get_profile_feature_contract(FeatureProfile.MINIMAL)
    assert contract.schema_version == FEATURE_SCHEMA_VERSION
    assert len(contract.feature_names) == 14
    assert "protocol" in contract.categorical_encoding

    validate_contract_compatibility(
        expected_schema_version=FEATURE_SCHEMA_VERSION,
        expected_profile=FeatureProfile.MINIMAL,
        expected_feature_names=contract.feature_names,
        actual_schema_version=FEATURE_SCHEMA_VERSION,
        actual_profile=FeatureProfile.MINIMAL,
        actual_feature_names=contract.feature_names,
    )

    with pytest.raises(FeatureCompatibilityError) as err_ver:
        validate_contract_compatibility(
            expected_schema_version="cnes_v0",
            expected_profile=FeatureProfile.MINIMAL,
            expected_feature_names=contract.feature_names,
        )
    assert err_ver.value.reason == "schema_version_mismatch"

    with pytest.raises(FeatureCompatibilityError) as err_prof:
        validate_contract_compatibility(
            expected_schema_version=FEATURE_SCHEMA_VERSION,
            expected_profile=FeatureProfile.MINIMAL,
            expected_feature_names=contract.feature_names,
            actual_profile=FeatureProfile.RICH_PCAP,
        )
    assert err_prof.value.reason == "feature_profile_mismatch"

    with pytest.raises(FeatureCompatibilityError) as err_ord:
        validate_contract_compatibility(
            expected_schema_version=FEATURE_SCHEMA_VERSION,
            expected_profile=FeatureProfile.MINIMAL,
            expected_feature_names=reversed(contract.feature_names),
        )
    assert err_ord.value.reason == "feature_order_mismatch"


def test_extract_model_feature_row_rejects_missing_bad_types_and_leakage():
    contract = get_profile_feature_contract(FeatureProfile.MINIMAL)
    valid = _minimal_valid_event()

    extracted, reason, _meta = extract_model_feature_row(valid, contract)
    assert reason is None
    assert extracted is not None
    assert extracted["protocol"] == "tcp"

    # Unseen category maps safely to __unknown__
    unseen_cat = dict(valid)
    unseen_cat["protocol"] = "sctp"
    extracted_u, reason_u, _ = extract_model_feature_row(unseen_cat, contract)
    assert reason_u is None
    assert extracted_u is not None
    assert extracted_u["protocol"] == "__unknown__"

    # Boolean where numeric is expected must be rejected explicitly
    bad_type = dict(valid)
    bad_type["duration_ms"] = True
    _, reason_t, meta_t = extract_model_feature_row(bad_type, contract)
    assert reason_t == "invalid_or_non_finite_features"
    assert "duration_ms" in meta_t["invalid_features"]

    # Leakage identifier or label inside model input is rejected
    with_leak = dict(valid)
    with_leak["src_ip"] = "192.168.1.10"
    _, reason_l, _ = extract_model_feature_row(with_leak, contract)
    assert reason_l == "leakage_fields_in_model_input"

    with_label = dict(valid)
    with_label["label"] = "BENIGN"
    _, reason_lbl, _ = extract_model_feature_row(with_label, contract)
    assert reason_lbl == "label_fields_in_model_input"

    # Explicit optional feature allowed cleanly
    opt_contract = get_profile_feature_contract(
        FeatureProfile.MINIMAL, optional_features=("bwd_mean_pkt_len",)
    )
    opt_missing = dict(valid)
    opt_missing["bwd_mean_pkt_len"] = None
    ext_opt, reason_opt, meta_opt = extract_model_feature_row(opt_missing, opt_contract)
    assert reason_opt is None
    assert ext_opt is not None
    assert ext_opt["bwd_mean_pkt_len"] is None
    assert meta_opt["missing_optional"] == ["bwd_mean_pkt_len"]


def test_attack_taxonomy_normalization_and_approval_enum():
    assert normalize_attack_label("BENIGN") == AttackTaxonomy.BENIGN
    assert normalize_attack_label("Normal") == AttackTaxonomy.BENIGN
    assert normalize_attack_label("0") == AttackTaxonomy.BENIGN
    assert normalize_attack_label("0.0") == AttackTaxonomy.BENIGN
    assert normalize_attack_label("1.0") == AttackTaxonomy.OTHER_ATTACK
    assert normalize_attack_label("Backdoors") == AttackTaxonomy.BACKDOOR_MALWARE
    assert normalize_attack_label("DDoS") == AttackTaxonomy.DOS_DDOS
    assert normalize_attack_label("PortScan") == AttackTaxonomy.RECONNAISSANCE
    assert normalize_attack_label("SSH-Patator") == AttackTaxonomy.BRUTE_FORCE
    assert normalize_attack_label("ransomware") == AttackTaxonomy.BACKDOOR_MALWARE
    assert normalize_attack_label("totally_unrecognized_junk_label") is None
    assert normalize_attack_label("nan") is None
    assert normalize_attack_label(None) is None
    assert ModelApprovalStatus.APPROVED.value == "approved"
    from cybersentinel_core import EpisodeStatus, ExplainerType, ExplanationStatus

    assert ExplainerType.SHAP_LINEAR.value == "shap_linear"
    assert ExplainerType.SHAP_TREE.value == "shap_tree"
    assert ExplanationStatus.COMPLETED_WITH_OOD_WARNING.value == "completed_with_ood_warning"
    assert {s.value for s in EpisodeStatus} == {"open", "active", "quiescent", "closed"}
