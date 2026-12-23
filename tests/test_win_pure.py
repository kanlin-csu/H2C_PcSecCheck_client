# Copyright 2026 H2C工作室 甘霖老師
# Licensed under the Apache License, Version 2.0 — see LICENSE.
"""H2C_PcSecCheck.py 純函式測試（不需管理員 / 不 shell out）。

只測與外部系統無關的邏輯：日期解析、OS 版本組字、儲存格清理、風險計分。
在 Windows 上執行（winreg 可匯入）。
"""
from __future__ import annotations

import datetime
import sys
import pathlib

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import H2C_PcSecCheck as m  # noqa: E402


# ── _parse_ps_date ──
def test_parse_ps_date_epoch_ms():
    # /Date(1789247217000)/ = 2026-09-... （epoch 毫秒）
    dt = m._parse_ps_date("/Date(1789247217000)/")
    assert isinstance(dt, datetime.datetime)
    assert dt.year == 2026


def test_parse_ps_date_epoch_with_offset():
    dt = m._parse_ps_date("/Date(1789247217000+0800)/")
    assert isinstance(dt, datetime.datetime) and dt.year == 2026


@pytest.mark.parametrize("s", [
    "2026-01-15 03:04:05", "2026-01-15T03:04:05", "2026/01/15 03:04:05", "2026-01-15",
])
def test_parse_ps_date_iso_variants(s):
    assert m._parse_ps_date(s).year == 2026


@pytest.mark.parametrize("s", ["", None, "無法取得", "not a date", "/Date(abc)/"])
def test_parse_ps_date_junk_returns_none(s):
    assert m._parse_ps_date(s) is None


# ── _format_os_version ──
def test_format_os_version_with_ubr():
    assert m._format_os_version(10, 0, 26200, 1742) == "10.0.26200.1742"


def test_format_os_version_without_ubr():
    assert m._format_os_version(10, 0, 26200, None) == "10.0.26200"


# ── _sanitize_text / _safe_cell ──
def test_sanitize_text_strips_control_chars():
    assert m._sanitize_text("a\x00b\x07c\x1fd") == "abcd"
    assert m._sanitize_text("正常\t保留換行\n") == "正常\t保留換行\n"  # tab/LF 不移除


def test_safe_cell_formula_injection():
    assert m._safe_cell("=HYPERLINK(1)") == "'=HYPERLINK(1)"
    assert m._safe_cell("+1") == "'+1"
    assert m._safe_cell("-cmd") == "'-cmd"
    assert m._safe_cell("@x") == "'@x"


def test_safe_cell_numeric_not_prefixed():
    assert m._safe_cell(-1) == -1
    assert m._safe_cell(3.14) == 3.14
    assert m._safe_cell(None) is None


def test_safe_cell_strips_control_chars():
    assert m._safe_cell("ab\x00cd") == "abcd"


# ── calculate_risk ──
def _f(sev):
    return {"category": "x", "severity": sev, "title": "t", "detail": "d"}


def test_calculate_risk_levels():
    # 計分委派共用模組 h2c_scoring（scoring v2），細節見 tests/test_scoring.py
    assert m.calculate_risk([]) == (0, "info")
    # 單一 critical：55 分，等級下限 high
    assert m.calculate_risk([_f(4)]) == (55, "high")
    # 同類兩個 critical：R = 40 + 20 = 60 → 70 分
    assert m.calculate_risk([_f(4), _f(4)]) == (70, "high")


def test_calculate_risk_same_category_does_not_saturate():
    # 舊公式 10 個 critical 即 100；新公式同類遞減，合計不超過最高那筆的 2 倍
    assert m.calculate_risk([_f(4)] * 10) == (80, "critical")


# ── 掃描工具自我排除：只信任 PID，不信任程序名稱 ──
def _proc(name, pid, ppid, path):
    return {"程序名稱": name, "PID": pid, "父PID": ppid, "執行路徑": path, "命令列": ""}


def _suspicious_path_titles(findings):
    return [f["title"] for f in findings if "可疑路徑" in f["title"]]


def test_self_exclusion_name_spoof_still_flagged():
    # 惡意程式把檔名取成含 h2c_pcseccheck，不得因此躲過可疑路徑檢查
    procs = [_proc("h2c_pcseccheck_evil.exe", 4242, 1, r"C:\Users\u\Downloads\h2c_pcseccheck_evil.exe")]
    titles = _suspicious_path_titles(m._analyze_processes(procs, []))
    assert any("h2c_pcseccheck_evil.exe" in t for t in titles)


def test_self_pid_set_includes_onefile_bootloader_parent():
    exe = r"C:\Users\u\Downloads\H2C_PcSecCheck.exe"
    procs = [_proc("H2C_PcSecCheck.exe", 100, 1, exe),      # bootloader 母程序
             _proc("H2C_PcSecCheck.exe", 200, 100, exe)]    # app 子程序（自身）
    assert m._self_pid_set(procs, own_pid=200, own_exe=exe) == {200, 100}


def test_self_pid_set_excludes_unrelated_parent():
    # 父程序是另一支程式（例如從 Temp 啟動本工具的 launcher）→ 不豁免
    procs = [_proc("launcher.exe", 100, 1, r"C:\Users\u\AppData\Local\Temp\launcher.exe"),
             _proc("python.exe", 200, 100, r"C:\Python310\python.exe")]
    assert m._self_pid_set(procs, own_pid=200, own_exe=r"C:\Python310\python.exe") == {200}


def test_self_pid_set_renamed_exe_and_missing_from_list():
    exe = r"C:\Users\u\Downloads\renamed.exe"
    assert m._self_pid_set([_proc("renamed.exe", 200, 1, exe)], own_pid=200, own_exe=exe) == {200}
    assert m._self_pid_set([], own_pid=200, own_exe=exe) == {200}


def test_self_process_not_flagged(monkeypatch):
    exe = r"C:\Users\u\Downloads\H2C_PcSecCheck.exe"
    procs = [_proc("H2C_PcSecCheck.exe", 100, 1, exe), _proc("H2C_PcSecCheck.exe", 200, 100, exe)]
    monkeypatch.setattr(m.os, "getpid", lambda: 200)
    monkeypatch.setattr(m.sys, "executable", exe)
    assert _suspicious_path_titles(m._analyze_processes(procs, [])) == []


def test_normalize_defender_scan_times():
    d = m._normalize_defender({
        "AntivirusSignatureLastUpdated": "/Date(1789247217000)/",
        "FullScanEndTime": "2026-11-20T03:00:00",
        "QuickScanEndTime": None,
        "FullScanAge": 33, "QuickScanAge": 4294967295,
    })[0]
    assert d["FullScanEndTime"] == "2026-11-20 03:00:00"
    assert d["QuickScanEndTime"] == ""                 # 從未掃描
    assert d["FullScanAge"] == 33 and d["QuickScanAge"] == 4294967295   # Age 原樣保留
    assert d["AntivirusSignatureLastUpdated"][:2] == "20"


def test_normalize_defender_sentinel_and_unparsable():
    d = m._normalize_defender([{"FullScanEndTime": "1601-01-01 00:00:00",
                                "QuickScanEndTime": "奇怪格式"}])[0]
    assert d["FullScanEndTime"] == ""                  # 1601 哨兵 → 從未
    assert d["QuickScanEndTime"] == "奇怪格式"          # 無法解析不丟資料
    assert "FullScanEndTime" not in m._normalize_defender({"AMProductVersion": "x"})[0]


@pytest.mark.parametrize("kind,val,risky", [
    ("ExclusionPath", "C:\\", True),
    ("ExclusionPath", "c:", True),
    ("ExclusionPath", r"C:\Users\bob\Downloads", True),
    ("ExclusionPath", r"C:\Users\bob\AppData\Local\x", True),
    ("ExclusionPath", r"%TEMP%\foo", True),
    ("ExclusionPath", r"C:\Users\Public", True),
    ("ExclusionPath", r"C:\Users", True),
    ("ExclusionPath", r"D:\Data\Public", False),
    ("ExclusionPath", r"C:\Program Files\Vendor\App", False),
    ("ExclusionPath", r"C:\Temperature\logs", False),      # 目錄名含 temp 字樣但非 Temp
    ("ExclusionExtension", ".exe", True),
    ("ExclusionExtension", "ps1", True),
    ("ExclusionExtension", ".log", False),
    ("ExclusionProcess", r"C:\Windows\System32\mshta.exe", True),
    ("ExclusionProcess", "backup.exe", False),
])
def test_risky_exclusion_reason(kind, val, risky):
    assert (m._risky_exclusion_reason(kind, val) is not None) is risky


def test_defender_pref_non_admin_is_unavailable_not_clean():
    p = m._normalize_defender_pref({"ExclusionPath": ["N/A: Must be an administrator to view exclusions"],
                                    "ExclusionExtension": None, "MAPSReporting": 2})
    assert p["ExclusionsAvailable"] is False and p["ExclusionPath"] == []
    # 無法取得 → 不產生排除項 finding
    assert m._analyze_defender_extra({**p, "AntivirusEnabled": True}, False) == []


def test_defender_extra_findings():
    info = {"AntivirusEnabled": True, "ExclusionsAvailable": True,
            "ExclusionPath": [r"C:\Users\a\Downloads", r"D:\App"],
            "ExclusionExtension": [".exe"], "ExclusionProcess": [],
            "IsTamperProtected": False, "MAPSReporting": 0}
    f = m._analyze_defender_extra(info, False)
    assert sorted(x["severity"] for x in f if x["category"] == "defender_exclusion") == [3, 3]
    assert {x["severity"] for x in f if x["category"] == "endpoint_protection"} == {2, 1}
    # 有第三方防毒：不判 Tamper / MAPS（Defender 可能是被動模式），但排除項仍判
    g = m._analyze_defender_extra(info, True)
    assert not [x for x in g if x["category"] == "endpoint_protection"]
    assert len([x for x in g if x["category"] == "defender_exclusion"]) == 2
    # 欄位不存在（舊 client / 取不到）→ 不判
    assert m._analyze_defender_extra({"AntivirusEnabled": True}, False) == []


# ---- SecurityCenter2 防毒產品（取自實機：同一產品多筆殘留註冊、狀態碼）----
def _sc(name, state, exe, exists, ver=""):
    return {"displayName": name, "productState": state, "exe": exe, "exeExists": exists, "version": ver}


def test_normalize_security_center_decodes_and_marks_stale():
    rows = [
        _sc("Sophos Intercept X", 266240, r"C:\Program Files\Sophos\SEDService.exe", False),
        _sc("Sophos Intercept X", 266240, r"C:\Program Files\Sophos\SEDService.exe", False),   # 重複註冊
        _sc("Windows Defender", 393472, r"C:\ProgramData\MsMpeng.exe", True, "4.18"),
        _sc("CrowdStrike Falcon Sensor", 266240, r"C:\Program Files\CrowdStrike\CSFalconService.exe", True, "7.1"),
    ]
    out = m._normalize_security_center(rows)
    assert len(out) == 3                                    # 重複者去重
    sophos = next(p for p in out if p["name"].startswith("Sophos"))
    assert sophos["stale"] is True
    cs = next(p for p in out if p["name"].startswith("CrowdStrike"))
    assert (cs["enabled"], cs["sig_uptodate"], cs["stale"], cs["version"]) == (True, True, False, "7.1")
    wd = next(p for p in out if p["is_defender"])
    assert wd["enabled"] is False                           # 0x060100 = 關閉
    assert m._normalize_security_center([_sc("X", 266256, "a", True)])[0]["sig_uptodate"] is False   # 0x041010


def _live(name, enabled=True, uptodate=True, defender=False, stale=False):
    return {"name": name, "is_defender": defender, "enabled": enabled, "sig_uptodate": uptodate,
            "stale": stale, "exe": "x", "version": "", "product_state": 0}


def test_security_center_defender_off_but_crowdstrike_on_is_ok():
    info = {"SecurityCenterAV": [_live("Windows Defender", enabled=False, defender=True),
                                 _live("CrowdStrike Falcon Sensor")]}
    assert m._analyze_security_center(info) == []


def test_security_center_all_off_is_high():
    info = {"SecurityCenterAV": [_live("Windows Defender", enabled=False, defender=True),
                                 _live("CrowdStrike Falcon Sensor", enabled=False)]}
    f = m._analyze_security_center(info)
    assert [x["severity"] for x in f] == [3]


def test_security_center_defender_only_off_is_not_this_rule():
    """沒有第三方防毒時，Defender 關閉由既有規則處理，這裡不重複判。"""
    info = {"SecurityCenterAV": [_live("Windows Defender", enabled=False, defender=True)]}
    assert m._analyze_security_center(info) == []


def test_security_center_stale_listed_as_info_and_ignored_for_judgement():
    info = {"SecurityCenterAV": [_live("Sophos Intercept X", enabled=True, stale=True),
                                 _live("Windows Defender", enabled=True, defender=True)]}
    f = m._analyze_security_center(info)
    assert [x["severity"] for x in f] == [0] and "Sophos" in f[0]["title"]


def test_security_center_sole_third_party_outdated_is_medium():
    info = {"SecurityCenterAV": [_live("Windows Defender", enabled=False, defender=True),
                                 _live("ESET", uptodate=False)]}
    assert [x["severity"] for x in m._analyze_security_center(info)] == [2]


def test_security_center_unknown_when_missing():
    assert m._analyze_security_center({}) == []                      # Server 或查詢失敗
    assert m._analyze_security_center({"SecurityCenterAV": None}) == []


def test_defender_pref_none_string_means_no_exclusions():
    """實測：管理員身分且沒有排除項時，Defender 回傳字串 "None"，不是空陣列。"""
    p = m._normalize_defender_pref({"ExclusionPath": ["None"], "ExclusionExtension": "None",
                                    "ExclusionProcess": ["None", r"C:\x\a.exe"], "MAPSReporting": 2})
    assert p["ExclusionsAvailable"] is True
    assert p["ExclusionPath"] == [] and p["ExclusionExtension"] == []
    assert p["ExclusionProcess"] == [r"C:\x\a.exe"]
