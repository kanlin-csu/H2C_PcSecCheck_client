#!/usr/bin/env python3
"""
H2C_PcSecCheck v2.0
PC 資安健診工具 — 合併版（HTML + XLSX + findings 分析 + .h2cpc.zip 封裝）
相容：Windows 8.1 / Server 2012 R2 以上（含 Win10 / 11、Server 2016–2022）
      預編 exe 以 Python 3.10 打包，不支援 Win7 / 8、Server 2008 R2 / 2012（非 R2）。

Copyright 2026 H2C工作室 甘霖老師

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
"""
from __future__ import annotations  # 讓 str | None 等語法相容 Python 3.7+

import html
import io
import ipaddress
import os
import re
import socket
import subprocess
import sys
import json
import winreg
import platform
import zipfile
import hashlib
import datetime
from openpyxl import Workbook

from h2c_scoring import SCORING_VERSION, host_score  # 與 VANS 共用的計分模組

TOOL_VERSION = "2.3.4"
SCHEMA_VERSION = "2"

# ─────────────────────────────────────────────────────────────────────────────
# 風險規則常數
# ─────────────────────────────────────────────────────────────────────────────
_SUSPICIOUS_PATHS = re.compile(
    r"\\(temp|downloads|appdata\\local\\temp|users\\public)\\",
    re.IGNORECASE,
)
_SUSPICIOUS_CMDLINE = (
    ("iex ",              4),
    ("invoke-expression", 4),
)

# 解碼後的 PowerShell 真正危險特徵
_DECODED_PS_DANGEROUS = re.compile(
    r"(net\.webclient|downloadstring|downloadfile|invoke-webrequest|"
    r"system\.reflection\.assembly|virtualalloc|writeprocessmemory|"
    r"\[convert\]::frombase64string|iex\s|invoke-expression|"
    r"start-process.{0,60}\\temp\\|\\appdata\\local\\temp\\)",
    re.IGNORECASE,
)


def _decode_encoded_command(cmdline: str) -> "str | None":
    """從命令列中提取並解碼 -EncodedCommand 的 Base64 內容。"""
    import base64
    m = re.search(r"-enc(?:odedcommand)?\s+([A-Za-z0-9+/=]+)", cmdline, re.IGNORECASE)
    if not m:
        return None
    try:
        b64 = m.group(1)
        b64 += "=" * (-len(b64) % 4)
        return base64.b64decode(b64).decode("utf-16-le", errors="replace")
    except Exception:
        return None


def _proc_context(pid, parent_pid, parent_name) -> str:
    """產生程序追查建議語法區塊。"""
    lines = []
    if pid:
        lines.append(f"PID：{pid}")
    if parent_pid and parent_name:
        lines.append(f"父程序：{parent_name}（PID {parent_pid}）")
    elif parent_pid:
        lines.append(f"父PID：{parent_pid}")
    if pid:
        lines.append(
            f"\n【追查建議】\n"
            f"# 查父程序完整命令列\n"
            f"$p = Get-WmiObject Win32_Process -Filter 'ProcessId={pid}'\n"
            f"Get-WmiObject Win32_Process -Filter \"ProcessId=$($p.ParentProcessId)\" | "
            f"Select Name, ProcessId, CommandLine\n\n"
            f"# 查是否為排程工作\n"
            f"Get-ScheduledTask | Where-Object {{ $_.Actions.Arguments -match '{pid}' -or "
            f"$_.Actions.Execute -match 'powershell' }} | "
            f"Select TaskName, TaskPath"
        )
    return "\n".join(lines)


def _analyze_encoded_command(proc_name: str, cmdline: str, raw: dict,
                              pid=None, parent_pid=None, parent_name=None) -> list:
    """分析含 -EncodedCommand 的命令列，依解碼內容決定 severity。"""
    findings = []
    decoded  = _decode_encoded_command(cmdline)
    ctx      = _proc_context(pid, parent_pid, parent_name)

    if decoded is None:
        findings.append(_finding(
            "suspicious_process", 2,
            f"程序使用 EncodedCommand（無法解碼）: {proc_name}",
            f"{ctx}\n命令列含 -EncodedCommand 但 Base64 無法解析，需人工確認。\n{cmdline[:200]}",
            {**raw, "PID": pid, "父程序": parent_name, "父PID": parent_pid},
        ))
    elif _DECODED_PS_DANGEROUS.search(decoded):
        findings.append(_finding(
            "suspicious_process", 4,
            f"程序 EncodedCommand 含危險指令: {proc_name}",
            f"{ctx}\n解碼後發現高風險關鍵字：\n{decoded[:400]}",
            {**raw, "PID": pid, "父程序": parent_name, "父PID": parent_pid},
        ))
    else:
        findings.append(_finding(
            "suspicious_process", 0,
            f"程序使用 EncodedCommand（內容無害）: {proc_name}",
            f"{ctx}\n解碼內容：{decoded[:300]}",
            {**raw, "PID": pid, "父程序": parent_name, "父PID": parent_pid},
        ))
    return findings
_OFFICE_PROCS = {
    "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "onenote.exe",
}
_PRIVATE_NETS = (
    re.compile(r"^10\."),
    re.compile(r"^172\.(1[6-9]|2\d|3[01])\."),
    re.compile(r"^192\.168\."),
    re.compile(r"^127\."),
    re.compile(r"^169\.254\."),
    re.compile(r"^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\."),  # CGNAT 100.64/10
    re.compile(r"^::1$"),
    re.compile(r"^fe80:", re.I),                              # link-local
    re.compile(r"^f[cd][0-9a-f]{2}:", re.I),                  # ULA fc00::/7
    re.compile(r"^0\.0\.0\.0$"),
)
_MALICIOUS_PORTS   = {4444, 5555, 6666, 1337, 31337, 9001}
_SENSITIVE_LISTEN  = {445, 3389, 5985}

# 對外連線時風險偏低的「標準服務 port」→ 降為 Low（仍保留 finding，不隱藏）。
# 刻意不含 22(SSH) / 25(SMTP 直送) / 389,636(LDAP) / 5985,5986(WinRM)：那些是
# reverse tunnel / 橫向移動 / 直接外洩最常被濫用的 port，維持 Medium。
# 5228-5230(Google 推播) 於此僅降級；「對端是否真為 Google IP」由中央端(VANS)再判。
_LOW_RISK_EXTERNAL_PORTS = {
    1433, 3306, 5432,          # DB client（MSSQL / MySQL / PostgreSQL）
    465, 587,                  # SMTP submission（STARTTLS / SMTPS）
    993, 995, 143, 110,        # IMAP(S) / POP3(S) 收信
    3389,                      # RDP outbound
    123, 853,                  # NTP、DNS-over-TLS
    5228, 5229, 5230,          # Google FCM/GCM 推播（Chrome / Electron app）
}
_PORT_SERVICE = {
    1433: "MSSQL", 3306: "MySQL", 5432: "PostgreSQL",
    465: "SMTPS", 587: "SMTP submission",
    993: "IMAPS", 995: "POP3S", 143: "IMAP", 110: "POP3",
    3389: "RDP", 123: "NTP", 853: "DNS-over-TLS",
    5228: "Google 推播", 5229: "Google 推播", 5230: "Google 推播",
}

SEVERITY_LABEL = {4: "Critical", 3: "High", 2: "Medium", 1: "Low", 0: "Info"}
SEVERITY_COLOR = {
    4: "#dc3545", 3: "#fd7e14", 2: "#ffc107", 1: "#0dcaf0", 0: "#6c757d",
}
RISK_COLORS = {
    "critical": "#dc3545", "high": "#fd7e14",
    "medium":   "#ffc107", "low":  "#198754", "info": "#6c757d",
}


def _norm_ip(ip: str) -> str:
    """去除 IPv6 中括號與 zone id：'[fe80::1%12]' → 'fe80::1'。"""
    return (ip or "").strip().strip("[]").split("%", 1)[0]


def _is_private_ip(ip: str) -> bool:
    """非公網可路由位址（私網 / loopback / link-local / ULA / CGNAT / 保留）。IPv4、IPv6 皆適用。

    舊版先做 ip.split(':')[0] 再比對 IPv4 正則，導致 '::1' / '[::1]' / 'fe80::…'
    全被判成公網（誤報「對外連線」）。改以 ipaddress 正確判斷，無法解析時才退回正則。
    """
    raw = _norm_ip(ip)
    try:
        a = ipaddress.ip_address(raw)
        return (a.is_private or a.is_loopback or a.is_link_local
                or a.is_multicast or a.is_reserved or a.is_unspecified)
    except ValueError:
        pass
    host = raw.split(":")[0] if raw.count(":") == 1 else raw   # 裸 host:port 後備
    return any(p.match(host) for p in _PRIVATE_NETS)


def _is_link_local(ip: str) -> bool:
    """link-local（IPv6 fe80::/10 或 IPv4 169.254/16）—— 非對外，但屬同網段可達。"""
    raw = _norm_ip(ip)
    try:
        return ipaddress.ip_address(raw).is_link_local
    except ValueError:
        return raw.lower().startswith("fe80:") or raw.startswith("169.254.")


def _split_hostport(addr: str) -> tuple[str, int]:
    """拆 'ip:port' / '[ipv6]:port' / '[ipv6%zone]:port' → (ip, port)。無法解析時 port=0。"""
    addr = (addr or "").strip()
    if not addr:
        return "", 0
    if addr.startswith("["):                      # [ipv6]:port
        host, _, port = addr.partition("]")
        host, port = host[1:], port.lstrip(":")
    elif addr.count(":") == 1:                     # ipv4:port
        host, _, port = addr.rpartition(":")
    else:                                          # 裸 IPv6 或無 port
        host, port = addr, ""
    host = host.split("%", 1)[0]
    try:
        return host, int(port)
    except ValueError:
        return host, 0


# ─────────────────────────────────────────────────────────────────────────────
# 資料收集
# ─────────────────────────────────────────────────────────────────────────────
def get_local_ip_address():
    # 方法一：問 OS 路由表「連外網用哪個 IP」，自動跳過 VMware/虛擬網卡。
    # 用 UDP socket + connect：只做路由表查詢以決定來源 IP，實際上「不送出任何封包」，
    # 維持本工具「不建立對外網路連線」的保證（TCP create_connection 會真的連往 8.8.8.8）。
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect(("8.8.8.8", 80))
            ip = s.getsockname()[0]
        finally:
            s.close()
        if ip and not ip.startswith("127."):
            return ip
    except Exception:
        pass
    # 方法二（fallback）：找有設 DNS 的網卡第一筆 IPv4
    try:
        ps_cmd = r"""
Get-WmiObject Win32_NetworkAdapterConfiguration -Filter "IPEnabled=True" |
Where-Object { $_.DNSServerSearchOrder } |
Select-Object -First 1 -ExpandProperty IPAddress
"""
        result = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps_cmd],
            capture_output=True, text=True, timeout=10,
        )
        for line in result.stdout.splitlines():
            line = line.strip()
            if line and ":" not in line and not line.startswith("127."):
                return line
    except Exception:
        pass
    # 方法三（last resort）：hostname 解析第一筆非 loopback IPv4
    try:
        for addr_info in socket.getaddrinfo(socket.gethostname(), None):
            ip = addr_info[4][0]
            if ":" not in ip and not ip.startswith("127."):
                return ip
    except Exception:
        pass
    return "未知"


def run_powershell(command, timeout=60):
    # 兩端固定 cp950（Big5），不受機器 chcp 影響。
    # 為什麼是 cp950 而非 UTF-8：auditpol / systeminfo 等「原生命令」一定以 OEM/cp950
    # 輸出在地化中文，無法改成 UTF-8；若強制 UTF-8 會把這些原生命令的中文毀掉
    # （只剩 ASCII 片段）。把 PowerShell 輸出與 Python 解碼都對齊 cp950，才能同時
    # 兼顧「ConvertTo-Json 的中文鍵名」與「原生命令的中文輸出」。本工具介面與目標
    # 繁中系統的在地字串都可用 Big5 表示，故釘 950。
    command = "[Console]::OutputEncoding = [System.Text.Encoding]::GetEncoding(950)\n" + command
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-Command", command],
            capture_output=True, text=True, timeout=timeout,
            encoding="cp950", errors="replace",
        )
        return proc.stdout
    except subprocess.TimeoutExpired:
        return ""
    except Exception:
        return ""


def get_system_info():
    data = [
        {"項目": "電腦名稱", "內容": platform.node()},
        {"項目": "區網 IP",  "內容": get_local_ip_address()},
    ]
    try:
        result = subprocess.run(
            ["systeminfo"],
            capture_output=True, text=True, encoding="cp950", errors="replace",
            timeout=60,
        )
        for line in result.stdout.splitlines():
            if ":" in line:
                parts = line.split(":", 1)
                k, v = parts[0].strip(), parts[1].strip()
                if k and v:
                    data.append({"項目": k, "內容": v})
    except subprocess.TimeoutExpired:
        data.append({"項目": "systeminfo 錯誤", "內容": "逾時（60s）未回應，已略過"})
    except Exception as e:
        data.append({"項目": "systeminfo 錯誤", "內容": str(e)})

    # 以登錄檔取得語系中立、且含 UBR（修訂號）的 OS 版本，覆寫 systeminfo 的在地化欄位。
    # systeminfo 的「OS 版本」為 10.0.26200 N/A 組建 26200（無 UBR），且鍵名隨系統語系變動
    # （英文版為 OS Version）；管理平台需要 10.0.<build>.<UBR> 才能判累積更新狀態。
    osv = _get_os_version_registry()
    if osv:
        # 移除 systeminfo 帶來、鍵名在地化且無 UBR 的 OS 版本，改用登錄檔值
        data[:] = [it for it in data if it.get("項目") not in ("OS 版本", "OS Version")]
        data.append({"項目": "OS 版本", "內容": osv["os_version"]})
        if osv.get("ubr") is not None:
            data.append({"項目": "UBR", "內容": str(osv["ubr"])})
        if osv.get("display_version"):
            data.append({"項目": "OS 顯示版本", "內容": osv["display_version"]})
        if osv.get("product_name"):
            data.append({"項目": "OS 產品名稱", "內容": osv["product_name"]})
    return data


# Defender 掃描時間欄位：正規化為 "YYYY-MM-DD HH:MM:SS"；從未掃描 → ""
_DEFENDER_DATE_KEYS = ("AntivirusSignatureLastUpdated", "FullScanEndTime", "QuickScanEndTime")


def _normalize_defender(data):
    """正規化 Get-MpComputerStatus 輸出（純函式，便於測試）。

    - DateTime 物件展開、/Date(ms)/ 轉 ISO。
    - 掃描時間為空或 1601/1970 這類「從未發生」的哨兵值 → ""（VANS 以空值判定從未掃描）。
    - FullScanAge / QuickScanAge 原樣保留；4294967295 代表從未掃描，由 VANS 端解讀。
    """
    if isinstance(data, dict):
        data = [data]
    for item in data:
        for k, v in list(item.items()):
            if isinstance(v, dict) and "DateTime" in v:
                item[k] = v["DateTime"]
        for key in _DEFENDER_DATE_KEYS:
            if key not in item:
                continue
            dt = _parse_ps_date(item.get(key))
            raw = item.get(key)
            if dt is None:
                # 空值 → ""；無法解析的非空值保留原樣（不丟資料）
                item[key] = "" if raw in (None, "") else raw
            elif dt.year < 2000:
                item[key] = ""
            else:
                item[key] = dt.strftime("%Y-%m-%d %H:%M:%S")
    return data


_EXCL_KEYS = ("ExclusionPath", "ExclusionExtension", "ExclusionProcess")


def _normalize_defender_pref(pref):
    """正規化 Get-MpPreference 輸出（純函式）：排除項統一為字串清單。

    非系統管理員時 Defender 回傳 "N/A: Must be an administrator ..." → 清單清空，
    並設 ExclusionsAvailable=False，讓分析端判「無法取得」而非「無排除」。
    """
    out = {}
    available = True
    for k in _EXCL_KEYS:
        v = pref.get(k)
        if v is None or v == "":
            v = []
        elif isinstance(v, str):
            v = [v]
        v = [str(x).strip() for x in v if str(x).strip()]
        # 管理員身分下沒有排除項時，Defender 回傳字串 "None"（不是空陣列）
        v = [x for x in v if x.lower() != "none"]
        if any(x.upper().startswith("N/A") for x in v):
            available = False
            v = []
        out[k] = v
    out["ExclusionsAvailable"] = available
    for k in ("MAPSReporting", "CloudBlockLevel"):
        if pref.get(k) is not None:
            out[k] = pref[k]
    return out


_RISKY_EXCL_DIRS = {"temp", "tmp", "downloads", "appdata", "desktop"}
_RISKY_EXCL_ENV = ("%temp%", "%tmp%", "%appdata%", "%localappdata%", "%userprofile%", "%public%")
_RISKY_EXCL_EXT = {"exe", "dll", "ps1", "bat", "cmd", "vbs", "js", "scr", "com", "msi", "hta", "jar"}
_RISKY_EXCL_PROC = {"powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe",
                    "mshta.exe", "rundll32.exe", "regsvr32.exe", "certutil.exe"}


def _risky_exclusion_reason(kind, value):
    """單一排除項是否高風險；是 → 回傳原因字串，否 → None（純函式）。"""
    v = str(value or "").strip().lower().replace("/", "\\")
    if not v:
        return None
    if kind == "ExclusionExtension":
        ext = v.lstrip("*").lstrip(".")
        return f"排除可執行副檔名 .{ext}" if ext in _RISKY_EXCL_EXT else None
    if kind == "ExclusionProcess":
        name = v.rsplit("\\", 1)[-1]
        return f"排除常被濫用的程序 {name}" if name in _RISKY_EXCL_PROC else None
    # ExclusionPath
    if v in ("*", "\\") or re.fullmatch(r"[a-z]:\\?\*?", v) or v.rstrip("\\") == "%systemdrive%":
        return "排除整個磁碟機"
    if any(v.startswith(e) for e in _RISKY_EXCL_ENV):
        return "排除使用者可寫的暫存或設定檔目錄"
    segs = [x for x in v.split("\\") if x]
    if any(x in _RISKY_EXCL_DIRS for x in segs):
        return "排除 Temp、Downloads、AppData 或桌面等使用者可寫目錄"
    if segs and segs[-1] == "users":
        return "排除整個使用者目錄"
    if len(segs) >= 2 and segs[-2] == "users" and segs[-1] == "public":
        return "排除公用目錄"
    return None


def _normalize_security_center(rows):
    """正規化 SecurityCenter2 AntiVirusProduct（純函式）。

    - productState 解碼：& 0x1000 = 防護開啟、& 0x10 = 病毒碼過期（例：0x041000 開啟且最新、0x060100 關閉）。
    - SecurityCenter 不會自動清掉已解除安裝的產品（實測同一產品可有 5 筆舊註冊），
      所以以「報告用執行檔是否還在磁碟上」判定殘留 → stale=True。
    - 以 (名稱, 執行檔) 去重。版本取自該執行檔的檔案版本，非病毒碼日期（SecurityCenter 不提供）。
    """
    if isinstance(rows, dict):
        rows = [rows]
    out, seen = [], set()
    for r in rows or []:
        if not isinstance(r, dict):
            continue
        name = str(r.get("displayName") or "").strip()
        if not name:
            continue
        exe = str(r.get("exe") or "").strip()
        key = (name.lower(), exe.lower())
        if key in seen:
            continue
        seen.add(key)
        try:
            state = int(r.get("productState") or 0)
        except (TypeError, ValueError):
            state = 0
        exists = bool(r.get("exeExists"))
        out.append({
            "name": name,
            "is_defender": name.lower() in ("windows defender", "microsoft defender antivirus"),
            "enabled": bool(state & 0x1000),
            "sig_uptodate": not bool(state & 0x10),
            "product_state": state,
            "exe": exe,
            "version": str(r.get("version") or "").strip(),
            "stale": not exists,
        })
    return out


def get_security_center_av():
    """讀 root\\SecurityCenter2 的防毒產品。Windows Server 沒有此命名空間 → 回 None（未知，不判違規）。"""
    ps_cmd = r"""
$r = Get-CimInstance -Namespace root\SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction Stop | ForEach-Object {
    $p = [Environment]::ExpandEnvironmentVariables([string]$_.pathToSignedReportingExe)
    $ex = $false; $ver = ''
    if ($p -and (Test-Path -LiteralPath $p)) {
        $ex = $true
        try { $vi = (Get-Item -LiteralPath $p).VersionInfo; $ver = $vi.FileVersion; if (-not $ver) { $ver = $vi.ProductVersion } } catch {}
    }
    [PSCustomObject]@{ displayName = $_.displayName; productState = [int]$_.productState;
                       exe = $p; exeExists = $ex; version = $ver }
}
if ($null -eq $r) { '[]' } else { ConvertTo-Json -InputObject @($r) }
"""
    try:
        out = run_powershell(ps_cmd)
        if not out or not out.strip():
            return None
        return _normalize_security_center(json.loads(out))
    except Exception:
        return None


def get_defender_info():
    data = _get_defender_core()
    sc = get_security_center_av()
    if sc is not None and data and isinstance(data[0], dict):
        data[0]["SecurityCenterAV"] = sc    # 欄位不存在 = 無法取得（Server 或查詢失敗）
    return data


def _get_defender_core():
    ps_cmd = r"""
Get-MpComputerStatus |
Select-Object AMProductVersion, AMServiceVersion,
    AntispywareSignatureVersion, AntivirusSignatureVersion,
    AntivirusEnabled, AntispywareEnabled, RealTimeProtectionEnabled,
    AntivirusSignatureLastUpdated,
    FullScanEndTime, QuickScanEndTime, FullScanAge, QuickScanAge,
    IsTamperProtected |
ConvertTo-Json
"""
    result_json = run_powershell(ps_cmd)
    try:
        data = _normalize_defender(json.loads(result_json))
    except Exception:
        return [{"AMProductVersion": "無法取得", "AntivirusEnabled": "未知"}]
    # 排除項與雲端防護在 Get-MpPreference；非系統管理員時排除項會是 "N/A: Must be an administrator"
    pref_cmd = r"""
$p = Get-MpPreference
[PSCustomObject]@{
    ExclusionPath      = @($p.ExclusionPath)
    ExclusionExtension = @($p.ExclusionExtension)
    ExclusionProcess   = @($p.ExclusionProcess)
    MAPSReporting      = $p.MAPSReporting
    CloudBlockLevel    = $p.CloudBlockLevel
} | ConvertTo-Json
"""
    try:
        pref = json.loads(run_powershell(pref_cmd))
        if isinstance(pref, dict) and data:
            data[0].update(_normalize_defender_pref(pref))
    except Exception:
        pass   # 取不到就不帶欄位，分析端視為「未知」，不判違規
    return data


def get_installed_updates():
    ps_cmd = r"""
Get-WmiObject Win32_QuickFixEngineering |
Select-Object HotFixID, Description, InstalledOn |
ConvertTo-Json
"""
    result_json = run_powershell(ps_cmd)
    try:
        data = json.loads(result_json)
        if isinstance(data, dict):
            data = [data]
        return data
    except Exception:
        return []


def get_installed_programs():
    data = []
    uninstall_paths = [
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
    ]
    # 機器層級 + 所有實際使用者的 hive（HKU\<SID>）。
    # UAC 提權後 HKCU 指向管理員 hive，會漏掉實際登入者的 per-user 安裝，故改列舉 HKU。
    roots = [(winreg.HKEY_LOCAL_MACHINE, p) for p in uninstall_paths]
    try:
        with winreg.OpenKey(winreg.HKEY_USERS, "") as users_key:
            for i in range(winreg.QueryInfoKey(users_key)[0]):
                sid = winreg.EnumKey(users_key, i)
                if sid == ".DEFAULT" or sid.endswith("_Classes"):
                    continue
                for p in uninstall_paths:
                    roots.append((winreg.HKEY_USERS, f"{sid}\\{p}"))
    except OSError:
        pass

    seen = set()
    for hive, path in roots:
        try:
            with winreg.OpenKey(hive, path) as reg_key:
                for i in range(winreg.QueryInfoKey(reg_key)[0]):
                    subkey_name = winreg.EnumKey(reg_key, i)
                    try:
                        with winreg.OpenKey(reg_key, subkey_name) as subkey:
                            display_name = _get_reg_value(subkey, "DisplayName")
                            if not display_name:
                                continue
                            # 過濾系統元件與 KB 更新（降低管理平台弱點比對的雜訊/誤判）
                            if _get_reg_value(subkey, "SystemComponent") == 1:
                                continue
                            if _get_reg_value(subkey, "ParentKeyName"):
                                continue
                            display_version  = _get_reg_value(subkey, "DisplayVersion")  or ""
                            publisher        = _get_reg_value(subkey, "Publisher")        or ""
                            install_location = _get_reg_value(subkey, "InstallLocation") or ""
                            key = (display_name, display_version)
                            if key in seen:
                                continue
                            seen.add(key)
                            data.append({
                                "名稱": display_name,
                                "版本": display_version,
                                "發行者": publisher,
                                "安裝路徑": install_location,
                            })
                    except OSError:
                        pass
        except OSError:
            pass
    return data


def _get_reg_value(key, value_name):
    try:
        return winreg.QueryValueEx(key, value_name)[0]
    except Exception:
        return None


# 控制字元（XLSX/openpyxl 會對這些字元丟 IllegalCharacterError；HTML 也不該出現）
_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")


def _sanitize_text(s):
    """移除控制字元，避免 XLSX 產生失敗或 HTML 亂碼。非字串原樣回傳。"""
    if isinstance(s, str):
        return _CTRL_RE.sub("", s)
    return s


def _parse_ps_date(val):
    """解析 PowerShell/WMI 日期為 datetime；無法解析回 None。
    支援 /Date(1789247217000)/（epoch 毫秒，可帶時區位移）、ISO、常見在地化格式。"""
    if val is None:
        return None
    s = str(val).strip()
    if not s:
        return None
    m = re.search(r"/Date\((-?\d+)", s)
    if m:
        try:
            return datetime.datetime.fromtimestamp(int(m.group(1)) / 1000)
        except (ValueError, OverflowError, OSError):
            return None
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%Y/%m/%d %H:%M:%S",
                "%Y-%m-%d", "%Y/%m/%d"):
        try:
            return datetime.datetime.strptime(s[:19], fmt)
        except ValueError:
            continue
    return None


def _format_os_version(major, minor, build, ubr):
    """組成 <major>.<minor>.<build>[.<ubr>]；缺 UBR 時省略最後一段。"""
    core = f"{major}.{minor}.{build}"
    return f"{core}.{ubr}" if ubr is not None else core


def _get_os_version_registry():
    """自登錄檔取得語系中立、含 UBR 的 OS 版本資訊；失敗回 None。
    Win11 的 ProductName 仍寫 'Windows 10'，勿用於區分 10/11（由 build 判定）。"""
    path = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path) as k:
            build = str(_get_reg_value(k, "CurrentBuildNumber") or "").strip()
            if not build.isdigit():
                return None
            ubr_raw = _get_reg_value(k, "UBR")
            ubr = int(ubr_raw) if isinstance(ubr_raw, int) else None
            major = _get_reg_value(k, "CurrentMajorVersionNumber")
            minor = _get_reg_value(k, "CurrentMinorVersionNumber")
            major = int(major) if isinstance(major, int) else 10
            minor = int(minor) if isinstance(minor, int) else 0
            disp = (_get_reg_value(k, "DisplayVersion")
                    or _get_reg_value(k, "ReleaseId") or "")
            product = _get_reg_value(k, "ProductName") or ""
            return {
                "os_version": _format_os_version(major, minor, int(build), ubr),
                "ubr": ubr,
                "display_version": str(disp),
                "product_name": str(product),
            }
    except OSError:
        return None


def _safe(label, fn, default=None):
    """呼叫單一收集器，失敗不中斷整體流程（保證一定產出 zip）。"""
    try:
        return fn()
    except Exception as e:  # noqa: BLE001
        _print(f"    [警告] {label} 收集失敗：{type(e).__name__}: {e}")
        return [] if default is None else default


def _output_dir():
    """輸出位置：凍結成 exe 時用 exe 所在目錄，否則腳本目錄；皆不可用時退回 CWD。
    （UAC 提權後 CWD 常為 System32，使用者會找不到 zip。）"""
    import sys
    try:
        if getattr(sys, "frozen", False):
            return os.path.dirname(os.path.abspath(sys.executable))
        return os.path.dirname(os.path.abspath(__file__))
    except Exception:
        return os.getcwd()


def get_local_user_accounts():
    # 優先使用 Get-LocalUser（Win10 / Server 2016+）
    # 自動 fallback 到 Win32_UserAccount WMI（Win7 / Server 2008 相容）
    ps_cmd = r"""
$result = @()
$useWMI = $false
try {
    $users = Get-LocalUser -ErrorAction Stop
    foreach ($u in $users) {
        $groups = ""
        try {
            $groups = (Get-LocalGroup -ErrorAction SilentlyContinue | Where-Object {
                (Get-LocalGroupMember $_ -ErrorAction SilentlyContinue |
                 Where-Object { $_.Name -like "*\$($u.Name)" }) -ne $null
            }).Name -join ", "
        } catch {}
        $result += [PSCustomObject]@{
            Name            = $u.Name
            Enabled         = $u.Enabled
            Description     = $u.Description
            LastLogon       = if ($u.LastLogon) { $u.LastLogon.ToString("yyyy-MM-dd HH:mm:ss") } else { "" }
            PasswordLastSet = if ($u.PasswordLastSet) { $u.PasswordLastSet.ToString("yyyy-MM-dd HH:mm:ss") } else { "" }
            PasswordExpires = if ($u.PasswordExpires) { $u.PasswordExpires.ToString("yyyy-MM-dd HH:mm:ss") } else { "永不到期" }
            Groups          = $groups
        }
    }
} catch {
    $useWMI = $true
}
if ($useWMI) {
    # Win7 / Server 2008 fallback：WMI Win32_UserAccount
    Get-WmiObject Win32_UserAccount -Filter "LocalAccount=True" | ForEach-Object {
        $result += [PSCustomObject]@{
            Name            = $_.Name
            Enabled         = -not $_.Disabled
            Description     = $_.Description
            LastLogon       = ""
            PasswordLastSet = ""
            PasswordExpires = if ($_.PasswordExpires) { "（請手動確認）" } else { "永不到期" }
            Groups          = ""
        }
    }
}
try { $result | ConvertTo-Json } catch { $result | ForEach-Object { $_.Name + "|" + $_.Enabled + "|" + $_.Description + "|" + $_.LastLogon + "|" + $_.PasswordLastSet + "|" + $_.PasswordExpires + "|" + $_.Groups } }
"""
    result_json = run_powershell(ps_cmd)
    # 嘗試 JSON 解析
    try:
        data = json.loads(result_json)
        if isinstance(data, dict):
            data = [data]
        result = []
        for item in data:
            result.append({
                "帳號名稱":    item.get("Name", ""),
                "是否啟用":    "啟用" if item.get("Enabled") else "停用",
                "描述":        item.get("Description", "") or "",
                "上次登入":    item.get("LastLogon", "") or "",
                "密碼上次設定": item.get("PasswordLastSet", "") or "",
                "密碼到期":    item.get("PasswordExpires", "") or "",
                "所屬群組":    item.get("Groups", "") or "",
            })
        return result
    except Exception:
        pass
    # Pipe 格式 fallback（PS2 無 ConvertTo-Json 時）
    result = []
    for line in result_json.splitlines():
        parts = line.split("|", 6)
        if len(parts) >= 2:
            result.append({
                "帳號名稱":    parts[0] if len(parts) > 0 else "",
                "是否啟用":    "啟用" if parts[1].strip().lower() == "true" else "停用" if len(parts) > 1 else "",
                "描述":        parts[2] if len(parts) > 2 else "",
                "上次登入":    parts[3] if len(parts) > 3 else "",
                "密碼上次設定": parts[4] if len(parts) > 4 else "",
                "密碼到期":    parts[5] if len(parts) > 5 else "",
                "所屬群組":    parts[6] if len(parts) > 6 else "",
            })
    return result


def get_password_policy():
    raw_output = run_powershell("net accounts")
    data = []
    for line in raw_output.splitlines():
        line = line.strip()
        if not line:
            continue
        parts = line.split(":", 1)
        if len(parts) == 2:
            data.append({"設定": parts[0].strip(), "值": parts[1].strip()})
    return data


def get_network_settings():
    ps_cmd = r"""
Get-WmiObject Win32_NetworkAdapterConfiguration -Filter "IPEnabled=True" |
Select-Object Description, IPAddress, IPSubnet, DNSServerSearchOrder |
ConvertTo-Json
"""
    result_json = run_powershell(ps_cmd)
    try:
        data = json.loads(result_json)
        if isinstance(data, dict):
            data = [data]
        result = []
        for item in data:
            ip_list     = item.get("IPAddress", []) or []
            subnet_list = item.get("IPSubnet",  []) or []
            dns_list    = item.get("DNSServerSearchOrder", []) or []
            result.append({
                "介面名稱":   item.get("Description", ""),
                "IP位址":     ", ".join(ip_list)     if isinstance(ip_list, list)     else str(ip_list),
                "子網遮罩":   ", ".join(subnet_list) if isinstance(subnet_list, list) else str(subnet_list),
                "DNS server": ", ".join(dns_list)    if isinstance(dns_list, list)    else str(dns_list),
            })
        return result
    except Exception:
        return [{"介面名稱": "無", "IP位址": "無", "子網遮罩": "無", "DNS server": "無法取得"}]


def get_processes():
    ps_cmd = r"""
Get-WmiObject Win32_Process |
Select-Object Name, ProcessId, ParentProcessId, ExecutablePath, CommandLine, WorkingSetSize |
ConvertTo-Json
"""
    result_json = run_powershell(ps_cmd)
    try:
        data = json.loads(result_json)
        if isinstance(data, dict):
            data = [data]
        result = []
        for item in data:
            result.append({
                "程序名稱":    item.get("Name", "") or "",
                "PID":         item.get("ProcessId", ""),
                "父PID":       item.get("ParentProcessId", ""),
                "執行路徑":    item.get("ExecutablePath", "") or "",
                "命令列":      item.get("CommandLine", "") or "",
                "記憶體(KB)":  round((item.get("WorkingSetSize") or 0) / 1024),
            })
        return result
    except Exception:
        return []


def get_process_hashes():
    ps_cmd = r"""
Get-WmiObject Win32_Process |
Where-Object { $_.ExecutablePath } |
Select-Object -ExpandProperty ExecutablePath -Unique |
ForEach-Object {
    $path = $_
    try {
        $hash = (Get-FileHash -Path $path -Algorithm SHA256 -ErrorAction Stop).Hash
    } catch {
        $hash = "無法計算"
    }
    [PSCustomObject]@{ 執行路徑 = $path; SHA256 = $hash }
} | ConvertTo-Json
"""
    result_json = run_powershell(ps_cmd, timeout=120)
    try:
        data = json.loads(result_json)
        if isinstance(data, dict):
            data = [data]
        result = []
        for item in data:
            sha = (item.get("SHA256", "") or "")
            # 一律小寫（Get-FileHash 回大寫）；「無法計算」等非雜湊字串原樣保留
            if re.fullmatch(r"[0-9A-Fa-f]{64}", sha):
                sha = sha.lower()
            result.append({
                "執行路徑": item.get("執行路徑", "") or "",
                "SHA256":   sha,
            })
        return result
    except Exception:
        return []


def _read_startup_approved(hive, reg_path: str) -> "dict[str, str]":
    """
    讀取 StartupApproved 鍵，回傳 {名稱: 狀態字串}。
    第一個 byte：02/00 = 啟用，03 = 使用者停用，06/04 = Windows 停用
    """
    status_map = {}
    try:
        with winreg.OpenKey(hive, reg_path) as key:
            i = 0
            while True:
                try:
                    name, value, vtype = winreg.EnumValue(key, i)
                    i += 1
                    if isinstance(value, (bytes, bytearray)) and len(value) >= 1:
                        b = value[0]
                        if b in (0x02, 0x00):
                            status_map[name] = "啟用"
                        elif b == 0x03:
                            status_map[name] = "停用（使用者）"
                        elif b in (0x06, 0x04):
                            status_map[name] = "停用（系統）"
                        else:
                            status_map[name] = f"未知(0x{b:02x})"
                    else:
                        status_map[name] = "啟用"
                except OSError:
                    break
    except Exception:
        pass
    return status_map


def get_startup_items():
    # 讀取 StartupApproved 狀態
    approved = {}
    approved.update(_read_startup_approved(
        winreg.HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
    ))
    approved.update(_read_startup_approved(
        winreg.HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32",
    ))
    approved.update(_read_startup_approved(
        winreg.HKEY_CURRENT_USER,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
    ))
    approved_folder = _read_startup_approved(
        winreg.HKEY_CURRENT_USER,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder",
    )

    data = []
    reg_sources = [
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
         "HKLM\\Run"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
         "HKLM\\RunOnce"),
        (winreg.HKEY_CURRENT_USER,  r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
         "HKCU\\Run"),
        (winreg.HKEY_CURRENT_USER,  r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
         "HKCU\\RunOnce"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
         "HKLM\\Run (x86)"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
         "HKLM\\RunOnce (x86)"),
    ]
    for hive, path, label in reg_sources:
        try:
            with winreg.OpenKey(hive, path) as key:
                i = 0
                while True:
                    try:
                        name, value, _ = winreg.EnumValue(key, i)
                        status = approved.get(name, "啟用")
                        data.append({
                            "來源":    label,
                            "名稱":    name,
                            "狀態":    status,
                            "命令/路徑": value,
                        })
                        i += 1
                    except OSError:
                        break
        except Exception:
            pass

    startup_folders = [
        (os.path.expandvars(r"%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup"),
         "使用者啟動資料夾"),
        (os.path.expandvars(r"%ALLUSERSPROFILE%\Microsoft\Windows\Start Menu\Programs\Startup"),
         "所有使用者啟動資料夾"),
    ]
    for folder, label in startup_folders:
        if os.path.isdir(folder):
            for fname in os.listdir(folder):
                fpath = os.path.join(folder, fname)
                if os.path.isfile(fpath):
                    status = approved_folder.get(fname, "啟用")
                    data.append({
                        "來源":    label,
                        "名稱":    fname,
                        "狀態":    status,
                        "命令/路徑": fpath,
                    })

    return data


# ─────────────────────────────────────────────────────────────────────────────
# 工作排程器（MITRE ATT&CK T1053.005）
# ─────────────────────────────────────────────────────────────────────────────
# 位於這些目錄下的執行檔視為「系統/已安裝程式」位置（\Microsoft\ 排程才用來降噪）
_TRUSTED_EXEC_ROOTS = (
    "c:\\windows\\",
    "c:\\program files\\",
    "c:\\program files (x86)\\",
    "c:\\programdata\\microsoft\\windows defender\\",
)
# 排程命令中即使位於系統目錄也值得注意的特徵（LOLBin 下載 / 執行遠端內容）
_SCHTASK_SUSPICIOUS = re.compile(
    r"(-enc(odedcommand)?\s|\biex\b|invoke-expression|downloadstring|downloadfile|"
    r"frombase64string|invoke-webrequest|net\.webclient|https?://|mshta|"
    r"regsvr32\b.*\s/i:|certutil\b.*-urlcache|bitsadmin\b.*/transfer)",
    re.IGNORECASE,
)
_LOLBIN_IN_CMD = re.compile(
    r"\b(powershell|pwsh|mshta|wscript|cscript|rundll32|regsvr32|certutil|bitsadmin|cmd)(\.exe)?\b",
    re.IGNORECASE,
)

_SCHTASK_PS = r"""
$ErrorActionPreference = 'SilentlyContinue'
$tasks = New-Object System.Collections.ArrayList
foreach ($t in Get-ScheduledTask) {
    $acts = @($t.Actions | ForEach-Object {
        $cls = $_.CimClass.CimClassName
        if ($cls -eq 'MSFT_TaskExecAction') {
            [PSCustomObject]@{ Type = 'Exec'; Execute = [string]$_.Execute; Arguments = [string]$_.Arguments }
        } elseif ($cls -eq 'MSFT_TaskComHandlerAction') {
            [PSCustomObject]@{ Type = 'ComHandler'; Execute = [string]$_.ClassId; Arguments = [string]$_.Data }
        } else {
            [PSCustomObject]@{ Type = ($cls -replace '^MSFT_Task', ''); Execute = ''; Arguments = '' }
        }
    })
    $trs = @($t.Triggers | ForEach-Object { $_.CimClass.CimClassName -replace '^MSFT_Task', '' -replace 'Trigger$', '' })
    $user = if ($t.Principal.UserId) { [string]$t.Principal.UserId } else { [string]$t.Principal.GroupId }
    [void]$tasks.Add([PSCustomObject]@{
        Path = [string]$t.TaskPath; Name = [string]$t.TaskName; State = [string]$t.State
        Author = [string]$t.Author; User = $user; RunLevel = [string]$t.Principal.RunLevel
        Hidden = [bool]$t.Settings.Hidden; Actions = $acts; Triggers = $trs
    })
}
# 被刪除 SD（安全描述元）的排程不會出現在 Get-ScheduledTask，但仍會執行（Tarrask 手法）
$treeOk = $false; $noSd = New-Object System.Collections.ArrayList
try {
    $keys = Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree' -Recurse -ErrorAction Stop
    $treeOk = $true
    foreach ($k in $keys) {
        if ($null -ne $k.GetValue('Id') -and $null -eq $k.GetValue('SD')) {
            [void]$noSd.Add(($k.Name -replace '^.*\\TaskCache\\Tree', ''))
        }
    }
} catch {}
[PSCustomObject]@{ Tasks = @($tasks); TreeReadable = $treeOk; NoSD = @($noSd) } | ConvertTo-Json -Depth 5 -Compress
"""


def _as_list(v):
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


def _exec_path(execute: str) -> str:
    """排程 Execute 欄位 → 去引號、展開環境變數後的小寫路徑。"""
    p = (execute or "").strip().strip('"')
    return os.path.expandvars(p).lower()


def _is_trusted_exec(execute: str) -> bool:
    p = _exec_path(execute)
    if not p:
        return True
    if "\\" not in p and "/" not in p:  # 只寫檔名（如 rundll32.exe），由系統 PATH 解析
        return True
    return p.startswith(_TRUSTED_EXEC_ROOTS)


def _parse_scheduled_tasks(obj) -> "tuple[list, int]":
    """將 _SCHTASK_PS 的 JSON 轉為報告列；回傳 (rows, 略過的 Microsoft 內建排程數)。

    \\Microsoft\\ 底下的內建排程有數百個，只保留「執行檔不在系統目錄」或
    「命令含可疑特徵」者（攻擊者常把惡意排程藏在仿冒的 Microsoft 路徑下）。
    """
    rows, skipped = [], 0
    if not isinstance(obj, dict):
        return rows, skipped

    for t in _as_list(obj.get("Tasks")):
        if not isinstance(t, dict):
            continue
        task_path = t.get("Path") or "\\"
        full_name = task_path + (t.get("Name") or "")
        actions = [a for a in _as_list(t.get("Actions")) if isinstance(a, dict)]
        cmds = []
        for a in actions:
            if a.get("Type") == "Exec":
                cmds.append(f'{a.get("Execute", "")} {a.get("Arguments", "")}'.strip())
            elif a.get("Type") == "ComHandler":
                cmds.append(f'[COM] {a.get("Execute", "")}')
            elif a.get("Type"):
                cmds.append(f'[{a.get("Type")}]')
        cmd_text = " && ".join(cmds)

        if task_path.lower().startswith("\\microsoft\\"):
            exec_actions = [a for a in actions if a.get("Type") == "Exec"]
            if (all(_is_trusted_exec(a.get("Execute", "")) for a in exec_actions)
                    and not _SCHTASK_SUSPICIOUS.search(cmd_text)):
                skipped += 1
                continue

        rows.append({
            "來源":      "工作排程器",
            "名稱":      full_name,
            "狀態":      t.get("State") or "",
            "執行身分":  t.get("User") or "",
            "權限等級":  t.get("RunLevel") or "",
            "觸發條件":  ", ".join(str(x) for x in _as_list(t.get("Triggers"))),
            "作者":      t.get("Author") or "",
            "隱藏":      "是" if t.get("Hidden") else "否",
            "命令/路徑": cmd_text,
        })

    if obj.get("TreeReadable"):
        for p in _as_list(obj.get("NoSD")):
            rows.append({
                "來源":      "工作排程器（登錄檔）",
                "名稱":      str(p),
                "狀態":      "無 SD（隱藏排程）",
                "執行身分":  "", "權限等級": "", "觸發條件": "", "作者": "",
                "隱藏":      "是",
                "命令/路徑": "",
            })
    return rows, skipped


def get_scheduled_tasks():
    out = run_powershell(_SCHTASK_PS, timeout=120)
    if not out.strip():
        raise RuntimeError("Get-ScheduledTask 無輸出")
    rows, skipped = _parse_scheduled_tasks(json.loads(out))
    if skipped:
        _print(f"    （已略過 {skipped} 個位於系統目錄的 Microsoft 內建排程）")
    return rows


def get_netstat():
    ps_cmd = r"""
$pidMap = @{}
# 用 Win32_Process 的 Name（含 .exe），與「執行中程序」一致，供管理平台以名稱關聯
Get-CimInstance Win32_Process | ForEach-Object { $pidMap[[int]$_.ProcessId] = $_.Name }
$result = @()
netstat -ano | Select-String "^\s+(TCP|UDP)" | ForEach-Object {
    $parts = ($_ -replace "^\s+","") -split "\s+"
    $proto   = $parts[0]
    $local   = $parts[1]
    $foreign = $parts[2]
    # 注意：$pid 是 PowerShell 內建唯讀自動變數（本 PS 程序自身的 PID），不可指派，
    # 否則每筆連線的 PID/程序名稱都會變成執行掃描的 powershell。改用 $procId。
    if ($proto -eq "TCP") { $state = $parts[3]; $procId = [int]$parts[4] }
    else                  { $state = "";         $procId = [int]$parts[3] }
    $procName = if ($pidMap.ContainsKey($procId)) { $pidMap[$procId] } else { "" }
    $result += [PSCustomObject]@{
        協定 = $proto; 本地位址 = $local; 遠端位址 = $foreign
        狀態 = $state; PID = $procId; 程序名稱 = $procName
    }
}
$result | ConvertTo-Json
"""
    result_json = run_powershell(ps_cmd, timeout=60)
    try:
        data = json.loads(result_json)
        if isinstance(data, dict):
            data = [data]
        result = []
        for item in data:
            result.append({
                "協定":    item.get("協定",    ""),
                "本地位址": item.get("本地位址", ""),
                "遠端位址": item.get("遠端位址", ""),
                "狀態":    item.get("狀態",    ""),
                "PID":     item.get("PID",     ""),
                "程序名稱": item.get("程序名稱", ""),
            })
        return result
    except Exception:
        return []


def get_firewall_status():
    # 優先：Get-NetFirewallProfile（Win8 / Server 2012+）
    # Fallback：netsh advfirewall（Win7 / Server 2008 相容）
    ps_cmd = r"""
try {
    $profiles = Get-NetFirewallProfile -ErrorAction Stop |
        Select-Object Name, Enabled, DefaultInboundAction, DefaultOutboundAction
    try { $profiles | ConvertTo-Json }
    catch {
        $profiles | ForEach-Object {
            $_.Name + "|" + $_.Enabled + "|" + $_.DefaultInboundAction + "|" + $_.DefaultOutboundAction
        }
    }
} catch {
    # Win7 fallback：netsh advfirewall
    $out = netsh advfirewall show allprofiles state 2>&1
    $out
}
"""
    raw = run_powershell(ps_cmd)
    # 嘗試 JSON
    try:
        data = json.loads(raw)
        if isinstance(data, dict):
            data = [data]
        return [{
            "設定檔":       item.get("Name", ""),
            "啟用":         "是" if item.get("Enabled") else "否",
            "預設入站動作": item.get("DefaultInboundAction", ""),
            "預設出站動作": item.get("DefaultOutboundAction", ""),
        } for item in data]
    except Exception:
        pass
    # Pipe 格式 fallback
    result = []
    for line in raw.splitlines():
        parts = line.split("|", 3)
        if len(parts) >= 2:
            result.append({
                "設定檔":       parts[0].strip(),
                "啟用":         "是" if parts[1].strip().lower() == "true" else "否",
                "預設入站動作": parts[2].strip() if len(parts) > 2 else "",
                "預設出站動作": parts[3].strip() if len(parts) > 3 else "",
            })
    if result:
        return result
    # netsh 文字格式解析（Win7）
    result = []
    current_profile = ""
    for line in raw.splitlines():
        line = line.strip()
        m_profile = re.match(r"^(Domain|Private|Public)\s+Profile\s+Settings", line, re.I)
        if m_profile:
            current_profile = m_profile.group(1)
        if current_profile and line.lower().startswith("state"):
            parts = line.split(None, 1)
            state = parts[1].strip() if len(parts) > 1 else ""
            result.append({
                "設定檔":       current_profile,
                "啟用":         "是" if "on" in state.lower() else "否",
                "預設入站動作": "",
                "預設出站動作": "",
            })
            current_profile = ""
    return result if result else [{"設定檔": "無法取得", "啟用": "無法取得", "預設入站動作": "", "預設出站動作": ""}]


def get_smb_status():
    # 優先：Get-SmbServerConfiguration（Win8 / Server 2012+）
    # Fallback：Registry 直讀（Win7 / Server 2008 相容）
    ps_cmd = r"""
$result = @()
$usedSmbCmdlet = $false
try {
    $cfg  = Get-SmbServerConfiguration -ErrorAction Stop
    $smb1 = $cfg.EnableSMB1Protocol
    $smb2 = $cfg.EnableSMB2Protocol
    $result += [PSCustomObject]@{ 設定 = "SMBv1 啟用狀態";   值 = $smb1.ToString() }
    $result += [PSCustomObject]@{ 設定 = "SMBv2/3 啟用狀態"; 值 = $smb2.ToString() }
    $usedSmbCmdlet = $true
} catch {}
if (-not $usedSmbCmdlet) {
    # Win7 fallback：讀 Registry
    try {
        $key  = "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters"
        $smb1 = (Get-ItemProperty -Path $key -Name "SMB1" -ErrorAction SilentlyContinue).SMB1
        $smb2 = (Get-ItemProperty -Path $key -Name "SMB2" -ErrorAction SilentlyContinue).SMB2
        # SMB1 Registry=1 or null（預設啟用）；=0 停用
        $smb1Enabled = if ($smb1 -eq $null) { "True（未設定，預設啟用）" } elseif ($smb1 -eq 0) { "False" } else { "True" }
        $smb2Enabled = if ($smb2 -eq $null) { "True（未設定，預設啟用）" } elseif ($smb2 -eq 0) { "False" } else { "True" }
        $result += [PSCustomObject]@{ 設定 = "SMBv1 啟用狀態（Registry）";   值 = $smb1Enabled }
        $result += [PSCustomObject]@{ 設定 = "SMBv2/3 啟用狀態（Registry）"; 值 = $smb2Enabled }
    } catch {
        $result += [PSCustomObject]@{ 設定 = "SMB 狀態"; 值 = "無法取得（$($_.Exception.Message)）" }
    }
}
try {
    $feat = (Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -ErrorAction Stop).State
    $result += [PSCustomObject]@{ 設定 = "SMBv1 Windows 功能"; 值 = $feat }
} catch {}
try { $result | ConvertTo-Json }
catch { $result | ForEach-Object { $_.設定 + "|" + $_.值 } }
"""
    raw = run_powershell(ps_cmd)
    try:
        data = json.loads(raw)
        if isinstance(data, dict):
            data = [data]
        return [{"設定": item.get("設定", ""), "值": str(item.get("值", ""))} for item in data]
    except Exception:
        pass
    result = []
    for line in raw.splitlines():
        if "|" in line:
            k, _, v = line.partition("|")
            result.append({"設定": k.strip(), "值": v.strip()})
    return result if result else [{"設定": "無法取得", "值": ""}]


def get_shared_folders():
    # 優先：Get-SmbShare（Win8 / Server 2012+）
    # Fallback：net share（Win7 / Server 2008 相容）
    ps_cmd = r"""
try {
    $shares = Get-SmbShare -ErrorAction Stop | Select-Object Name, Path, Description, ShareType
    try { $shares | ConvertTo-Json }
    catch { $shares | ForEach-Object { $_.Name + "|" + $_.Path + "|" + $_.Description + "|" + $_.ShareType } }
} catch {
    # Win7 fallback
    net share 2>&1
}
"""
    raw = run_powershell(ps_cmd)
    # JSON 解析
    try:
        data = json.loads(raw)
        if isinstance(data, dict):
            data = [data]
        return [{
            "共用名稱": item.get("Name", ""),
            "路徑":     item.get("Path", ""),
            "說明":     item.get("Description", ""),
            "類型":     str(item.get("ShareType", "")),
        } for item in data]
    except Exception:
        pass
    # Pipe 格式 fallback
    result = []
    for line in raw.splitlines():
        if "|" in line:
            parts = line.split("|", 3)
            result.append({
                "共用名稱": parts[0].strip() if len(parts) > 0 else "",
                "路徑":     parts[1].strip() if len(parts) > 1 else "",
                "說明":     parts[2].strip() if len(parts) > 2 else "",
                "類型":     parts[3].strip() if len(parts) > 3 else "",
            })
    if result:
        return result
    # net share 文字格式解析（Win7）
    result = []
    for line in raw.splitlines():
        line = line.strip()
        if not line or line.startswith("-") or line.startswith("Share") or line.startswith("共用") or line.lower().startswith("the command"):
            continue
        parts = line.split(None, 2)
        if len(parts) >= 2:
            result.append({
                "共用名稱": parts[0],
                "路徑":     parts[1],
                "說明":     parts[2] if len(parts) > 2 else "",
                "類型":     "",
            })
    return result


def get_audit_policy():
    # /r 輸出 CSV 格式：Machine,PolicyTarget,Subcategory,GUID,InclusionSetting,ExclusionSetting
    # 欄位固定，不受系統語系縮排影響；需系統管理員權限
    ps_cmd = r"""
try {
    $csv = auditpol /get /category:* /r 2>&1
    $result = @()
    $first = $true
    foreach ($line in $csv) {
        $line = $line.Trim()
        if ($first) { $first = $false; continue }   # skip header
        if (-not $line) { continue }
        $parts = $line -split ","
        if ($parts.Count -lt 5) { continue }
        $result += [PSCustomObject]@{
            稽核類別 = $parts[2].Trim()
            稽核設定 = $parts[4].Trim()
        }
    }
    if ($result.Count -eq 0) { throw "no rows" }
    $result | ConvertTo-Json
} catch {
    # fallback: 解析文字格式（縮排 2 或 4 個空格的行）
    $lines = auditpol /get /category:* 2>&1
    $result = @()
    foreach ($line in $lines) {
        if ($line -match "^\s{2,}(\S.+?)\s{2,}(\S.+)$") {
            $result += [PSCustomObject]@{ 稽核類別 = $Matches[1].Trim(); 稽核設定 = $Matches[2].Trim() }
        }
    }
    if ($result.Count -eq 0) {
        @([PSCustomObject]@{ 稽核類別 = "無法取得（需系統管理員權限）"; 稽核設定 = "" }) | ConvertTo-Json
    } else {
        $result | ConvertTo-Json
    }
}
"""
    result_json = run_powershell(ps_cmd)
    try:
        data = json.loads(result_json)
        if isinstance(data, dict):
            data = [data]
        return [{"稽核類別": item.get("稽核類別", ""), "稽核設定": item.get("稽核設定", "")} for item in data]
    except Exception:
        return [{"稽核類別": "無法取得（需系統管理員權限）", "稽核設定": ""}]


def get_hosts_file():
    hosts_path = r"C:\Windows\System32\drivers\etc\hosts"
    result = []
    try:
        with open(hosts_path, encoding="utf-8", errors="replace") as f:
            lines = f.readlines()
        for lineno, line in enumerate(lines, 1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            parts = stripped.split()
            if len(parts) >= 2:
                ip, hostname = parts[0], parts[1]
                is_standard = (
                    ip in ("127.0.0.1", "::1", "0.0.0.0", "255.255.255.255", "ff02::1", "ff02::2")
                    and hostname in ("localhost", "ip6-localhost", "ip6-loopback",
                                     "ip6-allnodes", "ip6-allrouters", "broadcasthost")
                )
                result.append({
                    "行號":    lineno,
                    "IP":      ip,
                    "主機名稱": hostname,
                    "完整內容": stripped,
                    "是否標準": "是" if is_standard else "否",
                })
    except Exception as e:
        result.append({"行號": 0, "IP": "", "主機名稱": "", "完整內容": f"無法讀取: {e}", "是否標準": "否"})
    return result


# ─────────────────────────────────────────────────────────────────────────────
# Findings 分析層
# ─────────────────────────────────────────────────────────────────────────────
def _finding(category, severity, title, detail, raw_data=None):
    return {
        "category": category,
        "severity": severity,
        "title":    title,
        "detail":   detail,
        "raw_data": raw_data or {},
        "status":   "open",
    }


def _norm_path(p) -> str:
    return os.path.normcase(os.path.normpath(p)) if p else ""


def _self_pid_set(processes, own_pid=None, own_exe=None) -> set:
    """掃描工具自身的 PID 集合（用於排除「可疑路徑」自我誤報）。

    只信任 PID，不信任程序名稱：名稱含 "h2c_pcseccheck" 就放行的話，惡意程式改個檔名
    即可躲過可疑路徑檢查。
    - 自身：os.getpid()。以原始碼執行或 exe 被改名，PID 都對得上。
    - 父程序：onefile 打包在 Windows 是「bootloader 母程序 + app 子程序」同一支 exe。
      只有父程序的執行路徑與自身相同時才納入；否則父程序是啟動本工具的 shell 或其他程式，
      不應因此豁免檢查。
    """
    own_pid = os.getpid() if own_pid is None else own_pid
    own_exe = sys.executable if own_exe is None else own_exe
    pids = {own_pid}
    by_pid = {p.get("PID"): p for p in processes if p.get("PID")}
    me = by_pid.get(own_pid)
    if not me:
        return pids
    own_paths = {_norm_path(own_exe), _norm_path(me.get("執行路徑"))} - {""}
    parent = by_pid.get(me.get("父PID"))
    if parent and _norm_path(parent.get("執行路徑")) in own_paths:
        pids.add(parent.get("PID"))
    return pids


def _analyze_processes(processes, process_hashes):
    findings = []
    pid_map = {p["PID"]: (p.get("程序名稱") or "").lower()
               for p in processes if p.get("PID")}

    # 排除掃描工具自身：常從 Downloads/桌面/暫存 執行，會觸發「可疑路徑」自我誤報。
    # 只以 PID 判定，不看程序名稱（名稱可偽造，見 _self_pids）。
    _self_pids = _self_pid_set(processes)

    def _is_self(pid):
        return pid in _self_pids
    _known_no_path = {
        # Windows 核心虛擬化安全（VBS / Credential Guard，VTL1 隔離，路徑不可見）
        "lsaiso.exe",
        # Windows Hello / NGC（Next Generation Credentials）隔離程序，受保護、路徑不可見
        "ngciso.exe",
        # Windows 核心早期啟動程序
        "system", "system idle process", "idle", "registry",
        "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe",
        "services.exe", "lsass.exe",
        # 記憶體相關虛擬程序
        "secure system", "memory compression", "memcompression",
        "vmmem", "vmmemcm", "vmmemcmzygote",
        # Windows Defender 保護程序（PPL，Protected Process Light）
        "msmpeng.exe", "mpdefendercoreservice.exe",
        "securityhealthservice.exe", "nissrv.exe",
        # 端點偵測 EDR（CrowdStrike、SentinelOne 等）
        "csfalconservice.exe", "csfalconcontainer.exe",
        "sentinelagent.exe", "sentinelservicehost.exe",
        # Sophos Endpoint Protection
        "sedservice.exe", "sspservice.exe",
        "sophosav.exe", "sophosui.exe", "sophoshealth.exe",
        "savservice.exe", "almon.exe",
        # 其他常見系統服務
        "svchost.exe",
    }

    for proc in processes:
        name       = (proc.get("程序名稱") or "").lower()
        path       = (proc.get("執行路徑") or "").lower()
        cmdline    = (proc.get("命令列")   or "").lower()
        pid        = proc.get("PID")
        parent_pid = proc.get("父PID")
        parent_name = pid_map.get(parent_pid, "") if parent_pid else ""
        ctx = _proc_context(pid, parent_pid, parent_name)

        # 可疑路徑（掃描工具自身除外）
        if path and _SUSPICIOUS_PATHS.search(path) and not _is_self(pid):
            findings.append(_finding(
                "suspicious_process", 3,
                f"程序執行於可疑路徑: {proc['程序名稱']}",
                f"{ctx}\n執行路徑: {proc['執行路徑']}",
                {"程序名稱": proc["程序名稱"], "執行路徑": proc["執行路徑"],
                 "PID": pid, "父程序": parent_name, "父PID": parent_pid},
            ))

        # 無執行路徑
        if not path and pid and name not in _known_no_path:
            findings.append(_finding(
                "suspicious_process", 1,
                f"程序無執行路徑: {proc['程序名稱']}",
                f"{ctx}\n程序無法取得執行路徑（可能已被移除、受保護或為系統程序）",
                {"程序名稱": proc["程序名稱"], "PID": pid,
                 "父程序": parent_name, "父PID": parent_pid},
            ))

        # 可疑命令列
        raw_proc = {"程序名稱": proc["程序名稱"], "命令列": proc["命令列"],
                    "PID": pid, "父程序": parent_name, "父PID": parent_pid}
        if "-enc" in cmdline:
            findings += _analyze_encoded_command(
                proc["程序名稱"], proc["命令列"] or "", raw_proc,
                pid=pid, parent_pid=parent_pid, parent_name=parent_name,
            )
        else:
            for keyword, sev in _SUSPICIOUS_CMDLINE:
                if keyword in cmdline:
                    findings.append(_finding(
                        "suspicious_process", sev,
                        f"程序命令列含可疑關鍵字: {proc['程序名稱']}",
                        f"{ctx}\n命令列含 '{keyword}'\n{proc['命令列'][:200]}",
                        raw_proc,
                    ))
                    break

        # Office 衍生 PowerShell/cmd
        if name in ("powershell.exe", "cmd.exe") and parent_pid:
            if parent_name in _OFFICE_PROCS:
                findings.append(_finding(
                    "suspicious_process", 3,
                    f"Office 程序衍生 {proc['程序名稱']}",
                    f"{ctx}\n{proc['程序名稱']} 由 {parent_name} 啟動，疑似惡意巨集",
                    {"程序名稱": proc["程序名稱"], "PID": pid,
                     "父程序": parent_name, "父PID": parent_pid},
                ))

    # 無法計算雜湊
    for ph in process_hashes:
        if ph.get("SHA256") == "無法計算":
            findings.append(_finding(
                "process_hash_unknown", 1,
                "程序雜湊無法計算",
                f"檔案可能已被移除或鎖定: {ph['執行路徑']}",
                {"執行路徑": ph["執行路徑"]},
            ))

    return findings


def _analyze_netstat(netstat):
    findings = []
    for conn in netstat:
        state   = conn.get("狀態",    "")
        proto   = conn.get("協定",    "")
        foreign = conn.get("遠端位址", "")
        local   = conn.get("本地位址", "")

        foreign_ip, foreign_port = _split_hostport(foreign)
        local_ip_part, local_port = _split_hostport(local)

        # ESTABLISHED 至公網
        if state == "ESTABLISHED" and foreign_ip and not _is_private_ip(foreign_ip):
            proc_name = conn.get("程序名稱", "")
            if foreign_port in _MALICIOUS_PORTS:
                # 連至已知惡意 port → High
                findings.append(_finding(
                    "suspicious_connection", 3,
                    f"連線至已知惡意 Port {foreign_port}",
                    f"程序 {proc_name} 連線到 {foreign}",
                    conn,
                ))
            elif foreign_port in (80, 443):
                # 一般 HTTP/HTTPS → Low（正常網路流量）
                findings.append(_finding(
                    "suspicious_connection", 1,
                    f"對外 HTTPS/HTTP 連線：{proc_name}",
                    f"程序 {proc_name} 連線到公網 {foreign}（標準 port，請確認程序是否合法）",
                    conn,
                ))
            elif foreign_port in _LOW_RISK_EXTERNAL_PORTS:
                # 標準服務 port（DB / 收送信 / RDP / NTP / Google 推播…）→ Low，但保留供檢視
                svc = _PORT_SERVICE.get(foreign_port, str(foreign_port))
                findings.append(_finding(
                    "suspicious_connection", 1,
                    f"對外標準服務 Port 連線：{proc_name} → {foreign}",
                    f"程序 {proc_name} 連線至公網 {foreign}（{svc} 標準 port，屬常見用途；"
                    f"如非預期、或目的地非自有主機，仍請確認）",
                    conn,
                ))
            else:
                # 真正冷門 port → Medium
                findings.append(_finding(
                    "suspicious_connection", 2,
                    f"對外非標準 Port 連線：{proc_name} → {foreign}",
                    f"程序 {proc_name} 使用非標準 port {foreign_port} 連線至公網",
                    conn,
                ))

        # link-local（fe80::/10、169.254/16）→ 非對外，但屬同網段可達，留 Low
        elif state == "ESTABLISHED" and _is_link_local(foreign_ip):
            proc_name = conn.get("程序名稱", "")
            findings.append(_finding(
                "suspicious_connection", 1,
                f"同網段 link-local 連線：{proc_name} → {foreign}",
                f"程序 {proc_name} 與同網段 link-local 位址 {foreign} 建立連線"
                f"（非對外；如非預期請確認是否為同網段主機互連）",
                conn,
            ))

        # UDP 至公網
        if (proto == "UDP"
                and foreign_ip
                and foreign_ip not in ("*", "0.0.0.0")
                and not _is_private_ip(foreign_ip)):
            findings.append(_finding(
                "suspicious_connection", 1,
                "UDP 連線至公網",
                f"程序 {conn.get('程序名稱','')} UDP 連線到 {foreign}",
                conn,
            ))

        # 敏感服務對外監聽（IPv4 wildcard 或 IPv6 wildcard）
        _is_wildcard = local_ip_part in ("0.0.0.0", "::", "[::]", "*")
        if state == "LISTENING" and _is_wildcard and local_port in _SENSITIVE_LISTEN:
            port_names = {445: "SMB", 3389: "RDP", 5985: "WinRM", 5986: "WinRM-HTTPS"}
            findings.append(_finding(
                "open_port", 2,
                f"敏感服務對外監聽: {port_names.get(local_port, local_port)}",
                f"Port {local_port} ({port_names.get(local_port,'')}) 在 {local_ip_part} 監聽",
                conn,
            ))

        # RDP 不一定只綁 0.0.0.0；若 3389 綁定到特定網卡 IP 也要標記。
        _is_loopback_bind = local_ip_part.startswith("127.") or local_ip_part in ("::1", "[::1]", "localhost")
        if state == "LISTENING" and local_port == 3389 and not _is_wildcard and not _is_loopback_bind:
            findings.append(_finding(
                "rdp_exposure", 2,
                "RDP 服務正在非 loopback 位址監聽",
                f"Port 3389 (RDP) 在 {local_ip_part} 監聽，請確認是否有防火牆來源限制、VPN 或其他控管。",
                conn,
            ))

    return findings


def _analyze_accounts(user_accounts):
    findings = []
    now = datetime.datetime.now()

    for acc in user_accounts:
        name    = acc.get("帳號名稱", "")
        enabled = acc.get("是否啟用") == "啟用"
        if not enabled:
            continue

        pw_expires = acc.get("密碼到期", "")
        last_logon = acc.get("上次登入", "")

        # 密碼永不到期
        if pw_expires in ("永不到期", "Never", ""):
            findings.append(_finding(
                "account_anomaly", 1,
                f"帳號密碼永不到期: {name}",
                f"帳號 {name} 設定為密碼永不到期",
                acc,
            ))

        # 內建 Administrator 啟用
        if name.lower() in ("administrator", "系統管理員"):
            findings.append(_finding(
                "account_anomaly", 2,
                "內建 Administrator 帳號為啟用狀態",
                f"帳號 {name} 啟用，建議停用或重新命名",
                acc,
            ))

        # 長期未登入（> 180 天）
        if last_logon and last_logon not in ("", "從未登入"):
            try:
                dt = datetime.datetime.strptime(last_logon, "%Y-%m-%d %H:%M:%S")
                days = (now - dt).days
                if days > 180:
                    findings.append(_finding(
                        "account_anomaly", 1,
                        f"帳號長期未登入: {name}",
                        f"最後登入 {last_logon}（{days} 天前）",
                        acc,
                    ))
            except Exception:
                pass

    return findings


def _analyze_password_policy(password_policy):
    findings = []
    policy = {item["設定"]: item["值"] for item in password_policy}

    # 文字型「無限制 / 永不到期」對應為 0
    _TEXT_ZERO = {"unlimited", "never", "無限制", "永不到期", "不套用", "none", "0"}

    def _int_val(*keys):
        for k in keys:
            v = str(policy.get(k, "")).strip().lower()
            if v in _TEXT_ZERO:
                return 0
            try:
                return int(v)
            except Exception:
                pass
        return None

    min_len = _int_val("最短密碼長度", "Minimum password length")
    if min_len is not None and min_len < 8:
        findings.append(_finding(
            "password_policy", 2,
            "密碼最短長度不足",
            f"最短密碼長度為 {min_len}，建議至少 8 字元",
            {"最短密碼長度": min_len},
        ))

    max_age = _int_val("密碼最長使用期限 (天數)", "Maximum password age (days)")
    if max_age is not None and max_age == 0:
        findings.append(_finding(
            "password_policy", 2,
            "密碼永不過期",
            "密碼最長使用期限設為 0（永不過期）",
            {"密碼最長使用期限": 0},
        ))

    lockout = _int_val("鎖定閾值", "Lockout threshold")
    if lockout is not None and lockout == 0:
        findings.append(_finding(
            "password_policy", 2,
            "帳號鎖定閾值為 0",
            "登入失敗不會鎖定帳號，容易遭受暴力破解",
            {"鎖定閾值": 0},
        ))

    return findings


def _analyze_scheduled_tasks(tasks):
    """排程工作：沿用啟動項目規則，另加隱藏排程與 LOLBin 下載特徵。"""
    findings = []
    for item in tasks:
        name = item.get("名稱", "")
        cmd  = item.get("命令/路徑") or ""

        if item.get("狀態") == "無 SD（隱藏排程）":
            findings.append(_finding(
                "suspicious_startup", 4,
                f"偵測到隱藏排程（安全描述元遭刪除）: {name}",
                "登錄檔 TaskCache\\Tree 中此排程缺少 SD 值，Get-ScheduledTask / 工作排程器看不到它，"
                "但仍會依觸發條件執行，為已知惡意程式隱藏手法（如 Tarrask）。\n"
                "【追查建議】\n"
                f"reg query \"HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache\\Tree{name}\"\n"
                "以 Id 值至 TaskCache\\Tasks\\{Id} 查 Actions，並檢查 C:\\Windows\\System32\\Tasks 對應檔案。",
                item,
            ))
            continue

        own = _analyze_startup_items([item], label="排程工作")
        findings += own
        if not own and _SCHTASK_SUSPICIOUS.search(cmd) and _LOLBIN_IN_CMD.search(cmd):
            findings.append(_finding(
                "suspicious_startup", 3,
                f"排程工作以系統工具下載或執行遠端內容: {name}",
                f"執行身分: {item.get('執行身分', '')}\n觸發: {item.get('觸發條件', '')}\n"
                f"命令: {cmd[:300]}",
                item,
            ))
        elif item.get("隱藏") == "是" and not name.lower().startswith("\\microsoft\\"):
            findings.append(_finding(
                "suspicious_startup", 0,
                f"非 Microsoft 排程設為隱藏: {name}",
                f"作者: {item.get('作者', '')}\n命令: {cmd[:200]}\n請確認是否為已知軟體。",
                item,
            ))
    return findings


def _analyze_startup_items(startup_items, label="啟動項目"):
    findings = []
    for item in startup_items:
        cmd    = (item.get("命令/路徑") or "").lower()
        name   = item.get("名稱", "")
        source = item.get("來源", "")

        if cmd and _SUSPICIOUS_PATHS.search(cmd):
            findings.append(_finding(
                "suspicious_startup", 3,
                f"{label}執行於可疑路徑: {name}",
                f"來源: {source}\n命令: {item['命令/路徑']}",
                item,
            ))

        if "-enc" in cmd:
            for f in _analyze_encoded_command(name, item.get("命令/路徑") or "", item):
                f["category"] = "suspicious_startup"
                findings.append(f)
        else:
            for keyword, sev in _SUSPICIOUS_CMDLINE:
                if keyword in cmd:
                    findings.append(_finding(
                        "suspicious_startup", sev,
                        f"{label}命令含可疑關鍵字: {name}",
                        f"來源: {source}\n命令: {item['命令/路徑'][:200]}",
                        item,
                    ))
                    break

    return findings


_THIRD_PARTY_AV_KEYWORDS = (
    "sophos", "symantec", "norton", "mcafee", "trend micro", "trendmicro",
    "kaspersky", "eset", "bitdefender", "malwarebytes", "crowdstrike",
    "sentinelone", "cylance", "carbon black", "panda", "f-secure", "avast",
    "avg", "avira", "webroot", "comodo",
)

def _has_third_party_av(programs: list) -> str | None:
    """若已安裝第三方防毒，回傳其名稱；否則回傳 None。"""
    for p in programs:
        name = (p.get("名稱") or "").lower()
        for kw in _THIRD_PARTY_AV_KEYWORDS:
            if kw in name:
                return p.get("名稱", kw)
    return None


def _analyze_defender_extra(info, has_third_party):
    """Defender 排除項、Tamper Protection、雲端防護（純函式）。

    - 風險排除項 → High(3)；一般排除項只留在 report，不產生 finding。
    - 排除項無法取得（非系統管理員）→ 不判違規。
    - Tamper / 雲端防護只在 Defender 為主要防毒、且欄位確實存在時判定（不確定一律降級）。
    """
    findings = []
    if info.get("ExclusionsAvailable") is not False:
        for kind in _EXCL_KEYS:
            for val in info.get(kind) or []:
                reason = _risky_exclusion_reason(kind, val)
                if reason:
                    findings.append(_finding(
                        "defender_exclusion", 3,
                        f"Defender 高風險排除項：{val}",
                        f"{reason}。惡意程式常把自身所在位置加入排除以躲避掃描，請確認是否為合法設定。",
                        {kind: val},
                    ))
    if not has_third_party and str(info.get("AntivirusEnabled", "True")).lower() != "false":
        if info.get("IsTamperProtected") is False:
            findings.append(_finding(
                "endpoint_protection", 2,
                "Defender 防竄改保護（Tamper Protection）未啟用",
                "IsTamperProtected = False，惡意程式或使用者可直接關閉 Defender 防護。",
                {"IsTamperProtected": False},
            ))
        if info.get("MAPSReporting") == 0:
            findings.append(_finding(
                "endpoint_protection", 1,
                "Defender 雲端防護（MAPS）未啟用",
                "MAPSReporting = 0，缺少雲端即時信譽查詢，對新型威脅偵測力較弱。",
                {"MAPSReporting": 0},
            ))
    return findings


def _analyze_security_center(info):
    """SecurityCenter2 防毒產品判定（純函式）。欄位不存在 → 不判（Server 或查詢失敗）。

    - 殘留（執行檔已不在）→ Info，只提醒，不計分、不參與下面判定。
    - 至少一個已安裝的第三方防毒，且所有已安裝防毒（含 Defender）都停用 → High。
    - 唯一作用中的防毒是第三方且病毒碼過期 → Medium。
    - 只要有任一作用中的防毒就不判停用違規（例：Defender 關閉、CrowdStrike 運作中屬正常配置）。
    """
    products = info.get("SecurityCenterAV")
    if not isinstance(products, list):
        return []
    findings = []
    stale = [p for p in products if p.get("stale")]
    live = [p for p in products if not p.get("stale")]
    active = [p for p in live if p.get("enabled")]
    third = [p for p in live if not p.get("is_defender")]

    if stale:
        names = "、".join(sorted({p["name"] for p in stale}))
        findings.append(_finding(
            "endpoint_protection", 0,
            f"防毒註冊殘留：{names}",
            f"系統安全中心仍登錄 {len(stale)} 筆已解除安裝的防毒產品（執行檔已不存在）。"
            "可能是舊防毒未移除乾淨，建議確認。",
            {"stale": [{"name": p["name"], "exe": p["exe"]} for p in stale]},
        ))
    if third and live and not active:
        names = "、".join(p["name"] for p in third)
        findings.append(_finding(
            "endpoint_protection", 3,
            "所有已安裝的防毒軟體皆已停用",
            f"系統安全中心顯示 {names}（及 Defender）均未啟用，主機目前沒有作用中的防毒保護。",
            {"products": [{"name": p["name"], "enabled": p["enabled"]} for p in live]},
        ))
    elif len(active) == 1 and not active[0].get("is_defender") and not active[0].get("sig_uptodate"):
        findings.append(_finding(
            "endpoint_protection", 2,
            f"防毒病毒碼過期：{active[0]['name']}",
            f"{active[0]['name']} 是唯一作用中的防毒，系統安全中心回報病毒碼已過期。",
            {"name": active[0]["name"], "product_state": active[0].get("product_state")},
        ))
    return findings


def _analyze_defender(defender_info, programs=None):
    findings = []
    if not defender_info:
        return findings

    info = defender_info[0] if isinstance(defender_info, list) else defender_info
    third_party_av = _has_third_party_av(programs or [])

    if str(info.get("AntivirusEnabled", "True")).lower() == "false":
        if third_party_av:
            findings.append(_finding(
                "endpoint_protection", 1,
                "Windows Defender 防毒已停用（偵測到第三方防毒）",
                f"AntivirusEnabled = False，但已安裝 {third_party_av}，請確認其保護狀態是否正常。",
                info,
            ))
        else:
            findings.append(_finding(
                "endpoint_protection", 4,
                "Windows Defender 防毒已停用（未偵測到其他防毒）",
                "AntivirusEnabled = False，且未發現其他防毒軟體，端點缺乏保護。",
                info,
            ))

    if str(info.get("RealTimeProtectionEnabled", "True")).lower() == "false":
        if third_party_av:
            findings.append(_finding(
                "endpoint_protection", 1,
                "Windows Defender 即時保護已停用（偵測到第三方防毒）",
                f"RealTimeProtectionEnabled = False，但已安裝 {third_party_av}，請確認其即時保護是否啟用。",
                info,
            ))
        else:
            findings.append(_finding(
                "endpoint_protection", 3,
                "Windows Defender 即時保護已停用（未偵測到其他防毒）",
                "RealTimeProtectionEnabled = False，且未發現其他防毒軟體。",
                info,
            ))

    findings.extend(_analyze_defender_extra(info, bool(third_party_av)))
    findings.extend(_analyze_security_center(info))

    last_updated = info.get("AntivirusSignatureLastUpdated", "") or ""
    updated_dt = _parse_ps_date(last_updated)
    if updated_dt is not None:
        try:
            days = (datetime.datetime.now() - updated_dt).days
            if days > 30:
                findings.append(_finding(
                    "defender_outdated", 3,
                    f"Defender 病毒碼超過 30 天未更新",
                    f"最後更新: {last_updated}（{days} 天前）",
                    {"AntivirusSignatureLastUpdated": last_updated},
                ))
            elif days > 7:
                findings.append(_finding(
                    "defender_outdated", 2,
                    f"Defender 病毒碼超過 7 天未更新",
                    f"最後更新: {last_updated}（{days} 天前）",
                    {"AntivirusSignatureLastUpdated": last_updated},
                ))
        except Exception:
            pass

    return findings


def _analyze_firewall(firewall_data):
    findings = []
    for profile in firewall_data:
        if profile.get("啟用") == "否":
            name = profile.get("設定檔", "")
            findings.append(_finding(
                "firewall", 3,
                f"Windows 防火牆停用：{name} 設定檔",
                f"{name} 設定檔防火牆已關閉，端點缺乏網路入侵防護。",
                profile,
            ))
    return findings


def _analyze_smb(smb_data):
    findings = []
    for item in smb_data:
        if "SMBv1" in item.get("設定", "") and str(item.get("值", "")).lower() in ("true", "enabled"):
            findings.append(_finding(
                "smb_risk", 4,
                "SMBv1 通訊協定已啟用",
                "SMBv1 存在 EternalBlue 等嚴重漏洞（WannaCry 入口），建議立即停用。\n"
                "停用方式：Set-SmbServerConfiguration -EnableSMB1Protocol $false",
                item,
            ))
    return findings


def _analyze_shared_folders(shared_data):
    findings = []
    default_admin_shares = {"admin$", "c$", "d$", "e$", "f$", "ipc$", "print$"}
    for share in shared_data:
        name = (share.get("共用名稱") or "").lower()
        path = share.get("路徑") or ""
        if name in default_admin_shares:
            continue
        findings.append(_finding(
            "shared_folder", 2,
            f"偵測到非預設共用資料夾：{share.get('共用名稱', '')}",
            f"路徑：{path}　請確認存取權限是否符合最小權限原則，避免資料外洩。",
            share,
        ))
    return findings


_AUDIT_IMPORTANT = {
    "登入":            "Success and Failure",
    "登出":            "Success",
    "帳戶登入":        "Success and Failure",
    "特殊登入":        "Success",
    "稽核原則變更":    "Success and Failure",
    "Logon":           "Success and Failure",
    "Logoff":          "Success",
    "Account Logon":   "Success and Failure",
    "Special Logon":   "Success",
    "Audit Policy Change": "Success and Failure",
}

def _analyze_audit_policy(audit_data):
    findings = []
    audit_map = {item.get("稽核類別", ""): item.get("稽核設定", "") for item in audit_data}
    for category, expected in _AUDIT_IMPORTANT.items():
        setting = audit_map.get(category, "")
        if not setting or setting.lower() == "no auditing":
            findings.append(_finding(
                "audit_policy", 2,
                f"重要稽核原則未啟用：{category}",
                f"建議設定為「{expected}」，目前為「{setting or '未設定'}」。\n"
                f"出事時無法追查事件記錄。",
                {"稽核類別": category, "稽核設定": setting},
            ))
    return findings


def _analyze_hosts_file(hosts_data):
    findings = []
    non_standard = [h for h in hosts_data if h.get("是否標準") == "否" and h.get("IP")]
    if non_standard:
        detail_lines = [f"  {h['IP']}\t{h['主機名稱']}" for h in non_standard[:20]]
        findings.append(_finding(
            "hosts_tampering", 3,
            f"hosts 檔案含 {len(non_standard)} 筆非標準記錄",
            "可能為 DNS 劫持或惡意重新導向，請確認以下記錄是否合法：\n"
            + "\n".join(detail_lines),
            {"非標準記錄": non_standard},
        ))
    return findings


def analyze_findings(report_data):
    findings = []
    findings += _analyze_processes(
        report_data.get("執行中程序", []),
        report_data.get("程序雜湊",   []),
    )
    findings += _analyze_netstat(report_data.get("網路連線", []))
    findings += _analyze_accounts(report_data.get("使用者帳號", []))
    findings += _analyze_password_policy(report_data.get("密碼原則", []))
    findings += _analyze_defender(
        report_data.get("Windows_Defender", []),
        programs=report_data.get("已安裝程式", []),
    )
    findings += _analyze_startup_items(report_data.get("啟動項目", []))
    findings += _analyze_scheduled_tasks(report_data.get("排程工作", []))
    findings += _analyze_firewall(report_data.get("防火牆狀態", []))
    findings += _analyze_smb(report_data.get("SMB狀態", []))
    findings += _analyze_shared_folders(report_data.get("共用資料夾", []))
    findings += _analyze_audit_policy(report_data.get("稽核原則", []))
    findings += _analyze_hosts_file(report_data.get("Hosts檔案", []))
    return findings


def calculate_risk(findings):
    """主機初步風險（0–100, 等級）——委派共用計分模組 h2c_scoring（scoring v2）。

    與 VANS 同一套公式；VANS 會再加入 CVE / 情資 findings 重算正式分數。
    """
    return host_score(findings)


# ─────────────────────────────────────────────────────────────────────────────
# HTML 產生（自含式，無 CDN）
# ─────────────────────────────────────────────────────────────────────────────
_CSS = """
* { box-sizing: border-box; margin: 0; padding: 0; }
body { font-family: 'Segoe UI', Arial, sans-serif; font-size: 13px;
       background: #f0f2f5; color: #212529; }
.topbar { background: #212529; color: #fff; padding: 10px 20px;
          position: sticky; top: 0; z-index: 100;
          display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.topbar .brand { font-size: 15px; font-weight: 700; margin-right: 8px; }
.topbar a { color: #adb5bd; text-decoration: none; padding: 4px 8px;
            border-radius: 4px; font-size: 12px; }
.topbar a:hover { background: #343a40; color: #fff; }
.container { max-width: 1440px; margin: 0 auto; padding: 20px; }
h1 { font-size: 20px; margin: 16px 0 4px; }
.meta-line { color: #6c757d; margin-bottom: 20px; font-size: 12px; }
.card { background: #fff; border: 1px solid #dee2e6; border-radius: 6px;
        margin-bottom: 22px; }
.card-header { padding: 9px 16px; background: #343a40; color: #fff;
               border-radius: 6px 6px 0 0; font-weight: 600;
               display: flex; justify-content: space-between; align-items: center; }
.card-body { padding: 14px; }
.summary-grid { display: grid;
                grid-template-columns: repeat(auto-fill, minmax(120px, 1fr));
                gap: 10px; margin-bottom: 18px; }
.s-item { background: #f8f9fa; border: 1px solid #dee2e6; border-radius: 6px;
          padding: 10px; text-align: center; }
.s-item .val { font-size: 26px; font-weight: 700; }
.s-item .lbl { font-size: 11px; color: #6c757d; margin-top: 3px; }
.badge { display: inline-block; padding: 3px 10px; border-radius: 12px;
         color: #fff; font-size: 11px; font-weight: 600; }
.search { margin-bottom: 8px; }
.search input { padding: 5px 10px; border: 1px solid #ced4da; border-radius: 4px;
                font-size: 12px; width: 100%; max-width: 300px; }
.tbl-wrap { overflow-x: auto; }
table { width: 100%; border-collapse: collapse; font-size: 12px; }
th { background: #495057; color: #fff; padding: 6px 8px; text-align: left;
     cursor: pointer; white-space: nowrap; user-select: none; }
th:hover { background: #6c757d; }
td { padding: 5px 8px; border-bottom: 1px solid #e9ecef;
     word-break: break-word; max-width: 420px; vertical-align: top; }
tr:hover td { background: #f8f9fa; }
.ns-ESTABLISHED { background: #d1e7dd; }
.ns-LISTENING   { background: #cff4fc; }
.ns-TIME_WAIT, .ns-CLOSE_WAIT { background: #fff3cd; }
"""

_JS = """
function sortT(id, col) {
  var t = document.getElementById(id); if (!t) return;
  var dir = t.dataset.dir === "asc" ? "desc" : "asc"; t.dataset.dir = dir;
  var rows = Array.from(t.querySelectorAll("tbody tr"));
  rows.sort(function(a, b) {
    var x = (a.cells[col] || {}).innerText || "";
    var y = (b.cells[col] || {}).innerText || "";
    var c = x.localeCompare(y, "zh-Hant", {numeric: true, sensitivity: "base"});
    return dir === "asc" ? c : -c;
  });
  var tb = t.querySelector("tbody");
  rows.forEach(function(r) { tb.appendChild(r); });
}
function filterT(inp, id) {
  var f = inp.value.toLowerCase();
  document.getElementById(id).querySelectorAll("tbody tr").forEach(function(r) {
    r.style.display = r.innerText.toLowerCase().includes(f) ? "" : "none";
  });
}
"""


def _section_table(data, tid):
    if not data:
        return '<p style="color:#6c757d;padding:8px">無資料</p>'
    if not (isinstance(data, list) and data and isinstance(data[0], dict)):
        return "".join(f"<p>{item}</p>" for item in data)
    headers = list(data[0].keys())
    h = [
        f'<div class="search"><input placeholder="搜尋..." '
        f'oninput="filterT(this,\'{tid}\')"></div>',
        f'<div class="tbl-wrap"><table id="{tid}"><thead><tr>',
    ]
    for i, hdr in enumerate(headers):
        h.append(f'<th onclick="sortT(\'{tid}\',{i})">{hdr} ↕</th>')
    h.append("</tr></thead><tbody>")
    for item in data:
        h.append("<tr>")
        for hdr in headers:
            val = item.get(hdr, "")
            if isinstance(val, dict):
                val = val.get("DateTime", str(val))
            elif isinstance(val, list):
                val = ", ".join(str(v) for v in val)
            h.append(f"<td>{html.escape(str(val))}</td>")
        h.append("</tr>")
    h.append("</tbody></table></div>")
    return "\n".join(h)


def _netstat_table(data):
    if not data:
        return '<p style="color:#6c757d;padding:8px">無資料</p>'
    headers = ["協定", "本地位址", "遠端位址", "狀態", "PID", "程序名稱"]
    h = [
        '<div class="search"><input placeholder="搜尋..." '
        'oninput="filterT(this,\'ns_t\')"></div>',
        '<div class="tbl-wrap"><table id="ns_t"><thead><tr>',
    ]
    for i, hdr in enumerate(headers):
        h.append(f'<th onclick="sortT(\'ns_t\',{i})">{hdr} ↕</th>')
    h.append("</tr></thead><tbody>")
    for item in data:
        state = item.get("狀態", "")
        cls   = f"ns-{state}" if state in ("ESTABLISHED", "LISTENING", "TIME_WAIT", "CLOSE_WAIT") else ""
        h.append(f'<tr class="{cls}">')
        for hdr in headers:
            h.append(f"<td>{html.escape(str(item.get(hdr,'')))}</td>")
        h.append("</tr>")
    h.append("</tbody></table></div>")
    return "\n".join(h)


def generate_html(computer_name, local_ip, report_data, findings, risk_score, risk_level):
    sc = {s: sum(1 for f in findings if f.get("severity") == s) for s in (4, 3, 2, 1, 0)}
    risk_color = RISK_COLORS.get(risk_level, "#6c757d")
    now_str    = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    def findings_rows():
        rows = []
        for f in sorted(findings, key=lambda x: -x.get("severity", 0)):
            sev    = f.get("severity", 0)
            color  = SEVERITY_COLOR.get(sev, "#6c757d")
            badge  = f'<span class="badge" style="background:{color}">{SEVERITY_LABEL.get(sev,"?")}</span>'
            detail = html.escape(f.get("detail") or "").replace("\n", "<br>")
            rd     = f.get("raw_data") or {}
            pid_str    = html.escape(str(rd.get("PID", "")))
            parent_str = html.escape(str(rd.get("父程序", "")))
            rows.append(
                f"<tr><td>{badge}</td>"
                f"<td>{html.escape(f.get('category',''))}</td>"
                f"<td>{html.escape(f.get('title',''))}</td>"
                f"<td style='font-size:12px;color:#adb5bd'>{pid_str}"
                f"{'<br>↑'+parent_str if parent_str else ''}</td>"
                f"<td>{detail}</td></tr>"
            )
        if not rows:
            return '<tr><td colspan="5" style="color:#6c757d;text-align:center">無風險項目</td></tr>'
        return "\n".join(rows)

    sections = [
        ("系統資訊",         "sys_t",      report_data.get("系統資訊",       [])),
        ("Windows Defender", "def_t",      report_data.get("Windows_Defender",[])),
        ("已安裝更新",       "upd_t",      report_data.get("已安裝更新",      [])),
        ("已安裝程式",       "prog_t",     report_data.get("已安裝程式",      [])),
        ("使用者帳號",       "usr_t",      report_data.get("使用者帳號",      [])),
        ("密碼原則",         "pol_t",      report_data.get("密碼原則",        [])),
        ("網路設定",         "net_t",      report_data.get("網路設定",        [])),
        ("啟動項目",         "startup_t",  report_data.get("啟動項目",        [])),
        ("排程工作",         "task_t",     report_data.get("排程工作",        [])),
        ("執行中程序",      "proc_t",     report_data.get("執行中程序",      [])),
        ("程序 SHA256 雜湊", "hash_t",     report_data.get("程序雜湊",        [])),
        ("防火牆狀態",       "fw_t",       report_data.get("防火牆狀態",      [])),
        ("SMB 設定",         "smb_t",      report_data.get("SMB狀態",         [])),
        ("共用資料夾",       "share_t",    report_data.get("共用資料夾",      [])),
        ("稽核原則",         "audit_t",    report_data.get("稽核原則",        [])),
        ("Hosts 檔案",       "hosts_t",    report_data.get("Hosts檔案",       [])),
    ]

    nav = " ".join(
        f'<a href="#{aid}">{label}</a>'
        for label, aid in [("風險摘要", "findings_sec")]
                          + [(t, f"sec_{i}") for t, i, _ in sections]
                          + [("網路連線", "netstat_sec")]
    )

    cards = ""
    for title, tid, data in sections:
        cards += f"""
<div class="card" id="sec_{tid}">
  <div class="card-header">{title}</div>
  <div class="card-body">{_section_table(data, tid)}</div>
</div>"""

    return f"""<!DOCTYPE html>
<html lang="zh-Hant">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>H2C PC 健診 — {html.escape(str(computer_name))} ({html.escape(str(local_ip))})</title>
<style>{_CSS}</style>
</head>
<body>
<div class="topbar">
  <span class="brand">H2C PC 健診</span>
  {nav}
</div>
<div class="container">
  <h1>PC 資安健診報告</h1>
  <p class="meta-line">
    電腦：<strong>{html.escape(str(computer_name))}</strong> &nbsp;|&nbsp;
    IP：<strong>{html.escape(str(local_ip))}</strong> &nbsp;|&nbsp;
    產生時間：{now_str}
  </p>

  <div class="card" id="findings_sec">
    <div class="card-header">
      風險摘要（初步評分：僅本機規則，正式分數以 VANS 為準）
      <span class="badge" style="background:{risk_color};font-size:13px;padding:4px 14px">
        {risk_level.upper()} &nbsp; {risk_score}/100
      </span>
    </div>
    <div class="card-body">
      <div class="summary-grid">
        <div class="s-item"><div class="val" style="color:#dc3545">{sc[4]}</div><div class="lbl">Critical</div></div>
        <div class="s-item"><div class="val" style="color:#fd7e14">{sc[3]}</div><div class="lbl">High</div></div>
        <div class="s-item"><div class="val" style="color:#ffc107">{sc[2]}</div><div class="lbl">Medium</div></div>
        <div class="s-item"><div class="val" style="color:#0dcaf0">{sc[1]}</div><div class="lbl">Low</div></div>
        <div class="s-item"><div class="val" style="color:#6c757d">{sc[0]}</div><div class="lbl">Info</div></div>
      </div>
      <div class="tbl-wrap">
        <table id="findings_t">
          <thead><tr>
            <th onclick="sortT('findings_t',0)">嚴重度 ↕</th>
            <th onclick="sortT('findings_t',1)">類別 ↕</th>
            <th onclick="sortT('findings_t',2)">標題 ↕</th>
            <th>PID／父程序</th>
            <th>說明</th>
          </tr></thead>
          <tbody>{findings_rows()}</tbody>
        </table>
      </div>
    </div>
  </div>

{cards}

  <div class="card" id="netstat_sec">
    <div class="card-header">網路連線</div>
    <div class="card-body">{_netstat_table(report_data.get("網路連線", []))}</div>
  </div>
</div>
<script>{_JS}</script>
</body>
</html>"""


# ─────────────────────────────────────────────────────────────────────────────
# XLSX 產生
# ─────────────────────────────────────────────────────────────────────────────
def _safe_cell(val):
    """防 Excel 公式注入（=+-@ 開頭字串加 '）並移除控制字元（避免 openpyxl 崩潰）。
    數值型別（int/float）原樣回傳，不會被誤加前綴。"""
    if isinstance(val, (int, float, type(None))):
        return val
    s = _sanitize_text(str(val))
    if s and s[0] in ("=", "+", "-", "@", "|", "%"):
        return "'" + s
    return s


def _write_sheet(ws, data, field_order=None):
    if not data:
        ws.append(["無資料"])
        return
    if field_order is None:
        field_order = list(data[0].keys()) if data else []
    ws.append(field_order)
    for item in data:
        row = []
        for field in field_order:
            val = item.get(field, "")
            if isinstance(val, dict):
                val = val.get("DateTime", str(val))
            elif isinstance(val, list):
                val = ", ".join(str(v) for v in val)
            row.append(_safe_cell(val))
        ws.append(row)


def generate_xlsx(report_data, findings):
    wb = Workbook()

    # 第一頁：風險摘要
    ws = wb.active
    ws.title = "風險摘要"
    ws.append(["類別", "嚴重度", "標題", "PID", "父程序", "說明", "狀態"])
    for f in sorted(findings, key=lambda x: -x.get("severity", 0)):
        rd = f.get("raw_data") or {}
        ws.append([
            _safe_cell(f.get("category", "")),
            SEVERITY_LABEL.get(f.get("severity", 0), ""),
            _safe_cell(f.get("title", "")),
            rd.get("PID", ""),
            _safe_cell(rd.get("父程序", "")),
            _safe_cell(f.get("detail", "")),
            f.get("status", "open"),
        ])

    sheet_cfg = [
        ("系統資訊",         report_data.get("系統資訊",        []), ["項目", "內容"]),
        ("Windows Defender", report_data.get("Windows_Defender", []), None),
        ("已安裝更新",       report_data.get("已安裝更新",       []), ["HotFixID", "Description", "InstalledOn"]),
        ("已安裝程式",       report_data.get("已安裝程式",       []), ["名稱", "版本", "發行者", "安裝路徑"]),
        ("使用者帳號",       report_data.get("使用者帳號",       []),
         ["帳號名稱", "是否啟用", "描述", "上次登入", "密碼上次設定", "密碼到期", "所屬群組"]),
        ("密碼原則",         report_data.get("密碼原則",         []), ["設定", "值"]),
        ("網路設定",         report_data.get("網路設定",         []),
         ["介面名稱", "IP位址", "子網遮罩", "DNS server"]),
        ("啟動項目",         report_data.get("啟動項目",         []),
         ["來源", "名稱", "狀態", "命令/路徑"]),
        ("排程工作",         report_data.get("排程工作",         []),
         ["來源", "名稱", "狀態", "執行身分", "權限等級", "觸發條件", "作者", "隱藏", "命令/路徑"]),
        ("執行中程序",      report_data.get("執行中程序",       []),
         ["程序名稱", "PID", "父PID", "執行路徑", "命令列", "記憶體(KB)"]),
        ("程序雜湊",         report_data.get("程序雜湊",         []), ["執行路徑", "SHA256"]),
        ("網路連線",         report_data.get("網路連線",         []),
         ["協定", "本地位址", "遠端位址", "狀態", "PID", "程序名稱"]),
        ("防火牆狀態",       report_data.get("防火牆狀態",       []),
         ["設定檔", "啟用", "預設入站動作", "預設出站動作"]),
        ("SMB狀態",          report_data.get("SMB狀態",          []), ["設定", "值"]),
        ("共用資料夾",       report_data.get("共用資料夾",       []),
         ["共用名稱", "路徑", "說明", "類型"]),
        ("稽核原則",         report_data.get("稽核原則",         []), ["稽核類別", "稽核設定"]),
        ("Hosts檔案",        report_data.get("Hosts檔案",        []),
         ["行號", "IP", "主機名稱", "完整內容", "是否標準"]),
    ]
    for sheet_name, data, fields in sheet_cfg:
        _write_sheet(wb.create_sheet(sheet_name), data, fields)

    return wb


# ─────────────────────────────────────────────────────────────────────────────
# 打包 .h2cpc.zip
# ─────────────────────────────────────────────────────────────────────────────
def package_zip(base_name, report_data, findings, risk_score, risk_level,
                computer_name, local_ip):
    now = datetime.datetime.now()

    # 產生各檔案內容
    report_json_bytes = json.dumps(report_data, ensure_ascii=False, indent=2).encode("utf-8")

    findings_with_id = []
    for i, f in enumerate(findings):
        entry = dict(f)
        entry["id"] = f"pc:{f['category']}:{i}"
        findings_with_id.append(entry)
    findings_json_bytes = json.dumps(findings_with_id, ensure_ascii=False, indent=2).encode("utf-8")

    try:
        html_bytes = generate_html(
            computer_name, local_ip, report_data, findings, risk_score, risk_level,
        ).encode("utf-8")
    except Exception as e:  # noqa: BLE001 — HTML 失敗不應影響 json/zip 產出
        html_bytes = f"<html><body>HTML 報告產生失敗：{html.escape(str(e))}</body></html>".encode("utf-8")

    try:
        buf = io.BytesIO()
        generate_xlsx(report_data, findings).save(buf)
        xlsx_bytes = buf.getvalue()
    except Exception as e:  # noqa: BLE001 — XLSX 失敗不應影響 json/zip 產出
        _print(f"    [警告] XLSX 產生失敗，略過：{type(e).__name__}: {e}")
        xlsx_bytes = None

    meta = {
        "tool":          "H2C_PcSecCheck",
        "version":       TOOL_VERSION,
        "schema_ver":    SCHEMA_VERSION,
        "scoring_ver":   SCORING_VERSION,
        "computer_name": computer_name,
        "local_ip":      local_ip,
        "generated_at":  now.strftime("%Y-%m-%d %H:%M:%S"),
        "risk_score":    risk_score,
        "risk_level":    risk_level,
        "finding_count": {
            "critical": sum(1 for f in findings if f.get("severity") == 4),
            "high":     sum(1 for f in findings if f.get("severity") == 3),
            "medium":   sum(1 for f in findings if f.get("severity") == 2),
            "low":      sum(1 for f in findings if f.get("severity") == 1),
            "info":     sum(1 for f in findings if f.get("severity") == 0),
        },
        "checksums": {
            f"{base_name}.report.json":   hashlib.sha256(report_json_bytes).hexdigest(),
            f"{base_name}.findings.json": hashlib.sha256(findings_json_bytes).hexdigest(),
        },
    }
    meta_json_bytes = json.dumps(meta, ensure_ascii=False, indent=2).encode("utf-8")

    # 檔名 ASCII-safe（主機名含特殊字元時避免寫到非預期路徑）；zip 內部維持原 base_name
    safe_base = re.sub(r"[^A-Za-z0-9._-]+", "_", base_name).strip("_") or "h2cpc"
    zip_path = os.path.join(_output_dir(), f"{safe_base}.h2cpc.zip")
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("meta.json",                      meta_json_bytes)
        zf.writestr(f"{base_name}.report.json",   report_json_bytes)
        zf.writestr(f"{base_name}.findings.json", findings_json_bytes)
        zf.writestr(f"{base_name}.report.html",   html_bytes)
        if xlsx_bytes is not None:
            zf.writestr(f"{base_name}.report.xlsx",   xlsx_bytes)

    return zip_path


# ─────────────────────────────────────────────────────────────────────────────
# 主程式
# ─────────────────────────────────────────────────────────────────────────────
def _print(msg):
    """立即刷新輸出，避免 PyInstaller console 緩衝延遲。"""
    print(msg, flush=True)


def main():
    import sys
    # 強制 line-buffered，解決 PyInstaller EXE 黑畫面問題
    try:
        sys.stdout.reconfigure(line_buffering=True)
    except Exception:
        pass

    # UAC 提權（ShellExecute）後 stdin 緩衝區可能殘留換行，清空避免誤讀
    try:
        import msvcrt
        while msvcrt.kbhit():
            msvcrt.getwch()
    except Exception:
        pass

    computer_name = platform.node()
    local_ip      = get_local_ip_address()
    # 檔名加入時間戳，避免重複執行時的覆蓋詢問
    ts        = datetime.datetime.now().strftime("%Y%m%d_%H%M")
    base_name = f"{computer_name}_{local_ip}_{ts}"
    zip_filename = f"{base_name}.h2cpc.zip"

    _print("=" * 56)
    _print(f"  H2C PC 資安健診工具  v{TOOL_VERSION}")
    _print(f"  電腦：{computer_name}   IP：{local_ip}")
    _print("=" * 56)
    _print("")

    _print("[1/17] 取得系統資訊...")
    system_info      = _safe("系統資訊", get_system_info)
    _print("[2/17] 取得 Windows Defender 資訊...")
    defender_info    = _safe("Windows Defender", get_defender_info)
    _print("[3/17] 取得已安裝更新...")
    updates          = _safe("已安裝更新", get_installed_updates)
    _print("[4/17] 取得已安裝程式...")
    programs         = _safe("已安裝程式", get_installed_programs)
    _print("[5/17] 取得使用者帳號...")
    user_accounts    = _safe("使用者帳號", get_local_user_accounts)
    _print("[6/17] 取得密碼原則...")
    password_policy  = _safe("密碼原則", get_password_policy)
    _print("[7/17] 取得網路設定...")
    network_settings = _safe("網路設定", get_network_settings)
    _print("[8/17] 取得啟動項目...")
    startup_items    = _safe("啟動項目", get_startup_items)
    _print("[9/17] 取得排程工作...")
    scheduled_tasks  = _safe("排程工作", get_scheduled_tasks)
    _print("[10/17] 取得執行中程序...")
    processes        = _safe("執行中程序", get_processes)
    _print("[11/17] 計算程序 SHA256 雜湊值 (需要一些時間)...")
    process_hashes   = _safe("程序雜湊", get_process_hashes)
    _print("[12/17] 取得網路連線狀態...")
    netstat          = _safe("網路連線", get_netstat)
    _print("[13/17] 取得防火牆狀態...")
    firewall         = _safe("防火牆狀態", get_firewall_status)
    _print("[14/17] 取得 SMB 設定...")
    smb              = _safe("SMB 設定", get_smb_status)
    _print("[15/17] 取得共用資料夾...")
    shared_folders   = _safe("共用資料夾", get_shared_folders)
    _print("[16/17] 取得稽核原則...")
    audit_policy     = _safe("稽核原則", get_audit_policy)
    _print("[17/17] 讀取 hosts 檔案...")
    hosts_file       = _safe("Hosts 檔案", get_hosts_file)

    report_data = {
        "meta": {
            "tool":          "H2C_PcSecCheck",
            "version":       TOOL_VERSION,
            "schema_ver":    SCHEMA_VERSION,
            "computer_name": computer_name,
            "local_ip":      local_ip,
            "generated_at":  datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        },
        "系統資訊":         system_info,
        "Windows_Defender": defender_info,
        "已安裝更新":       updates,
        "已安裝程式":       programs,
        "使用者帳號":       user_accounts,
        "密碼原則":         password_policy,
        "網路設定":         network_settings,
        "啟動項目":         startup_items,
        "排程工作":         scheduled_tasks,
        "執行中程序":       processes,
        "程序雜湊":         process_hashes,
        "網路連線":         netstat,
        "防火牆狀態":       firewall,
        "SMB狀態":          smb,
        "共用資料夾":       shared_folders,
        "稽核原則":         audit_policy,
        "Hosts檔案":        hosts_file,
    }

    _print("\n[分析] 執行風險評估...")
    findings               = analyze_findings(report_data)
    risk_score, risk_level = calculate_risk(findings)

    _print(f"[分析] 發現 {len(findings)} 個風險項目，等級: {risk_level.upper()} ({risk_score}/100)")

    _print("[打包] 產生 .h2cpc.zip...")
    zip_file = package_zip(
        base_name, report_data, findings, risk_score, risk_level,
        computer_name, local_ip,
    )

    _print("")
    _print("=" * 56)
    _print(f"  完成！輸出：{zip_file}")
    _print(f"  初步風險等級：{risk_level.upper()} ({risk_score}/100)")
    for sev, label in [(4, "Critical"), (3, "High"), (2, "Medium"), (1, "Low"), (0, "Info")]:
        cnt = sum(1 for f in findings if f.get("severity") == sev)
        if cnt:
            _print(f"    {label:8s}: {cnt}")
    _print("=" * 56)
    _print("  請將 .h2cpc.zip 上傳至管理平台或繳交給健診人員")
    _print("=" * 56)


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        print(f"\n[錯誤] {e}", flush=True)
    input("\n按 Enter 鍵關閉視窗...")
