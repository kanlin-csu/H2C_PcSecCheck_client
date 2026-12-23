# Changelog

格式依 [Keep a Changelog](https://keepachangelog.com/zh-TW/1.1.0/)。本 repo 於 2026-12-07 以 v2.3.1 的內容重新建立，只保留目前版本的原始碼；先前的提交歷史與開發紀錄不在此 repo。
編譯好的 `H2C_PcSecCheck.exe` 不再放進 repo，改由 [Releases](https://github.com/kanlin-csu/H2C_PcSecCheck_client/releases) 提供（附 SHA-256）。

## [2.3.4] — 2026-12-23

### Fixed
- **Defender 排除項：管理員身分下沒有排除項時被當成一筆「None」排除項**。Defender 此時回傳字串 `"None"` 而非空陣列，
  實機（管理員、新版 exe）上傳 VANS 後才發現。現在 `"None"` 視為無排除項。不影響 finding 判定（`None` 不是風險路徑），
  但會在 VANS 存入假的排除項。2.3.3 只在本機建置，未發行，請直接用 2.3.4。

## [2.3.3] — 2026-12-23

### Added
- **Windows：系統安全中心（SecurityCenter2）防毒清單**，放在 `Windows_Defender[0].SecurityCenterAV`。每個產品記名稱、是否開啟、病毒碼是否最新（由 `productState` 解碼）、執行檔版本、是否殘留。
  - **殘留註冊**：系統安全中心不會清掉已解除安裝的產品（實測同一產品有 5 筆舊註冊），以報告用執行檔是否還在磁碟上判定，標為殘留；以 (名稱, 執行檔) 去重。
  - 判定：任一防毒作用中就不判停用（例：Defender 關閉、CrowdStrike 運作中屬正常）；有第三方防毒但全部停用 → High；唯一作用中的第三方病毒碼過期 → Medium；殘留 → Info（不計分）。
  - 版本取自執行檔的檔案版本，**不是病毒碼日期**（系統安全中心沒有這個欄位）。
  - Windows Server 沒有此命名空間：欄位省略，視為無法取得，不判違規。

### Tests
- 新增 7 組（狀態碼解碼、殘留與去重、Defender 關閉＋第三方運作中、全部停用、殘留不參與判定、唯一第三方病毒碼過期、欄位缺失）。已在實機驗證：5 筆 Sophos 殘留去重為 1 筆並標為殘留，CrowdStrike 版本正確取得。

## [2.3.2] — 2026-12-23

> 2.3.2 只推上 repo，exe 未發行；請直接使用 2.3.3。

### Added
- **Windows：Defender 掃描時間**。`Get-MpComputerStatus` 新增 `FullScanEndTime`、`QuickScanEndTime`、`FullScanAge`、`QuickScanAge`（欄位沿用 Defender 原名，供 TACCST 表六「完整掃描日期」與「未定期全掃」判定）。時間統一為 `YYYY-MM-DD HH:MM:SS`，從未掃描為空字串；Age 原樣保留（4294967295 = 從未）。
- **Windows：Defender 排除項、Tamper Protection、雲端防護**。新增 `ExclusionPath` / `ExclusionExtension` / `ExclusionProcess`（完整內容）、`IsTamperProtected`、`MAPSReporting`、`CloudBlockLevel`。
  - 高風險排除項 → High：整個磁碟機、Temp / Downloads / AppData / 桌面 / 使用者目錄、可執行副檔名（exe、dll、ps1…）、常被濫用的程序（powershell、mshta…）。
  - 非系統管理員執行時 Defender 不提供排除項 → 記 `ExclusionsAvailable=False`，不判違規。
  - Tamper 未啟用 → Medium、MAPS 關閉 → Low，僅在無第三方防毒且欄位存在時判定。

### Tests
- `tests/test_win_pure.py` 新增 4 組（掃描時間正規化、1601 哨兵與無法解析值、風險排除項判定 15 例、非管理員排除項不判違規、Defender 額外 finding）。
- 已在一台非系統管理員的 Windows 11 上實跑 `get_defender_info()`：新欄位輸出正確，排除項標為無法取得。**系統管理員身分下的排除項內容尚未實測。**

### Build
- `dist/H2C_PcSecCheck.exe` 已以 Python 3.10 + PyInstaller 6.18.0 重建（版本資訊 2.3.2.0）；SHA-256 `4a29491d15c32162398eb142eb1c4f940470e2125c8ec2bb91b23cb5e8e2f8e0`。exe 本身尚未完整跑過一次掃描。

## [2.3.1] — 2026-12-02

### Security
- **Windows：修正掃描工具自我排除可被檔名偽造繞過**。原本程序名稱只要含 `h2c_pcseccheck`
  就跳過「程序執行於可疑路徑」檢查，惡意程式取名 `h2c_pcseccheck_xxx.exe` 放在 Temp / Downloads
  即可不被標示。現在只以 PID 判定（`_self_pid_set()`）：自身 PID，以及執行路徑與自身相同的父程序
  （onefile 的 bootloader 母程序）。父程序若是其他程式（啟動本工具的 shell / launcher）不再一併豁免。

### Tests
- `tests/test_win_pure.py` 新增 5 項（檔名偽造仍被標示、onefile 母子程序、無關父程序、改名 exe、自身不誤報）。

### Build
- `dist/H2C_PcSecCheck.exe` 已以 Python 3.10.11 + PyInstaller 6.18.0 重建（版本資訊 2.3.1.0）。

## [2.3.0] — 2026-11-30

### Added
- **Windows：新增「排程工作」收集與分析**（MITRE ATT&CK T1053.005）。原本只收 Registry Run 與啟動資料夾，惡意程式常用的工作排程器完全是盲區。
  - 新收集器 `get_scheduled_tasks()`：路徑、狀態、執行身分、權限等級、觸發條件、作者、是否隱藏、Exec / COM 動作；HTML、XLSX、`report.json` 新增「排程工作」區段。
  - `\Microsoft\` 內建排程（約 200 個）降噪：只保留執行檔不在 `C:\Windows`、`Program Files` 的，或命令含下載 / 編碼特徵的（攻擊者常偽裝成 Microsoft 路徑）。
  - 讀取 `TaskCache\Tree` 偵測**刪除 SD 的隱藏排程**（Tarrask 手法，Get-ScheduledTask 看不到）→ Critical。
  - 規則：沿用啟動項目規則（可疑路徑、`-enc`、`IEX`）；LOLBin（powershell / mshta / certutil…）搭配 URL / 下載特徵 → High；非 Microsoft 隱藏排程 → Info（不計分）。
- **Linux：排程收集補強**（併入既有「啟動服務與排程」）。
  - systemd timer：列出所有 timer 並解析其觸發 service 的 `ExecStart`（原本只有路徑、無命令可分析）；另掃使用者層級 `~/.config/systemd/user/*.timer`。
  - `/etc/crontab`、`/etc/cron.d/*` 改為逐行列出內容（原本只列檔名，惡意命令無法被規則比對）。
  - 各使用者 crontab：讀 `/var/spool/cron/{crontabs,tabs,}`（原本只有 root 的 `crontab -l`）；非 root 執行時退回 `crontab -l`。
  - at 工作：`/var/spool/cron/atjobs`、`/var/spool/at`，擷取實際命令。

### Changed
- Windows 收集步驟由 16 步變 17 步（第 9 步為排程工作）。Linux 腳本版本 2.1.0。
- `version.txt` 的 exe 版本資訊同步為 2.3.0（原本停在 2.0.0）。

### Tests
- 新增 `tests/test_win_schtasks.py`（9 項）、`tests/test_linux_schedule.py`（6 項）。

## [2.2.0] — 2026-11-25

計分公式見 README「風險評分」；server 端對應 H2C_VANS v0.3.1。

### Changed
- 風險計分改為 scoring v2，與 VANS 共用 `h2c_scoring.py`（Windows / Linux / macOS 皆委派）：
  基礎分 40/20/8/2/0、啟發式類別降權（0.6 / 0.8）、同類 0.5 遞減、`100 × (1 − e^(−R/50))` 飽和、
  等級依最高嚴重度上下限約束（沒有 Critical 不會顯示 critical）。pilot 6 台由全部 100/critical
  分散為 1 critical / 3 high / 2 medium。
- 報告與 console 的分數標示為「初步評分」，正式分數以 VANS 為準；`meta.json` 新增 `scoring_ver: 2`。
- 無任何 finding 時等級為 `info`（原為 `low`）。
- Linux / macOS 腳本執行時需與 `h2c_scoring.py` 放在同一目錄。

### Fixed
- 計分不重複套用 EPSS 嚴重度升級（與 VANS 共用模組的修正；client 本機 finding 無 EPSS，不影響分數）。

### Tests
- 新增 `tests/test_scoring.py`（23 項，與 VANS 同一份）與去識別化 pilot fixture；更新 `tests/test_win_pure.py` 計分期望值。

### 待辦
- `dist/H2C_PcSecCheck.exe` 尚未重建，需在 Windows 上執行 `pyinstaller H2C_PcSecCheck.spec --noconfirm` 後提交。
