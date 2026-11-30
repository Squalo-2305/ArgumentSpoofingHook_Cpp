# Báo cáo kỹ thuật: Detector 4 lớp phát hiện Process Argument Spoofing

Phiên bản `argspoof 1.0.0` · Ngày 2026-10-31 · Windows 11 build 26200 · Python 3.12.4 (64-bit)
Kỹ thuật được bảo vệ: MITRE ATT&CK **T1564.010** (Hide Artifacts: Process Argument Spoofing). Hệ thống **chỉ phát hiện**, không có mã tạo process bị spoof hay ghi vào bộ nhớ process khác.

---

## 1. Tóm tắt

Detector theo dõi mọi process mới trên máy, lưu lại **command line lúc tạo process** làm mốc (baseline) từ kernel, rồi đối chiếu với **command line đang nằm trong PEB** của process ở nhiều thời điểm. Nếu hai giá trị lệch nhau, đó là dấu hiệu command line đã bị sửa sau khi tạo, đúng điều kỹ thuật T1564.010 làm để qua mặt các công cụ chỉ ghi log lúc tạo process. Ba lớp còn lại (process trông như đang bị suspend, hành vi không khớp command line, bất thường tĩnh) bổ trợ khi kẻ tấn công khôi phục chuỗi giả trước lúc ta đọc, và giúp giảm cảnh báo giả nhờ chấm điểm kết hợp.

Kết quả kiểm thử hiện có (chi tiết ở mục 10):
- 150 unit test đạt (dữ liệu tổng hợp, payload ETW và Sysmon thật làm fixture, đọc PEB thật).
- Selftest đầu-cuối (đối chứng âm tính): đạt toàn bộ kiểm tra, cả khi bật và tắt Sysmon.
- Giám sát thật với hoạt động hằng ngày: 40 giây (5.471 sự kiện) và 60 giây có Sysmon (9.545 sự kiện), đều 0 bị rơi, 0 lỗi, 0 cảnh báo; hai baseline độc lập (kernel logger và Sysmon) khớp nhau trên mọi process lành tính.

**Cập nhật v1.1 (Sysmon):** khi Sysmon đang chạy, detector dùng thêm Sysmon EID 1 làm **baseline thứ hai độc lập** (đối chiếu chéo, phát hiện cả process đã thoát), `OriginalFileName` để bắt binary bị đổi tên, và EID 25 (ProcessTampering). Sysmon là tuỳ chọn: không có thì detector tự hạ cấp và vẫn chạy như v1.0 (mục 9.10–9.12).
- **Chưa xác nhận trên một cuộc tấn công spoofing thật** (cố ý không tạo công cụ tấn công; cần bạn chạy bài test Atomic Red Team trong VM, xem `lab/README.md` và mục 12).

---

## 2. Bối cảnh kỹ thuật

Command line của một process Windows nằm ở user-mode: `PEB → ProcessParameters (RTL_USER_PROCESS_PARAMETERS) → CommandLine (UNICODE_STRING)`. Chính process đó, hoặc process có quyền ghi bộ nhớ vào nó, sửa được vùng này. Nhiều công cụ (Process Explorer, WMI, một số EDR) đọc chuỗi từ PEB nên thấy giá trị tại thời điểm đọc, không nhất thiết là giá trị đã dùng khi tạo. MITRE ghi nhận kỹ thuật này không có biện pháp ngăn chặn hiệu quả bằng kiểm soát phòng ngừa, nên phát hiện là biện pháp chính (DET0045 / AN0126: tìm sự bất nhất giữa command line lúc tạo, trạng thái suspended, và hành vi thực).

Ý tưởng phòng thủ cốt lõi (D3FEND D3-PSA): so sánh command line ở nhiều điểm kiểm tra, trong đó điểm tham chiếu phải đến từ kernel chứ không từ PEB.

---

## 3. Kiến trúc

```
        Windows kernel (ETW)                              Detector (Python, một process)
 ┌──────────────────────────────┐
 │ NT Kernel Logger  (PROCESS)  │──start/end + CommandLine──┐
 │ Kernel-Process (start,image) │──full image path, loads───┤   queue giới hạn 50.000, drop-oldest
 │ Kernel-Network  (connect)    │──behaviour (L3)───────────┼─► [1 worker] ─► DetectionPipeline
 │ Kernel-Audit-API (OpenProc.) │──early handle (L2)────────┤
 │ Sysmon (EID 1, 25) [tuỳ chọn]│──2nd baseline, tampering──┘            │            │
 └──────────────────────────────┘                                    │   ┌────────┴─────────┐
        ▲ flusher thread: ControlTrace(FLUSH) mỗi ~15 ms              │   │ ProcessRegistry  │ (pid, start)
                                                                     │   │ L1 L2 L3 L4      │ → Signal
   PEB reader (ctypes, chỉ-đọc) ◄── checkpoint: resume / 0,5 s / 5 s / theo yêu cầu
                                                                     └─► FusionEngine ─► Alert ─► alerts.jsonl
```

Luồng xử lý:
1. **Process start (NT Kernel Logger, opcode 1)** → tạo `ProcessRecord` với `creation_command_line` và `baseline_source="creation"`. Process đã tồn tại lúc detector khởi động (rundown, opcode 3) bị gắn `baseline_source="rundown"` và **không** được so sánh ở Layer 1, vì command line của chúng có thể đã bị spoof trước đó.
2. Pipeline lên lịch checkpoint Layer 1 và kiểm tra tĩnh Layer 4 (sau 300 ms, để chờ có đường dẫn đầy đủ của image).
3. **Resume** (lần nạp image đầu tiên ngoài exe và ntdll) → chạy checkpoint Layer 1 ngay. Ngoài ra checkpoint theo giờ ở 0,5 s và 5 s sau khi tạo.
4. Mỗi lớp phát `Signal` có trọng số. `FusionEngine` cộng điểm các signal khác loại trong cửa sổ tương quan; đạt ngưỡng thì sinh `Alert`.
5. Khi một lớp khác (L2/L3) phát tín hiệu mới, pipeline chạy thêm một checkpoint theo yêu cầu.
6. **Sysmon EID 1 (nếu có)** đến trước hoặc sau sự kiện START, kể cả khi process đã thoát; pipeline ghép theo pid + thời gian (±5 s), gắn vào record, đối chiếu hai baseline (`L1_BASELINE_DISAGREE`), chạy lại Layer 4 với `OriginalFileName`. Từ lúc đó baseline cho Layer 1 và 3 là giá trị Sysmon (`trusted_command_line`).

Mã thuần logic nằm ngoài `argspoof/sensors/` và không import Win32/ETW, nên test hoàn toàn bằng sự kiện giả, đồng hồ giả và bộ đọc live giả.

---

## 4. Nguồn telemetry (đã kiểm chứng trên máy này)

| Nguồn | Dùng cho | Trường quan trọng / ghi chú đã kiểm chứng |
|---|---|---|
| **NT Kernel Logger** `{9E814AAD-3204-11D2-9A82-006008A86939}`, keyword `0x1` | Baseline command line, parent, stop | Có `CommandLine`, `ImageFileName` (chỉ tên file), `UserSID`. `ProcessId`/`ParentId` là chuỗi **hex**. Event id luôn 0; Start/End/DCStart phân biệt bằng `EventHeader.EventDescriptor.Opcode` (1/2/3). |
| **Microsoft-Windows-Kernel-Process** `{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}` | Resume (image load), đường dẫn image đầy đủ | **ProcessStart của provider này KHÔNG có `CommandLine`** (xác nhận từ cả payload và manifest). `ImageName` là đường dẫn NT (`\Device\HarddiskVolumeN\…`), `ProcessID` thập phân, `CreateTime` chứa ký tự U+200E. Chỉ giữ event id 1 và 5. |
| **Microsoft-Windows-Kernel-Network** `{7DD42A49-5329-4832-8DFD-43D979153A88}` | Layer 3 (mạng) | Giữ id 12/28 (TCPv4/v6 "Connection attempted") và 15/31 ("Connection established"), theo manifest. Địa chỉ loopback bị bỏ. |
| **Microsoft-Windows-Kernel-Audit-API-Calls** `{E02A841C-75A3-4FA7-AFC8-AE09CF9B7F23}` | Layer 2: phát hiện chính của "ai ghi vào PEB" | Id 5 = OpenProcess: `EventHeader.ProcessId` (bên mở), `TargetProcessId`, `DesiredAccess` (thập phân, ví dụ `56` = `0x38` = VM_READ\|VM_WRITE\|VM_OPERATION — đúng mặt nạ mà `WriteProcessMemory` cần). **Không** báo handle mà bên tạo process nhận từ `CreateProcess` (đã kiểm chứng), nên mọi OpenProcess có VM_WRITE ở đây đều do ai đó yêu cầu rõ ràng. Đây là lý do không cần Sysmon EID 10: cùng dữ liệu nhưng không phải parse `CallTrace` ~3,8 KB mỗi sự kiện. |
| Đọc PEB chỉ-đọc (`ctypes`) | Layer 1 | `NtQueryInformationProcess` class 60 cho văn bản; đọc thô `RTL_USER_PROCESS_PARAMETERS` (x64: PEB+0x20 → params; `CommandLine` tại +0x70) để thấy `Length`/`MaximumLength`/`Buffer`. Chỉ mở `PROCESS_QUERY_LIMITED_INFORMATION \| PROCESS_VM_READ`. |

| **Microsoft-Windows-Sysmon** `{5770385F-C22A-43E0-BF4C-06F5698FFBD9}` (Sysmon 15.22, đường dẫn cài tuỳ máy, cấu hình `sysmon\sysmon-argspoof.xml`) | Baseline thứ hai, `OriginalFileName`, tampering | Chỉ giữ id 1 và 25. **EID 1** có `CommandLine` (từ kernel callback), `ParentCommandLine`, `OriginalFileName`, `User`, `IntegrityLevel`, `Hashes`, `ProcessGuid`, `UtcTime` (định dạng `2026-10-31 10:06:33.560`, UTC). **EID 10 cố ý không dùng**: Sysmon có ghi handle mà process cha nhận từ `CreateProcess` (`GrantedAccess 0x1FFFFF`, đã kiểm chứng) nhưng ghi cho **mọi** lần tạo process bình thường, lại kèm `CallTrace` ~3,8 KB mỗi sự kiện; cùng thông tin lấy từ Kernel-Audit-API-Calls rẻ hơn nhiều và sạch nhiễu handle tạo process (mục 4). **EID 25** chưa tạo được mẫu thật (cần hollowing) nên chỉ có fixture tổng hợp. |

Sysmon là **tuỳ chọn**: detector tự kiểm tra driver `SysmonDrv`/`Sysmon64` đang chạy; nếu không, các tín hiệu Sysmon bị tắt kèm cảnh báo. Event 4688 không được dùng.

---

## 5. Bốn lớp phát hiện

Trọng số mặc định nằm trong `detector.json` và chỉnh được mà không sửa code.

| Lớp | Signal (trọng số) | Điều kiện kích hoạt |
|---|---|---|
| **L1** Đối chiếu nhiều checkpoint | `L1_MISMATCH` (70) | Command line sống trong PEB, sau chuẩn hoá, khác baseline tin cậy (giá trị Sysmon nếu có, nếu không thì của NT Kernel Logger). |
| | `L1_BASELINE_DISAGREE` (70) | Hai baseline độc lập (NT Kernel Logger và Sysmon EID 1) khác nhau sau chuẩn hoá: một trong hai bị đọc sau khi command line bị sửa. Phát hiện được cả process **đã thoát** (không còn PEB để đọc). Cần Sysmon. |
| | `L1_LENGTH_TRUNCATED` (40) | `CommandLine.Length` ngắn hơn baseline trong khi `MaximumLength` lớn hơn hẳn (chừa chỗ cho NUL thì không tính). |
| | `L1_BUFFER_MOVED` (30) | `CommandLine.Buffer` trỏ ra ngoài khối `ProcessParameters`. |
| | `L1_EMBEDDED_NUL` (10) | Chuỗi sống chứa NUL thay cho dấu cách mà baseline không có (xem mục 9.5). |
| | `L1_RUNDOWN_CHANGED` (40) | Process đã tồn tại trước khi detector khởi động (không có baseline lúc tạo): chụp PEB ngay khi bắt đầu theo dõi, nếu chuỗi **đổi** sau đó thì báo. Chỉ chứng minh "bị sửa sau khi ta quan sát", không chứng minh baseline đúng. |
| | `L1_UNREADABLE` (0) | Không đọc được (process đã thoát, process được bảo vệ). Chỉ ghi nhận. |
| **L2** Trạng thái suspended | `L2_SUSPENDED_START` (30) | Sau `suspended_process_window_ms` (2 s) process vẫn chỉ có exe + ntdll được nạp (chưa có lần nạp nào sau đó). |
| | `L2_REMOTE_WRITE_EARLY` (50) | Process **cha** mở process con với quyền VM_WRITE (0x20) khi con chưa chạy và trong `suspended_process_window_ms` (2 s) — đúng hình dạng thao tác inject. |
| | `L2_REMOTE_WRITE` (40) | Bất kỳ OpenProcess có VM_WRITE khác trường hợp trên: cha **sau** khi con đã chạy, hoặc process **không phải cha** (injector tách rời). Mỗi process chỉ phát một lần. Trọng số 40: bằng chứng phụ, chưa đủ báo một mình. |
| | `L2_WRITE_SENSITIVE_TARGET` (+20) | Đối tượng nằm trong `sensitive_processes` (cộng cho cả hai trường hợp trên). |
| | `L2_PROCESS_TAMPERING` (60) | Sysmon EID 25: image của process đang chạy bị thay/khoá (process hollowing, herpaderping), thường đi kèm spoofing đối số. Cần Sysmon. |
| **L3** Hành vi không khớp | `L3_NET_UNEXPECTED` (35), `L3_CHILD_SPAWN_UNEXPECTED` (25) | Trong `behavioral_correlation_window_ms` (60 s) process làm việc không có trong hồ sơ (`profiles.json`) ứng với image + command line **lúc tạo**. |
| **L4** Bất thường tĩnh | `L4_BAD_ARGS_FOR_IMAGE` (25), `L4_PARENT_CHILD_ANOMALY` (25) | `svchost.exe` thiếu `-k`; `rundll32.exe` không đối số; binary hệ thống chạy ngoài `System32`; cặp cha-con sai (ví dụ `lsass.exe` không do `wininit.exe` sinh ra). |
| | `L4_IMAGE_MASQUERADE` (40) | Tên file trên đĩa khác `OriginalFileName` trong PE version resource, chỉ xét với binary hệ thống và LOLBin hay bị đổi tên (cmd, powershell, rundll32, regsvr32, mshta, wscript, cscript, conhost, svchost, lsass…). Ví dụ `svchost.exe` thực chất là `PowerShell.EXE`. Cần Sysmon. |

Chuẩn hoá khi so sánh L1: bỏ khoảng trắng thừa ngoài dấu nháy, bỏ nháy quanh `argv0` và so sánh `argv0` không phân biệt hoa thường; **đối số vẫn phân biệt hoa thường** (đổi hoa thường trong đối số là khác biệt thật).

Cơ chế tính điểm (`FusionEngine`): `score = min(100, tổng trọng số các signal khác loại của một process trong cửa sổ tương quan)`; cảnh báo khi `score ≥ alert_threshold` (70) và chỉ cảnh báo lại khi một loại signal mới nâng điểm.
- `L1_MISMATCH` một mình (70) đủ để báo.
- `L2_REMOTE_WRITE` (40) tự nó **không** báo, nhưng nó là signal khác lớp nên cộng dồn: `L2_REMOTE_WRITE` + `L1_MISMATCH` = 100 (chuỗi "có người mở target để ghi" + "chuỗi trong PEB bị sửa"), và nó cũng kích hoạt checkpoint đọc PEB ngay lập tức thay vì chờ timer.
- `L2_SUSPENDED_START` (30) + `L4` (25) = 55: chưa báo.
- `L2_SUSPENDED_START` + `L3_NET_UNEXPECTED` + `L4` = 90: báo.
- `L1_BASELINE_DISAGREE` (70) một mình đủ để báo, kể cả khi process đã thoát. Đây là lựa chọn có chủ đích: hai nguồn kernel độc lập bất đồng là bằng chứng mạnh, và đo thực tế cho thấy chúng khớp trên mọi process lành tính đã thử (hơn 100). Nếu baseline dài hạn (mục 12) cho thấy cảnh báo giả, hạ trọng số trong `detector.json`.

Layer 1 lấy mẫu ở **resume**, 0,5 s, 5 s, khi có signal mới từ lớp khác, và **định kỳ ngẫu nhiên** (`periodic_recheck_ms`
±30%). Resume là điểm quan trọng nhất: lúc đó process vừa bắt đầu chạy nên các đối số thật phải đang nằm trong bộ nhớ.
Checkpoint ngẫu nhiên là để chống chiêu "khôi phục chuỗi gốc ngay trước khi có ai đó đọc PEB": kẻ tấn công không biết
lần đọc tiếp theo rơi vào lúc nào, nên phải giữ chuỗi giả suốt thời gian sống (hoặc chấp nhận rủi ro bị bắt).

---

## 6. Định dạng cảnh báo

`alerts.jsonl`, mỗi dòng một JSON (ví dụ sinh ra từ pipeline với dữ liệu tổng hợp):

```json
{
  "at_utc": "2026-10-31T08:00:00+00:00",
  "pid": 4242,
  "process_start_utc": "2026-10-31T08:00:00+00:00",
  "score": 70,
  "signals": [
    {"id": "L1_MISMATCH", "weight": 70,
     "detail": "creation='powershell.exe -nop' live='powershell.exe -enc AAAA'",
     "at_utc": "2026-10-31T08:00:00+00:00"}
  ],
  "process": {"image": "powershell.exe", "creation_command_line": "powershell.exe -nop",
              "parent_pid": 1000, "baseline_source": "creation", "created_utc": "2026-10-31T08:00:00+00:00"}
}
```

Đọc nhanh bằng PowerShell: `Get-Content alerts.jsonl | ConvertFrom-Json | Format-List`. Với `--signals-out`, mọi signal (kể cả loại chưa đủ điểm báo) được ghi riêng để phục vụ tinh chỉnh.

---

## 7. Cấu hình

`detector.json` (mọi khóa tuỳ chọn; khóa lạ bị từ chối; weights được trộn lên mặc định):

| Khóa | Mặc định | Ý nghĩa |
|---|---|---|
| `suspended_process_window_ms` | 2000 | Thời gian tối đa một process mới "chỉ có exe+ntdll" trước khi bị coi là suspended. (MITRE: `SuspendedProcessWindow`) |
| `behavioral_correlation_window_ms` | 60000 | Cửa sổ tương quan L3 và tuổi thọ signal trong fusion. (`BehavioralCorrelationWindow`) |
| `sensitive_processes` | explorer, lsass, winlogon, services, csrss | Cộng thêm 20 điểm cho L2. (`SensitiveProcesses`) |
| `alert_threshold` | 70 | Ngưỡng cảnh báo (1–100). |
| `weights` | xem mục 5 | Trọng số từng signal id. |
| `checkpoint_delays_ms` | [500, 5000] | Checkpoint theo giờ sau khi tạo. |
| `periodic_recheck_ms` | 120000 | Chu kỳ đọc lại PEB của mọi process đang theo dõi, nhân ngẫu nhiên 0,7–1,3 lần. `0` để tắt. Với process cũ (rundown) đây là cơ chế `L1_RUNDOWN_CHANGED`. |
| `etw_flush_ms` | 15 | Chu kỳ ép flush ETW (xem 9.2). |
| `queue_size` | 50000 | Hàng đợi sự kiện; đầy thì bỏ sự kiện cũ nhất và đếm vào `dropped`. |
| `known_rewriters` | conhost.exe | Thành phần Windows hợp lệ tự sửa command line: chỉ bỏ qua khi image khớp **và** cả hai regex (creation, live) khớp. |
| `sysmon_enabled` | true | Dùng Sysmon EID 1/25 khi driver Sysmon đang chạy; `false` để chạy thuần ETW (như v1.0). |

`argspoof/profiles.json`: danh sách hồ sơ hành vi Layer 3; hồ sơ đầu tiên khớp (image, và `args_regex` so với command line lúc tạo) quyết định. Bản mặc định chỉ có 3 mục thận trọng (svchost không `-k`, conhost, csrss). Cố ý ngắn: Windows 11 có ứng dụng tích hợp (như Notepad mới) dùng mạng hợp lệ nên không nên đoán hồ sơ.

---

## 8. Hướng dẫn sử dụng

Yêu cầu: Windows 10/11 x64, Python 3.12 64-bit, **terminal chạy bằng Administrator** (ETW kernel session và `PROCESS_VM_READ`).

```
cd Detector
python -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
.venv\Scripts\python -m pytest -q          # 150 test
.\run.cmd --selftest                          # kiểm tra đầu-cuối (đối chứng âm tính)
.\run.cmd                                     # chạy phát hiện, cảnh báo ghi vào alerts.jsonl; Ctrl+C để dừng
```

Tuỳ chọn thường dùng:

| Lệnh | Mục đích |
|---|---|
| `.\run.cmd --signals-out signals.jsonl -v` | Ghi và in mọi signal, để tinh chỉnh. |
| `.\run.cmd --duration 60` | Tự dừng sau 60 giây. |
| `.\run.cmd --dump-events --duration 10` | In sự kiện sensor thô (chẩn đoán, không phát hiện). |
| `.\run.cmd --config my.json --profiles my_profiles.json` | Dùng cấu hình riêng. |
| `.\run.cmd --force-stop-kernel-logger` | Dừng session `NT Kernel Logger` đang chạy rồi khởi động lại. |
| `.\run.cmd --status-interval 0` | Tắt dòng trạng thái định kỳ. |

`--selftest` tạo process lành tính (một `ping` sống lâu, 20 `cmd /c exit`, 12 `ping` song song, và một `ping` ở trạng thái `CREATE_SUSPENDED` chuẩn, không ghi gì vào nó) rồi kiểm tra: baseline lấy đúng từ kernel, Layer 2 gắn cờ process suspended, checkpoint chạy, không có `L1_MISMATCH` hay cảnh báo giả, không rơi sự kiện, không lỗi. Khi Sysmon đang chạy, selftest kiểm tra thêm: baseline thứ hai lấy đúng từ Sysmon EID 1 (kèm `OriginalFileName`), hai baseline khớp trên mọi process lành tính (không `L1_BASELINE_DISAGREE`), và không process lành tính nào bị gắn `L4_IMAGE_MASQUERADE`. Nó cũng in độ trễ giao sự kiện và thời gian đọc PEB. Mã thoát 0 = đạt.

Xử lý sự cố:

| Hiện tượng | Nguyên nhân / cách xử lý |
|---|---|
| `ERROR: ETW kernel sessions need Administrator rights` | Mở terminal bằng Administrator. |
| `required ETW session NT Kernel Logger failed to start … WinError 183` | Công cụ khác (xperf, một EDR…) đang giữ session. Dừng nó, hoặc dùng `--force-stop-kernel-logger`. Session mồ côi do chính detector bị kill được nhận ra qua dấu vân tay và tự dọn. |
| `WARNING: degraded layers: ['net'/'audit'/'sysmon']` | Session tuỳ chọn không bật được (hoặc Sysmon không chạy): Layer 3 mạng, bằng chứng phụ của Layer 2, hoặc các tín hiệu Sysmon bị tắt; các lớp còn lại vẫn chạy. |
| `dropped` > 0 trong dòng trạng thái | Hàng đợi đầy; xem mục 11 về thông lượng. |

Lưu ý vận hành: session ETW tồn tại độc lập với process. Nếu detector bị kill cứng, session `NT Kernel Logger` còn sót; lần chạy sau tự dọn (hoặc `logman stop "NT Kernel Logger" -ets`).

**Sysmon** (trên máy kiểm chứng: service `Sysmon64` + driver `SysmonDrv`, cấu hình `sysmon\sysmon-argspoof.xml` chỉ giữ EID 1 và 25):

| Việc | Lệnh (terminal Administrator) |
|---|---|
| Cài | `Sysmon64.exe -accepteula -i sysmon\sysmon-argspoof.xml` (chạy trong thư mục `Detector`) |
| Đổi cấu hình | `Sysmon64.exe -c sysmon\sysmon-argspoof.xml` |
| Kiểm tra | `Get-Service Sysmon64,SysmonDrv` |
| **Gỡ hoàn toàn** | `Sysmon64.exe -u force` |

Sysmon cũng ghi vào Event Log (`Microsoft-Windows-Sysmon/Operational`) nên tốn thêm một ít ổ đĩa; với cấu hình tối thiểu này chỉ có EID 1 và 25. Muốn chạy detector thuần ETW: đặt `"sysmon_enabled": false`.

---

## 9. Phát hiện trong quá trình triển khai (điểm khác với kế hoạch ban đầu)

Mỗi mục dưới đây là một vấn đề **được đo/quan sát trên máy thật** và cách xử lý.

1. **Kernel-Process không có `CommandLine`.** Kế hoạch ban đầu lấy baseline từ đây. Chuyển sang NT Kernel Logger (có `CommandLine`).
2. **Độ trễ giao sự kiện ETW mặc định ≈ 1,6 giây** (sự kiện kẹt trong buffer; ban đầu thấy 0 sự kiện trong 2,5 giây đầu). Thêm luồng gọi `ControlTrace(FLUSH)` mỗi ~15 ms và buffer nhỏ 64 KB: độ trễ còn ~35 ms trong thử nghiệm riêng. Đây là điều kiện sống còn cho Layer 1 vì process có thể kết thúc trước khi ta kịp đọc.
3. **Lọc event-id trước khi phân tích.** Không lọc: hàng đợi sâu tới 5.270 sự kiện, độ trễ image-load trung vị 960 ms (tối đa 1,7 s), nên sự kiện resume đến sau cả sự kiện stop của process và bị mất. Với `event_id_filters` (Kernel-Process {1,5}; Network {12,15,28,31}; Audit {5}): độ sâu tối đa 983, độ trễ trung vị 160 ms, số sự kiện xử lý giảm ~một nửa; số checkpoint resume mỗi lần selftest tăng từ 5–8 lên 22–25.
4. **Thứ tự sự kiện giữa các session không cố định**, và dấu thời gian của sự kiện START trễ hơn các lần nạp image vài ms (START được ghi khi thread đầu tiên khởi động). Pipeline do đó ghi nhớ resume đến trước START ("resume deferred") và chạy checkpoint khi START tới; chỉ coi record là của chủ cũ của pid nếu nó mới hơn sự kiện hơn 2 giây.
5. **Thành phần Windows hợp lệ tự sửa command line của chính nó** (bắt được bởi chính selftest, đây cũng là bằng chứng cơ chế so sánh phát hiện được thay đổi thật sau khi tạo):
   - `wmiprvse.exe -Embedding`: dấu cách trước `-Embedding` bị thay bằng ký tự NUL. Xử lý: coi NUL như khoảng trắng khi so sánh và phát `L1_EMBEDDED_NUL` (10 điểm). Nếu sau khi quy NUL về khoảng trắng mà nội dung vẫn khác thì vẫn là `L1_MISMATCH`.
   - `conhost.exe 0xffffffff -ForceV1` → `conhost.exe 0x4`. Xử lý: cơ chế `known_rewriters` (image + hai regex phải cùng khớp, nên `conhost` với đối số khác vẫn báo).
6. **Session ETW mồ côi** khi detector bị kill: nhận diện bằng dấu vân tay (buffer 64 KB, chỉ cờ process, real-time, không file log) và tự dừng; session của công cụ khác không bị đụng tới.
7. **Layer 2 thiết kế lại.** Handle mà bên tạo process nhận từ `CreateProcess` không sinh sự kiện OpenProcess, nên dấu hiệu chính là "process vẫn chỉ có exe+ntdll sau cửa sổ"; OpenProcess với VM_WRITE ban đầu chỉ là bằng chứng phụ **của process cha, trong 2 s** (xem mục 14 để biết vì sao điều đó đã thay đổi). Đã kiểm chứng tín hiệu chính bằng process `CREATE_SUSPENDED` lành tính (selftest).
8. **Đọc PEB cho process 32-bit (WoW64):** trả về văn bản nhưng bỏ các kiểm tra trường thô (kế hoạch ban đầu là trả lỗi).
9. Thêm `--selftest`, `--dump-events`, bộ đếm chẩn đoán trong `pipeline.stats`, và test fixture lấy từ payload ETW thật.

**Bổ sung v1.1 (tích hợp Sysmon, tất cả đo trên máy thật):**

10. **Sysmon EID 10 không dùng được làm bằng chứng spoofing.** Thăm dò cho thấy Sysmon *có* ghi lại handle mà process cha nhận từ `CreateProcess` (nguồn: process cha, đích: process con, `GrantedAccess 0x1FFFFF`, `CallTrace` chỉ có offset), tức lấp được điểm mù mà `Kernel-Audit-API-Calls` có. Nhưng nó xuất hiện cho **mọi** lần tạo process bình thường: ánh xạ vào Layer 2 sẽ sinh `L2_REMOTE_WRITE_EARLY` giả cho từng process mới. Vì vậy EID 10 bị bỏ khỏi cấu hình Sysmon và khỏi detector. Việc ghi bộ nhớ qua handle tạo process vẫn không có sự kiện nào quan sát được ngoài ETW Threat-Intelligence (cần PPL).
11. **Baseline thứ hai và đối chiếu chéo.** Sysmon EID 1 lấy `CommandLine` từ một kernel callback độc lập với NT Kernel Logger. `L1_BASELINE_DISAGREE` bắt trường hợp một trong hai nguồn bị đọc sau khi command line bị sửa, và **hoạt động cả với process đã thoát** (Sysmon thường đến muộn hơn, pipeline ghép bằng pid + thời gian qua `registry.get_near`, kể cả record đã stopped). Baseline dùng cho Layer 1 và 3 là giá trị Sysmon khi có (`trusted_command_line`). Đo thực tế: 0 bất đồng trên tất cả process lành tính đã thử (selftest 35 process/lần, giám sát 60 s).
12. **`OriginalFileName` và `ProcessTampering`.** `L4_IMAGE_MASQUERADE` so tên file trên đĩa với `OriginalFileName` trong PE (chỉ với binary hệ thống và LOLBin hay bị đổi tên, để tránh nhiễu từ phần mềm bình thường đổi tên file). `L2_PROCESS_TAMPERING` dùng EID 25; mẫu thật chưa tạo được nên chỉ có fixture tổng hợp (đánh dấu `_SYNTHETIC`). Alert nay kèm `user`, `integrity`, `hashes`, `original_file_name`, `parent_command_line`, `sysmon_command_line`.
13. **Chi phí của Sysmon.** Thêm session Sysmon làm tăng chi phí phân tích TDH bằng Python (EID 1 có ~25 trường). Trong bài stress của selftest (33 process trong ~3 s) số checkpoint resume giảm từ ~21–22 (tắt Sysmon) xuống ~11–23 (bật), độ trễ giao START trung vị 93–186 ms (tắt: 94–119 ms); chênh lệch nằm trong biên nhiễu giữa các lần chạy nhưng có xu hướng xấu đi nhẹ. Giám sát thật với hoạt động bình thường không rơi sự kiện nào.

**Bổ sung v1.2 (đo bằng payload thật trong `lab/`, 26/11/2026):**

14. **Điểm mù "chỉ thấy cha, chỉ trong 2 s" của Layer 2 đã bỏ.** Sau khi biết chắc `Kernel-Audit-API-Calls` *không* báo handle `CreateProcess` (mục 7), mọi OpenProcess có VM_WRITE ở đây đều là yêu cầu ghi tường minh. Vì thế mở rộng thành hai tín hiệu: `L2_REMOTE_WRITE_EARLY` (50) khi **cha** mở **trước khi con chạy**, và `L2_REMOTE_WRITE` (40) cho mọi trường hợp còn lại — cha sau khi con chạy, hoặc process **không phải cha**. Trọng số 40 không đủ báo một mình, nhưng cộng với `L1_MISMATCH` (70) thành 100, và nó kích hoạt checkpoint đọc PEB ngay. Đây là lý do **không cần** bật Sysmon EID 10: cùng dữ liệu, không phải parse `CallTrace` ~3,8 KB/sự kiện.
15. **Audit session có thể giao trước sự kiện START của kernel logger.** Lần chạy lab đầu tiên mất `L2_REMOTE_WRITE_EARLY`: payload mở handle ~1 ms sau khi tạo process, nên sự kiện audit đến khi registry **chưa** có record của pid và bị bỏ. Xử lý: hàng đợi `_pending_open` (tối đa 8 sự kiện/pid, dọn sau 10 s) và replay khi record xuất hiện, ghép theo pid ±5 s — cùng cơ chế đã dùng cho resume và Sysmon.
16. **Phân loại "trước khi chạy" phải dùng đồng hồ sự kiện, không phải thứ tự giao.** Hai session độc lập đến theo thứ tự ngẫu nhiên, nên `Layer 2` so `resumed_at <= e.at_utc` thay vì "image-load đã xử lý chưa". Không có bước này, cùng một vụ tấn công lúc ra `EARLY` lúc ra `REMOTE_WRITE` tuỳ máy.
17. **Bài học về loại test:** lỗi 15+16 chỉ lộ ra khi chạy payload thật có ETW thật; toàn bộ 171 test offline vẫn xanh. Test end-to-end đáng giá đúng ở chỗ đó.

---

## 10. Kết quả kiểm thử

| Hạng mục | Kết quả |
|---|---|
| Unit test | **171/171 đạt** (cấu hình, registry, 4 lớp, fusion, pipeline, parse với fixture ETW và Sysmon thật, đọc PEB thật, dispatch sensor, CLI) + 4 test end-to-end chỉ chạy khi đặt `ARGSPOOF_LAB=1` (skip mặc định) |
| Test payload thật (không cần admin) | `lab/peb_overwrite.py` tạo process con suspended rồi sửa `CommandLine` trong PEB trước khi resume; test xác nhận detector đọc ra chuỗi giả và `Length` bị rút ngắn đúng như kỹ thuật thật. Đây là lần đầu kỹ thuật được thực thi trong repo thay vì mô phỏng bằng sự kiện tổng hợp. |
| Test true-positive end-to-end (elevated) | **6/6 PASS, 26/11/2026, 15,4 s** trên Windows 11: `L1_MISMATCH` (70) khi ghi đè chuỗi, `L1_LENGTH_TRUNCATED` (40) khi chỉ rút `Length`, `L2_SUSPENDED_START` (30) khi process bị treo không resume, `L2_REMOTE_WRITE_EARLY` (50) khi chính process cha mở handle VM_WRITE vào con trước khi con chạy, và `L2_REMOTE_WRITE` (40) khi ghi **sau** khi con đã chạy (không có pha suspended). Đây là cảnh báo **true positive đầu tiên** của detector trên kỹ thuật thật, không phải sự kiện tổng hợp. |
| Selftest không Sysmon (4 lần liên tiếp sau các sửa lỗi) | Tất cả kiểm tra PASS: baseline đúng từ kernel; Layer 2 gắn cờ process suspended lành tính; 22–25 checkpoint resume; không `L1_MISMATCH` giả; không cảnh báo giả; không rơi sự kiện; không lỗi dispatch |
| Selftest có Sysmon (nhiều lần) | Tất cả PASS, thêm: baseline Sysmon đúng; 35/35 process lành tính có hai baseline khớp (0 `L1_BASELINE_DISAGREE`); 0 `L4_IMAGE_MASQUERADE` giả; 11–23 checkpoint resume |
| Độ trễ giao sự kiện START tới detector | không Sysmon: trung vị 33–119 ms, p95 175–273 ms; có Sysmon: trung vị 93–186 ms, p95 233–348 ms, tối đa quan sát 1,6 s (một lần) |
| Thời gian đọc PEB (checkpoint resume) | trung vị 0,1–0,2 ms, p95 ≤ 0,5 ms |
| Giám sát thật 40 s (notepad, PowerShell, cmd, nslookup, curl, calc), không Sysmon | 5.471 sự kiện, 0 rơi, 0 lỗi, **0 signal, 0 cảnh báo**; không còn session ETW sót |
| Giám sát thật 60 s **có Sysmon** (thêm ipconfig, tasklist, whoami, schtasks, reg, sc, Get-CimInstance, calc, notepad, curl, nslookup) | 9.545 sự kiện, 0 rơi, 0 lỗi, **0 cảnh báo**; chỉ 2 tín hiệu `L1_UNREADABLE` (trọng số 0); không có `L1_BASELINE_DISAGREE` hay `L4_IMAGE_MASQUERADE` |
| Thông lượng ETW (đo riêng, trước khi lọc) | 300/300 sự kiện ProcessStart được giao khi tạo 300 process + 1.500 kết nối; ~1.600 sự kiện/giây |

**Đã kiểm chứng (26/11/2026, 6/6 PASS, 15,4 s):** true positive trên kỹ thuật thật, do payload trong `lab/peb_overwrite.py`
thực thi (`CreateProcess` suspended → ghi `CommandLine` trong PEB → `ResumeThread`, và biến thể ghi **sau** khi process
đã chạy). Đường phát hiện đã được xác nhận ở cả ba tầng: chuỗi trong PEB (`L1_MISMATCH`), trường `Length` thô
(`L1_LENGTH_TRUNCATED`), và bản thân **cú ghi** qua kernel audit (`L2_REMOTE_WRITE_EARLY`/`L2_REMOTE_WRITE`).

Lưu ý phạm vi: payload tự viết, chưa đối chiếu với mẫu malware thật hay Atomic Red Team; phép thử này cũng là bằng
chứng cho R1 (mục 11.1) — baseline của NT Kernel Logger giữ nguyên chuỗi gốc dù PEB đã bị sửa trước khi sự kiện được
giao tới detector, tức giá trị baseline được chụp lúc tạo chứ không phải đọc lại bộ nhớ lúc phát sự kiện. Lần chạy
đầu của bộ test này **fail** đúng một trường hợp và phơi ra hai race thật (mục 9, điểm 15–17): đó là lý do bộ test
end-to-end tồn tại, vì 171 test offline không phát hiện được.

Các cảnh báo thật mà selftest từng sinh ra trước khi xử lý (wmiprvse, conhost) là hành vi lành tính, đã xử lý bằng
`known_rewriters` và checkpoint NUL.

---

## 11. Giới hạn đã biết

1. **R1 (đã có bằng chứng ủng hộ, 26/11/2026): `CommandLine` của NT Kernel Logger là giá trị được chụp lúc tạo, không phải đọc lại bộ nhớ lúc phát sự kiện.** Trong `tests/test_lab_true_positive.py`, chuỗi trong PEB bị ghi đè khi process còn suspended, tức *trước* khi bất kỳ sự kiện nào được giao tới detector; `L1_MISMATCH` vẫn bật, nghĩa là baseline vẫn là chuỗi gốc. Nếu nguồn sự kiện đọc bộ nhớ lúc phát thì baseline đã bằng chuỗi giả và không có cảnh báo. Với Sysmon, đối chiếu chéo giảm rủi ro tương tự. Chưa kiểm chứng: hành vi với `NtCreateUserProcess`/API tạo process kiểu mới và với đường CreateProcess có callback đến muộn (ghi chú tìm kiếm trước đây cho rằng notify chỉ bắn khi thread đầu tiên được tạo).
2. **Process sống rất ngắn (dưới khoảng 100 ms)** thường đã thoát trước khi sự kiện tới; chỉ có baseline, không đọc được PEB (ghi nhận bằng `checkpoint_skipped_stopped`).
3. Kẻ tấn công **khôi phục chuỗi giả trước lúc ta đọc** thì L1 bỏ sót; giảm thiểu bằng resume + checkpoint ngẫu nhiên (±30% quanh 120 s, mỗi process) + L2/L3/L4, không loại bỏ hoàn toàn. Chi phí cho kẻ tấn công tăng từ "khôi phục đúng 2 thời điểm cố định" lên "khôi phục ngay trước mọi lần đọc không biết trước".
4. Command line giả được truyền **ngay lúc tạo** (không sửa sau) không bị L1/L2 phát hiện; chỉ L3/L4 hỗ trợ một phần.
5. Process được bảo vệ (PPL) không đọc được PEB (`L1_UNREADABLE`).
6. Handle mà `CreateProcess` trả về vẫn không quan sát được (provider audit không báo) — đúng như thiết kế, vì nó không phải một yêu cầu ghi rõ ràng. Nhưng **mọi** OpenProcess có VM_WRITE tường minh đều sinh signal, kể cả từ process không phải cha hoặc sau cửa sổ suspended (`L2_REMOTE_WRITE`, 40) — điểm mù "chỉ thấy cha, chỉ trong 2 s" đã vá ngày 26/11/2026. Nếu session `Kernel-Audit-API-Calls` không khởi động được, cả `L2_REMOTE_WRITE_EARLY` lẫn `L2_REMOTE_WRITE` vắng mặt (có cảnh báo degraded lúc start). Giả định "chỉ exe+ntdll" cho WoW64 (wow64.dll…) chưa kiểm chứng.
7. Process hợp lệ tạo ở trạng thái suspended (debugger, một số bộ cài) sinh `L2_SUSPENDED_START` (30 điểm, không đủ báo một mình).
8. Python: thông lượng ~1.000–3.000 sự kiện/giây; máy chủ rất bận chưa thử nghiệm. Session `NT Kernel Logger` là duy nhất toàn hệ thống nên có thể xung đột với công cụ khác.
9. Chỉ thử trên Windows 11 build 26200; Windows 10 và các build khác chưa thử.
10. Các tín hiệu Sysmon phụ thuộc Sysmon đang chạy; kẻ tấn công có quyền admin có thể dừng/gỡ Sysmon (detector sẽ tự hạ cấp và chỉ cảnh báo lúc khởi động, chưa giám sát việc Sysmon bị tắt giữa chừng). `L2_PROCESS_TAMPERING` chưa có mẫu thật. `L4_IMAGE_MASQUERADE` chỉ xét danh sách binary cố định.

---

## 12. Cần bạn bổ sung / quyết định

| # | Việc | Vì sao |
|---|---|---|
| 1 | ~~Chạy `tests/test_lab_true_positive.py`~~ — **đã xong 26/11/2026 (6/6 PASS)**, gồm cả bắt cú ghi vào PEB. Còn lại: **chạy Atomic Red Team T1564.010 trong VM cô lập** bằng một mẫu thật trong VM cô lập | Payload tự viết đã xác nhận đường phát hiện đúng; Atomic/mẫu thật để kiểm tra các biến thể ngoài `Overwrite_PEB`/`Change_length_Arg` và phát hiện trường hợp R1 nêu ở mục 11.1 chưa phủ |
| 2 | Chạy baseline 24 giờ trên máy đại diện (trình duyệt, IDE, bộ cài, debugger) và gửi `signals.jsonl` | Để bổ sung `known_rewriters`, hồ sơ L3 và tinh chỉnh trọng số theo môi trường thật. |
| 3 | Cho biết **danh sách process quan trọng** cần giám sát chặt và môi trường triển khai (server/workstation, có EDR/Sysmon sẵn không) | Điều chỉnh `sensitive_processes`, hồ sơ L3, và kiểm tra xung đột `NT Kernel Logger` với EDR. |
| 4 | Chọn nơi gửi cảnh báo (SIEM, Windows Event Log, Syslog, webhook) | Hiện chỉ có `alerts.jsonl`. |
| 5 | Chọn cách chạy thường trực (Task Scheduler/Service chạy SYSTEM, có thể đóng gói exe) | Hiện chạy bằng dòng lệnh. |
| 6 | Quyết định **giữ hay gỡ Sysmon** trên máy này, và nếu triển khai ở máy khác thì cài Sysmon với `sysmon\sysmon-argspoof.xml` | Đã cài trên máy này (theo lựa chọn của bạn). Gỡ bằng `Sysmon64.exe -u force`. Không có Sysmon thì mất baseline thứ hai, `OriginalFileName` và tampering. |
| 6b | (Tuỳ chọn) Giám sát việc Sysmon bị dừng giữa chừng và bật audit 4688 làm nguồn baseline thứ ba | Hiện chỉ kiểm tra Sysmon lúc khởi động. |
| 7 | (Tuỳ chọn, nặng) Kernel driver (`PsSetCreateProcessNotifyRoutineEx`) hoặc ETW Threat-Intelligence | Cần WDK, ký driver / PPL; sẽ bảo đảm baseline thật sự lúc tạo và thấy việc ghi bộ nhớ từ xa. |
| 8 | Cho biết các phiên bản Windows cần hỗ trợ | Hiện chỉ kiểm chứng Windows 11 build 26200. |

---

## 13. Hướng phát triển

- Nguồn baseline thứ ba (Security 4688) và giám sát Sysmon bị dừng giữa chừng.
- Mẫu thật cho `L2_PROCESS_TAMPERING` trong lab (bài test hollowing/herpaderping công khai).
- Bộ hồ sơ hành vi L3 tự học từ baseline (có kiểm duyệt của người).
- Kiểm tra thêm hành vi file/registry cho L3.
- Đóng gói chạy như dịch vụ, xuất cảnh báo tới SIEM.
- Chuyển sensor sang C++ (Visual Studio 2022 đã có sẵn) nếu đo được Python không đủ thông lượng ở môi trường đích.

---

## 14. Cấu trúc thư mục

```
Detector/
  README.md  BAO_CAO_KY_THUAT.md  requirements.txt  detector.json  .\run.cmd  pytest.ini
  argspoof/
    models.py config.py registry.py fusion.py pipeline.py cli.py profiles.json
    layers/  l1_checkpoint.py  l2_suspended.py  l3_behavior.py  l4_static.py
    sensors/ parse.py  peb_reader.py  etw_sensor.py      (chỉ phần này chạm Windows)
  sysmon/    sysmon-argspoof.xml  cấu hình Sysmon tối thiểu (EID 1, 25)
  tests/     175 test (171 hermetic + 4 end-to-end cần admin) + fixtures/ (payload ETW và Sysmon thật đã ẩn danh;
             1 fixture tổng hợp ghi rõ _SYNTHETIC)
  lab/       peb_overwrite.py  payload ctypes: sửa CommandLine trong PEB của process con suspended
             README.md         cách chạy payload và 4 test end-to-end
  docs/PLAN.md       kế hoạch gốc (giữ để truy vết)
```

Tham khảo: [MITRE T1564.010](https://attack.mitre.org/techniques/T1564/010), [DET0045](https://attack.mitre.org/detectionstrategies/DET0045/), [maldev notes](https://oioio-space.github.io/maldev/techniques/injection/process-arg-spoofing.html), [Security Scientist T1036.011](https://www.securityscientist.net/blog/12-questions-and-answers-about-overwrite-process-arguments-t1036-011/), [Origin HQ: process preluding](https://www.originhq.com/research/process-preluding) (hai nguồn cuối chỉ đọc qua tóm tắt tìm kiếm).
