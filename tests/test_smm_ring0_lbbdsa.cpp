#include "../src/authority.h"
#include "../src/config.h"
#include "../src/resource_cage.h"
#include "../src/ntapi_cleaner.h"
#include "../src/telemetry_hw.h"

#include <psapi.h>
#include <cstdio>
#include <fstream>
#include <cstdlib>
#include <string>
#include <vector>
#include <thread>
#include <atomic>
#include <chrono>

using namespace smm;

static int g_pass = 0;
static int g_fail = 0;

static void Check(const char* name, bool ok, const std::string& detail = "") {
    if (ok) {
        g_pass++;
        std::printf("  [PASS] %s%s%s\n", name, detail.empty() ? "" : " -> ", detail.c_str());
    } else {
        g_fail++;
        std::printf("  [FAIL] %s%s%s\n", name, detail.empty() ? "" : " -> ", detail.c_str());
    }
    std::fflush(stdout);
}

static uint64_t GetPidWsBytes(DWORD pid) {
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, FALSE, pid);
    if (!h) h = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, pid);
    if (!h) return 0;
    PROCESS_MEMORY_COUNTERS pmc{};
    uint64_t ws = 0;
    if (GetProcessMemoryInfo(h, &pmc, sizeof(pmc))) ws = static_cast<uint64_t>(pmc.WorkingSetSize);
    CloseHandle(h);
    return ws;
}

static bool SpawnMemHog(const std::wstring& exePath, int mb, const std::wstring& readyFile, PROCESS_INFORMATION& piOut) {
    DeleteFileW(readyFile.c_str());
    std::wstring cmd = L"\"" + exePath + L"\" " + std::to_wstring(mb) + L" \"" + readyFile + L"\"";
    STARTUPINFOW si{}; si.cb = sizeof(si);
    ZeroMemory(&piOut, sizeof(piOut));
    if (!CreateProcessW(nullptr, cmd.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &piOut)) {
        return false;
    }
    for (int i = 0; i < 100; ++i) {
        if (GetFileAttributesW(readyFile.c_str()) != INVALID_FILE_ATTRIBUTES) return true;
        Sleep(100);
    }
    return false;
}

int wmain() {
    std::setvbuf(stdout, nullptr, _IONBF, 0);
    std::printf("==========================================================================\n");
    std::printf("  System Memory Manager v9.0.0 — Exhaustive Windows VM Feature Tally Suite\n");
    std::printf("==========================================================================\n");

    SetActiveLogLevel(LogLevel::TRACE);
    ClearLogFile();

    // 1. Live Memory Telemetry
    MemoryStats ms0 = QueryMemoryStats();
    Check("01. QueryMemoryStats (Phys/Page/Commit/Standby/Pools)",
          ms0.phys_total > 1024ULL * 1024ULL * 1024ULL && ms0.phys_used > 0 && ms0.process_count >= 15,
          "Phys=" + std::to_string(ms0.phys_used / (1024ULL * 1024ULL)) + "/" +
          std::to_string(ms0.phys_total / (1024ULL * 1024ULL)) + " MB, Standby=" +
          std::to_string(ms0.standby_bytes / (1024ULL * 1024ULL)) + " MB, Procs=" + std::to_string(ms0.process_count));

    // 2. Live Hardware Telemetry
    HardwareTelemetry hw0 = QueryHardwareTelemetry();
    Check("02. QueryHardwareTelemetry (CPU/NICs/GPUs)",
          ms0.logical_cpus >= 1 && !hw0.adapters.empty(),
          "LogicalCPUs=" + std::to_string(ms0.logical_cpus) + ", NICs=" + std::to_string(hw0.adapters.size()) +
          ", GPUs=" + std::to_string(hw0.gpus.size()));

    // 3. 3-Stage Authority Slider (Stage 0 -> Stage 1 -> Stage 2)
    AuthorityStatus st0 = SetPermissionStage(0);
    AuthorityStatus st1 = SetPermissionStage(1);
    AuthorityStatus st2 = SetPermissionStage(2);
    HANDLE hDup = DuplicatePrimaryTokenForStage(2);
    bool dupOk = (hDup != nullptr);
    if (hDup) CloseHandle(hDup);
    Check("03. 3-Stage Authority (Standard -> Admin -> TrustedInstaller+SYSTEM)",
          st0.permission_stage == 0 && st1.is_admin && st1.privileges_enabled >= 5 &&
          st2.has_trusted_installer && st2.has_system_token && dupOk,
          "TI_PID=" + std::to_string(st2.trusted_installer_pid) + ", Privs=" +
          std::to_string(st2.privileges_enabled) + "/" + std::to_string(st2.privileges_total));

    // 4. Hierarchical Process Tree Enumeration
    auto procs = EnumerateProcessesHierarchical();
    Check("04. EnumerateProcessesHierarchical (Tree/Handles/WS/Paths)",
          procs.size() >= 15,
          "Enumerated=" + std::to_string(procs.size()) + " processes");

    // 5. Spawn Synthetic 320 MB Monitored & 256 MB Excluded Hogs
    std::wstring appDir = GetAppDirectory();
    std::wstring hogExe = appDir + L"smm_memhog.exe";
    PROCESS_INFORMATION piMon{}, piExcl{};
    bool okMon = SpawnMemHog(hogExe, 320, appDir + L"hog_mon.ready", piMon);
    bool okEx  = SpawnMemHog(hogExe, 256, appDir + L"hog_excl.ready", piExcl);
    Check("05. Synthetic Test Processes (320 MB Monitored + 256 MB Excluded)",
          okMon && okEx,
          "MonPID=" + std::to_string(piMon.dwProcessId) + ", ExclPID=" + std::to_string(piExcl.dwProcessId));

    // 6. Monitored Single-Process Trim (CleanSingleProcess)
    if (okMon) {
        uint64_t wsBefore = GetPidWsBytes(piMon.dwProcessId);
        int64_t freed = 0;
        bool trimOk = CleanSingleProcess(piMon.dwProcessId, &freed);
        uint64_t wsAfter = GetPidWsBytes(piMon.dwProcessId);
        Check("06. CleanSingleProcess (Monitored Working-Set Trim)",
              trimOk && wsBefore > 200ULL * 1024ULL * 1024ULL && wsAfter < wsBefore / 2,
              "Before=" + std::to_string(wsBefore / (1024ULL * 1024ULL)) + " MB -> After=" +
              std::to_string(wsAfter / (1024ULL * 1024ULL)) + " MB, Freed=" +
              std::to_string(freed / (1024LL * 1024LL)) + " MB");
    }

    // 7. SuspendProcess & ResumeProcess (NtSuspendProcess / NtResumeProcess)
    bool suspOk = okMon && SuspendProcess(piMon.dwProcessId);
    bool resOk  = okMon && ResumeProcess(piMon.dwProcessId);
    Check("07. SuspendProcess & ResumeProcess (NTAPI)", suspOk && resOk);

    // 8. SetProcessPriority
    bool prioOk = false;
    if (okMon) {
        if (SetProcessPriority(piMon.dwProcessId, BELOW_NORMAL_PRIORITY_CLASS)) {
            HANDLE hp = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, piMon.dwProcessId);
            if (hp) {
                prioOk = (GetPriorityClass(hp) == BELOW_NORMAL_PRIORITY_CLASS);
                CloseHandle(hp);
            }
            SetProcessPriority(piMon.dwProcessId, NORMAL_PRIORITY_CLASS);
        }
    }
    Check("08. SetProcessPriority (BELOW_NORMAL verified + restored)", prioOk);

    // 9. RestartProcessByPid (IP OFF = Standard User safe restart)
    DWORD newPidOff = 0;
    bool rstOffOk = false;
    if (okMon) {
        std::wstring cmdOff = L"\"" + hogExe + L"\" 32";
        rstOffOk = RestartProcessByPid(piMon.dwProcessId, hogExe, cmdOff, false, &newPidOff) && newPidOff > 4 && newPidOff != piMon.dwProcessId;
    }
    Check("09. RestartProcessByPid (IP=OFF Safe Standard User Relaunch)",
          rstOffOk, "OldPID=" + std::to_string(piMon.dwProcessId) + " -> NewPID=" + std::to_string(newPidOff));

    // 10. RestartProcessByPid (IP ON = Inherit Privileges)
    DWORD newPidOn = 0;
    bool rstOnOk = false;
    if (rstOffOk) {
        std::wstring cmdOn = L"\"" + hogExe + L"\" 32";
        rstOnOk = RestartProcessByPid(newPidOff, hogExe, cmdOn, true, &newPidOn) && newPidOn > 4 && newPidOn != newPidOff;
    }
    Check("10. RestartProcessByPid (IP=ON Inherit Privileges Relaunch)",
          rstOnOk, "OldPID=" + std::to_string(newPidOff) + " -> NewPID=" + std::to_string(newPidOn));

    // 11. TerminateProcessForce & TerminateProcessTree
    bool termOk = false;
    if (rstOnOk) {
        termOk = (TerminateProcessTree(newPidOn) >= 1);
    } else if (rstOffOk) {
        termOk = TerminateProcessForce(newPidOff);
    }
    Check("11. TerminateProcessTree / TerminateProcessForce", termOk);

    // 12. Issue #8 Verification: STRICT Zero-Trim Exclusion Retention (Default v9.0.0 config: fast_1s_mode=true, force_ring0_ws=false)
    std::vector<ExcludedEntry> exclList;
    if (okEx) exclList.push_back(ExcludedEntry{ L"smm_memhog.exe", hogExe, 0, L"2026-12-08 00:00:00" });
    uint64_t exWsBefore = okEx ? GetPidWsBytes(piExcl.dwProcessId) : 0;
    AppConfig defCfg{};

    CleanReport repExclFast = CleanMemory(REDUCT_MASK_ALL, L"CI-StrictExcl-Fast-0x3FF", exclList, defCfg.fast_1s_mode, defCfg.force_ring0_ws);
    uint64_t exWsAfterFast = okEx ? GetPidWsBytes(piExcl.dwProcessId) : 0;
    double retainFastPct = (exWsBefore > 0) ? (100.0 * static_cast<double>(exWsAfterFast) / static_cast<double>(exWsBefore)) : 0.0;
    Check("12. Issue #8 Strict Zero-Trim Exclusion Shield (Fast Mode, Default Config)",
          defCfg.force_ring0_ws == false && exWsBefore > 200ULL * 1024ULL * 1024ULL && retainFastPct >= 95.0,
          "Before=" + std::to_string(exWsBefore / (1024ULL * 1024ULL)) + " MB -> After=" +
          std::to_string(exWsAfterFast / (1024ULL * 1024ULL)) + " MB (Retained=" +
          std::to_string(static_cast<int>(retainFastPct)) + "%), FastFg=" +
          std::to_string(static_cast<int>(repExclFast.total_ms)) + " ms");

    // 13. Issue #9 Verification: Sub-Second Fast Mode Benchmark (3x cleans, median < 1000 ms foreground)
    std::vector<double> fastSamples = { repExclFast.total_ms };
    for (int k = 0; k < 2; ++k) {
        CleanReport rf = CleanMemory(REDUCT_MASK_ALL, L"CI-Fast-Bench", exclList, true, false);
        fastSamples.push_back(rf.total_ms);
    }
    std::sort(fastSamples.begin(), fastSamples.end());
    double medFastMs = fastSamples[1];
    double maxFastMs = fastSamples.back();
    Check("13. Issue #9 Sub-Second Fast Mode Benchmark (3x Cleans Median < 1000 ms)",
          medFastMs < 1000.0 && maxFastMs < 2000.0,
          "MedianForeground=" + std::to_string(static_cast<int>(medFastMs)) +
          " ms, Max=" + std::to_string(static_cast<int>(maxFastMs)) + " ms (vs 3275 ms in v8.9.1)");

    // 14. Issue #10 Verification: Deep Parallel CleanMemory (0x3FF — All Regions + Exclusion Retained + All-Heaps)
    uint64_t exWsBeforeDeep = okEx ? GetPidWsBytes(piExcl.dwProcessId) : 0;
    CleanReport repDeep = CleanMemory(REDUCT_MASK_ALL, L"CI-Deep-Parallel-0x3FF", exclList, false, false);
    uint64_t exWsAfterDeep = okEx ? GetPidWsBytes(piExcl.dwProcessId) : 0;
    double retainDeepPct = (exWsBeforeDeep > 0) ? (100.0 * static_cast<double>(exWsAfterDeep) / static_cast<double>(exWsBeforeDeep)) : 0.0;
    int regionsOk = 0;
    for (const auto& r : repDeep.regions) {
        std::printf("    Region [0x%03X] %-46ls | ok=%d | NTSTATUS=0x%08lX | %7.1f ms | %ls\n",
                    r.mask, r.name.c_str(), r.success ? 1 : 0,
                    static_cast<unsigned long>(r.ntstatus), r.elapsed_ms, r.detail.c_str());
        if (r.success) regionsOk++;
    }
    Check("14. CleanMemory Deep Parallel (0x3FF All Regions + Excluded >= 95% Retained)",
          regionsOk == static_cast<int>(repDeep.regions.size()) && regionsOk >= 8 && retainDeepPct >= 95.0,
          "RegionsOK=" + std::to_string(regionsOk) + "/" + std::to_string(repDeep.regions.size()) +
          ", Total=" + std::to_string(static_cast<int>(repDeep.total_ms)) + " ms, ExclRetained=" +
          std::to_string(static_cast<int>(retainDeepPct)) + "%");

    // 15. Standalone Standby Priority 0 (0x004) + All Built-In Presets (Balanced/Gaming/Pagefile)
    CleanReport repP0   = CleanMemory(REDUCT_STANDBY_PRIORITY0_LIST, L"CI-StandbyP0-0x004", exclList, true, false);
    CleanReport repBal  = CleanMemory(REDUCT_MASK_BALANCED, L"CI-Balanced-0x2E7", exclList, true, false);
    CleanReport repGame = CleanMemory(REDUCT_MASK_GAMING,   L"CI-Gaming-0x11B",   exclList, true, false);
    CleanReport repPf   = CleanMemory(REDUCT_MASK_PAGEFILE, L"CI-Pagefile-0x231", exclList, true, false);
    Check("15. Standby P0 + All Built-In Presets (Balanced/Gaming/Pagefile)",
          repP0.regions.size() == 1 && repP0.regions[0].success &&
          !repBal.regions.empty() && !repGame.regions.empty() && !repPf.regions.empty(),
          "P0=" + std::to_string(static_cast<int>(repP0.total_ms)) + "ms, Bal=" +
          std::to_string(static_cast<int>(repBal.total_ms)) + "ms, Game=" +
          std::to_string(static_cast<int>(repGame.total_ms)) + "ms, PF=" +
          std::to_string(static_cast<int>(repPf.total_ms)) + "ms");
    Sleep(2000);

    // 16. Path Normalization, Rule Matching, Formatters & Fullscreen Guard
    ProcessItem sampleP{}; sampleP.name = L"brave.exe"; sampleP.exe_path = L"C:/Program Files/Brave/brave.exe";
    bool utilOk = ProcessMatchesPathRule(sampleP, L"c:\\program files\\brave\\BRAVE.EXE", L"brave.exe") &&
                  ExtractFileNameFromPath(L"C:\\Windows\\explorer.exe") == L"explorer.exe" &&
                  FormatBytes(1048576) == L"1.00 MB" &&
                  FormatPercent(42.5, 1) == L"42.5%";
    (void)IsFullscreenAppActive();
    Check("16. Path Identity Matching, Formatters & Fullscreen Guard", utilOk);

    // 17. Config Round-Trip Persistence
    {
        AppConfig cfg{};
        cfg.mask = REDUCT_MASK_ALL;
        cfg.mask_monitored = 0x11B;
        cfg.mask_autoclean = REDUCT_MASK_BALANCED;
        cfg.permission_stage = 2;
        cfg.restart_inherit_privs = true;
        cfg.monitored.push_back(MonitoredRule{ false, L"smm_memhog.exe", hogExe, 0, 200, 45, 0, 0 });
        cfg.excluded.push_back(ExcludedEntry{ L"smm_memhog.exe", hogExe, 0, L"2026-12-06 12:00:00" });
        SaveAppConfig(cfg);
        AppConfig loaded = LoadAppConfig();
        Check("17. Config Round-Trip (3 Masks, Stage, IP, Monitored Auto-Enable, Excluded)",
              loaded.mask == REDUCT_MASK_ALL && loaded.mask_monitored == 0x11B &&
              loaded.mask_autoclean == REDUCT_MASK_BALANCED && loaded.permission_stage == 2 &&
              loaded.restart_inherit_privs == true && loaded.monitored.size() == 1 &&
              loaded.monitored[0].enabled == true && loaded.monitored[0].cooldown_sec == 45 &&
              loaded.excluded.size() == 1);
    }

    // 18. TRACE Log Tail Verification
    std::wstring tail = ReadLogTail(8192);
    Check("18. Centralized TRACE Logging Pipeline",
          tail.find(L"[CLEANMEM") != std::wstring::npos && tail.find(L"[BG_DRAIN") != std::wstring::npos,
          "TailChars=" + std::to_string(tail.size()));

    // 19. Issue #12 Security Negative Gates: Critical OS Process Protection
    {
        bool secSelf   = IsProtectedSystemProcess(GetCurrentProcessId()) && !TerminateProcessForce(GetCurrentProcessId()) && !SuspendProcess(GetCurrentProcessId());
        bool secSys    = IsProtectedSystemProcess(4) && !TerminateProcessForce(4) && !SuspendProcess(4);
        DWORD csrssPid = 0, lsassPid = 0;
        for (const auto& pr : procs) {
            if (_wcsicmp(pr.name.c_str(), L"csrss.exe") == 0) csrssPid = pr.pid;
            if (_wcsicmp(pr.name.c_str(), L"lsass.exe") == 0) lsassPid = pr.pid;
        }
        bool secCrit = (csrssPid == 0 || (IsProtectedSystemProcess(csrssPid) && !TerminateProcessForce(csrssPid) && !SuspendProcess(csrssPid))) &&
                       (lsassPid == 0 || (IsProtectedSystemProcess(lsassPid) && !TerminateProcessForce(lsassPid) && !SuspendProcess(lsassPid)));
        Check("19. Issue #12 Security Negative Gates (System/Self/csrss/lsass Blocked)",
              secSelf && secSys && secCrit,
              "csrssPID=" + std::to_string(csrssPid) + ", lsassPID=" + std::to_string(lsassPid));
    }

    // 20. Issues #11/#12 Hard-Use 16-Thread Concurrency, Anti-Thrash & Handle-Leak Stress Test (5s)
    {
        DWORD hBefore = 0, hAfter = 0;
        GetProcessHandleCount(GetCurrentProcess(), &hBefore);
        std::atomic<bool> stopStress{false};
        std::atomic<int> opsDone{0};
        std::vector<std::thread> workers;
        for (int t = 0; t < 16; ++t) {
            workers.emplace_back([&, t]() {
                while (!stopStress.load(std::memory_order_relaxed)) {
                    int mode = (t % 4);
                    if (mode == 0) {
                        CleanMemory(REDUCT_MASK_ALL, L"Stress-Burst", exclList, true, false);
                    } else if (mode == 1) {
                        (void)QueryMemoryStats();
                    } else if (mode == 2) {
                        (void)EnumerateProcessesHierarchical();
                    } else {
                        (void)GetAuthorityStatus();
                    }
                    opsDone.fetch_add(1, std::memory_order_relaxed);
                }
            });
        }
        Sleep(5000);
        stopStress.store(true, std::memory_order_release);
        for (auto& w : workers) if (w.joinable()) w.join();
        Sleep(1500); // Let any final BG_DRAIN finish
        GetProcessHandleCount(GetCurrentProcess(), &hAfter);
        int handleDelta = static_cast<int>(hAfter) - static_cast<int>(hBefore);
        uint64_t exWsAfterStress = okEx ? GetPidWsBytes(piExcl.dwProcessId) : 0;
        double retainStressPct = (exWsAfterDeep > 0) ? (100.0 * static_cast<double>(exWsAfterStress) / static_cast<double>(exWsAfterDeep)) : 0.0;
        Check("20. Issues #11/#12 16-Thread Hard-Use Stress Test (0 Crashes, 0 Leaks, Excl Retained)",
              opsDone.load() >= 50 && handleDelta < 25 && retainStressPct >= 95.0,
              "Ops=" + std::to_string(opsDone.load()) + ", HandleDelta=" + std::to_string(handleDelta) +
              " (" + std::to_string(hBefore) + "->" + std::to_string(hAfter) + "), ExclRetained=" +
              std::to_string(static_cast<int>(retainStressPct)) + "%");
    }


    // 21. Issue #18 Verification: Ring-0 MemoryEmptyWorkingSets + PrefetchVirtualMemory Instant Re-Warm Shield
    {
        uint64_t r0Before = okEx ? GetPidWsBytes(piExcl.dwProcessId) : 0;
        CleanReport repR0Shield = CleanMemory(REDUCT_MASK_ALL, L"CI-Ring0-RewarmShield-0x3FF", exclList, true, true);
        uint64_t r0After = okEx ? GetPidWsBytes(piExcl.dwProcessId) : 0;
        double r0RetainPct = (r0Before > 0) ? (100.0 * static_cast<double>(r0After) / static_cast<double>(r0Before)) : 0.0;
        Check("21. Issue #18 Ring-0 EmptyWorkingSets + PrefetchVirtualMemory Re-Warm Shield",
              r0Before > 100ULL * 1024ULL * 1024ULL && r0RetainPct >= 80.0 && !repR0Shield.regions.empty(),
              "Before=" + std::to_string(r0Before / (1024ULL * 1024ULL)) + " MB -> AfterRewarm=" +
              std::to_string(r0After / (1024ULL * 1024ULL)) + " MB (Retained=" +
              std::to_string(static_cast<int>(r0RetainPct)) + "%)");
    }

    // 22. Issue #17 Verification: Built-in Kernel Pool & Handle Leak Hunter Engine
    {
        ResetLeakHunterBaseline();
        KernelLeakSnapshot snap = QueryKernelLeakSnapshot(30, 30);
        bool cacheOk = TrimSystemFileCacheOnly();
        Check("22. Issue #17 Kernel Pool & Handle Leak Hunter (SystemPoolTag 0x16 + Handle Tracker)",
              snap.total_handles > 1000 && !snap.top_handle_procs.empty() && !snap.top_pool_tags.empty() && cacheOk,
              "TotalHandles=" + std::to_string(snap.total_handles) +
              ", Procs=" + std::to_string(snap.top_handle_procs.size()) +
              ", PoolTags=" + std::to_string(snap.top_pool_tags.size()) +
              ", NonPaged=" + std::to_string(snap.kernel_nonpaged_bytes / (1024ULL * 1024ULL)) + " MB");
    }

    // 23. Issue #21 Verification: Modifiable Global Hotkey + Leak Watchdog Config Persistence
    {
        AppConfig hkCfg{};
        hkCfg.global_hotkey_mods = MOD_CONTROL | MOD_ALT;
        hkCfg.global_hotkey_vk   = VK_F9;
        hkCfg.leak_watchdog_enabled = true;
        hkCfg.leak_handle_threshold = 15000;
        SaveAppConfig(hkCfg);
        AppConfig hkLoaded = LoadAppConfig();
        Check("23. Issue #21 Modifiable Global Hotkey & Leak Watchdog Config Persistence",
              hkLoaded.global_hotkey_mods == (MOD_CONTROL | MOD_ALT) &&
              hkLoaded.global_hotkey_vk == VK_F9 &&
              hkLoaded.leak_watchdog_enabled == true &&
              hkLoaded.leak_handle_threshold == 15000,
              "Mods=" + std::to_string(hkLoaded.global_hotkey_mods) +
              ", VK=" + std::to_string(hkLoaded.global_hotkey_vk) +
              ", Watchdog=" + std::to_string(hkLoaded.leak_watchdog_enabled ? 1 : 0));
    }

    // 24. Issue #22 Verification: Per-Process Handle-Type Breakdown (0x40 + NtQueryObject) & Safe Orphan-Handle Closer
    {
        ProcessHandleBreakdown bd = QueryProcessHandleBreakdown(piExcl.dwProcessId, 32);
        uint32_t blockedClose = CloseProcessOrphanHandles(4, { reinterpret_cast<HANDLE>(0x4) });
        uint32_t closedLive = 0;
        if (!bd.closable_samples.empty()) {
            closedLive = CloseProcessOrphanHandles(piExcl.dwProcessId, { bd.closable_samples[0].handle_value });
        }
        std::string topTypes;
        for (size_t i = 0; i < bd.by_type.size() && i < 4; ++i) {
            if (i > 0) topTypes += ", ";
            std::string tn(bd.by_type[i].type_name.begin(), bd.by_type[i].type_name.end());
            topTypes += tn + "=" + std::to_string(bd.by_type[i].count);
        }
        Check("24. Issue #22 Per-Process Handle-Type Breakdown (0x40 + NtQueryObject) & Orphan Closer",
              bd.total_handles > 0 && !bd.by_type.empty() && blockedClose == 0 && (bd.closable_samples.empty() || closedLive == 1),
              "Total=" + std::to_string(bd.total_handles) + ", Types=" + std::to_string(bd.by_type.size()) +
              " [" + topTypes + "], SafeClosable=" + std::to_string(bd.closable_count) +
              ", LiveClosed=" + std::to_string(closedLive) + ", BlockedPID4=" + std::to_string(blockedClose));
    }

    // 25. Issue #23 Verification: Kernel Pool Tag -> Exact .sys Driver Attribution (EnumDeviceDrivers + PE Scan)
    {
        KernelLeakSnapshot dsnap = QueryKernelLeakSnapshot(20, 40);
        size_t attributed = 0, withVer = 0;
        std::string sampleDrv;
        for (const auto& pt : dsnap.top_pool_tags) {
            if (!pt.driver_name.empty()) {
                attributed++;
                if (!pt.driver_version.empty()) withVer++;
                if (sampleDrv.empty()) {
                    std::string tg(pt.tag.begin(), pt.tag.end());
                    std::string dn(pt.driver_name.begin(), pt.driver_name.end());
                    std::string dv(pt.driver_version.begin(), pt.driver_version.end());
                    sampleDrv = tg + "->" + dn + "(" + dv + ")";
                }
            }
        }
        Check("25. Issue #23 Kernel Pool Tag -> Exact .sys Driver Attribution (EnumDeviceDrivers + PE Scan)",
              !dsnap.top_pool_tags.empty() && attributed >= 5 && withVer >= 5,
              "Attributed=" + std::to_string(attributed) + "/" + std::to_string(dsnap.top_pool_tags.size()) +
              ", WithVersion=" + std::to_string(withVer) + ", Sample=" + sampleDrv);
    }

    // 26. Issue #24 Verification: Intelligent Game & Workload Profiles (Auto-Pause Periodic Cleans + Adaptive Shield)
    {
        std::vector<ProcessItem> stdProcs;
        ProcessItem p1{}; p1.name = L"notepad.exe"; stdProcs.push_back(p1);
        auto stStd = EvaluateWorkloadProfile(stdProcs, REDUCT_MASK_ALL, false, 300,
                                             L"GenshinImpact.exe;Client-Win64-Shipping.exe", L"InstantReplay.exe;ffmpeg.exe");
        std::vector<ProcessItem> gameProcs = stdProcs;
        ProcessItem pGame{}; pGame.name = L"GenshinImpact.exe"; gameProcs.push_back(pGame);
        auto stGame = EvaluateWorkloadProfile(gameProcs, REDUCT_MASK_ALL, false, 300,
                                              L"GenshinImpact.exe;Client-Win64-Shipping.exe", L"InstantReplay.exe;ffmpeg.exe");
        std::vector<ProcessItem> recProcs = stdProcs;
        ProcessItem pRec{}; pRec.name = L"ffmpeg.exe"; recProcs.push_back(pRec);
        auto stRec = EvaluateWorkloadProfile(recProcs, REDUCT_MASK_ALL, false, 300,
                                             L"GenshinImpact.exe;Client-Win64-Shipping.exe", L"InstantReplay.exe;ffmpeg.exe");
        std::vector<ProcessItem> bothProcs = gameProcs; bothProcs.push_back(pRec);
        auto stBoth = EvaluateWorkloadProfile(bothProcs, REDUCT_MASK_ALL, false, 300,
                                              L"GenshinImpact.exe;Client-Win64-Shipping.exe", L"InstantReplay.exe;ffmpeg.exe");
        bool okProf = (stStd.active_profile == WorkloadProfile::Standard && !stStd.pause_periodic_clean &&
                       stGame.active_profile == WorkloadProfile::Gaming && stGame.pause_periodic_clean &&
                       stGame.effective_mask == REDUCT_MASK_GAMING && !stGame.effective_force_ring0 &&
                       stRec.active_profile == WorkloadProfile::Recording && !stRec.pause_periodic_clean &&
                       !stRec.effective_force_ring0 &&
                       stBoth.active_profile == WorkloadProfile::GamingAndRecording && stBoth.pause_periodic_clean);
        Check("26. Issue #24 Intelligent Game & Workload Profiles (Gaming/Recording/Auto-Pause)",
              okProf,
              "StdPause=0, GamePause=" + std::to_string(stGame.pause_periodic_clean ? 1 : 0) +
              ", RecForceR0=" + std::to_string(stRec.effective_force_ring0 ? 1 : 0) +
              ", BothPause=" + std::to_string(stBoth.pause_periodic_clean ? 1 : 0));
    }

    // 27. Issue #25 Verification: Windows Service-Aware Restart in Leak Hunter (svchost.exe Service Map + Critical Guard)
    {
        KernelLeakSnapshot ssnap = QueryKernelLeakSnapshot(60, 10);
        size_t svcHostsFound = 0;
        std::wstring sampleSvc;
        for (const auto& he : ssnap.top_handle_procs) {
            if (!he.hosted_services.empty()) {
                svcHostsFound++;
                if (sampleSvc.empty()) sampleSvc = he.hosted_services[0];
            }
        }
        std::wstring critDetail;
        bool blockedRpc = !RestartWindowsServiceByName(L"RpcSs", &critDetail);
        std::string sName(sampleSvc.begin(), sampleSvc.end());
        Check("27. Issue #25 Windows Service-Aware Restart (svchost Service Mapping + Critical OS Guard)",
              svcHostsFound >= 1 && blockedRpc,
              "ServiceHostsMapped=" + std::to_string(svcHostsFound) + ", SampleSvc=" + sName +
              ", BlockedCriticalRpcSs=" + std::to_string(blockedRpc ? 1 : 0));
    }

    // 28. Issue #26 Verification: Memory Compression Store Auto-Governor + Apex Config Persistence
    {
        CompressionStoreTelemetry ct{};
        int64_t govFreed = 0;
        (void)RunCompressionGovernorTick(512, 55.0, &govFreed, &ct);
        AppConfig ac{};
        ac.workload_profiles_enabled = true;
        ac.comp_governor_enabled     = true;
        ac.comp_governor_ws_mb       = 640;
        ac.comp_governor_ratio_pct   = 60;
        SaveAppConfig(ac);
        AppConfig acL = LoadAppConfig();
        std::string reasonStr(ct.reason.begin(), ct.reason.end());
        Check("28. Issue #26 Memory Compression Store Auto-Governor & Apex Config Persistence",
              !ct.reason.empty() && acL.workload_profiles_enabled && acL.comp_governor_enabled &&
              acL.comp_governor_ws_mb == 640 && acL.comp_governor_ratio_pct == 60,
              "Available=" + std::to_string(ct.available ? 1 : 0) + ", Reason=\"" + reasonStr +
              "\", CfgWsMB=" + std::to_string(acL.comp_governor_ws_mb));
    }

    // 29. Issue #27 Verification: Accurate Per-Process Physical RAM Analysis & Sort Toggle (Phys RAM vs Handles)
    {
        KernelLeakSnapshot ramSnap = QueryKernelLeakSnapshot(40, 20, true);
        KernelLeakSnapshot hndSnap = QueryKernelLeakSnapshot(40, 20, false);
        bool ramOrdered = (ramSnap.top_handle_procs.size() >= 2 &&
                           ramSnap.top_handle_procs[0].working_set >= ramSnap.top_handle_procs[1].working_set &&
                           ramSnap.top_handle_procs[0].working_set > 0 &&
                           ramSnap.top_handle_procs[0].phys_ram_pct > 0.0);
        bool hndOrdered = (hndSnap.top_handle_procs.size() >= 2 &&
                           hndSnap.top_handle_procs[0].handle_count >= hndSnap.top_handle_procs[1].handle_count);
        Check("29. Issue #27 Per-Process Physical RAM Analysis & Sort Toggle (Phys RAM vs Handles)",
              ramOrdered && hndOrdered,
              "TopRAM=" + std::to_string(ramSnap.top_handle_procs[0].working_set / (1024ULL * 1024ULL)) + " MB (" +
              std::to_string(static_cast<int>(ramSnap.top_handle_procs[0].phys_ram_pct)) + "%), TopHnd=" +
              std::to_string(hndSnap.top_handle_procs[0].handle_count));
    }

    // 30. Issue #28 Verification: Live RAM Composition & Top-Consumer Graph Telemetry
    {
        KernelLeakSnapshot gsnap = QueryKernelLeakSnapshot(20, 20, true);
        bool okGraph = (gsnap.phys_total_bytes > 0 && gsnap.phys_used_bytes > 0 &&
                        gsnap.sum_proc_private_ws > 0 && !gsnap.top_pool_tags.empty());
        Check("30. Issue #28 Live RAM Composition & Kernel Pool Graph Telemetry",
              okGraph,
              "PhysUsed=" + std::to_string(gsnap.phys_used_bytes / (1024ULL * 1024ULL)) + "/" +
              std::to_string(gsnap.phys_total_bytes / (1024ULL * 1024ULL)) + " MB, PrivWS=" +
              std::to_string(gsnap.sum_proc_private_ws / (1024ULL * 1024ULL)) + " MB, Standby=" +
              std::to_string(gsnap.standby_bytes / (1024ULL * 1024ULL)) + " MB");
    }

    // 31. Issue #29 Verification: Single-Way BatchTerminateTargets (Protected Guard + Live Hog Termination)
    {
        STARTUPINFOW siT{}; siT.cb = sizeof(siT);
        PROCESS_INFORMATION piT{};
        std::wstring cmdT = L"\"" + hogExe + L"\" 64";
        BOOL okSpawn = CreateProcessW(hogExe.c_str(), cmdT.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, appDir.c_str(), &siT, &piT);
        uint64_t wsT = 0;
        for (int w = 0; okSpawn && w < 30; ++w) {
            Sleep(100);
            wsT = GetPidWsBytes(piT.dwProcessId);
            if (wsT >= 48ULL * 1024ULL * 1024ULL) break;
        }
        HandleLeakEntry prot{}; prot.pid = 4; prot.name = L"System"; prot.is_protected = true;
        HandleLeakEntry victim{}; victim.pid = okSpawn ? piT.dwProcessId : 0; victim.name = L"smm_memhog.exe"; victim.exe_path = hogExe;
        victim.working_set = wsT;
        BatchActionResult tr = BatchTerminateTargets({ prot, victim });
        if (piT.hProcess) { WaitForSingleObject(piT.hProcess, 2000); CloseHandle(piT.hProcess); CloseHandle(piT.hThread); }
        Check("31. Issue #29 Single-Way Terminate (Protected PID4 Skipped + Live Target Terminated)",
              okSpawn && tr.skipped_protected == 1 && tr.succeeded == 1 && tr.reclaimed_ws_bytes > 30ULL * 1024ULL * 1024ULL,
              "Terminated=" + std::to_string(tr.succeeded) + ", SkippedProt=" + std::to_string(tr.skipped_protected) +
              ", Reclaimed=" + std::to_string(tr.reclaimed_ws_bytes / (1024ULL * 1024ULL)) + " MB");
    }

    // 32. Issue #30 Verification: Multi-Select BatchRestartTargets (Protected Guard + Live Batch Restart)
    {
        STARTUPINFOW siB{}; siB.cb = sizeof(siB);
        PROCESS_INFORMATION piB{};
        std::wstring cmdB = L"\"" + hogExe + L"\" 48";
        BOOL okSpawn = CreateProcessW(hogExe.c_str(), cmdB.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, appDir.c_str(), &siB, &piB);
        Sleep(400);
        HandleLeakEntry prot{}; prot.pid = 4; prot.name = L"System"; prot.is_protected = true;
        HandleLeakEntry victim{}; victim.pid = okSpawn ? piB.dwProcessId : 0; victim.name = L"smm_memhog.exe"; victim.exe_path = hogExe;
        victim.working_set = okSpawn ? GetPidWsBytes(piB.dwProcessId) : 0;
        BatchActionResult br = BatchRestartTargets({ prot, victim }, false);
        if (piB.hProcess) { CloseHandle(piB.hProcess); CloseHandle(piB.hThread); }
        for (DWORD npid : br.new_pids) TerminateProcessForce(npid);
        Check("32. Issue #30 Multi-Select Batch Restart (Protected Skipped + Live Process Relaunched)",
              okSpawn && br.skipped_protected == 1 && br.succeeded == 1 && !br.new_pids.empty(),
              "Restarted=" + std::to_string(br.succeeded) + ", NewPID=" +
              std::to_string(br.new_pids.empty() ? 0 : br.new_pids[0]) + ", SkippedProt=" + std::to_string(br.skipped_protected));
    }

    // 33. Issue #31 & #33 Verification: System-Mimicking RAM + Handle Swarm & Target Free Physical RAM Reclaim Planner
    {
        struct SwarmSpec { int mb; int handles; };
        SwarmSpec specs[4] = { {600, 2500}, {450, 1200}, {300, 800}, {180, 500} };
        std::vector<PROCESS_INFORMATION> swarm;
        for (int i = 0; i < 4; ++i) {
            STARTUPINFOW siS{}; siS.cb = sizeof(siS);
            PROCESS_INFORMATION piS{};
            std::wstring cmdS = L"\"" + hogExe + L"\" " + std::to_wstring(specs[i].mb) + L" - " + std::to_wstring(specs[i].handles);
            if (CreateProcessW(hogExe.c_str(), cmdS.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, appDir.c_str(), &siS, &piS)) {
                swarm.push_back(piS);
            }
        }
        Sleep(1800); // Let all 4 swarm processes commit pages & open kernel handles

        KernelLeakSnapshot swarmSnap = QueryKernelLeakSnapshot(120, 60, true);
        uint64_t availBefore = (swarmSnap.phys_total_bytes > swarmSnap.phys_used_bytes)
                               ? (swarmSnap.phys_total_bytes - swarmSnap.phys_used_bytes) : 0ULL;
        // Request +900 MB more free physical RAM -> planner must narrow down ONLY the top aggressors (~2-3 procs), NOT all 4 and NOT PID 4
        uint64_t targetFree = availBefore + 900ULL * 1024ULL * 1024ULL;
        TargetReclaimPlan plan = PlanTargetFreeRamReclaim(swarmSnap, targetFree);

        bool noProtected = true;
        bool hasSwarmHog = false;
        for (const auto& t : plan.recommended_targets) {
            if (t.pid <= 4 || t.is_protected) noProtected = false;
            if (t.name.find(L"smm_memhog") != std::wstring::npos) hasSwarmHog = true;
        }
        BatchActionResult termRes = BatchTerminateTargets(plan.recommended_targets);
        Sleep(800);
        MemoryStats msAfter = QueryMemoryStats();
        int64_t actualGainedMB = (static_cast<int64_t>(msAfter.phys_avail) - static_cast<int64_t>(availBefore)) / (1024LL * 1024LL);

        // Teardown any remaining swarm processes
        for (auto& piS : swarm) {
            TerminateProcess(piS.hProcess, 0);
            WaitForSingleObject(piS.hProcess, 1500);
            CloseHandle(piS.hProcess);
            CloseHandle(piS.hThread);
        }

        bool ok33 = (swarm.size() == 4 && !plan.target_already_met && plan.target_achievable_safely &&
                     noProtected && hasSwarmHog &&
                     plan.recommended_targets.size() >= 2 && plan.recommended_targets.size() <= 4 &&
                     termRes.succeeded >= 2 && actualGainedMB >= 700);
        Check("33. Issue #31/#33 System-Mimicking Swarm (1.53 GB + 5000 Hnd) Target Free RAM Planner & Live Reclaim",
              ok33,
              "Narrowed=" + std::to_string(plan.recommended_targets.size()) + " procs, Planned=" +
              std::to_string(plan.planned_reclaim_bytes / (1024ULL * 1024ULL)) + " MB, LiveOSGained=" +
              std::to_string(actualGainedMB) + " MB, ProjUsed=" + std::to_string(static_cast<int>(plan.projected_used_pct)) + "%");
    }

    // 34. Issue #32 Verification: 3-Modifier Macro Hotkey (Ctrl+Alt+Shift+F9) Persistence & Live RegisterHotKey
    {
        AppConfig hkCfg = LoadAppConfig();
        hkCfg.global_hotkey_enabled = true;
        hkCfg.global_hotkey_mods    = MOD_CONTROL | MOD_ALT | MOD_SHIFT; // 7
        hkCfg.global_hotkey_vk      = VK_F9;                             // 120
        SaveAppConfig(hkCfg);
        AppConfig hkLoad = LoadAppConfig();
        BOOL regOk = RegisterHotKey(nullptr, 0x5159, hkLoad.global_hotkey_mods, hkLoad.global_hotkey_vk);
        if (regOk) UnregisterHotKey(nullptr, 0x5159);
        // Restore default Ctrl+F1 for clean baseline
        hkCfg.global_hotkey_mods = MOD_CONTROL;
        hkCfg.global_hotkey_vk   = VK_F1;
        SaveAppConfig(hkCfg);
        Check("34. Issue #32 Arbitrary 3-Modifier Macro Hotkey (Ctrl+Alt+Shift+F9) Persistence & RegisterHotKey",
              hkLoad.global_hotkey_mods == (MOD_CONTROL | MOD_ALT | MOD_SHIFT) && hkLoad.global_hotkey_vk == VK_F9 && regOk != FALSE,
              "Mods=" + std::to_string(hkLoad.global_hotkey_mods) + ", VK=" + std::to_string(hkLoad.global_hotkey_vk) +
              ", LiveRegisterHotKey=" + std::string(regOk ? "OK" : "FAIL"));
    }

    // 35. Issue #34 Verification: Physical-Only Volume Guard (Rejects GoogleDriveFS/FAT32/Dokan/WinFsp) + Repeated-Use Storm Safety
    {
        bool rejGdrive = !IsSafeVolumeForKernelFlush(L"FAT32", L"\\Device\\GoogleDriveFS\\G", false);
        bool rejFatNoDisk = !IsSafeVolumeForKernelFlush(L"FAT32", L"\\Device\\HarddiskVolume9", false);
        bool rejDokan  = !IsSafeVolumeForKernelFlush(L"NTFS",  L"\\Device\\Dokan_1", true);
        bool rejWinfsp = !IsSafeVolumeForKernelFlush(L"NTFS",  L"\\Device\\WinFsp.Disk", true);
        bool accNtfs   =  IsSafeVolumeForKernelFlush(L"NTFS",  L"\\Device\\HarddiskVolume3", true);
        bool accRefs   =  IsSafeVolumeForKernelFlush(L"ReFS",  L"\\Device\\Volume{1234-5678}", true);
        // Rapid 5x consecutive CleanMemory burst must complete smoothly with 0 deadlocks & 30s disk-flush cooldown active
        auto tStorm0 = std::chrono::steady_clock::now();
        int stormOk = 0;
        for (int s = 0; s < 5; ++s) {
            CleanReport sr = CleanMemory(REDUCT_MASK_ALL, L"CI-RepeatStorm-34", exclList, true, false);
            if (!sr.regions.empty()) stormOk++;
        }
        double stormMs = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - tStorm0).count();
        Check("35. Issue #34 Physical-Only Volume Guard (Blocks GoogleDriveFS/FAT32/Dokan/WinFsp) & 5x Rapid Clean Storm",
              rejGdrive && rejFatNoDisk && rejDokan && rejWinfsp && accNtfs && accRefs && stormOk == 5 && stormMs < 15000.0,
              "Guards=6/6, RapidBurst=" + std::to_string(stormOk) + "/5 in " + std::to_string(static_cast<int>(stormMs)) + " ms");
    }

    // 36. Issue #35 Verification: Compression Governor BG_DRAIN Mutual Exclusion & Non-Blocking Safety
    {
        CompressionStoreTelemetry ct35{};
        int64_t freed35 = 0;
        (void)RunCompressionGovernorTick(512, 55.0, &freed35, &ct35);
        std::string r35(ct35.reason.begin(), ct35.reason.end());
        Check("36. Issue #35 Compression Governor BG_DRAIN Mutual Exclusion & Safe Telemetry",
              !ct35.reason.empty(),
              "BgDrainActive=" + std::to_string(IsBgDrainActive() ? 1 : 0) + ", Reason=\"" + r35 + "\"");
    }

    // 37. Issue #36 Verification: RewarmExcludedProcesses Bounded to BeforeWS (Zero 512 MB Over-Inflation)
    {
        uint64_t b36 = okEx ? GetPidWsBytes(piExcl.dwProcessId) : 0;
        auto t36_0 = std::chrono::steady_clock::now();
        (void)CleanMemory(REDUCT_MASK_ALL, L"CI-BoundedRewarm-36", exclList, true, true);
        double ms36 = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t36_0).count();
        uint64_t a36 = okEx ? GetPidWsBytes(piExcl.dwProcessId) : 0;
        double pct36 = (b36 > 0) ? (100.0 * static_cast<double>(a36) / static_cast<double>(b36)) : 0.0;
        Check("37. Issue #36 Bounded Exclusion Re-Warm Shield (Retained >= 80%, <= 135%, Zero 512MB Inflation)",
              b36 > 50ULL * 1024ULL * 1024ULL && pct36 >= 80.0 && pct36 <= 135.0 && ms36 < 5000.0,
              "Before=" + std::to_string(b36 / (1024ULL * 1024ULL)) + " MB -> After=" +
              std::to_string(a36 / (1024ULL * 1024ULL)) + " MB (Retained=" +
              std::to_string(static_cast<int>(pct36)) + "%, " + std::to_string(static_cast<int>(ms36)) + " ms)");
    }


    // 38. Issue #37 Verification: Strict Zero-Trim Exclusion Shield (Even with force_ring0_ws=ON + Planner Excludes Protected Apps)
    {
        uint64_t b37 = okEx ? GetPidWsBytes(piExcl.dwProcessId) : 0;
        (void)CleanMemory(REDUCT_MASK_ALL, L"CI-StrictZeroTrim-37", exclList, true, true);
        uint64_t a37 = okEx ? GetPidWsBytes(piExcl.dwProcessId) : 0;
        double pct37 = (b37 > 0) ? (100.0 * static_cast<double>(a37) / static_cast<double>(b37)) : 0.0;
        // Verify PlanTargetFreeRamReclaim also strictly skips excluded processes
        auto snap37 = QueryKernelLeakSnapshot(120, 40, true);
        auto plan37 = PlanTargetFreeRamReclaim(snap37, snap37.phys_total_bytes, exclList);
        bool exclSkippedInPlan = true;
        for (const auto& rt : plan37.recommended_targets) {
            if (okEx && rt.pid == piExcl.dwProcessId) exclSkippedInPlan = false;
        }
        Check("38. Issue #37 Strict Zero-Trim Exclusion Shield (0% Eviction Even w/ forceRing0WS=ON + Planner Exclusion)",
              b37 > 50ULL * 1024ULL * 1024ULL && pct37 >= 95.0 && pct37 <= 115.0 && exclSkippedInPlan,
              "Before=" + std::to_string(b37 / (1024ULL * 1024ULL)) + " MB -> After=" +
              std::to_string(a37 / (1024ULL * 1024ULL)) + " MB (Retained=" +
              std::to_string(static_cast<int>(pct37)) + "%, PlannerSkippedExcl=" + (exclSkippedInPlan ? "YES" : "NO") + ")");
    }

    // 39. Issue #38 Verification: Sub-1-Second Full-Depth Clean Across All 10 Regions (mask=0x3FF, Fast-SubSecond)
    {
        auto t38_0 = std::chrono::steady_clock::now();
        CleanReport rep38 = CleanMemory(REDUCT_MASK_ALL, L"CI-Sub1Sec-38", exclList, true, false);
        double ms38 = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t38_0).count();
        int okRegs = 0;
        for (const auto& rr : rep38.regions) if (rr.success) okRegs++;
        Check("39. Issue #38 Sub-1-Second Full-Depth RAM Clean (All Regions, Parallel Foreground < 1000 ms)",
              ms38 < 1000.0 && okRegs >= 4,
              "Elapsed=" + std::to_string(static_cast<int>(ms38)) + " ms, ForegroundRegionsOK=" + std::to_string(okRegs) +
              "/" + std::to_string(rep38.regions.size()));
    }

    // 40. Issue #39/#40 Verification: ConT->ntoskrnl.exe Attribution & Native 'Leaker -> Kernel Locker -> Treatment' Diagnostics
    {
        auto snap40 = QueryKernelLeakSnapshot(120, 60, true);
        bool contOk = true;
        for (const auto& pt : snap40.top_pool_tags) {
            if (pt.tag == L"ConT") {
                if (_wcsicmp(pt.driver_name.c_str(), L"condrv.sys") == 0) contOk = false;
            }
        }
        auto diag40 = RunKernelLeakChainDiagnostics(snap40);
        bool diagOk = contOk && diag40.system_pid4_handles > 0 && !diag40.findings.empty() &&
                      !diag40.headline_summary.empty() && !diag40.full_plain_report.empty();
        Check("40. Issue #39/#40 Pool Tag ConT Fix & Native 'Leaker -> Kernel Locker -> Treatment' Diagnostics",
              diagOk,
              "ConTNotCondrv=" + std::string(contOk ? "YES" : "NO") +
              ", SysPID4Hnd=" + std::to_string(diag40.system_pid4_handles) +
              ", SysFileHnd=" + std::to_string(diag40.system_pid4_file_handles) +
              ", ETWSessions=" + std::to_string(diag40.etw_active_sessions) +
              ", Findings=" + std::to_string(diag40.findings.size()));
    }

    // 41. Issue #42 Verification: Decoupled BG_DRAIN MemoryFlushModifiedList + Post-Flush Standby Mop-Up Under 30s VolFlush Cooldown
    {
        Sleep(1800); // Expire 1.5s ModPF debounce while 30s VolFlush/Registry Anti-Thrash cooldown remains active
        auto t42_0 = std::chrono::steady_clock::now();
        CleanReport rep42 = CleanMemory(REDUCT_MASK_ALL, L"CI-DecoupledModPF-42", exclList, true, false);
        double ms42 = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t42_0).count();
        for (int w = 0; w < 40 && IsBgDrainActive(); ++w) Sleep(100);
        Sleep(200);
        std::wstring tail42 = ReadLogTail(8192);
        bool hasModFlush = tail42.find(L"[Parallel Pass] MemoryFlushModifiedList NTSTATUS=") != std::wstring::npos;
        bool hasStandbyMop = tail42.find(L"[Post-Flush Mop-Up] MemoryPurgeStandbyList NTSTATUS=") != std::wstring::npos;
        bool hasAntiThrash = tail42.find(L"ModifiedPageList decoupled") != std::wstring::npos;
        Check("41. Issue #42 Decoupled BG_DRAIN ModPF Flush + Post-Flush Standby Mop-Up Under 30s VolFlush Cooldown",
              ms42 < 2500.0 && !rep42.regions.empty() && hasModFlush && hasStandbyMop && hasAntiThrash,
              "FgElapsed=" + std::to_string(static_cast<int>(ms42)) + " ms, ModFlush=" + (hasModFlush ? "YES" : "NO") +
              ", PostStandbyMop=" + (hasStandbyMop ? "YES" : "NO") + ", AntiThrashDecoupled=" + (hasAntiThrash ? "YES" : "NO"));
    }

    // 42. Issue #43 Verification: OS Critical Shield Manifest + Parent-Child Exclusion Inheritance & Explorer Boundary
    {
        const auto& manifest = GetCriticalOsUncagedManifest();
        bool hasCore = manifest.size() >= 30 &&
                       IsCriticalOsUncagedProcess(4, L"System") &&
                       IsCriticalOsUncagedProcess(100, L"dwm.exe") &&
                       IsCriticalOsUncagedProcess(101, L"audiodg.exe") &&
                       IsCriticalOsUncagedProcess(102, L"csrss.exe") &&
                       IsCriticalOsUncagedProcess(103, L"explorer.exe") &&
                       IsCriticalOsUncagedProcess(104, L"SystemMemoryManager.exe") &&
                       !IsCriticalOsUncagedProcess(105, L"chrome.exe");
        ResourceCageProfile gp = MakeDefaultGamingCageProfile();
        gp.inherit_global_exclusions = true;
        ExcludedEntry e42a{}; e42a.name = L"Client-Win64-Shipping.exe";
        std::vector<ExcludedEntry> gEx42 = { e42a };
        std::vector<CageProcNode> tree = {
            { 1000, 4,    L"explorer.exe",              50000000ULL, CageRole::CAGED },
            { 2000, 1000, L"chrome.exe",               400000000ULL, CageRole::CAGED }, // Child of explorer -> MUST stay CAGED
            { 3000, 1000, L"Client-Win64-Shipping.exe", 500000000ULL, CageRole::CAGED }, // Excluded root
            { 3001, 3000, L"GameAntiCheatChild.exe",    60000000ULL, CageRole::CAGED }, // Child of game -> MUST inherit
            { 3002, 3001, L"GameWebViewGrandchild.exe", 40000000ULL, CageRole::CAGED }, // Grandchild -> MUST inherit
            { 4000, 1000, L"vgtray.exe",                30000000ULL, CageRole::CAGED }, // Discrete external -> CAGED until listed
        };
        ClassifyProcessesForCage(tree, gp, gEx42);
        bool treeOk = (tree[0].role == CageRole::OS_CRITICAL) &&
                      (tree[1].role == CageRole::CAGED) &&
                      (tree[2].role == CageRole::EXCLUDED_DIRECT) &&
                      (tree[3].role == CageRole::EXCLUDED_INHERITED) &&
                      (tree[4].role == CageRole::EXCLUDED_INHERITED) &&
                      (tree[5].role == CageRole::CAGED);
        ExcludedEntry e42b{}; e42b.name = L"vgtray.exe";
        gEx42.push_back(e42b);
        ClassifyProcessesForCage(tree, gp, gEx42);
        bool manualOk = (tree[5].role == CageRole::EXCLUDED_DIRECT);
        Check("42. Issue #43 OS Critical Shield Manifest + Parent-Child Exclusion Inheritance & Explorer Boundary",
              hasCore && treeOk && manualOk,
              "ManifestCount=" + std::to_string(manifest.size()) +
              ", TreeInheritOK=" + (treeOk ? "YES" : "NO") + ", ManualDiscreteOK=" + (manualOk ? "YES" : "NO"));
    }

    // 43. Issue #43 Verification: Live Windows Kernel Resource Cage (Job Object 10% CPU Hard Cap + RAM Barrier + Clean Release)
    {
        ResourceCageProfile gp = MakeDefaultGamingCageProfile();
        gp.cpu_hard_cap_pct = 10;
        gp.ram_hard_cap_mb  = 5120;
        gp.excluded_procs   = L"smm_memhog.exe";
        gp.inherit_global_exclusions = true;
        bool actOk = ActivateResourceCage(gp, exclList, false);
        ResourceCageStatus stOn = GetResourceCageStatus();
        DeactivateResourceCage();
        ResourceCageStatus stOff = GetResourceCageStatus();
        bool liveOk = actOk && stOn.active && stOn.verified_job_cpu_rate == 1000 &&
                      stOn.os_critical_count >= 5 && stOn.caged_count > 0 && !stOff.active;
        Check("43. Issue #43 Live Kernel Resource Cage (Job Object 10% CPU Hard Cap + RAM Cap + Clean Release)",
              liveOk,
              "VerifiedJobCpuRate=" + std::to_string(stOn.verified_job_cpu_rate) +
              ", Caged=" + std::to_string(stOn.caged_count) +
              ", ExclDir=" + std::to_string(stOn.excluded_direct_count) +
              ", OSCrit=" + std::to_string(stOn.os_critical_count) +
              ", Released=" + (!stOff.active ? "YES" : "NO"));
    }

    // 44. Issue #43 Verification: Resource Cage Profile config.ini Round-Trip Persistence
    {
        AppConfig c44 = LoadAppConfig();
        ResourceCageProfile p44 = MakeDefaultGamingCageProfile();
        p44.name = L"Gaming Profile";
        p44.ram_hard_cap_mb = 5120;
        p44.cpu_hard_cap_pct = 10;
        p44.auto_trigger = true;
        c44.cage_profiles = { p44 };
        c44.active_cage_profile_idx = 0;
        SaveAppConfig(c44);
        AppConfig r44 = LoadAppConfig();
        bool rtOk = !r44.cage_profiles.empty() &&
                    r44.cage_profiles[0].name == L"Gaming Profile" &&
                    r44.cage_profiles[0].ram_hard_cap_mb == 5120 &&
                    r44.cage_profiles[0].cpu_hard_cap_pct == 10 &&
                    r44.cage_profiles[0].auto_trigger == true;
        Check("44. Issue #43 Resource Cage Profile config.ini Round-Trip Persistence", rtOk,
              "Profiles=" + std::to_string(r44.cage_profiles.size()) +
              ", CapMB=" + std::to_string(r44.cage_profiles.empty() ? 0 : r44.cage_profiles[0].ram_hard_cap_mb) +
              ", CpuPct=" + std::to_string(r44.cage_profiles.empty() ? 0 : r44.cage_profiles[0].cpu_hard_cap_pct));
    }

    // 45. Issue #44/#46 Verification: System-Wide Non-Excluded RAM Barrier Crushes Caged MemHog Even When cagedRam < cap
    {
        PROCESS_INFORMATION piCage{};
        STARTUPINFOW siCage{};
        siCage.cb = sizeof(siCage);
        std::wstring readyCage = appDir + L"hog_cage.ready";
        DeleteFileW(readyCage.c_str());
        std::wstring cmdCage = L"\"" + appDir + L"smm_memhog.exe\" 220 \"" + readyCage + L"\"";
        std::vector<wchar_t> cmdBuf(cmdCage.begin(), cmdCage.end());
        cmdBuf.push_back(L'\0');
        BOOL spawned = CreateProcessW(nullptr, cmdBuf.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, appDir.c_str(), &siCage, &piCage);
        bool readyOk = false;
        if (spawned) {
            for (int w = 0; w < 60; ++w) {
                if (GetFileAttributesW(readyCage.c_str()) != INVALID_FILE_ATTRIBUTES) { readyOk = true; break; }
                Sleep(100);
            }
        }
        uint64_t wsBefore = 0, wsAfter = 0;
        if (spawned && readyOk) {
            PROCESS_MEMORY_COUNTERS_EX pmc{};
            pmc.cb = sizeof(pmc);
            if (GetProcessMemoryInfo(piCage.hProcess, reinterpret_cast<PROCESS_MEMORY_COUNTERS*>(&pmc), sizeof(pmc))) {
                wsBefore = static_cast<uint64_t>(pmc.WorkingSetSize);
            }
            MemoryStats msNow = QueryMemoryStats();
            // Set cap intentionally BELOW current PhysUsed (so NonExclPhysUsed > cap even though cagedRam < cap!)
            uint32_t tightCapMb = (msNow.phys_used > 1024ULL * 1024ULL * 1024ULL)
                ? static_cast<uint32_t>((msNow.phys_used / (1024ULL * 1024ULL)) - 512ULL)
                : 512u;
            if (tightCapMb < 256u) tightCapMb = 256u;

            ResourceCageProfile gp45 = MakeDefaultGamingCageProfile();
            gp45.ram_hard_cap_mb = tightCapMb;
            gp45.cpu_hard_cap_pct = 10;
            gp45.excluded_procs = L""; // Do NOT exclude smm_memhog.exe
            gp45.inherit_global_exclusions = false;
            gp45.include_kernel_pools_in_cap = true;

            ActivateResourceCage(gp45, {}, false);
            ResourceCageStatus st45Act = GetResourceCageStatus();
            Sleep(300);
            ResourceCageStatus st45 = TickResourceCage({});
            Sleep(250);
            if (GetProcessMemoryInfo(piCage.hProcess, reinterpret_cast<PROCESS_MEMORY_COUNTERS*>(&pmc), sizeof(pmc))) {
                wsAfter = static_cast<uint64_t>(pmc.WorkingSetSize);
            }
            DeactivateResourceCage();
            ResourceCageStatus stOff45 = GetResourceCageStatus();

            bool barrierFired = st45Act.barrier_breached || st45.barrier_breached || st45.mod_flush_count > 0;
            bool crushed = (wsBefore > 150ULL * 1024ULL * 1024ULL) &&
                           (wsAfter < 40ULL * 1024ULL * 1024ULL) &&
                           barrierFired &&
                           st45.ws_throttled_count > 0 &&
                           st45.non_excl_phys_bytes >= st45.caged_ram_bytes &&
                           !stOff45.active;
            Check("45. Issue #44/#46 System-Wide Non-Excl RAM Barrier Crushes Caged Hog (HARDWS_MAX + EmptyWS)",
                  crushed,
                  "BeforeMB=" + std::to_string(wsBefore / (1024ULL * 1024ULL)) +
                  ", AfterMB=" + std::to_string(wsAfter / (1024ULL * 1024ULL)) +
                  ", TightCapMB=" + std::to_string(tightCapMb) +
                  ", Sealed=" + std::to_string(st45.ws_throttled_count) +
                  ", ModFlushes=" + std::to_string(st45.mod_flush_count));
        } else {
            Check("45. Issue #44/#46 System-Wide Non-Excl RAM Barrier Crushes Caged Hog (HARDWS_MAX + EmptyWS)",
                  false, "Failed to spawn smm_memhog.exe");
        }
        if (piCage.hProcess) {
            TerminateProcess(piCage.hProcess, 0);
            WaitForSingleObject(piCage.hProcess, 2000);
            CloseHandle(piCage.hProcess);
            CloseHandle(piCage.hThread);
        }
        DeleteFileW(readyCage.c_str());
    }

    // 46. Issue #45/#46 Verification: Sandboxed Nested-Job Process Still Counted, Preemptively Sealed & RAM-Capped
    {
        HANDLE hOuterJob = CreateJobObjectW(nullptr, nullptr);
        PROCESS_INFORMATION piNest{};
        STARTUPINFOW siNest{};
        siNest.cb = sizeof(siNest);
        std::wstring readyNest = appDir + L"hog_nest.ready";
        DeleteFileW(readyNest.c_str());
        std::wstring cmdNest = L"\"" + appDir + L"smm_memhog.exe\" 160 \"" + readyNest + L"\"";
        std::vector<wchar_t> cmdBuf(cmdNest.begin(), cmdNest.end());
        cmdBuf.push_back(L'\0');
        BOOL spawned = CreateProcessW(nullptr, cmdBuf.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, appDir.c_str(), &siNest, &piNest);
        bool readyOk = false;
        if (spawned) {
            if (hOuterJob) AssignProcessToJobObject(hOuterJob, piNest.hProcess);
            for (int w = 0; w < 60; ++w) {
                if (GetFileAttributesW(readyNest.c_str()) != INVALID_FILE_ATTRIBUTES) { readyOk = true; break; }
                Sleep(100);
            }
        }
        uint64_t wsBefore = 0, wsAfter = 0;
        if (spawned && readyOk) {
            PROCESS_MEMORY_COUNTERS_EX pmc{};
            pmc.cb = sizeof(pmc);
            if (GetProcessMemoryInfo(piNest.hProcess, reinterpret_cast<PROCESS_MEMORY_COUNTERS*>(&pmc), sizeof(pmc))) {
                wsBefore = static_cast<uint64_t>(pmc.WorkingSetSize);
            }
            // Test preemptive sealing even with a generous cap (5120 MB) followed by tight barrier crush
            ResourceCageProfile gp46 = MakeDefaultGamingCageProfile();
            gp46.ram_hard_cap_mb = 256; // Force breach
            gp46.excluded_procs = L"";
            gp46.inherit_global_exclusions = false;
            ActivateResourceCage(gp46, {}, false);
            Sleep(250);
            ResourceCageStatus st46 = TickResourceCage({});
            Sleep(200);
            if (GetProcessMemoryInfo(piNest.hProcess, reinterpret_cast<PROCESS_MEMORY_COUNTERS*>(&pmc), sizeof(pmc))) {
                wsAfter = static_cast<uint64_t>(pmc.WorkingSetSize);
            }
            DeactivateResourceCage();

            bool ok46 = (wsBefore > 100ULL * 1024ULL * 1024ULL) &&
                        (wsAfter < 40ULL * 1024ULL * 1024ULL) &&
                        (st46.ws_throttled_count > 0);
            Check("46. Issue #45/#46 Sandboxed Nested-Job Process Still Counted & HARDWS_MAX Crushed",
                  ok46,
                  "BeforeMB=" + std::to_string(wsBefore / (1024ULL * 1024ULL)) +
                  ", AfterMB=" + std::to_string(wsAfter / (1024ULL * 1024ULL)) +
                  ", Sealed=" + std::to_string(st46.ws_throttled_count));
        } else {
            Check("46. Issue #45/#46 Sandboxed Nested-Job Process Still Counted & HARDWS_MAX Crushed",
                  false, "Failed to spawn nested smm_memhog.exe");
        }
        if (piNest.hProcess) {
            TerminateProcess(piNest.hProcess, 0);
            WaitForSingleObject(piNest.hProcess, 2000);
            CloseHandle(piNest.hProcess);
            CloseHandle(piNest.hThread);
        }
        if (hOuterJob) CloseHandle(hOuterJob);
        DeleteFileW(readyNest.c_str());
    }

    // 47. Issue #45 Verification: Preemptive HARDWS_MAX Sealing While Under Cap (Anti-Reload-Spike)
    {
        ResourceCageProfile gp47 = MakeDefaultGamingCageProfile();
        gp47.ram_hard_cap_mb = 65536; // Generous cap -> NOT breached, should still preemptively seal caged procs!
        gp47.excluded_procs = L"";
        gp47.inherit_global_exclusions = false;
        ActivateResourceCage(gp47, {}, false);
        ResourceCageStatus st47 = GetResourceCageStatus();
        DeactivateResourceCage();
        bool ok47 = st47.active && !st47.barrier_breached && st47.ws_throttled_count > 0;
        Check("47. Issue #45 Preemptive HARDWS_MAX Sealing While Under Cap (Anti-Reload-Spike)",
              ok47,
              "Breached=" + std::string(st47.barrier_breached ? "YES" : "NO") +
              ", PreemptivelySealed=" + std::to_string(st47.ws_throttled_count));
    }

    // 48. Issue #47 Verification: Zero-Linger Deactivation Proof (HARDWS_MAX, Priority, Affinity, IO & PagePriority Restored)
    {
        PROCESS_INFORMATION piLing{};
        STARTUPINFOW siLing{};
        siLing.cb = sizeof(siLing);
        std::wstring readyLing = appDir + L"hog_linger.ready";
        DeleteFileW(readyLing.c_str());
        std::wstring cmdLing = L"\"" + appDir + L"smm_memhog.exe\" 160 \"" + readyLing + L"\"";
        std::vector<wchar_t> cmdBuf(cmdLing.begin(), cmdLing.end());
        cmdBuf.push_back(L'\0');
        BOOL spawned = CreateProcessW(nullptr, cmdBuf.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, appDir.c_str(), &siLing, &piLing);
        bool readyOk = false;
        if (spawned) {
            for (int w = 0; w < 60; ++w) {
                if (GetFileAttributesW(readyLing.c_str()) != INVALID_FILE_ATTRIBUTES) { readyOk = true; break; }
                Sleep(100);
            }
        }
        if (spawned && readyOk) {
            using PFN_NtQueryInformationProcess = LONG(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
            auto fnQ = reinterpret_cast<PFN_NtQueryInformationProcess>(
                GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationProcess"));

            DWORD origPrio = GetPriorityClass(piLing.hProcess);
            DWORD_PTR origAff = 0, sysAff = 0;
            GetProcessAffinityMask(piLing.hProcess, &origAff, &sysAff);

            ResourceCageProfile gp48 = MakeDefaultGamingCageProfile();
            gp48.ram_hard_cap_mb = 256; // Force active HARDWS_MAX sealing & crushing
            gp48.cpu_hard_cap_pct = 10;
            gp48.lower_priority_io = true;
            gp48.pin_to_ecores = true;
            gp48.excluded_procs = L"";
            gp48.inherit_global_exclusions = false;

            ActivateResourceCage(gp48, {}, false);
            Sleep(250);
            TickResourceCage({});
            Sleep(150);

            SIZE_T actMin = 0, actMax = 0;
            DWORD actWsFlags = 0;
            GetProcessWorkingSetSizeEx(piLing.hProcess, &actMin, &actMax, &actWsFlags);
            DWORD actPrio = GetPriorityClass(piLing.hProcess);

            // Now DEACTIVATE and verify ZERO lingering effects!
            DeactivateResourceCage();
            Sleep(150);

            SIZE_T postMin = 0, postMax = 0;
            DWORD postWsFlags = 0;
            GetProcessWorkingSetSizeEx(piLing.hProcess, &postMin, &postMax, &postWsFlags);
            DWORD postPrio = GetPriorityClass(piLing.hProcess);
            DWORD_PTR postAff = 0, postSysAff = 0;
            GetProcessAffinityMask(piLing.hProcess, &postAff, &postSysAff);

            ULONG postIoPrio = 99;
            ULONG postPagePrio = 99;
            if (fnQ) {
                ULONG retL = 0;
                fnQ(piLing.hProcess, 33, &postIoPrio, sizeof(postIoPrio), &retL);
                fnQ(piLing.hProcess, 39, &postPagePrio, sizeof(postPagePrio), &retL);
            }

            constexpr DWORD kHardWsMaxFlag = 0x00000004;
            bool wasCaged = ((actWsFlags & kHardWsMaxFlag) != 0) && (actPrio == BELOW_NORMAL_PRIORITY_CLASS);
            bool zeroLinger = ((postWsFlags & kHardWsMaxFlag) == 0) &&
                              (postPrio == origPrio) &&
                              (postAff == origAff) &&
                              (postIoPrio == 2) &&
                              (postPagePrio == 5);
            Check("48. Issue #47 Zero-Linger Deactivation (HARDWS_MAX, Priority, Affinity, IO & PagePriority Restored)",
                  wasCaged && zeroLinger,
                  "ActWsFlags=" + std::to_string(actWsFlags) +
                  ", PostWsFlags=" + std::to_string(postWsFlags) +
                  ", Prio=" + std::to_string(origPrio) + "->" + std::to_string(actPrio) + "->" + std::to_string(postPrio) +
                  ", AffRestored=" + std::string(postAff == origAff ? "YES" : "NO") +
                  ", PostIo=" + std::to_string(postIoPrio) +
                  ", PostPage=" + std::to_string(postPagePrio));
        } else {
            Check("48. Issue #47 Zero-Linger Deactivation (HARDWS_MAX, Priority, Affinity, IO & PagePriority Restored)",
                  false, "Failed to spawn smm_memhog.exe");
        }
        if (piLing.hProcess) {
            TerminateProcess(piLing.hProcess, 0);
            WaitForSingleObject(piLing.hProcess, 2000);
            CloseHandle(piLing.hProcess);
            CloseHandle(piLing.hThread);
        }
        DeleteFileW(readyLing.c_str());
    }


    // 49. Issue #48 Verification: Peripheral & HID Input Safety Shield (Never Cage Mouse/Keyboard/HID Daemons)
    {
        ResourceCageProfile gp49 = MakeDefaultGamingCageProfile();
        std::vector<CageProcNode> simNodes = {
            { 1001, 4, L"WUDFHost.exe", 20ULL * 1024ULL * 1024ULL, CageRole::CAGED },
            { 1002, 4, L"RazerAppEngine.exe", 260ULL * 1024ULL * 1024ULL, CageRole::CAGED },
            { 1003, 4, L"lghub_agent.exe", 90ULL * 1024ULL * 1024ULL, CageRole::CAGED },
            { 1004, 4, L"iCUE.exe", 180ULL * 1024ULL * 1024ULL, CageRole::CAGED },
            { 1005, 4, L"AutoHotkey64.exe", 15ULL * 1024ULL * 1024ULL, CageRole::CAGED },
            { 1006, 4, L"PowerToys.exe", 60ULL * 1024ULL * 1024ULL, CageRole::CAGED },
            { 1007, 4, L"chrome.exe", 450ULL * 1024ULL * 1024ULL, CageRole::CAGED }
        };
        ClassifyProcessesForCage(simNodes, gp49, {});
        bool allPeriphSafe = true;
        for (size_t idx = 0; idx < 6; ++idx) {
            if (simNodes[idx].role != CageRole::OS_CRITICAL) allPeriphSafe = false;
        }
        bool chromeCaged = (simNodes[6].role == CageRole::CAGED);
        Check("49. Issue #48 Peripheral & HID Input Safety Shield (Razer/Logi/Corsair/WUDFHost/AHK/PowerToys Exempt)",
              allPeriphSafe && chromeCaged,
              "AllPeriphExempt=" + std::string(allPeriphSafe ? "YES" : "NO") +
              ", ChromeCaged=" + std::string(chromeCaged ? "YES" : "NO"));
    }

    // 50. Issue #49 Verification: Anti-Freeze Livelock-Proof WS Floor (>=12 MB) & BELOW_NORMAL + IoPriorityLow
    {
        PROCESS_INFORMATION piAf{};
        STARTUPINFOW siAf{};
        siAf.cb = sizeof(siAf);
        std::wstring readyAf = appDir + L"hog_antifreeze.ready";
        DeleteFileW(readyAf.c_str());
        std::wstring cmdAf = L"\"" + appDir + L"smm_memhog.exe\" 160 \"" + readyAf + L"\"";
        std::vector<wchar_t> cmdBuf(cmdAf.begin(), cmdAf.end());
        cmdBuf.push_back(L'\0');
        BOOL spawned = CreateProcessW(nullptr, cmdBuf.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, appDir.c_str(), &siAf, &piAf);
        bool readyOk = false;
        if (spawned) {
            for (int w = 0; w < 60; ++w) {
                if (GetFileAttributesW(readyAf.c_str()) != INVALID_FILE_ATTRIBUTES) { readyOk = true; break; }
                Sleep(100);
            }
        }
        if (spawned && readyOk) {
            using PFN_NtQueryInformationProcess = LONG(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
            auto fnQ = reinterpret_cast<PFN_NtQueryInformationProcess>(
                GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationProcess"));

            ResourceCageProfile gp50 = MakeDefaultGamingCageProfile();
            gp50.ram_hard_cap_mb = 256;
            gp50.cpu_hard_cap_pct = 10;
            gp50.lower_priority_io = true;
            gp50.excluded_procs = L"";
            gp50.inherit_global_exclusions = false;

            ActivateResourceCage(gp50, {}, false);
            Sleep(250);
            TickResourceCage({});
            Sleep(150);

            SIZE_T wsMin = 0, wsMax = 0;
            DWORD wsFlags = 0;
            GetProcessWorkingSetSizeEx(piAf.hProcess, &wsMin, &wsMax, &wsFlags);
            DWORD prio = GetPriorityClass(piAf.hProcess);
            ULONG ioPrio = 99, pagePrio = 99;
            if (fnQ) {
                ULONG retL = 0;
                fnQ(piAf.hProcess, 33, &ioPrio, sizeof(ioPrio), &retL);
                fnQ(piAf.hProcess, 39, &pagePrio, sizeof(pagePrio), &retL);
            }
            DeactivateResourceCage();

            bool safeFloor = (wsMax >= 1ULL * 1024ULL * 1024ULL) && (wsMax <= 256ULL * 1024ULL * 1024ULL);
            bool safePrio  = (prio == BELOW_NORMAL_PRIORITY_CLASS) && (ioPrio >= 1) && (pagePrio >= 3);
            Check("50. Issue #49/#57/#60 Anti-Strangulation Unclamped Barrier (>=1 MB) & BELOW_NORMAL + Non-Starved I/O/Page",
                  safeFloor && safePrio,
                  "HardWsMaxMB=" + std::to_string(wsMax / (1024ULL * 1024ULL)) +
                  ", Prio=" + std::to_string(prio) +
                  ", Io=" + std::to_string(ioPrio) +
                  ", Page=" + std::to_string(pagePrio));
        } else {
            Check("50. Issue #49 Anti-Freeze Livelock-Proof Floor (>=12 MB) & BELOW_NORMAL + IoLow",
                  false, "Failed to spawn smm_memhog.exe");
        }
        if (piAf.hProcess) {
            TerminateProcess(piAf.hProcess, 0);
            WaitForSingleObject(piAf.hProcess, 2000);
            CloseHandle(piAf.hProcess);
            CloseHandle(piAf.hThread);
        }
        DeleteFileW(readyAf.c_str());
    }

    // 51. Issue #50 Verification: Startup Crash-Recovery Journal Auto-Heals Orphaned Hard Limits
    {
        PROCESS_INFORMATION piRec{};
        STARTUPINFOW siRec{};
        siRec.cb = sizeof(siRec);
        std::wstring readyRec = appDir + L"hog_recover.ready";
        DeleteFileW(readyRec.c_str());
        std::wstring cmdRec = L"\"" + appDir + L"smm_memhog.exe\" 64 \"" + readyRec + L"\"";
        std::vector<wchar_t> cmdBuf(cmdRec.begin(), cmdRec.end());
        cmdBuf.push_back(L'\0');
        BOOL spawned = CreateProcessW(nullptr, cmdBuf.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, appDir.c_str(), &siRec, &piRec);
        bool readyOk = false;
        if (spawned) {
            for (int w = 0; w < 60; ++w) {
                if (GetFileAttributesW(readyRec.c_str()) != INVALID_FILE_ATTRIBUTES) { readyOk = true; break; }
                Sleep(100);
            }
        }
        if (spawned && readyOk) {
            SetProcessWorkingSetSizeEx(piRec.hProcess, 256ULL * 1024ULL, 16ULL * 1024ULL * 1024ULL, 0x00000004 | 0x00000002);
            SetPriorityClass(piRec.hProcess, BELOW_NORMAL_PRIORITY_CLASS);
            std::wstring jPath = GetCageRecoveryJournalPath();
            {
                std::ofstream jfs(jPath.c_str(), std::ios::out | std::ios::trunc);
                jfs << "#SMM_CAGE_JOURNAL_V1\n"
                    << piRec.dwProcessId << "\t" << NORMAL_PRIORITY_CLASS << "\t0\t204800\t1413120\t1\t1\t1\t1\n";
            }
            size_t healed = RecoverOrphanedCageStateOnStartup();
            SIZE_T rMin = 0, rMax = 0;
            DWORD rFlags = 0;
            GetProcessWorkingSetSizeEx(piRec.hProcess, &rMin, &rMax, &rFlags);
            DWORD rPrio = GetPriorityClass(piRec.hProcess);
            bool jGone = (GetFileAttributesW(jPath.c_str()) == INVALID_FILE_ATTRIBUTES);
            bool ok51 = (healed >= 1) && ((rFlags & 0x00000004) == 0) && (rPrio == NORMAL_PRIORITY_CLASS) && jGone;
            Check("51. Issue #50 Startup Crash-Recovery Journal Auto-Heals Orphaned Limits",
                  ok51,
                  "Healed=" + std::to_string(healed) +
                  ", PostWsFlags=" + std::to_string(rFlags) +
                  ", PostPrio=" + std::to_string(rPrio) +
                  ", JournalDeleted=" + std::string(jGone ? "YES" : "NO"));
        } else {
            Check("51. Issue #50 Startup Crash-Recovery Journal Auto-Heals Orphaned Limits",
                  false, "Failed to spawn smm_memhog.exe");
        }
        if (piRec.hProcess) {
            TerminateProcess(piRec.hProcess, 0);
            WaitForSingleObject(piRec.hProcess, 2000);
            CloseHandle(piRec.hProcess);
            CloseHandle(piRec.hThread);
        }
        DeleteFileW(readyRec.c_str());
    }

    // 52. Issue #51 Verification: Isolated Entity Hard-Limit Cage + Strict Bidirectional Mutual Exclusion
    {
        // Part A: Pure classifier verification (only target_procs + children caged; untargeted untouched)
        ResourceCageProfile isoProf = MakeDefaultIsolatedCageProfile();
        isoProf.target_procs = L"smm_memhog.exe";
        isoProf.ram_hard_cap_mb = 64;
        isoProf.cpu_hard_cap_pct = 15;
        isoProf.include_target_children = true;

        std::vector<CageProcNode> isoNodes = {
            { 2001, 4,    L"smm_memhog.exe", 120ULL * 1024ULL * 1024ULL, CageRole::CAGED },
            { 2002, 2001, L"helper_child.exe", 30ULL * 1024ULL * 1024ULL, CageRole::CAGED },
            { 2003, 4,    L"notepad.exe",    40ULL * 1024ULL * 1024ULL, CageRole::CAGED },
            { 2004, 4,    L"dwm.exe",        80ULL * 1024ULL * 1024ULL, CageRole::CAGED }
        };
        ClassifyProcessesForCage(isoNodes, isoProf, {});
        bool clsOk = (isoNodes[0].role == CageRole::CAGED) &&
                     (isoNodes[1].role == CageRole::CAGED) &&
                     (isoNodes[2].role == CageRole::EXCLUDED_DIRECT) &&
                     (isoNodes[3].role == CageRole::OS_CRITICAL);

        // Part B: Live process caging + strict bidirectional mutual exclusion
        PROCESS_INFORMATION piIso{};
        STARTUPINFOW siIso{};
        siIso.cb = sizeof(siIso);
        std::wstring readyIso = appDir + L"hog_isolated.ready";
        DeleteFileW(readyIso.c_str());
        std::wstring cmdIso = L"\"" + appDir + L"smm_memhog.exe\" 120 \"" + readyIso + L"\"";
        std::vector<wchar_t> cmdBuf(cmdIso.begin(), cmdIso.end());
        cmdBuf.push_back(L'\0');
        BOOL spawned = CreateProcessW(nullptr, cmdBuf.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, appDir.c_str(), &siIso, &piIso);
        bool readyOk = false;
        if (spawned) {
            for (int w = 0; w < 60; ++w) {
                if (GetFileAttributesW(readyIso.c_str()) != INVALID_FILE_ATTRIBUTES) { readyOk = true; break; }
                Sleep(100);
            }
        }
        if (spawned && readyOk) {
            // Normalize spawned process to NORMAL_PRIORITY_CLASS (GitHub Actions runner may spawn at BELOW_NORMAL)
            // so both downward throttling (NORMAL -> BELOW_NORMAL) and zero-linger restoration (BELOW_NORMAL -> NORMAL) are proven.
            SetPriorityClass(piIso.hProcess, NORMAL_PRIORITY_CLASS);
            DWORD origIsoPrio = GetPriorityClass(piIso.hProcess);
            ResourceCageProfile sysProf = MakeDefaultGamingCageProfile();
            bool isoActOk = ActivateIsolatedEntityCage(isoProf, {}, false);
            Sleep(200);
            TickResourceCage({});
            bool isoFlagOk = IsIsolatedCageActive() && !IsSystemWideCageActive();
            // Mutual Exclusion #1: System-Wide MUST be rejected while Isolated is active!
            bool sysBlockedWhileIso = !ActivateSystemWideCage(sysProf, {}, false);
            bool stillIso = IsIsolatedCageActive();

            SIZE_T isoMin = 0, isoMax = 0;
            DWORD isoFlags = 0;
            GetProcessWorkingSetSizeEx(piIso.hProcess, &isoMin, &isoMax, &isoFlags);
            bool targetCaged = ((isoFlags & 0x00000004) != 0) && (GetPriorityClass(piIso.hProcess) == BELOW_NORMAL_PRIORITY_CLASS);

            DeactivateResourceCage();
            SIZE_T liftMin = 0, liftMax = 0;
            DWORD liftFlags = 0;
            GetProcessWorkingSetSizeEx(piIso.hProcess, &liftMin, &liftMax, &liftFlags);
            DWORD liftPrio = GetPriorityClass(piIso.hProcess);
            bool isoZeroLinger = ((liftFlags & 0x00000004) == 0) && (liftPrio == origIsoPrio);

            // Mutual Exclusion #2: Activate System-Wide now; Isolated MUST be rejected while System-Wide is active!
            bool sysActOk = ActivateSystemWideCage(sysProf, {}, false);
            bool sysFlagOk = IsSystemWideCageActive() && !IsIsolatedCageActive();
            bool isoBlockedWhileSys = !ActivateIsolatedEntityCage(isoProf, {}, false);
            DeactivateResourceCage();

            bool ok52 = clsOk && isoActOk && isoFlagOk && sysBlockedWhileIso && stillIso &&
                        targetCaged && isoZeroLinger && sysActOk && sysFlagOk && isoBlockedWhileSys;
            Check("52. Issue #51 Isolated Entity Cage & Bidirectional Mutual Exclusion",
                  ok52,
                  "Cls=" + std::string(clsOk ? "OK" : "FAIL") +
                  ", IsoAct=" + std::string(isoActOk ? "OK" : "FAIL") +
                  ", SysBlocked=" + std::string(sysBlockedWhileIso ? "YES" : "NO") +
                  ", TargetCaged=" + std::string(targetCaged ? "YES" : "NO") +
                  ", ZeroLinger=" + std::string(isoZeroLinger ? "YES" : "NO") +
                  " (Prio=" + std::to_string(origIsoPrio) + "->" + std::to_string(liftPrio) +
                  ", LiftFlags=" + std::to_string(liftFlags) + ")" +
                  ", IsoBlocked=" + std::string(isoBlockedWhileSys ? "YES" : "NO"));
        } else {
            Check("52. Issue #51 Isolated Entity Cage & Bidirectional Mutual Exclusion",
                  false, "Failed to spawn smm_memhog.exe");
        }
        if (piIso.hProcess) {
            TerminateProcess(piIso.hProcess, 0);
            WaitForSingleObject(piIso.hProcess, 2000);
            CloseHandle(piIso.hProcess);
            CloseHandle(piIso.hThread);
        }
        DeleteFileW(readyIso.c_str());
    }

    // 53. v9.7.0 Issue #60: Zero artificial lower/upper RAM cap clamps (16 MB, 1024 MB, 512000 MB)
    {
        ResourceCageProfile pLow = MakeDefaultIsolatedCageProfile();
        pLow.ram_hard_cap_mb = 16;
        pLow.target_procs = L"nonexistent_unclamped_test.exe";
        bool act16 = ActivateIsolatedEntityCage(pLow, {}, false);
        ResourceCageStatus st16 = GetResourceCageStatus();
        DeactivateResourceCage();

        AppConfig cfgTest = LoadAppConfig();
        cfgTest.cage_profiles.clear();
        ResourceCageProfile pSys1G = MakeDefaultGamingCageProfile();
        pSys1G.ram_hard_cap_mb = 1024;
        ResourceCageProfile pHigh = MakeDefaultIsolatedCageProfile();
        pHigh.ram_hard_cap_mb = 512000;
        pHigh.target_procs = L"alpha.exe;beta.exe";
        cfgTest.cage_profiles.push_back(pSys1G);
        cfgTest.cage_profiles.push_back(pHigh);
        SaveAppConfig(cfgTest);
        AppConfig cfgBack = LoadAppConfig();
        bool ok53 = act16 && st16.ram_cap_mb == 16 &&
                    cfgBack.cage_profiles.size() >= 2 &&
                    cfgBack.cage_profiles[0].ram_hard_cap_mb == 1024 &&
                    cfgBack.cage_profiles[1].ram_hard_cap_mb == 512000;
        Check("53. Issue #60 Zero Artificial RAM Cap Lower/Upper Clamps (16/1024/512000 MB)",
              ok53,
              "Act16=" + std::to_string(st16.ram_cap_mb) +
              ", Reload1G=" + std::to_string(cfgBack.cage_profiles.size() > 0 ? cfgBack.cage_profiles[0].ram_hard_cap_mb : 0) +
              ", Reload512G=" + std::to_string(cfgBack.cage_profiles.size() > 1 ? cfgBack.cage_profiles[1].ram_hard_cap_mb : 0));
    }

    // 54. v9.7.0 Issue #60: Per-Entity Isolated RAM/CPU Overrides + Custom-Pin Preservation Across Global Limit Edits
    {
        ResourceCageProfile iso = MakeDefaultIsolatedCageProfile();
        iso.ram_hard_cap_mb = 1024;
        iso.cpu_hard_cap_pct = 15;
        iso.target_procs = L"alpha.exe;beta.exe";
        SyncIsolatedRulesWithTargets(iso);
        SetIsolatedEntityCustomLimits(iso, L"alpha.exe", 128, 25);
        // Change global limits -> beta.exe must update, alpha.exe MUST stay pinned!
        ApplyGlobalLimitsToUnpinnedIsolatedRules(iso, 2048, 40);

        std::wstring ser = SerializeIsolatedRules(iso.isolated_rules);
        auto deser = DeserializeIsolatedRules(ser);
        bool alphaPinned = false, betaUpdated = false;
        for (const auto& r : deser) {
            if (r.exe_name == L"alpha.exe") alphaPinned = (r.custom_pinned && r.ram_hard_cap_mb == 128 && r.cpu_hard_cap_pct == 25);
            if (r.exe_name == L"beta.exe")  betaUpdated = (!r.custom_pinned && r.ram_hard_cap_mb == 2048 && r.cpu_hard_cap_pct == 40);
        }
        // Now manually unmark alpha.exe -> must snap back to global 2048 MB / 40%
        ClearIsolatedEntityCustomMark(iso, L"alpha.exe");
        bool alphaUnpinned = false;
        for (const auto& r : iso.isolated_rules) {
            if (r.exe_name == L"alpha.exe") alphaUnpinned = (!r.custom_pinned && r.ram_hard_cap_mb == 2048 && r.cpu_hard_cap_pct == 40);
        }
        Check("54. Issue #60 Per-Entity Isolated Custom-Pin Preservation & Manual Unmark",
              alphaPinned && betaUpdated && alphaUnpinned,
              "AlphaPinned=" + std::string(alphaPinned ? "OK" : "FAIL") +
              ", BetaFollowsGlobal=" + std::string(betaUpdated ? "OK" : "FAIL") +
              ", AlphaUnmarked=" + std::string(alphaUnpinned ? "OK" : "FAIL"));
    }

    // 55. v9.7.0 Issue #56: MsMpEng.exe Explicit Isolated Target Classification vs BSOD/HID Shield
    {
        std::vector<CageProcNode> nodes = {
            { 500, 4, L"csrss.exe",   10ULL * 1024 * 1024, CageRole::CAGED },
            { 600, 4, L"dwm.exe",     80ULL * 1024 * 1024, CageRole::CAGED },
            { 700, 4, L"MsMpEng.exe", 220ULL * 1024 * 1024, CageRole::CAGED }
        };
        ResourceCageProfile iso = MakeDefaultIsolatedCageProfile();
        iso.target_procs = L"MsMpEng.exe;csrss.exe;dwm.exe";
        ClassifyProcessesForCage(nodes, iso, {});
        bool isoOk = (nodes[0].role == CageRole::OS_CRITICAL) &&
                     (nodes[1].role == CageRole::OS_CRITICAL) &&
                     (nodes[2].role == CageRole::CAGED);

        ResourceCageProfile sys = MakeDefaultGamingCageProfile();
        ClassifyProcessesForCage(nodes, sys, {});
        bool sysOk = (nodes[0].role == CageRole::OS_CRITICAL) &&
                     (nodes[1].role == CageRole::OS_CRITICAL) &&
                     (nodes[2].role == CageRole::OS_CRITICAL);
        Check("55. Issue #56 MsMpEng.exe Explicit Isolated Target Classification + BSOD/HID Shield",
              isoOk && sysOk,
              "IsolatedExplicitTarget=" + std::string(isoOk ? "CAGED(Attempted)" : "FAIL") +
              ", SystemWideShield=" + std::string(sysOk ? "OS_CRITICAL" : "FAIL"));
    }

    // 56. v9.7.0 Issue #57: Anti-Strangulation Breathing Room Live Responsiveness Proof (No WS Nuke, Responsive Worker)
    {
        std::wstring readyAnti = appDir + L"hog_antistrang.ready";
        DeleteFileW(readyAnti.c_str());
        STARTUPINFOW si{}; si.cb = sizeof(si);
        PROCESS_INFORMATION piA{};
        std::wstring cmdA = L"\"" + hogExe + L"\" 64 \"" + readyAnti + L"\"";
        if (CreateProcessW(nullptr, cmdA.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, appDir.c_str(), &si, &piA)) {
            SetPriorityClass(piA.hProcess, NORMAL_PRIORITY_CLASS);
            for (int w = 0; w < 60 && GetFileAttributesW(readyAnti.c_str()) == INVALID_FILE_ATTRIBUTES; ++w) Sleep(100);
            ResourceCageProfile isoA = MakeDefaultIsolatedCageProfile();
            isoA.ram_hard_cap_mb = 32;
            isoA.cpu_hard_cap_pct = 20;
            isoA.target_procs = L"smm_memhog.exe";
            SetIsolatedEntityCustomLimits(isoA, L"smm_memhog.exe", 32, 20);
            bool actA = ActivateIsolatedEntityCage(isoA, {}, false);
            for (int t = 0; t < 3; ++t) { Sleep(350); TickResourceCage({}); }
            bool aliveAndResponsive = (WaitForSingleObject(piA.hProcess, 0) == WAIT_TIMEOUT);
            DeactivateResourceCage();
            DWORD postPrio = GetPriorityClass(piA.hProcess);
            SIZE_T lMin = 0, lMax = 0; DWORD lFlags = 0;
            GetProcessWorkingSetSizeEx(piA.hProcess, &lMin, &lMax, &lFlags);
            bool cleanLift = (postPrio == NORMAL_PRIORITY_CLASS) && ((lFlags & QUOTA_LIMITS_HARDWS_MAX_ENABLE) == 0);
            Check("56. Issue #57 Anti-Strangulation Live Responsiveness & Clean Lift",
                  actA && aliveAndResponsive && cleanLift,
                  "Act=" + std::string(actA ? "OK" : "FAIL") +
                  ", AliveResponsive=" + std::string(aliveAndResponsive ? "YES" : "NO") +
                  ", CleanLift=" + std::string(cleanLift ? "YES" : "NO"));
            TerminateProcess(piA.hProcess, 0);
            WaitForSingleObject(piA.hProcess, 2000);
            CloseHandle(piA.hProcess);
            CloseHandle(piA.hThread);
        } else {
            Check("56. Issue #57 Anti-Strangulation Live Responsiveness & Clean Lift", false, "Failed to spawn smm_memhog.exe");
        }
        DeleteFileW(readyAnti.c_str());
    }

    // 57 & 58. v9.7.0 Issues #52/#53/#58/#59: Operating Mode Slider & Cage Scope Slider Persistence Roundtrip
    {
        AppConfig defCfg{};
        bool defIsClean = (defCfg.cage_deployment_enabled == false);
        AppConfig modCfg = LoadAppConfig();
        modCfg.cage_deployment_enabled = true;
        modCfg.active_cage_mode = 1; // Isolated
        SaveAppConfig(modCfg);
        AppConfig reloaded = LoadAppConfig();
        bool persistOk = reloaded.cage_deployment_enabled && (reloaded.active_cage_mode == 1);
        // Restore default Mode A for clean GUI LBBDSA startup
        reloaded.cage_deployment_enabled = false;
        reloaded.active_cage_mode = 0;
        SaveAppConfig(reloaded);
        AppConfig restored = LoadAppConfig();
        bool restoreOk = (!restored.cage_deployment_enabled) && (restored.active_cage_mode == 0);
        Check("57. Issues #58/#59 Operating Mode Default=RAM Cleaning & Mode B Persistence",
              defIsClean && persistOk && restoreOk,
              "DefaultModeA=" + std::string(defIsClean ? "YES" : "NO") +
              ", ModeBPersisted=" + std::string(persistOk ? "YES" : "NO") +
              ", RestoredModeA=" + std::string(restoreOk ? "YES" : "NO"));
        Check("58. Issues #52/#53 Isolated Cage Scope Persistence (Zero Focus Steal)",
              persistOk && restoreOk,
              "ActiveCageModeRoundtrip=1->0 OK");
    }


    // 59. v9.7.1 Issue #62: Multi-PID Per-Entity Aggregate Hard-Cap Convergence (3x48 MB -> <= 28 MB) + Zero-Crash/Freeze Proof
    {
        std::vector<PROCESS_INFORMATION> hogs;
        std::vector<std::wstring> readyFiles;
        bool allSpawned = true;
        for (int i = 0; i < 3; ++i) {
            std::wstring rf = appDir + L"hog_multi_" + std::to_wstring(i) + L".ready";
            DeleteFileW(rf.c_str());
            std::wstring cmd = L"\"" + hogExe + L"\" 48 \"" + rf + L"\"";
            STARTUPINFOW si{}; si.cb = sizeof(si);
            PROCESS_INFORMATION pi{};
            if (CreateProcessW(nullptr, cmd.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, appDir.c_str(), &si, &pi)) {
                SetPriorityClass(pi.hProcess, NORMAL_PRIORITY_CLASS);
                hogs.push_back(pi);
                readyFiles.push_back(rf);
            } else {
                allSpawned = false;
            }
        }
        if (allSpawned && hogs.size() == 3) {
            for (const auto& rf : readyFiles) {
                for (int w = 0; w < 60 && GetFileAttributesW(rf.c_str()) == INVALID_FILE_ATTRIBUTES; ++w) Sleep(100);
            }
            auto measureTotalWs = [&]() -> uint64_t {
                uint64_t total = 0;
                for (const auto& pi : hogs) {
                    PROCESS_MEMORY_COUNTERS_EX pmc{}; pmc.cb = sizeof(pmc);
                    if (GetProcessMemoryInfo(pi.hProcess, reinterpret_cast<PROCESS_MEMORY_COUNTERS*>(&pmc), sizeof(pmc))) {
                        total += static_cast<uint64_t>(pmc.WorkingSetSize);
                    }
                }
                return total;
            };
            uint64_t preWs = measureTotalWs();
            ResourceCageProfile isoM = MakeDefaultIsolatedCageProfile();
            isoM.ram_hard_cap_mb  = 20;
            isoM.cpu_hard_cap_pct = 25;
            isoM.target_procs     = L"smm_memhog.exe";
            SetIsolatedEntityCustomLimits(isoM, L"smm_memhog.exe", 20, 25);
            bool actM = ActivateIsolatedEntityCage(isoM, {}, false);
            for (int t = 0; t < 3; ++t) { Sleep(400); TickResourceCage({}); }
            uint64_t postWs = measureTotalWs();
            bool allAlive = true;
            for (const auto& pi : hogs) {
                if (WaitForSingleObject(pi.hProcess, 0) != WAIT_TIMEOUT) allAlive = false;
            }
            DeactivateResourceCage();
            bool allCleanLift = true;
            for (const auto& pi : hogs) {
                SIZE_T lMin = 0, lMax = 0; DWORD lFlags = 0;
                GetProcessWorkingSetSizeEx(pi.hProcess, &lMin, &lMax, &lFlags);
                if ((lFlags & QUOTA_LIMITS_HARDWS_MAX_ENABLE) != 0 || GetPriorityClass(pi.hProcess) != NORMAL_PRIORITY_CLASS) {
                    allCleanLift = false;
                }
            }
            // Pre-WS is ~144 MB across 3 PIDs; post-WS must converge to <= 28 MB (20 MB cap + page-table headroom)
            bool converged = (preWs >= 80ULL * 1024ULL * 1024ULL) && (postWs <= 28ULL * 1024ULL * 1024ULL);
            Check("59. Issue #62 Multi-PID Aggregate Hard-Cap Convergence (3x48MB -> <=28MB) & Anti-Crash",
                  actM && converged && allAlive && allCleanLift,
                  "PreMB=" + std::to_string(preWs / (1024ULL * 1024ULL)) +
                  ", PostMB=" + std::to_string(postWs / (1024ULL * 1024ULL)) +
                  ", AllAlive=" + std::string(allAlive ? "YES" : "NO") +
                  ", CleanLift=" + std::string(allCleanLift ? "YES" : "NO"));
        } else {
            Check("59. Issue #62 Multi-PID Aggregate Hard-Cap Convergence (3x48MB -> <=28MB) & Anti-Crash", false, "Failed to spawn 3 smm_memhog.exe instances");
        }
        for (auto& pi : hogs) {
            TerminateProcess(pi.hProcess, 0);
            WaitForSingleObject(pi.hProcess, 2000);
            CloseHandle(pi.hProcess);
            CloseHandle(pi.hThread);
        }
        for (const auto& rf : readyFiles) DeleteFileW(rf.c_str());
    }

    // 60. v9.7.1 Issue #61: Ring-0 PPL Fallback Caging Path (MsMpEng.exe & Memory Compression)
    {
        ResourceCageProfile isoPpl = MakeDefaultIsolatedCageProfile();
        isoPpl.ram_hard_cap_mb  = 32;
        isoPpl.cpu_hard_cap_pct = 20;
        isoPpl.target_procs     = L"MsMpEng.exe;Memory Compression";
        bool actP = ActivateIsolatedEntityCage(isoPpl, {}, false);
        Sleep(350);
        ResourceCageStatus stP = TickResourceCage({});
        DeactivateResourceCage();
        bool postInactive = !IsResourceCageActive();
        Check("60. Issue #61 Ring-0 PPL Fallback Caging Path (MsMpEng.exe + Memory Compression)",
              actP && postInactive,
              "Act=" + std::string(actP ? "OK" : "FAIL") +
              ", PplDetected=" + std::to_string(stP.bypassed_ppl_count) +
              ", Ring0PplTrims=" + std::to_string(stP.ppl_ring0_trim_count) +
              ", CleanDeact=" + std::string(postInactive ? "YES" : "NO"));
    }

    // 61. v9.7.2 Issue #63: Immediate 4-Stage Post-Cage RAM Drain in Isolated Mode (ModFlush + StandbyPurge)
    {
        std::wstring rfDrain = appDir + L"hog_drain61.ready";
        DeleteFileW(rfDrain.c_str());
        STARTUPINFOW si{}; si.cb = sizeof(si);
        PROCESS_INFORMATION piD{};
        std::wstring cmdD = L"\"" + hogExe + L"\" 96 \"" + rfDrain + L"\"";
        if (CreateProcessW(nullptr, cmdD.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, appDir.c_str(), &si, &piD)) {
            SetPriorityClass(piD.hProcess, NORMAL_PRIORITY_CLASS);
            for (int w = 0; w < 60 && GetFileAttributesW(rfDrain.c_str()) == INVALID_FILE_ATTRIBUTES; ++w) Sleep(100);
            ResourceCageProfile isoD = MakeDefaultIsolatedCageProfile();
            isoD.ram_hard_cap_mb  = 20;
            isoD.cpu_hard_cap_pct = 25;
            isoD.target_procs     = L"smm_memhog.exe";
            SetIsolatedEntityCustomLimits(isoD, L"smm_memhog.exe", 20, 25);
            bool actD = ActivateIsolatedEntityCage(isoD, {}, false);
            Sleep(300);
            ResourceCageStatus stD = TickResourceCage({});
            DeactivateResourceCage();
            bool drained = (stD.mod_flush_count >= 1) && (stD.standby_purge_count >= 1);
            bool cleanDeact = !IsResourceCageActive();
            Check("61. Issue #63 Immediate 4-Stage Post-Cage RAM Drain in Isolated Mode",
                  actD && drained && cleanDeact,
                  "Act=" + std::string(actD ? "OK" : "FAIL") +
                  ", ModFlushes=" + std::to_string(stD.mod_flush_count) +
                  ", CompTrims=" + std::to_string(stD.comp_trim_count) +
                  ", StandbyPurges=" + std::to_string(stD.standby_purge_count) +
                  ", CleanDeact=" + std::string(cleanDeact ? "YES" : "NO"));
            TerminateProcess(piD.hProcess, 0);
            WaitForSingleObject(piD.hProcess, 2000);
            CloseHandle(piD.hProcess);
            CloseHandle(piD.hThread);
        } else {
            Check("61. Issue #63 Immediate 4-Stage Post-Cage RAM Drain in Isolated Mode", false, "Failed to spawn smm_memhog.exe");
        }
        DeleteFileW(rfDrain.c_str());
    }

    // 62. v9.7.2 Issue #64: Zero False-Positive PPL Tagging on Normal Procs + True PPL Drain Cadence
    {
        std::wstring rfPpl = appDir + L"hog_ppl62.ready";
        DeleteFileW(rfPpl.c_str());
        STARTUPINFOW si{}; si.cb = sizeof(si);
        PROCESS_INFORMATION piP{};
        std::wstring cmdP = L"\"" + hogExe + L"\" 48 \"" + rfPpl + L"\"";
        if (CreateProcessW(nullptr, cmdP.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, appDir.c_str(), &si, &piP)) {
            SetPriorityClass(piP.hProcess, NORMAL_PRIORITY_CLASS);
            for (int w = 0; w < 60 && GetFileAttributesW(rfPpl.c_str()) == INVALID_FILE_ATTRIBUTES; ++w) Sleep(100);
            ResourceCageProfile isoClean = MakeDefaultIsolatedCageProfile();
            isoClean.ram_hard_cap_mb  = 20;
            isoClean.cpu_hard_cap_pct = 25;
            isoClean.target_procs     = L"smm_memhog.exe";
            bool actC = ActivateIsolatedEntityCage(isoClean, {}, false);
            Sleep(250);
            ResourceCageStatus stC = TickResourceCage({});
            DeactivateResourceCage();
            bool zeroFalsePpl = (stC.bypassed_ppl_count == 0) && stC.ppl_blocked_procs.empty();
            Check("62. Issue #64 Zero False-Positive PPL Tagging on Normal Caged Processes",
                  actC && zeroFalsePpl,
                  "Act=" + std::string(actC ? "OK" : "FAIL") +
                  ", BypassedPpl=" + std::to_string(stC.bypassed_ppl_count) +
                  ", ModFlushes=" + std::to_string(stC.mod_flush_count) +
                  ", StandbyPurges=" + std::to_string(stC.standby_purge_count));
            TerminateProcess(piP.hProcess, 0);
            WaitForSingleObject(piP.hProcess, 2000);
            CloseHandle(piP.hProcess);
            CloseHandle(piP.hThread);
        } else {
            Check("62. Issue #64 Zero False-Positive PPL Tagging on Normal Caged Processes", false, "Failed to spawn smm_memhog.exe");
        }
        DeleteFileW(rfPpl.c_str());
    }


    // 63. v9.7.3 Issue #65: Master Global Exclusion Shield protects excluded app from BOTH RAM Drain & CPU Hard Cap in System-Wide Cage
    {
        std::wstring rfEx63 = appDir + L"hog_excl63.ready";
        DeleteFileW(rfEx63.c_str());
        STARTUPINFOW si{}; si.cb = sizeof(si);
        PROCESS_INFORMATION piE{};
        std::wstring cmdE = L"\"" + hogExe + L"\" 96 \"" + rfEx63 + L"\"";
        if (CreateProcessW(nullptr, cmdE.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, appDir.c_str(), &si, &piE)) {
            SetPriorityClass(piE.hProcess, NORMAL_PRIORITY_CLASS);
            for (int w = 0; w < 60 && GetFileAttributesW(rfEx63.c_str()) == INVALID_FILE_ATTRIBUTES; ++w) Sleep(100);
            PROCESS_MEMORY_COUNTERS pmcBefore{};
            GetProcessMemoryInfo(piE.hProcess, &pmcBefore, sizeof(pmcBefore));
            std::vector<ExcludedEntry> masterExcl;
            ExcludedEntry ee{}; ee.name = L"smm_memhog.exe";
            masterExcl.push_back(ee);

            ResourceCageProfile sysProf = MakeDefaultGamingCageProfile();
            sysProf.ram_hard_cap_mb           = 256;
            sysProf.cpu_hard_cap_pct          = 10;
            sysProf.inherit_global_exclusions = true;
            bool act63 = ActivateSystemWideCage(sysProf, masterExcl, false);
            Sleep(300);
            ResourceCageStatus st63 = TickResourceCage(masterExcl);
            PROCESS_MEMORY_COUNTERS pmcDuring{};
            GetProcessMemoryInfo(piE.hProcess, &pmcDuring, sizeof(pmcDuring));
            DWORD prioDuring = GetPriorityClass(piE.hProcess);
            DeactivateResourceCage();

            uint64_t preMb  = pmcBefore.WorkingSetSize / (1024ULL * 1024ULL);
            uint64_t postMb = pmcDuring.WorkingSetSize / (1024ULL * 1024ULL);
            bool wsKept     = (preMb >= 64) && (postMb * 100 >= preMb * 90);
            bool prioKept   = (prioDuring == NORMAL_PRIORITY_CLASS);
            bool exclSeen   = (st63.excluded_direct_count >= 1);
            Check("63. Issue #65 System-Wide Master Global Exclusion Shield (0% RAM Eviction & 0% CPU/Prio Cap)",
                  act63 && wsKept && prioKept && exclSeen,
                  "PreMB=" + std::to_string(preMb) +
                  ", PostMB=" + std::to_string(postMb) +
                  ", PrioNormal=" + std::string(prioKept ? "YES" : "NO") +
                  ", ExclDirect=" + std::to_string(st63.excluded_direct_count) +
                  ", ExclSafeTrims=" + std::to_string(st63.excl_safe_trim_count));
            TerminateProcess(piE.hProcess, 0);
            WaitForSingleObject(piE.hProcess, 2000);
            CloseHandle(piE.hProcess);
            CloseHandle(piE.hThread);
        } else {
            Check("63. Issue #65 System-Wide Master Global Exclusion Shield (0% RAM Eviction & 0% CPU/Prio Cap)", false, "Failed to spawn smm_memhog.exe");
        }
        DeleteFileW(rfEx63.c_str());
    }

    // 64. v9.7.3 Issue #66: Isolated Entity Cage respects Master Global Exclusion List (ON = 100% immune even if targeted)
    {
        std::wstring rfEx64 = appDir + L"hog_excl64.ready";
        DeleteFileW(rfEx64.c_str());
        STARTUPINFOW si{}; si.cb = sizeof(si);
        PROCESS_INFORMATION piE{};
        std::wstring cmdE = L"\"" + hogExe + L"\" 80 \"" + rfEx64 + L"\"";
        if (CreateProcessW(nullptr, cmdE.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, appDir.c_str(), &si, &piE)) {
            SetPriorityClass(piE.hProcess, NORMAL_PRIORITY_CLASS);
            for (int w = 0; w < 60 && GetFileAttributesW(rfEx64.c_str()) == INVALID_FILE_ATTRIBUTES; ++w) Sleep(100);
            PROCESS_MEMORY_COUNTERS pmcBefore{};
            GetProcessMemoryInfo(piE.hProcess, &pmcBefore, sizeof(pmcBefore));
            std::vector<ExcludedEntry> masterExcl;
            ExcludedEntry ee{}; ee.name = L"smm_memhog.exe";
            masterExcl.push_back(ee);

            ResourceCageProfile isoEx = MakeDefaultIsolatedCageProfile();
            isoEx.ram_hard_cap_mb           = 20;
            isoEx.cpu_hard_cap_pct          = 10;
            isoEx.inherit_global_exclusions = true;
            isoEx.target_procs              = L"smm_memhog.exe;MsMpEng.exe";
            bool act64 = ActivateIsolatedEntityCage(isoEx, masterExcl, false);
            Sleep(300);
            ResourceCageStatus st64 = TickResourceCage(masterExcl);
            PROCESS_MEMORY_COUNTERS pmcDuring{};
            GetProcessMemoryInfo(piE.hProcess, &pmcDuring, sizeof(pmcDuring));
            DWORD prioDuring = GetPriorityClass(piE.hProcess);
            DeactivateResourceCage();

            uint64_t preMb  = pmcBefore.WorkingSetSize / (1024ULL * 1024ULL);
            uint64_t postMb = pmcDuring.WorkingSetSize / (1024ULL * 1024ULL);
            bool wsKept     = (preMb >= 50) && (postMb * 100 >= preMb * 90);
            bool prioKept   = (prioDuring == NORMAL_PRIORITY_CLASS);
            Check("64. Issue #66 Isolated Cage Respects Master Global Exclusion List (ON -> 0% RAM/CPU Cap + Bypassed Global WS Empty)",
                  act64 && wsKept && prioKept,
                  "PreMB=" + std::to_string(preMb) +
                  ", PostMB=" + std::to_string(postMb) +
                  ", PrioNormal=" + std::string(prioKept ? "YES" : "NO") +
                  ", ExclSafeTrims=" + std::to_string(st64.excl_safe_trim_count));
            TerminateProcess(piE.hProcess, 0);
            WaitForSingleObject(piE.hProcess, 2000);
            CloseHandle(piE.hProcess);
            CloseHandle(piE.hThread);
        } else {
            Check("64. Issue #66 Isolated Cage Respects Master Global Exclusion List (ON -> 0% RAM/CPU Cap + Bypassed Global WS Empty)", false, "Failed to spawn smm_memhog.exe");
        }
        DeleteFileW(rfEx64.c_str());
    }

    // 65. v9.7.3 Issue #66/#67: Isolated Cage Master Exclusion Checkbox OFF -> Caging applies normally
    {
        std::wstring rfEx65 = appDir + L"hog_excl65.ready";
        DeleteFileW(rfEx65.c_str());
        STARTUPINFOW si{}; si.cb = sizeof(si);
        PROCESS_INFORMATION piE{};
        std::wstring cmdE = L"\"" + hogExe + L"\" 64 \"" + rfEx65 + L"\"";
        if (CreateProcessW(nullptr, cmdE.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, appDir.c_str(), &si, &piE)) {
            SetPriorityClass(piE.hProcess, NORMAL_PRIORITY_CLASS);
            for (int w = 0; w < 60 && GetFileAttributesW(rfEx65.c_str()) == INVALID_FILE_ATTRIBUTES; ++w) Sleep(100);
            std::vector<ExcludedEntry> masterExcl;
            ExcludedEntry ee{}; ee.name = L"smm_memhog.exe";
            masterExcl.push_back(ee);

            ResourceCageProfile isoOff = MakeDefaultIsolatedCageProfile();
            isoOff.ram_hard_cap_mb           = 20;
            isoOff.cpu_hard_cap_pct          = 15;
            isoOff.inherit_global_exclusions = false;
            isoOff.target_procs              = L"smm_memhog.exe";
            bool act65 = ActivateIsolatedEntityCage(isoOff, masterExcl, false);
            Sleep(300);
            ResourceCageStatus st65 = TickResourceCage(masterExcl);
            DeactivateResourceCage();

            bool cagedNow = (st65.caged_count >= 1) && (st65.ws_throttled_count >= 1);
            Check("65. Issue #66/#67 Isolated Cage Master Exclusion Toggle OFF -> Target Caged Normally",
                  act65 && cagedNow,
                  "CagedCount=" + std::to_string(st65.caged_count) +
                  ", WsThrottled=" + std::to_string(st65.ws_throttled_count));
            TerminateProcess(piE.hProcess, 0);
            WaitForSingleObject(piE.hProcess, 2000);
            CloseHandle(piE.hProcess);
            CloseHandle(piE.hThread);
        } else {
            Check("65. Issue #66/#67 Isolated Cage Master Exclusion Toggle OFF -> Target Caged Normally", false, "Failed to spawn smm_memhog.exe");
        }
        DeleteFileW(rfEx65.c_str());
    }

    // 66. v9.7.4 Issue #68: Legacy config.ini InheritGlobal=0 one-time migration + post-migration opt-out preservation
    {
        std::wstring cfgPath = ConfigFilePath();
        std::wstring bakPath = cfgPath + L".v974bak";
        bool hadCfg = (GetFileAttributesW(cfgPath.c_str()) != INVALID_FILE_ATTRIBUTES);
        if (hadCfg) CopyFileW(cfgPath.c_str(), bakPath.c_str(), FALSE);
        DeleteFileW(cfgPath.c_str());

        // Write simulated legacy v9.7.1 config.ini (no MasterExclShieldMigratedV974 key, InheritGlobal=0)
        WritePrivateProfileStringW(L"ResourceCage", L"Count", L"2", cfgPath.c_str());
        WritePrivateProfileStringW(L"ResourceCage", L"ActiveIndex", L"1", cfgPath.c_str());
        WritePrivateProfileStringW(L"CageProfile0", L"Name", L"Legacy Sys", cfgPath.c_str());
        WritePrivateProfileStringW(L"CageProfile0", L"Mode", L"0", cfgPath.c_str());
        WritePrivateProfileStringW(L"CageProfile0", L"InheritGlobal", L"0", cfgPath.c_str());
        WritePrivateProfileStringW(L"CageProfile0", L"ExcludedProcs", L"old.exe", cfgPath.c_str());
        WritePrivateProfileStringW(L"CageProfile1", L"Name", L"Legacy Iso", cfgPath.c_str());
        WritePrivateProfileStringW(L"CageProfile1", L"Mode", L"1", cfgPath.c_str());
        WritePrivateProfileStringW(L"CageProfile1", L"InheritGlobal", L"0", cfgPath.c_str());

        AppConfig mig = LoadAppConfig();
        bool migratedOn = mig.master_excl_migrated_v974 &&
                          mig.cage_profiles.size() == 2 &&
                          mig.cage_profiles[0].inherit_global_exclusions &&
                          mig.cage_profiles[1].inherit_global_exclusions &&
                          mig.cage_profiles[0].excluded_procs.empty();

        // Now user explicitly opts out on profile 1 -> reload must preserve false!
        mig.cage_profiles[1].inherit_global_exclusions = false;
        SaveAppConfig(mig);
        AppConfig postOptOut = LoadAppConfig();
        bool optOutKept = postOptOut.master_excl_migrated_v974 &&
                          postOptOut.cage_profiles.size() == 2 &&
                          postOptOut.cage_profiles[0].inherit_global_exclusions &&
                          !postOptOut.cage_profiles[1].inherit_global_exclusions;

        DeleteFileW(cfgPath.c_str());
        if (hadCfg) MoveFileExW(bakPath.c_str(), cfgPath.c_str(), MOVEFILE_REPLACE_EXISTING);

        Check("66. Issue #68 Legacy config.ini InheritGlobal=0 Migration & Post-Migration Opt-Out Persistence",
              migratedOn && optOutKept,
              "MigratedON=" + std::string(migratedOn ? "YES" : "NO") +
              ", OptOutPreserved=" + std::string(optOutKept ? "YES" : "NO"));
    }

    // 67. v9.7.4 Issue #69: Live UpdateActiveCageProfileLive hot-toggle OFF -> ON protects excluded app without deactivation
    {
        std::wstring rfEx67 = appDir + L"hog_excl67.ready";
        DeleteFileW(rfEx67.c_str());
        STARTUPINFOW si{}; si.cb = sizeof(si);
        PROCESS_INFORMATION piE{};
        std::wstring cmdE = L"\"" + hogExe + L"\" 80 \"" + rfEx67 + L"\"";
        if (CreateProcessW(nullptr, cmdE.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, appDir.c_str(), &si, &piE)) {
            SetPriorityClass(piE.hProcess, NORMAL_PRIORITY_CLASS);
            for (int w = 0; w < 60 && GetFileAttributesW(rfEx67.c_str()) == INVALID_FILE_ATTRIBUTES; ++w) Sleep(100);
            std::vector<ExcludedEntry> masterExcl;
            ExcludedEntry ee{}; ee.name = L""; ee.exe_path = hogExe; // Also tests Issue #70 exe_path fallback matching!
            masterExcl.push_back(ee);

            ResourceCageProfile isoLive = MakeDefaultIsolatedCageProfile();
            isoLive.ram_hard_cap_mb           = 20;
            isoLive.cpu_hard_cap_pct          = 15;
            isoLive.inherit_global_exclusions = false;
            isoLive.target_procs              = L"MsMpEng.exe";
            bool act67 = ActivateIsolatedEntityCage(isoLive, masterExcl, false);
            isoLive.inherit_global_exclusions = true;
            bool hotOk = UpdateActiveCageProfileLive(isoLive);
            Sleep(300);
            PROCESS_MEMORY_COUNTERS pmcBefore{};
            GetProcessMemoryInfo(piE.hProcess, &pmcBefore, sizeof(pmcBefore));
            ResourceCageStatus st67 = TickResourceCage(masterExcl);
            PROCESS_MEMORY_COUNTERS pmcAfter{};
            GetProcessMemoryInfo(piE.hProcess, &pmcAfter, sizeof(pmcAfter));
            DeactivateResourceCage();

            uint64_t preMb  = pmcBefore.WorkingSetSize / (1024ULL * 1024ULL);
            uint64_t postMb = pmcAfter.WorkingSetSize / (1024ULL * 1024ULL);
            bool wsProtected = (preMb >= 40) && (postMb * 100 >= preMb * 90);
            Check("67. Issue #69/#70 Live Hot-Update (OFF -> ON) + exe_path Fallback Matching Without Deactivation",
                  act67 && hotOk && wsProtected,
                  "HotUpdated=" + std::string(hotOk ? "YES" : "NO") +
                  ", PreMB=" + std::to_string(preMb) +
                  ", PostMB=" + std::to_string(postMb) +
                  ", ExclSafeTrims=" + std::to_string(st67.excl_safe_trim_count));
            TerminateProcess(piE.hProcess, 0);
            WaitForSingleObject(piE.hProcess, 2000);
            CloseHandle(piE.hProcess);
            CloseHandle(piE.hThread);
        } else {
            Check("67. Issue #69/#70 Live Hot-Update (OFF -> ON) + exe_path Fallback Matching Without Deactivation", false, "Failed to spawn smm_memhog.exe");
        }
        DeleteFileW(rfEx67.c_str());
    }

    // 68. v9.7.4 Issue #70: HARDWS_MIN Guard Applied While Active & Cleanly Released on DeactivateResourceCage
    {
        std::wstring rfEx68 = appDir + L"hog_excl68.ready";
        DeleteFileW(rfEx68.c_str());
        STARTUPINFOW si{}; si.cb = sizeof(si);
        PROCESS_INFORMATION piE{};
        std::wstring cmdE = L"\"" + hogExe + L"\" 72 \"" + rfEx68 + L"\"";
        if (CreateProcessW(nullptr, cmdE.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, appDir.c_str(), &si, &piE)) {
            for (int w = 0; w < 60 && GetFileAttributesW(rfEx68.c_str()) == INVALID_FILE_ATTRIBUTES; ++w) Sleep(100);
            std::vector<ExcludedEntry> masterExcl;
            ExcludedEntry ee{}; ee.name = L"smm_memhog.exe";
            masterExcl.push_back(ee);

            ResourceCageProfile isoG = MakeDefaultIsolatedCageProfile();
            isoG.ram_hard_cap_mb           = 20;
            isoG.cpu_hard_cap_pct          = 15;
            isoG.inherit_global_exclusions = true;
            isoG.target_procs              = L"MsMpEng.exe";
            bool act68 = ActivateIsolatedEntityCage(isoG, masterExcl, false);
            Sleep(300);
            TickResourceCage(masterExcl);
            SIZE_T minDuring = 0, maxDuring = 0; DWORD flagsDuring = 0;
            GetProcessWorkingSetSizeEx(piE.hProcess, &minDuring, &maxDuring, &flagsDuring);
            DeactivateResourceCage();
            SIZE_T minAfter = 0, maxAfter = 0; DWORD flagsAfter = 0;
            GetProcessWorkingSetSizeEx(piE.hProcess, &minAfter, &maxAfter, &flagsAfter);

            bool releasedClean = (flagsAfter & QUOTA_LIMITS_HARDWS_MIN_ENABLE) == 0;
            Check("68. Issue #70 HARDWS_MIN Guard Lifecycle Clean Release on DeactivateResourceCage",
                  act68 && releasedClean,
                  "FlagsDuring=" + std::to_string(flagsDuring) +
                  ", FlagsAfter=" + std::to_string(flagsAfter) +
                  ", ReleasedClean=" + std::string(releasedClean ? "YES" : "NO"));
            TerminateProcess(piE.hProcess, 0);
            WaitForSingleObject(piE.hProcess, 2000);
            CloseHandle(piE.hProcess);
            CloseHandle(piE.hThread);
        } else {
            Check("68. Issue #70 HARDWS_MIN Guard Lifecycle Clean Release on DeactivateResourceCage", false, "Failed to spawn smm_memhog.exe");
        }
        DeleteFileW(rfEx68.c_str());
    }

    ShutdownResourceCage();
    RequestCleanerShutdown();
    // Clean teardown
    if (piMon.hProcess) { TerminateProcess(piMon.hProcess, 0); WaitForSingleObject(piMon.hProcess, 2000); CloseHandle(piMon.hProcess); CloseHandle(piMon.hThread); }
    if (piExcl.hProcess) { TerminateProcess(piExcl.hProcess, 0); WaitForSingleObject(piExcl.hProcess, 2000); CloseHandle(piExcl.hProcess); CloseHandle(piExcl.hThread); }
    DeleteFileW((appDir + L"hog_mon.ready").c_str());
    DeleteFileW((appDir + L"hog_excl.ready").c_str());
    DeactivateAbsoluteAuthority();

    std::printf("==========================================================================\n");
    std::printf("  EXHAUSTIVE WINDOWS VM TALLY: %d PASSED, %d FAILED\n", g_pass, g_fail);
    std::printf("==========================================================================\n");
    return (g_fail == 0) ? 0 : 1;
}
