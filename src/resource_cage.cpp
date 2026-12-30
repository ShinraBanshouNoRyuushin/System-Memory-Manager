#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "resource_cage.h"
#include <tlhelp32.h>
#include <psapi.h>
#include <algorithm>
#include <atomic>
#include <cwctype>
#include <fstream>
#include <mutex>
#include <sstream>
#include <thread>
#include <unordered_map>
#include <unordered_set>

#ifndef JOB_OBJECT_CPU_RATE_CONTROL_ENABLE
#define JOB_OBJECT_CPU_RATE_CONTROL_ENABLE 0x1
#endif
#ifndef JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP
#define JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP 0x4
#endif
#ifndef QUOTA_LIMITS_HARDWS_MIN_ENABLE
#define QUOTA_LIMITS_HARDWS_MIN_ENABLE 0x00000001
#endif
#ifndef QUOTA_LIMITS_HARDWS_MIN_DISABLE
#define QUOTA_LIMITS_HARDWS_MIN_DISABLE 0x00000002
#endif
#ifndef QUOTA_LIMITS_HARDWS_MAX_ENABLE
#define QUOTA_LIMITS_HARDWS_MAX_ENABLE 0x00000004
#endif
#ifndef QUOTA_LIMITS_HARDWS_MAX_DISABLE
#define QUOTA_LIMITS_HARDWS_MAX_DISABLE 0x00000008
#endif

namespace smm {

namespace {

using PFN_NtSetInformationProcess = LONG(NTAPI*)(HANDLE, ULONG, PVOID, ULONG);
using PFN_NtSetSystemInformation  = LONG(NTAPI*)(ULONG, PVOID, ULONG);
constexpr ULONG kProcessIoPriority          = 33;
constexpr ULONG kProcessPagePriority        = 39;
constexpr ULONG kSystemMemoryListInfo       = 80;
constexpr ULONG kMemoryEmptyWorkingSetsCmd  = 2;
constexpr ULONG kMemoryFlushModifiedListCmd = 3;
constexpr ULONG kMemoryPurgeStandbyListCmd  = 4;

// v9.7.2 Immediate Post-Cage RAM Drain + True PPL Convergence (Issues #63/#64):
// - Single-process entity floor: 1 MB (256 pages).
// - Multi-PID proportional slice floor: 256 KB (64 pages) with 96 KB (24 pages) minWs so minWs < maxWs.
// - Controlled single-shot WS trim + HARDWS_MAX_ENABLE with IoPriorityNormal(2), PagePriority=3,
//   4s per-PID hysteresis cooldown, AND immediate 4-stage Post-Cage Drain (FlushModified -> CompTrim
//   -> Post-Compress FlushModified -> PurgeStandby) in BOTH Isolated and System-Wide modes so total
//   system RAM drops immediately without leaving GBs stranded in Modified/Standby lists.
constexpr uint64_t kOsMinSafeHardWsBytes    = 1ULL * 1024ULL * 1024ULL;
constexpr uint64_t kMinPidHardWsBytes       = 256ULL * 1024ULL;
constexpr uint64_t kAbsMinWsBytes           = 96ULL * 1024ULL;
constexpr uint64_t kWsAdjustCooldownMs      = 4000ULL;
constexpr uint64_t kPplRing0TrimCooldownMs  = 4000ULL;

struct SmmMemoryPriorityInfo {
    ULONG MemoryPriority;
};

// Minimal binary-compatible subset of SYSTEM_CPU_SET_INFORMATION for dynamic kernel32 lookup
#pragma pack(push, 8)
struct SmmCpuSetInfo {
    DWORD Size;
    DWORD Type;
    DWORD Id;
    WORD  Group;
    BYTE  LogicalProcessorIndex;
    BYTE  CoreIndex;
    BYTE  LastLevelCacheIndex;
    BYTE  NumaNodeIndex;
    BYTE  EfficiencyClass;
    BYTE  AllFlags;
    DWORD Reserved;
    DWORD64 AllocationTag;
};
#pragma pack(pop)

using PFN_GetSystemCpuSetInformation = BOOL(WINAPI*)(PVOID, ULONG, PULONG, HANDLE, ULONG);

std::wstring ToLowerTrim(const std::wstring& s) {
    size_t a = 0;
    while (a < s.size() && std::iswspace(s[a])) ++a;
    size_t b = s.size();
    while (b > a && std::iswspace(s[b - 1])) --b;
    std::wstring out;
    out.reserve(b - a);
    for (size_t i = a; i < b; ++i) out.push_back(static_cast<wchar_t>(std::towlower(s[i])));
    return out;
}

std::unordered_set<std::wstring> SplitExeListLower(const std::wstring& raw) {
    std::unordered_set<std::wstring> res;
    size_t start = 0;
    while (start <= raw.size()) {
        size_t sep = raw.find_first_of(L";,\r\n", start);
        std::wstring tok = (sep == std::wstring::npos) ? raw.substr(start) : raw.substr(start, sep - start);
        std::wstring low = ToLowerTrim(tok);
        if (!low.empty()) res.insert(low);
        if (sep == std::wstring::npos) break;
        start = sep + 1;
    }
    return res;
}

std::mutex                         g_cage_mtx;
HANDLE                             g_cage_job          = nullptr;
HANDLE                             g_cage_job_cpu_only = nullptr; // Fallback Job Object for sandboxed Chrome/Brave renderers
bool                               g_cage_active       = false;
bool                               g_cage_auto_triggered = false;
ResourceCageProfile                g_active_cage_profile{};
ResourceCageStatus                 g_cage_status{};

struct SavedProcState {
    DWORD     orig_priority_class = NORMAL_PRIORITY_CLASS;
    DWORD_PTR orig_affinity_mask  = 0;
    SIZE_T    orig_ws_min         = 204800;   // 200 KB Windows default soft min
    SIZE_T    orig_ws_max         = 1413120;  // ~1.38 MB Windows default soft max
    DWORD     orig_ws_flags       = 0;
    bool      ws_captured         = false;
    bool      ws_modified         = false;
    bool      priority_modified   = false;
    bool      affinity_modified   = false;
    bool      io_page_modified    = false;
};

struct RestoreTally {
    size_t lifted_ws     = 0;
    size_t restored_prio = 0;
    size_t restored_aff  = 0;
    size_t restored_io   = 0;
};

std::unordered_set<DWORD>                 g_assigned_job_pids;
std::unordered_set<DWORD>                 g_guarded_excl_pids; // v9.7.4 Issue #70: Excluded PIDs with HARDWS_MIN floor
std::unordered_map<DWORD, uint64_t>       g_throttled_ws_caps; // PID -> applied HARDWS_MAX bytes
std::unordered_map<uint32_t, HANDLE>      g_custom_iso_jobs;   // Per-entity CPU % -> dedicated Job Object (Isolated mode)
std::unordered_map<DWORD, uint64_t>       g_last_ws_adjust_ms; // Per-PID cooldown to prevent 500ms working-set thrashing
std::unordered_map<DWORD, SavedProcState> g_saved_proc_states; // PID -> pre-cage state for 100% zero-linger restore
uint64_t                           g_last_overhead_drain_ms = 0;
uint64_t                           g_last_ppl_ring0_trim_ms = 0;
uint64_t                           g_last_cage_log_ms       = 0;
uint32_t                           g_mod_flush_count        = 0;
uint32_t                           g_comp_trim_count        = 0;
uint32_t                           g_standby_purge_count    = 0;
uint32_t                           g_ppl_ring0_trim_count   = 0;
uint32_t                           g_excl_safe_trim_count   = 0;
std::atomic<bool>                  g_cage_shutdown{false};
std::atomic<bool>                  g_cage_active_atomic{false};
std::atomic<int>                   g_cage_mode_atomic{0}; // 0=SYSTEM_WIDE, 1=ISOLATED_ENTITIES
std::atomic<uint64_t>              g_cage_generation{0}; // Epoch guard preventing stale post-deactivation status writes

PFN_NtSetInformationProcess ResolveNtSetInfoProc() {
    static PFN_NtSetInformationProcess fn = []() -> PFN_NtSetInformationProcess {
        HMODULE hNt = GetModuleHandleW(L"ntdll.dll");
        if (!hNt) return nullptr;
        return reinterpret_cast<PFN_NtSetInformationProcess>(GetProcAddress(hNt, "NtSetInformationProcess"));
    }();
    return fn;
}

PFN_NtSetSystemInformation ResolveNtSetSysInfo() {
    static PFN_NtSetSystemInformation fn = []() -> PFN_NtSetSystemInformation {
        HMODULE hNt = GetModuleHandleW(L"ntdll.dll");
        if (!hNt) return nullptr;
        return reinterpret_cast<PFN_NtSetSystemInformation>(GetProcAddress(hNt, "NtSetSystemInformation"));
    }();
    return fn;
}

bool FlushModifiedPageListDirect() {
    auto fn = ResolveNtSetSysInfo();
    if (!fn) return false;
    ULONG cmd = kMemoryFlushModifiedListCmd;
    LONG st = fn(kSystemMemoryListInfo, &cmd, sizeof(cmd));
    return st >= 0;
}

// v9.7.2 Issue #63: Purge Standby List (priorities 0-7) immediately after flushing Modified pages
// and trimming Compression Store so reclaimed physical RAM reflects immediately in Task Manager.
bool PurgeStandbyListDirect() {
    auto fn = ResolveNtSetSysInfo();
    if (!fn) return false;
    ULONG cmd = kMemoryPurgeStandbyListCmd;
    LONG st = fn(kSystemMemoryListInfo, &cmd, sizeof(cmd));
    return st >= 0;
}

// v9.7.1 Issue #61: Kernel-mode Ring-0 PPL Fallback Working-Set Trim.
// Bypasses user-mode PPL OpenProcess(PROCESS_SET_QUOTA) DACL blocks (MsMpEng.exe, NisSrv.exe,
// MpDefenderCoreService.exe) via NtSetSystemInformation(SystemMemoryListInformation, MemoryEmptyWorkingSets).
// Excess pages move to in-RAM Standby (microsecond soft-faults), never crashing or freezing Defender.
bool EmptyWorkingSetsRing0Direct() {
    auto fn = ResolveNtSetSysInfo();
    if (!fn) return false;
    ULONG cmd = kMemoryEmptyWorkingSetsCmd;
    LONG st = fn(kSystemMemoryListInfo, &cmd, sizeof(cmd));
    return st >= 0;
}

// v9.7.3 Issue #65: Protect Globally Excluded PIDs with HARDWS_MIN floor against passive OS aging
// during Modified/Standby drains, and run Exclusion-Safe per-PID working-set trimming on all other
// non-excluded processes instead of indiscriminate global MemoryEmptyWorkingSets (cmd=2).
#ifndef QUOTA_LIMITS_HARDWS_MIN_DISABLE
#define QUOTA_LIMITS_HARDWS_MIN_DISABLE 0x00000002
#endif

size_t ReleaseGuardedExcludedWorkingSetsLocked() {
    size_t released = 0;
    for (DWORD pid : g_guarded_excl_pids) {
        if (pid <= 4) continue;
        HANDLE hEx = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SET_QUOTA, FALSE, pid);
        if (!hEx) continue;
        if (SetProcessWorkingSetSizeEx(hEx, 204800, 1413120, QUOTA_LIMITS_HARDWS_MIN_DISABLE)) {
            ++released;
        }
        CloseHandle(hEx);
    }
    g_guarded_excl_pids.clear();
    return released;
}

void GuardExcludedWorkingSetsForCage(const std::vector<std::pair<DWORD, uint64_t>>& exclPids, uint64_t physTotal) {
    if (exclPids.empty() || physTotal == 0) return;
    uint64_t safeCeiling = (physTotal > 2ULL * 1024ULL * 1024ULL * 1024ULL)
        ? (physTotal - 1024ULL * 1024ULL * 1024ULL)
        : ((physTotal * 75ULL) / 100ULL);
    uint64_t maxSingleGuard = std::min<uint64_t>((physTotal * 75ULL) / 100ULL, safeCeiling);
    std::vector<DWORD> newlyGuarded;
    for (const auto& ep : exclPids) {
        if (ep.first <= 4 || ep.second == 0) continue;
        if (ep.second >= maxSingleGuard) continue;
        HANDLE hEx = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SET_QUOTA, FALSE, ep.first);
        if (!hEx) continue;
        SIZE_T minWs = static_cast<SIZE_T>(ep.second);
        SIZE_T maxWs = static_cast<SIZE_T>(std::min<uint64_t>(safeCeiling, ep.second + 128ULL * 1024ULL * 1024ULL));
        if (maxWs < minWs) maxWs = minWs;
        if (SetProcessWorkingSetSizeEx(hEx, minWs, maxWs, QUOTA_LIMITS_HARDWS_MIN_ENABLE)) {
            newlyGuarded.push_back(ep.first);
        }
        CloseHandle(hEx);
    }
    if (!newlyGuarded.empty()) {
        std::lock_guard<std::mutex> lk(g_cage_mtx);
        if (g_cage_active) {
            for (DWORD pid : newlyGuarded) g_guarded_excl_pids.insert(pid);
        }
    }
}

int TrimNonExcludedWorkingSetsForCage(const std::vector<DWORD>& drainablePids) {
    int trimmed = 0;
    DWORD selfPid = GetCurrentProcessId();
    for (DWORD pid : drainablePids) {
        if (pid <= 4 || pid == selfPid) continue;
        HANDLE hP = OpenProcess(PROCESS_SET_QUOTA | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
        if (!hP) hP = OpenProcess(PROCESS_SET_QUOTA, FALSE, pid);
        if (!hP) continue;
        if (SetProcessWorkingSetSizeEx(hP, static_cast<SIZE_T>(-1), static_cast<SIZE_T>(-1), 0)) {
            ++trimmed;
        }
        CloseHandle(hP);
    }
    return trimmed;
}

// v9.6.3 Anti-Freeze: Use Low (1) instead of VeryLow (0) and MEMORY_PRIORITY_LOW (2) instead of 1
// so caged processes slow down drastically without starving on page-in I/O.
void ApplyLowIoAndPagePriority(HANDLE hProc) {
    if (!hProc) return;
    static const auto pNtSetInfo = ResolveNtSetInfoProc();
    if (pNtSetInfo) {
        // v9.7.0 Anti-Strangulation (Issue #57): Do NOT lower IoPriority to Low/VeryLow while HARDWS_MAX
        // is active, because synchronous hard page-fault reads from pagefile/disk would stall behind normal I/O
        // and freeze the process! Keep IoPriorityNormal (2) and gentle MEMORY_PRIORITY_BELOW_NORMAL (3).
        ULONG pagePrio = 3; // MEMORY_PRIORITY_BELOW_NORMAL (gentle, responsive)
        pNtSetInfo(hProc, static_cast<ULONG>(kProcessPagePriority), &pagePrio, sizeof(pagePrio));
    }
}

bool RestoreNormalIoAndPagePriority(HANDLE hProc) {
    auto fn = ResolveNtSetInfoProc();
    if (!fn || !hProc) return false;
    ULONG ioPrio = 2; // IoPriorityNormal
    LONG st1 = fn(hProc, kProcessIoPriority, &ioPrio, sizeof(ioPrio));
    SmmMemoryPriorityInfo memPrio{ 5 }; // MEMORY_PRIORITY_NORMAL
    LONG st2 = fn(hProc, kProcessPagePriority, &memPrio, sizeof(memPrio));
    return (st1 >= 0) || (st2 >= 0);
}

BOOL CALLBACK CollectGuiPidCallback(HWND hwnd, LPARAM lParam) {
    if (!IsWindowVisible(hwnd)) return TRUE;
    DWORD wpid = 0;
    GetWindowThreadProcessId(hwnd, &wpid);
    if (wpid > 4) {
        auto* outSet = reinterpret_cast<std::unordered_set<DWORD>*>(lParam);
        outSet->insert(wpid);
    }
    return TRUE;
}

std::unordered_set<DWORD> CollectVisibleGuiPids() {
    std::unordered_set<DWORD> pids;
    EnumWindows(CollectGuiPidCallback, reinterpret_cast<LPARAM>(&pids));
    return pids;
}

DWORD QueryForegroundPid() {
    HWND hFg = GetForegroundWindow();
    if (!hFg) return 0;
    DWORD fgPid = 0;
    GetWindowThreadProcessId(hFg, &fgPid);
    return fgPid;
}

std::vector<DWORD> EnumJobMemberPids(HANDLE hJob) {
    std::vector<DWORD> out;
    if (!hJob) return out;
    constexpr size_t kMaxIds = 2048;
    std::vector<BYTE> buf(sizeof(JOBOBJECT_BASIC_PROCESS_ID_LIST) + kMaxIds * sizeof(ULONG_PTR));
    DWORD retLen = 0;
    if (QueryInformationJobObject(hJob, JobObjectBasicProcessIdList, buf.data(),
                                  static_cast<DWORD>(buf.size()), &retLen)) {
        const auto* list = reinterpret_cast<const JOBOBJECT_BASIC_PROCESS_ID_LIST*>(buf.data());
        for (DWORD i = 0; i < list->NumberOfProcessIdsInList; ++i) {
            DWORD mpid = static_cast<DWORD>(list->ProcessIdList[i]);
            if (mpid > 4) out.push_back(mpid);
        }
    }
    return out;
}

SavedProcState& CaptureOriginalProcStateLocked(DWORD pid) {
    auto it = g_saved_proc_states.find(pid);
    if (it != g_saved_proc_states.end()) return it->second;

    SavedProcState st{};
    HANDLE hQ = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!hQ) hQ = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, pid);
    if (hQ) {
        DWORD prio = GetPriorityClass(hQ);
        if (prio != 0) st.orig_priority_class = prio;
        DWORD_PTR procAff = 0, sysAff = 0;
        if (GetProcessAffinityMask(hQ, &procAff, &sysAff) && procAff != 0) {
            st.orig_affinity_mask = procAff;
        }
        SIZE_T wMin = 0, wMax = 0;
        DWORD wFlags = 0;
        if (GetProcessWorkingSetSizeEx(hQ, &wMin, &wMax, &wFlags)) {
            st.orig_ws_min   = wMin;
            st.orig_ws_max   = wMax;
            st.orig_ws_flags = wFlags;
            st.ws_captured   = true;
        }
        CloseHandle(hQ);
    }
    auto res = g_saved_proc_states.emplace(pid, st);
    return res.first->second;
}

void RestoreSingleProcessState(DWORD pid, const SavedProcState& saved, DWORD_PTR sysAffMask, RestoreTally& tally) {
    // 1. Lift HARDWS_MAX_ENABLE using valid non-zero soft limits (0,0 fails with ERROR_INVALID_PARAMETER on Windows!)
    if (saved.ws_modified) {
        HANDLE hQ = OpenProcess(PROCESS_SET_QUOTA | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
        if (!hQ) hQ = OpenProcess(PROCESS_SET_QUOTA, FALSE, pid);
        if (hQ) {
            constexpr SIZE_T kDefSoftMin = 204800ULL;   // 200 KB (>= 20-page OS floor)
            constexpr SIZE_T kDefSoftMax = 1413120ULL;  // ~1.38 MB Windows default soft max
            SIZE_T rMin = (saved.ws_captured && saved.orig_ws_min >= kDefSoftMin) ? saved.orig_ws_min : kDefSoftMin;
            SIZE_T rMax = (saved.ws_captured && saved.orig_ws_max > rMin)
                ? saved.orig_ws_max
                : std::max<SIZE_T>(rMin * 4ULL, kDefSoftMax);
            DWORD liftFlags = QUOTA_LIMITS_HARDWS_MAX_DISABLE | QUOTA_LIMITS_HARDWS_MIN_DISABLE;
            BOOL okWs = SetProcessWorkingSetSizeEx(hQ, rMin, rMax, liftFlags);
            if (!okWs) {
                okWs = SetProcessWorkingSetSizeEx(hQ, kDefSoftMin, kDefSoftMax, QUOTA_LIMITS_HARDWS_MAX_DISABLE);
            }
            if (okWs) ++tally.lifted_ws;
            CloseHandle(hQ);
        }
    }

    // 2. Restore original PriorityClass, CPU Affinity (unpin from E-cores), and Normal I/O + Page Priority
    if (saved.priority_modified || saved.affinity_modified || saved.io_page_modified) {
        HANDLE hI = OpenProcess(PROCESS_SET_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
        if (!hI) hI = OpenProcess(PROCESS_SET_INFORMATION, FALSE, pid);
        if (hI) {
            if (saved.priority_modified) {
                DWORD targetPrio = saved.orig_priority_class ? saved.orig_priority_class : NORMAL_PRIORITY_CLASS;
                if (SetPriorityClass(hI, targetPrio)) ++tally.restored_prio;
            }
            if (saved.affinity_modified) {
                DWORD_PTR targetAff = saved.orig_affinity_mask ? saved.orig_affinity_mask : sysAffMask;
                if (targetAff != 0 && SetProcessAffinityMask(hI, targetAff)) ++tally.restored_aff;
            }
            if (saved.io_page_modified) {
                if (RestoreNormalIoAndPagePriority(hI)) ++tally.restored_io;
            }
            CloseHandle(hI);
        }
    }
}

void SaveCageRecoveryJournalLocked() {
    std::wstring jPath = GetCageRecoveryJournalPath();
    if (jPath.empty()) return;
    std::ofstream ofs(jPath.c_str(), std::ios::out | std::ios::trunc);
    if (!ofs.is_open()) return;
    ofs << "#SMM_CAGE_JOURNAL_V1\n";
    for (const auto& kv : g_saved_proc_states) {
        const SavedProcState& s = kv.second;
        if (!s.ws_modified && !s.priority_modified && !s.affinity_modified && !s.io_page_modified) continue;
        ofs << kv.first << '\t'
            << s.orig_priority_class << '\t'
            << static_cast<unsigned long long>(s.orig_affinity_mask) << '\t'
            << static_cast<unsigned long long>(s.orig_ws_min) << '\t'
            << static_cast<unsigned long long>(s.orig_ws_max) << '\t'
            << (s.ws_modified ? 1 : 0) << '\t'
            << (s.priority_modified ? 1 : 0) << '\t'
            << (s.affinity_modified ? 1 : 0) << '\t'
            << (s.io_page_modified ? 1 : 0) << '\n';
    }
}

void DeleteCageRecoveryJournal() {
    std::wstring jPath = GetCageRecoveryJournalPath();
    if (!jPath.empty()) {
        DeleteFileW(jPath.c_str());
    }
}

RestoreTally RestoreAllCagedProcessesLocked() {
    RestoreTally tally{};
    DWORD_PTR selfAff = 0, sysAff = 0;
    GetProcessAffinityMask(GetCurrentProcess(), &selfAff, &sysAff);
    for (const auto& kv : g_saved_proc_states) {
        RestoreSingleProcessState(kv.first, kv.second, sysAff, tally);
    }
    g_throttled_ws_caps.clear();
    g_last_ws_adjust_ms.clear();
    g_saved_proc_states.clear();
    DeleteCageRecoveryJournal();
    return tally;
}

void CloseSingleJob(HANDLE& hJob) {
    if (hJob) {
        // Explicitly clear BOTH CPU rate control AND Extended Limits (Affinity/PriorityClass) BEFORE closing handle
        JOBOBJECT_CPU_RATE_CONTROL_INFORMATION clrCpu{};
        clrCpu.ControlFlags = 0;
        SetInformationJobObject(hJob, JobObjectCpuRateControlInformation, &clrCpu, sizeof(clrCpu));
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION clrExt{};
        clrExt.BasicLimitInformation.LimitFlags = 0;
        SetInformationJobObject(hJob, JobObjectExtendedLimitInformation, &clrExt, sizeof(clrExt));
        CloseHandle(hJob);
        hJob = nullptr;
    }
}

void CloseCageJobLocked() {
    // v9.6.3 ZERO-LINGER: Enumerate ALL live member PIDs (including spawned children!)
    // BEFORE closing Job handles so every process inherits full restoration!
    auto primaryMembers = EnumJobMemberPids(g_cage_job);
    for (DWORD mpid : primaryMembers) {
        auto it = g_saved_proc_states.find(mpid);
        if (it == g_saved_proc_states.end()) {
            SavedProcState st{};
            st.orig_priority_class = NORMAL_PRIORITY_CLASS;
            st.ws_modified         = true;
            st.priority_modified   = true;
            st.affinity_modified   = true;
            st.io_page_modified    = true;
            g_saved_proc_states.emplace(mpid, st);
        } else {
            it->second.affinity_modified = true;
            it->second.priority_modified = true;
        }
    }
    auto secondaryMembers = EnumJobMemberPids(g_cage_job_cpu_only);
    for (DWORD mpid : secondaryMembers) {
        if (g_saved_proc_states.find(mpid) == g_saved_proc_states.end()) {
            SavedProcState st{};
            st.orig_priority_class = NORMAL_PRIORITY_CLASS;
            st.ws_modified         = true;
            st.priority_modified   = true;
            st.io_page_modified    = true;
            g_saved_proc_states.emplace(mpid, st);
        }
    }

    for (auto& kv : g_custom_iso_jobs) {
        auto customMembers = EnumJobMemberPids(kv.second);
        for (DWORD mpid : customMembers) {
            if (g_saved_proc_states.find(mpid) == g_saved_proc_states.end()) {
                SavedProcState st{};
                st.orig_priority_class = NORMAL_PRIORITY_CLASS;
                st.ws_modified         = true;
                st.priority_modified   = true;
                st.affinity_modified   = true;
                st.io_page_modified    = true;
                g_saved_proc_states.emplace(mpid, st);
            }
        }
        CloseSingleJob(kv.second);
    }
    g_custom_iso_jobs.clear();
    CloseSingleJob(g_cage_job);
    CloseSingleJob(g_cage_job_cpu_only);
    g_assigned_job_pids.clear();
}

bool ApplyHardWsBarrierToPid(DWORD pid, uint64_t currentWs, uint64_t targetMaxWs, bool forceControlledTrim, bool /*isGuiProc*/, bool* accessDeniedOut = nullptr) {
    if (accessDeniedOut) *accessDeniedOut = false;
    uint64_t maxWs = std::max(targetMaxWs, kMinPidHardWsBytes);
    uint64_t minWs = std::clamp(maxWs / 4ULL, kAbsMinWsBytes, 2ULL * 1024ULL * 1024ULL);
    if (minWs >= maxWs) minWs = std::min(kAbsMinWsBytes, (maxWs > 65536ULL) ? (maxWs - 65536ULL) : 81920ULL);

    HANDLE hProc = OpenProcess(PROCESS_SET_QUOTA | PROCESS_SET_INFORMATION, FALSE, pid);
    if (!hProc) hProc = OpenProcess(PROCESS_SET_QUOTA, FALSE, pid);
    if (!hProc) {
        if (accessDeniedOut && GetLastError() == ERROR_ACCESS_DENIED) *accessDeniedOut = true;
        return false;
    }

    // v9.7.1 Issue #62 (True Hard-Cap Convergence + Anti-Strangulation):
    // On Windows, HARDWS_MAX_ENABLE alone caps future page-fault growth but does NOT synchronously
    // evict already-resident pages when free physical RAM is plentiful. When a process exceeds
    // targetMaxWs, perform ONE controlled working-set trim (-1, -1) to transition excess pages to
    // the in-RAM Standby list (microsecond soft-faults, never disk-stalled because IoPriority stays
    // Normal), immediately sealed by HARDWS_MAX_ENABLE so only hot pages up to maxWs re-fault in.
    if (forceControlledTrim && currentWs > maxWs + (512ULL * 1024ULL)) {
        SetProcessWorkingSetSizeEx(hProc, static_cast<SIZE_T>(-1), static_cast<SIZE_T>(-1), 0);
    }

    BOOL ok = SetProcessWorkingSetSizeEx(
        hProc,
        static_cast<SIZE_T>(minWs),
        static_cast<SIZE_T>(maxWs),
        QUOTA_LIMITS_HARDWS_MAX_ENABLE | QUOTA_LIMITS_HARDWS_MIN_DISABLE);
    if (!ok) {
        ok = SetProcessWorkingSetSizeEx(
            hProc,
            static_cast<SIZE_T>(minWs),
            static_cast<SIZE_T>(maxWs),
            QUOTA_LIMITS_HARDWS_MAX_ENABLE);
    }
    CloseHandle(hProc);
    return ok != FALSE;
}

std::vector<CageProcNode> SnapshotLiveProcesses() {
    std::vector<CageProcNode> nodes;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return nodes;

    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do {
            CageProcNode n{};
            n.pid        = pe.th32ProcessID;
            n.parent_pid = pe.th32ParentProcessID;
            n.exe_name   = pe.szExeFile;
            if (n.pid > 4) {
                HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, FALSE, n.pid);
                if (!h) h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, n.pid);
                if (h) {
                    PROCESS_MEMORY_COUNTERS_EX pmc{};
                    pmc.cb = sizeof(pmc);
                    if (GetProcessMemoryInfo(h, reinterpret_cast<PROCESS_MEMORY_COUNTERS*>(&pmc), sizeof(pmc))) {
                        n.ws_bytes = static_cast<uint64_t>(pmc.WorkingSetSize);
                    }
                    CloseHandle(h);
                }
            }
            nodes.push_back(std::move(n));
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return nodes;
}

} // namespace

std::wstring GetCageRecoveryJournalPath() {
    wchar_t modPath[MAX_PATH]{};
    DWORD n = GetModuleFileNameW(nullptr, modPath, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) return L"cage_recovery.state";
    std::wstring p(modPath, n);
    size_t pos = p.find_last_of(L"\\/");
    if (pos == std::wstring::npos) return L"cage_recovery.state";
    return p.substr(0, pos + 1) + L"cage_recovery.state";
}

size_t RecoverOrphanedCageStateOnStartup() {
    std::wstring jPath = GetCageRecoveryJournalPath();
    std::ifstream ifs(jPath.c_str());
    if (!ifs.is_open()) return 0;

    DWORD_PTR selfAff = 0, sysAff = 0;
    GetProcessAffinityMask(GetCurrentProcess(), &selfAff, &sysAff);
    RestoreTally tally{};
    size_t entries = 0;

    std::string line;
    while (std::getline(ifs, line)) {
        if (line.empty() || line[0] == '#') continue;
        std::istringstream iss(line);
        DWORD pid = 0;
        DWORD origPrio = NORMAL_PRIORITY_CLASS;
        unsigned long long origAff = 0, origMin = 0, origMax = 0;
        int wsM = 1, prioM = 1, affM = 1, ioM = 1;
        if (!(iss >> pid >> origPrio >> origAff >> origMin >> origMax >> wsM >> prioM >> affM >> ioM)) continue;
        if (pid <= 4 || pid == GetCurrentProcessId()) continue;

        SavedProcState st{};
        st.orig_priority_class = origPrio ? origPrio : NORMAL_PRIORITY_CLASS;
        st.orig_affinity_mask  = static_cast<DWORD_PTR>(origAff);
        st.orig_ws_min         = static_cast<SIZE_T>(origMin);
        st.orig_ws_max         = static_cast<SIZE_T>(origMax);
        st.ws_captured         = (origMin > 0 && origMax > origMin);
        st.ws_modified         = (wsM != 0);
        st.priority_modified   = (prioM != 0);
        st.affinity_modified   = (affM != 0);
        st.io_page_modified    = (ioM != 0);
        RestoreSingleProcessState(pid, st, sysAff, tally);
        ++entries;
    }
    ifs.close();
    DeleteCageRecoveryJournal();

    if (entries > 0) {
        LogEvent(LogLevel::INFO, L"CAGE",
                 L"Startup Crash-Recovery auto-healed " + std::to_wstring(entries) +
                 L" orphaned process(es) | LiftedWS=" + std::to_wstring(tally.lifted_ws) +
                 L" | RestoredPrio=" + std::to_wstring(tally.restored_prio) +
                 L" | RestoredAff=" + std::to_wstring(tally.restored_aff) +
                 L" | RestoredIO=" + std::to_wstring(tally.restored_io));
    }
    return entries;
}

const std::vector<CriticalOsEntry>& GetCriticalOsUncagedManifest() {
    static const std::vector<CriticalOsEntry> kManifest = {
        // Kernel & Core Session
        { L"System",                    L"Kernel & Session",     L"NT Kernel & system threads (PID 4)" },
        { L"System Idle Process",       L"Kernel & Session",     L"CPU idle scheduler placeholder (PID 0)" },
        { L"Registry",                  L"Kernel & Session",     L"Kernel registry hive store" },
        { L"MemCompression",            L"Kernel & Session",     L"Windows compressed memory store" },
        { L"Memory Compression",        L"Kernel & Session",     L"Windows compressed memory store alias" },
        { L"Secure System",             L"Kernel & Session",     L"VBS / Kernel Isolated User Mode" },
        { L"smss.exe",                  L"Kernel & Session",     L"Session Manager Subsystem" },
        { L"csrss.exe",                 L"Kernel & Session",     L"Client/Server Runtime (Win32 input & console)" },
        { L"wininit.exe",               L"Kernel & Session",     L"Windows Start-Up Application" },
        { L"winlogon.exe",              L"Kernel & Session",     L"Interactive logon & SAS manager" },
        { L"services.exe",              L"Kernel & Session",     L"Service Control Manager" },
        { L"lsass.exe",                 L"Kernel & Session",     L"Local Security Authority Subsystem" },
        { L"lsaiso.exe",                L"Kernel & Session",     L"Credential Guard isolated LSA" },
        { L"svchost.exe",               L"Kernel & Session",     L"Shared host for RPC/DCOM/Audio/Network services" },
        // Desktop Compositor & Audio
        { L"dwm.exe",                   L"Compositor & Audio",   L"Desktop Window Manager (game frame pacing)" },
        { L"audiodg.exe",               L"Compositor & Audio",   L"Windows Audio Device Graph (prevents crackling)" },
        { L"fontdrvhost.exe",           L"Compositor & Audio",   L"User-mode Font Driver Host" },
        { L"sihost.exe",                L"Compositor & Audio",   L"Shell Infrastructure Host" },
        { L"ctfmon.exe",                L"Compositor & Audio",   L"Keyboard & IME input framework" },
        { L"conhost.exe",               L"Compositor & Audio",   L"Console Window Host" },
        // Windows Shell, HID & Input Hosts (v9.6.3: prevents mouse/keyboard stalls)
        { L"explorer.exe",              L"Shell & Input",        L"Desktop, taskbar & Alt-Tab responsiveness" },
        { L"ShellExperienceHost.exe",   L"Shell & Input",        L"Shell overlays & notifications" },
        { L"StartMenuExperienceHost.exe", L"Shell & Input",      L"Start menu & shell input host" },
        { L"TextInputHost.exe",         L"Shell & Input",        L"Windows text input experience" },
        { L"TabTip.exe",                L"Shell & Input",        L"Touch Keyboard & Handwriting input service" },
        { L"TabTip32.exe",              L"Shell & Input",        L"32-bit Touch Keyboard input service" },
        { L"WUDFHost.exe",              L"Shell & Input",        L"User-Mode Driver Framework (HID/USB/Touchpad drivers)" },
        { L"dasHost.exe",               L"Shell & Input",        L"Device Association Framework (Bluetooth/HID peripherals)" },
        { L"ApplicationFrameHost.exe",  L"Shell & Input",        L"UWP Window Frame & input routing host" },
        { L"SearchHost.exe",            L"Shell & Input",        L"Windows Search input overlay" },
        { L"LockApp.exe",               L"Shell & Input",        L"Windows Lock Screen input host" },
        // Peripheral & Low-Level Input-Hook Daemons (v9.6.3: prevents WH_MOUSE_LL / WH_KEYBOARD_LL freezes)
        { L"RazerAppEngine.exe",        L"Peripheral & HID",     L"Razer Synapse / Peripheral HID hook engine" },
        { L"RazerCentralService.exe",   L"Peripheral & HID",     L"Razer Central peripheral service" },
        { L"RazerSynapseService.exe",   L"Peripheral & HID",     L"Razer Synapse device service" },
        { L"RazerElevationService.exe", L"Peripheral & HID",     L"Razer peripheral elevation helper" },
        { L"GameManagerService.exe",    L"Peripheral & HID",     L"Razer Game Manager peripheral service" },
        { L"GameManagerService3.exe",   L"Peripheral & HID",     L"Razer Game Manager v3 peripheral service" },
        { L"RzSDKService.exe",          L"Peripheral & HID",     L"Razer Chroma/HID SDK service" },
        { L"RzSDKServer.exe",           L"Peripheral & HID",     L"Razer Chroma/HID SDK server" },
        { L"lghub_agent.exe",           L"Peripheral & HID",     L"Logitech G HUB peripheral HID agent" },
        { L"lghub_system_tray.exe",     L"Peripheral & HID",     L"Logitech G HUB input/tray daemon" },
        { L"logioptionsplus_agent.exe", L"Peripheral & HID",     L"Logitech Options+ mouse/keyboard agent" },
        { L"iCUE.exe",                  L"Peripheral & HID",     L"Corsair iCUE peripheral input daemon" },
        { L"Corsair.Service.exe",       L"Peripheral & HID",     L"Corsair HID device service" },
        { L"CorsairCpuIdService.exe",   L"Peripheral & HID",     L"Corsair hardware telemetry service" },
        { L"SteelSeriesGG.exe",         L"Peripheral & HID",     L"SteelSeries GG peripheral daemon" },
        { L"SynTPEnh.exe",              L"Peripheral & HID",     L"Synaptics Touchpad input enhancer" },
        { L"ETDCtrl.exe",               L"Peripheral & HID",     L"ELAN Touchpad control daemon" },
        { L"AutoHotkey.exe",            L"Peripheral & HID",     L"AutoHotkey low-level keyboard/mouse hook" },
        { L"AutoHotkey64.exe",          L"Peripheral & HID",     L"AutoHotkey v2 x64 keyboard/mouse hook" },
        { L"AutoHotkeyU64.exe",         L"Peripheral & HID",     L"AutoHotkey Unicode x64 keyboard/mouse hook" },
        { L"PowerToys.exe",             L"Peripheral & HID",     L"Microsoft PowerToys input/window host" },
        { L"PowerToys.KeyboardManagerEngine.exe", L"Peripheral & HID", L"PowerToys low-level keyboard remapper" },
        // GPU & Audio Vendor Services
        { L"NVDisplay.Container.exe",   L"GPU & Audio Drivers",  L"NVIDIA Display Driver Container" },
        { L"nvcontainer.exe",           L"GPU & Audio Drivers",  L"NVIDIA LocalSystem / Telemetry Container" },
        { L"amdfendrsr.exe",            L"GPU & Audio Drivers",  L"AMD Crash Defender / Display Service" },
        { L"RtkAudUService64.exe",      L"GPU & Audio Drivers",  L"Realtek Audio Universal Service" },
        { L"igfxEM.exe",                L"GPU & Audio Drivers",  L"Intel Graphics Executable Main Module" },
        // Security & Management Infrastructure
        { L"MsMpEng.exe",               L"Security & OS Infra",  L"Windows Defender Antimalware Service (PPL)" },
        { L"NisSrv.exe",                L"Security & OS Infra",  L"Windows Defender Network Inspection (PPL)" },
        { L"SecurityHealthService.exe", L"Security & OS Infra",  L"Windows Security Health Service" },
        { L"WmiPrvSE.exe",              L"Security & OS Infra",  L"WMI Provider Host (telemetry & hardware sensors)" },
        { L"RuntimeBroker.exe",         L"Security & OS Infra",  L"Windows UWP/Shell permission broker" },
        // Self-Protection
        { L"SystemMemoryManager.exe",   L"Self-Protection",      L"Control process enforcing & releasing the cage" }
    };
    return kManifest;
}

bool IsCriticalOsUncagedProcess(DWORD pid, const std::wstring& exe_name) {
    if (pid == 0 || pid == 4 || pid == GetCurrentProcessId()) return true;
    static const std::unordered_set<std::wstring> kLookup = []() {
        std::unordered_set<std::wstring> s;
        for (const auto& e : GetCriticalOsUncagedManifest()) {
            s.insert(ToLowerTrim(e.exe_name));
        }
        return s;
    }();
    return kLookup.find(ToLowerTrim(exe_name)) != kLookup.end();
}

bool IsBsodOrHidCriticalProcess(DWORD pid, const std::wstring& exe_name) {
    if (pid == 0 || pid == 4 || pid == GetCurrentProcessId()) return true;
    static const std::unordered_set<std::wstring> kBsodHid = []() {
        std::unordered_set<std::wstring> s;
        for (const auto& e : GetCriticalOsUncagedManifest()) {
            if (std::wstring(e.category) != L"Security & OS Infra") {
                s.insert(ToLowerTrim(e.exe_name));
            }
        }
        return s;
    }();
    return kBsodHid.find(ToLowerTrim(exe_name)) != kBsodHid.end();
}

void SyncIsolatedRulesWithTargets(ResourceCageProfile& profile) {
    std::unordered_set<std::wstring> targets = SplitExeListLower(profile.target_procs);
    std::vector<IsolatedEntityRule> kept;
    std::unordered_set<std::wstring> seen;
    for (auto& r : profile.isolated_rules) {
        std::wstring low = ToLowerTrim(r.exe_name);
        if (low.empty() || targets.find(low) == targets.end()) continue;
        if (!seen.insert(low).second) continue;
        if (!r.custom_pinned) {
            r.ram_hard_cap_mb  = profile.ram_hard_cap_mb;
            r.cpu_hard_cap_pct = profile.cpu_hard_cap_pct;
        }
        kept.push_back(std::move(r));
    }
    std::wstringstream ss(profile.target_procs);
    std::wstring tok;
    while (std::getline(ss, tok, L';')) {
        std::wstring trimmed = tok;
        while (!trimmed.empty() && iswspace(trimmed.front())) trimmed.erase(trimmed.begin());
        while (!trimmed.empty() && iswspace(trimmed.back())) trimmed.pop_back();
        std::wstring low = ToLowerTrim(trimmed);
        if (low.empty() || !seen.insert(low).second) continue;
        IsolatedEntityRule nr{};
        nr.exe_name         = trimmed;
        nr.ram_hard_cap_mb  = profile.ram_hard_cap_mb;
        nr.cpu_hard_cap_pct = profile.cpu_hard_cap_pct;
        nr.custom_pinned    = false;
        kept.push_back(std::move(nr));
    }
    profile.isolated_rules = std::move(kept);
}

void ApplyGlobalLimitsToUnpinnedIsolatedRules(ResourceCageProfile& profile, uint32_t new_ram_mb, uint32_t new_cpu_pct) {
    profile.ram_hard_cap_mb  = std::max(1u, new_ram_mb);
    profile.cpu_hard_cap_pct = std::clamp(new_cpu_pct, 1u, 100u);
    SyncIsolatedRulesWithTargets(profile);
    for (auto& r : profile.isolated_rules) {
        if (!r.custom_pinned) {
            r.ram_hard_cap_mb  = profile.ram_hard_cap_mb;
            r.cpu_hard_cap_pct = profile.cpu_hard_cap_pct;
        }
    }
}

bool SetIsolatedEntityCustomLimits(ResourceCageProfile& profile, const std::wstring& exe_name, uint32_t ram_mb, uint32_t cpu_pct) {
    std::wstring low = ToLowerTrim(exe_name);
    if (low.empty()) return false;
    SyncIsolatedRulesWithTargets(profile);
    for (auto& r : profile.isolated_rules) {
        if (ToLowerTrim(r.exe_name) == low) {
            r.ram_hard_cap_mb  = std::max(1u, ram_mb);
            r.cpu_hard_cap_pct = std::clamp(cpu_pct, 1u, 100u);
            r.custom_pinned    = true;
            return true;
        }
    }
    if (!profile.target_procs.empty() && profile.target_procs.back() != L';') profile.target_procs += L";";
    profile.target_procs += exe_name;
    IsolatedEntityRule nr{};
    nr.exe_name         = exe_name;
    nr.ram_hard_cap_mb  = std::max(1u, ram_mb);
    nr.cpu_hard_cap_pct = std::clamp(cpu_pct, 1u, 100u);
    nr.custom_pinned    = true;
    profile.isolated_rules.push_back(std::move(nr));
    return true;
}

bool ClearIsolatedEntityCustomMark(ResourceCageProfile& profile, const std::wstring& exe_name) {
    std::wstring low = ToLowerTrim(exe_name);
    if (low.empty()) return false;
    for (auto& r : profile.isolated_rules) {
        if (ToLowerTrim(r.exe_name) == low) {
            r.custom_pinned    = false;
            r.ram_hard_cap_mb  = profile.ram_hard_cap_mb;
            r.cpu_hard_cap_pct = profile.cpu_hard_cap_pct;
            return true;
        }
    }
    return false;
}

std::wstring SerializeIsolatedRules(const std::vector<IsolatedEntityRule>& rules) {
    std::wostringstream oss;
    for (size_t i = 0; i < rules.size(); ++i) {
        if (i) oss << L";";
        oss << rules[i].exe_name << L"|"
            << rules[i].ram_hard_cap_mb << L"|"
            << rules[i].cpu_hard_cap_pct << L"|"
            << (rules[i].custom_pinned ? 1 : 0);
    }
    return oss.str();
}

std::vector<IsolatedEntityRule> DeserializeIsolatedRules(const std::wstring& serialized) {
    std::vector<IsolatedEntityRule> out;
    if (serialized.empty()) return out;
    std::wstringstream ss(serialized);
    std::wstring item;
    while (std::getline(ss, item, L';')) {
        if (item.empty()) continue;
        std::vector<std::wstring> parts;
        std::wstringstream ps(item);
        std::wstring tok;
        while (std::getline(ps, tok, L'|')) parts.push_back(tok);
        if (parts.size() < 4 || parts[0].empty()) continue;
        IsolatedEntityRule r{};
        r.exe_name         = parts[0];
        int rm = _wtoi(parts[1].c_str());
        int cp = _wtoi(parts[2].c_str());
        r.ram_hard_cap_mb  = (rm > 0) ? static_cast<uint32_t>(rm) : 0u;
        r.cpu_hard_cap_pct = (cp > 0) ? std::clamp(static_cast<uint32_t>(cp), 1u, 100u) : 0u;
        r.custom_pinned    = (_wtoi(parts[3].c_str()) != 0);
        out.push_back(std::move(r));
    }
    return out;
}

std::wstring FormatCriticalOsManifestText() {
    std::wostringstream oss;
    oss << L"System Memory Manager v9.6.3 — OS Critical & Peripheral HID Uncaged Shield Manifest ("
        << GetCriticalOsUncagedManifest().size() << L" entries)\r\n"
        << L"These processes (plus the active foreground window) are ALWAYS exempt from CPU/RAM caging so Windows compositor, audio, keyboard/mouse HID drivers, and kernel services never stall or deadlock.\r\n"
        << L"Note: OS Critical processes do NOT propagate exclusion to child apps they spawn (e.g., apps launched from explorer.exe are still caged).\r\n"
        << L"User-excluded processes DO propagate exclusion to all child/grandchild processes they spawn.\r\n\r\n";
    std::wstring lastCat;
    for (const auto& e : GetCriticalOsUncagedManifest()) {
        if (lastCat != e.category) {
            lastCat = e.category;
            oss << L"[" << lastCat << L"]\r\n";
        }
        oss << L"  - " << e.exe_name << L" : " << e.reason << L"\r\n";
    }
    return oss.str();
}

void ClassifyProcessesForCage(std::vector<CageProcNode>& nodes,
                              const ResourceCageProfile& profile,
                              const std::vector<ExcludedEntry>& global_excluded) {
    std::unordered_map<DWORD, size_t> pidToIdx;
    pidToIdx.reserve(nodes.size() * 2 + 1);
    for (size_t i = 0; i < nodes.size(); ++i) {
        pidToIdx[nodes[i].pid] = i;
        nodes[i].role = (profile.mode == CageMode::ISOLATED_ENTITIES) ? CageRole::EXCLUDED_DIRECT : CageRole::CAGED;
    }

    // v9.7.3 Issues #66/#67: Global Exclusion List (Tab 4) is the single Master Exclusion Shield
    // for BOTH System-Wide and Isolated Entity modes whenever inherit_global_exclusions == true.
    std::unordered_set<std::wstring> masterExclNames;
    if (profile.inherit_global_exclusions) {
        for (const auto& ge : global_excluded) {
            std::wstring low = ToLowerTrim(ge.name);
            if (!low.empty()) masterExclNames.insert(low);
            std::wstring lowPath = ToLowerTrim(ExtractFileNameFromPath(ge.exe_path));
            if (!lowPath.empty()) masterExclNames.insert(lowPath);
        }
    }

    if (profile.mode == CageMode::ISOLATED_ENTITIES) {
        // Isolated Entity Mode: ONLY target_procs (+ optional child descendants) are CAGED.
        // OS Critical / Peripheral HID Shield is ALWAYS protected, and Master Global Exclusion List
        // (direct + child-inherited) ALWAYS overrides caging when inherit_global_exclusions == true.
        std::unordered_set<std::wstring> targetNames = SplitExeListLower(profile.target_procs);
        std::unordered_set<DWORD> directTargetPids;
        std::unordered_set<DWORD> masterExclPids;
        for (auto& n : nodes) {
            if (IsBsodOrHidCriticalProcess(n.pid, n.exe_name)) {
                n.role = CageRole::OS_CRITICAL;
                continue;
            }
            std::wstring lowExe = ToLowerTrim(n.exe_name);
            if (profile.inherit_global_exclusions && masterExclNames.find(lowExe) != masterExclNames.end()) {
                n.role = CageRole::EXCLUDED_DIRECT;
                masterExclPids.insert(n.pid);
                continue;
            }
            if (targetNames.find(lowExe) != targetNames.end()) {
                n.role = CageRole::CAGED;
                directTargetPids.insert(n.pid);
            }
        }
        if (profile.include_target_children && !directTargetPids.empty()) {
            for (auto& n : nodes) {
                if (n.role != CageRole::EXCLUDED_DIRECT) continue;
                if (masterExclPids.find(n.pid) != masterExclPids.end()) continue;
                DWORD curParent = n.parent_pid;
                bool hasExclAncestor = false;
                bool hasTargetAncestor = false;
                for (int depth = 0; depth < 32 && curParent > 4; ++depth) {
                    if (masterExclPids.find(curParent) != masterExclPids.end()) {
                        hasExclAncestor = true;
                        break;
                    }
                    if (directTargetPids.find(curParent) != directTargetPids.end()) {
                        hasTargetAncestor = true;
                    }
                    auto pit = pidToIdx.find(curParent);
                    if (pit == pidToIdx.end()) break;
                    const auto& pNode = nodes[pit->second];
                    if (pNode.role == CageRole::OS_CRITICAL) break;
                    if (pNode.pid == pNode.parent_pid) break;
                    curParent = pNode.parent_pid;
                }
                if (hasExclAncestor) {
                    n.role = CageRole::EXCLUDED_INHERITED;
                } else if (hasTargetAncestor) {
                    n.role = CageRole::CAGED;
                }
            }
        }
        if (profile.inherit_global_exclusions && !masterExclPids.empty()) {
            for (auto& n : nodes) {
                if (n.role != CageRole::CAGED) continue;
                DWORD curParent = n.parent_pid;
                for (int depth = 0; depth < 32 && curParent > 4; ++depth) {
                    if (masterExclPids.find(curParent) != masterExclPids.end()) {
                        n.role = CageRole::EXCLUDED_INHERITED;
                        break;
                    }
                    auto pit = pidToIdx.find(curParent);
                    if (pit == pidToIdx.end()) break;
                    const auto& pNode = nodes[pit->second];
                    if (pNode.role == CageRole::OS_CRITICAL) break;
                    if (pNode.pid == pNode.parent_pid) break;
                    curParent = pNode.parent_pid;
                }
            }
        }
        return;
    }

    // System-Wide Mode: Cage everything except OS Critical / HID Shield and Master Global Exclusion List
    const std::unordered_set<std::wstring>& exclNames = masterExclNames;

    std::unordered_set<DWORD> directExcludedPids;
    for (auto& n : nodes) {
        if (IsCriticalOsUncagedProcess(n.pid, n.exe_name)) {
            n.role = CageRole::OS_CRITICAL;
            continue;
        }
        if (exclNames.find(ToLowerTrim(n.exe_name)) != exclNames.end()) {
            n.role = CageRole::EXCLUDED_DIRECT;
            directExcludedPids.insert(n.pid);
        }
    }

    for (auto& n : nodes) {
        if (n.role != CageRole::CAGED) continue;
        DWORD curParent = n.parent_pid;
        for (int depth = 0; depth < 32 && curParent > 4; ++depth) {
            if (directExcludedPids.find(curParent) != directExcludedPids.end()) {
                n.role = CageRole::EXCLUDED_INHERITED;
                break;
            }
            auto pit = pidToIdx.find(curParent);
            if (pit == pidToIdx.end()) break;
            const auto& pNode = nodes[pit->second];
            if (pNode.role == CageRole::OS_CRITICAL) break;
            if (pNode.pid == pNode.parent_pid) break;
            curParent = pNode.parent_pid;
        }
    }
}

ResourceCageProfile MakeDefaultGamingCageProfile() {
    return ResourceCageProfile{};
}

ResourceCageProfile MakeDefaultIsolatedCageProfile() {
    ResourceCageProfile p{};
    p.name                        = L"Isolated App Cage";
    p.mode                        = CageMode::ISOLATED_ENTITIES;
    p.ram_hard_cap_mb             = 1024;
    p.cpu_hard_cap_pct            = 15;
    p.pin_to_ecores               = true;
    p.lower_priority_io           = true;
    p.inherit_global_exclusions   = true;
    p.include_kernel_pools_in_cap = false;
    p.auto_trigger                = false;
    p.include_target_children     = true;
    p.excluded_procs              = L"";
    p.target_procs                = L"chrome.exe;msedge.exe;Discord.exe";
    p.trigger_procs               = L"";
    return p;
}

DWORD_PTR DetectHybridECoreAffinityMask() {
    HMODULE hK32 = GetModuleHandleW(L"kernel32.dll");
    if (!hK32) return 0;
    auto fn = reinterpret_cast<PFN_GetSystemCpuSetInformation>(GetProcAddress(hK32, "GetSystemCpuSetInformation"));
    if (!fn) return 0;

    ULONG reqBytes = 0;
    fn(nullptr, 0, &reqBytes, GetCurrentProcess(), 0);
    if (reqBytes == 0) return 0;

    std::vector<BYTE> buf(reqBytes);
    if (!fn(buf.data(), reqBytes, &reqBytes, GetCurrentProcess(), 0)) return 0;

    BYTE minEff = 255, maxEff = 0;
    ULONG off = 0;
    while (off + sizeof(SmmCpuSetInfo) <= reqBytes) {
        const auto* info = reinterpret_cast<const SmmCpuSetInfo*>(buf.data() + off);
        if (info->Size == 0) break;
        if (info->Type == 0 && info->Group == 0 && info->LogicalProcessorIndex < 64) {
            minEff = std::min(minEff, info->EfficiencyClass);
            maxEff = std::max(maxEff, info->EfficiencyClass);
        }
        off += info->Size;
    }
    if (minEff >= maxEff) return 0;

    DWORD_PTR eMask = 0;
    off = 0;
    while (off + sizeof(SmmCpuSetInfo) <= reqBytes) {
        const auto* info = reinterpret_cast<const SmmCpuSetInfo*>(buf.data() + off);
        if (info->Size == 0) break;
        if (info->Type == 0 && info->Group == 0 && info->LogicalProcessorIndex < 64 &&
            info->EfficiencyClass == minEff) {
            eMask |= (static_cast<DWORD_PTR>(1) << info->LogicalProcessorIndex);
        }
        off += info->Size;
    }
    return eMask;
}

bool ActivateResourceCage(const ResourceCageProfile& profile,
                          const std::vector<ExcludedEntry>& global_excluded,
                          bool auto_triggered,
                          bool async_initial_tick) {
    if (g_cage_shutdown.load(std::memory_order_relaxed)) return false;

    uint64_t activeGen = 0;
    {
        std::lock_guard<std::mutex> lk(g_cage_mtx);
        // Strict bidirectional mutual exclusion (Issue #51):
        // Isolated Entity Cage works ONLY when System-Wide Cage is inactive, and vice versa.
        if (g_cage_active && g_active_cage_profile.mode != profile.mode) {
            LogEvent(LogLevel::WARN, L"CAGE",
                     (profile.mode == CageMode::ISOLATED_ENTITIES)
                         ? L"Blocked Isolated Entity Cage activation: System-Wide Cage is currently active. Deactivate System-Wide Cage first."
                         : L"Blocked System-Wide Cage activation: Isolated Entity Cage is currently active. Deactivate Isolated Entity Cage first.");
            return false;
        }
        if (profile.mode == CageMode::ISOLATED_ENTITIES && SplitExeListLower(profile.target_procs).empty()) {
            LogEvent(LogLevel::WARN, L"CAGE",
                     L"Blocked Isolated Entity Cage activation: specify at least one target executable name.");
            return false;
        }
        CloseCageJobLocked();
        RestoreAllCagedProcessesLocked();

        HANDLE hJob = CreateJobObjectW(nullptr, nullptr);
        if (!hJob) {
            LogEvent(LogLevel::WARN, L"CAGE", L"CreateJobObjectW failed (err=" + std::to_wstring(GetLastError()) + L")");
            return false;
        }

        // 1. CPU Hard Cap (native kernel enforcement via JobObjectCpuRateControlInformation)
        uint32_t clampedCpu = std::clamp(profile.cpu_hard_cap_pct, 1u, 100u);
        JOBOBJECT_CPU_RATE_CONTROL_INFORMATION cpuInfo{};
        cpuInfo.ControlFlags = JOB_OBJECT_CPU_RATE_CONTROL_ENABLE | JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP;
        cpuInfo.CpuRate      = clampedCpu * 100u; // 10% -> 1000
        if (!SetInformationJobObject(hJob, JobObjectCpuRateControlInformation, &cpuInfo, sizeof(cpuInfo))) {
            LogEvent(LogLevel::WARN, L"CAGE", L"SetInformationJobObject(CpuRateControl) failed (err=" + std::to_wstring(GetLastError()) + L")");
            CloseHandle(hJob);
            return false;
        }

        JOBOBJECT_CPU_RATE_CONTROL_INFORMATION verifyCpu{};
        DWORD retLen = 0;
        uint32_t verifiedRate = 0;
        if (QueryInformationJobObject(hJob, JobObjectCpuRateControlInformation, &verifyCpu, sizeof(verifyCpu), &retLen)) {
            verifiedRate = verifyCpu.CpuRate;
        }

        // Secondary CPU-only Job Object fallback for sandboxed Chromium/Chrome/Brave renderers
        HANDLE hJobCpuOnly = CreateJobObjectW(nullptr, nullptr);
        if (hJobCpuOnly) {
            if (!SetInformationJobObject(hJobCpuOnly, JobObjectCpuRateControlInformation, &cpuInfo, sizeof(cpuInfo))) {
                CloseHandle(hJobCpuOnly);
                hJobCpuOnly = nullptr;
            }
        }

        // 2. Basic Limits: NEVER set KILL_ON_JOB_CLOSE!
        // v9.6.3 Anti-Freeze: Use BELOW_NORMAL_PRIORITY_CLASS instead of IDLE_PRIORITY_CLASS so caged apps slow down without freezing.
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION extInfo{};
        DWORD basicFlags = 0;
        DWORD_PTR eMask = 0;
        bool ePinned = false;
        if (profile.pin_to_ecores) {
            eMask = DetectHybridECoreAffinityMask();
            if (eMask != 0) {
                basicFlags |= JOB_OBJECT_LIMIT_AFFINITY;
                extInfo.BasicLimitInformation.Affinity = eMask;
                ePinned = true;
            }
        }
        if (profile.lower_priority_io) {
            basicFlags |= JOB_OBJECT_LIMIT_PRIORITY_CLASS;
            extInfo.BasicLimitInformation.PriorityClass = BELOW_NORMAL_PRIORITY_CLASS;
        }
        if (basicFlags != 0) {
            extInfo.BasicLimitInformation.LimitFlags = basicFlags;
            if (!SetInformationJobObject(hJob, JobObjectExtendedLimitInformation, &extInfo, sizeof(extInfo))) {
                if (basicFlags & JOB_OBJECT_LIMIT_AFFINITY) {
                    ePinned = false;
                    extInfo.BasicLimitInformation.LimitFlags = basicFlags & ~JOB_OBJECT_LIMIT_AFFINITY;
                    extInfo.BasicLimitInformation.Affinity = 0;
                    if (extInfo.BasicLimitInformation.LimitFlags != 0) {
                        SetInformationJobObject(hJob, JobObjectExtendedLimitInformation, &extInfo, sizeof(extInfo));
                    }
                }
            }
        }

        activeGen = g_cage_generation.fetch_add(1, std::memory_order_acq_rel) + 1;
        g_cage_job                = hJob;
        g_cage_job_cpu_only       = hJobCpuOnly;
        g_cage_active             = true;
        g_cage_mode_atomic.store(static_cast<int>(profile.mode), std::memory_order_release);
        g_cage_active_atomic.store(true, std::memory_order_release);
        g_cage_auto_triggered     = auto_triggered;
        g_active_cage_profile     = profile;
        g_last_overhead_drain_ms  = 0;
        g_last_ppl_ring0_trim_ms  = 0;
        g_last_cage_log_ms        = 0;
        g_mod_flush_count         = 0;
        g_comp_trim_count         = 0;
        g_standby_purge_count     = 0;
        g_ppl_ring0_trim_count    = 0;
        g_excl_safe_trim_count    = 0;
        g_cage_status             = ResourceCageStatus{};
        g_cage_status.active      = true;
        g_cage_status.active_mode = profile.mode;
        g_cage_status.auto_triggered = auto_triggered;
        g_cage_status.profile_name = profile.name;
        // v9.7.0 Point 9: Zero artificial lower/upper RAM cap clamps
        g_cage_status.ram_cap_mb   = std::max(1u, profile.ram_hard_cap_mb);
        g_cage_status.cpu_cap_pct  = clampedCpu;
        g_cage_status.ecore_affinity_mask   = eMask;
        g_cage_status.ecore_pinned          = ePinned;
        g_cage_status.verified_job_cpu_rate = verifiedRate;

        bool isIso = (profile.mode == CageMode::ISOLATED_ENTITIES);
        LogEvent(LogLevel::INFO, L"CAGE",
                 std::wstring(isIso ? L"Isolated Entity Cage ACTIVATED [" : L"Resource Cage ACTIVATED [") +
                 profile.name + (isIso ? L"] | ISOLATED_RAM_CAP=" : L"] | SYS_RAM_BARRIER=") +
                 std::to_wstring(g_cage_status.ram_cap_mb) + L" MB | CPU_HARD_CAP=" +
                 std::to_wstring(clampedCpu) + L"% (JobRate=" + std::to_wstring(verifiedRate) +
                 L") | ECorePin=" + (ePinned ? L"ON" : L"OFF") +
                 (isIso ? (L" | Targets=" + profile.target_procs)
                        : (L" | OverheadDrain=" + std::wstring(profile.include_kernel_pools_in_cap ? L"ON" : L"OFF"))) +
                 L" | MasterExclShield=" + std::wstring(profile.inherit_global_exclusions ? L"ON" : L"OFF") +
                 L" (GlobalExcl=" + std::to_wstring(global_excluded.size()) + L")" +
                 L" | AntiStrangulation=ON(NoWsNuke,3sHysteresis,NormIO) | Auto=" + (auto_triggered ? L"YES" : L"NO"));
    }

    if (async_initial_tick) {
        // v9.6.3: Never block the UI thread for 8+ seconds during initial activation trim/drain!
        std::vector<ExcludedEntry> exclCopy = global_excluded;
        std::thread([exclCopy, activeGen]() {
            if (g_cage_generation.load(std::memory_order_acquire) == activeGen &&
                g_cage_active_atomic.load(std::memory_order_acquire)) {
                TickResourceCage(exclCopy);
            }
        }).detach();
    } else {
        TickResourceCage(global_excluded);
    }
    return true;
}

bool UpdateActiveCageProfileLive(const ResourceCageProfile& profile) {
    std::lock_guard<std::mutex> lk(g_cage_mtx);
    if (!g_cage_active || g_active_cage_profile.mode != profile.mode) return false;
    bool prevInherit = g_active_cage_profile.inherit_global_exclusions;
    g_active_cage_profile     = profile;
    g_cage_status.profile_name = profile.name;
    g_cage_status.ram_cap_mb   = std::max(1u, profile.ram_hard_cap_mb);
    g_cage_status.cpu_cap_pct  = std::clamp(profile.cpu_hard_cap_pct, 1u, 100u);
    if (prevInherit && !profile.inherit_global_exclusions) {
        ReleaseGuardedExcludedWorkingSetsLocked();
    }
    LogEvent(LogLevel::INFO, L"CAGE",
             L"Hot-updated active profile [" + profile.name + L"] | MasterExclShield=" +
             std::wstring(profile.inherit_global_exclusions ? L"ON" : L"OFF") +
             L" | RamCap=" + std::to_wstring(g_cage_status.ram_cap_mb) +
             L" MB | CpuCap=" + std::to_wstring(g_cage_status.cpu_cap_pct) + L"%");
    return true;
}

void DeactivateResourceCage() {
    std::lock_guard<std::mutex> lk(g_cage_mtx);
    if (!g_cage_active && !g_cage_job && !g_cage_job_cpu_only &&
        g_throttled_ws_caps.empty() && g_saved_proc_states.empty() && g_guarded_excl_pids.empty()) return;
    std::wstring pname = g_active_cage_profile.name;
    size_t releasedJob = g_assigned_job_pids.size();
    // Advance epoch & flip atomic flag immediately so any in-flight tick/drain aborts cleanly
    g_cage_generation.fetch_add(1, std::memory_order_acq_rel);
    g_cage_active = false;
    g_cage_active_atomic.store(false, std::memory_order_release);
    g_cage_auto_triggered = false;
    // CRITICAL ORDER: Enumerate ALL job members + close Job Objects FIRST so Windows unblocks affinity/priority restoration!
    CloseCageJobLocked();
    RestoreTally tally = RestoreAllCagedProcessesLocked();
    size_t releasedExclGuards = ReleaseGuardedExcludedWorkingSetsLocked();
    g_cage_status = ResourceCageStatus{};
    LogEvent(LogLevel::INFO, L"CAGE",
             L"Resource Cage DEACTIVATED [" + pname + L"] | ReleasedJobProcs=" +
             std::to_wstring(releasedJob) + L" | LiftedHardWsCaps=" + std::to_wstring(tally.lifted_ws) +
             L" | ReleasedExclGuards=" + std::to_wstring(releasedExclGuards) +
             L" | RestoredPriority=" + std::to_wstring(tally.restored_prio) +
             L" | RestoredAffinity=" + std::to_wstring(tally.restored_aff) +
             L" | RestoredIoPagePrio=" + std::to_wstring(tally.restored_io));
}

bool ActivateSystemWideCage(const ResourceCageProfile& profile,
                            const std::vector<ExcludedEntry>& global_excluded,
                            bool auto_triggered,
                            bool async_initial_tick) {
    ResourceCageProfile p = profile;
    p.mode = CageMode::SYSTEM_WIDE;
    return ActivateResourceCage(p, global_excluded, auto_triggered, async_initial_tick);
}

bool ActivateIsolatedEntityCage(const ResourceCageProfile& profile,
                                const std::vector<ExcludedEntry>& global_excluded,
                                bool auto_triggered,
                                bool async_initial_tick) {
    ResourceCageProfile p = profile;
    p.mode = CageMode::ISOLATED_ENTITIES;
    return ActivateResourceCage(p, global_excluded, auto_triggered, async_initial_tick);
}

bool IsResourceCageActive() {
    return g_cage_active_atomic.load(std::memory_order_acquire);
}

bool IsSystemWideCageActive() {
    return g_cage_active_atomic.load(std::memory_order_acquire) &&
           g_cage_mode_atomic.load(std::memory_order_acquire) == static_cast<int>(CageMode::SYSTEM_WIDE);
}

bool IsIsolatedCageActive() {
    return g_cage_active_atomic.load(std::memory_order_acquire) &&
           g_cage_mode_atomic.load(std::memory_order_acquire) == static_cast<int>(CageMode::ISOLATED_ENTITIES);
}

CageMode GetActiveCageMode() {
    return static_cast<CageMode>(g_cage_mode_atomic.load(std::memory_order_acquire));
}

ResourceCageStatus TickResourceCage(const std::vector<ExcludedEntry>& global_excluded) {
    ResourceCageProfile profCopy{};
    uint64_t myGen = 0;
    {
        std::lock_guard<std::mutex> lk(g_cage_mtx);
        if (!g_cage_active || !g_cage_job) return g_cage_status;
        profCopy = g_active_cage_profile;
        myGen    = g_cage_generation.load(std::memory_order_acquire);
    }

    // 1. Live system-wide physical RAM telemetry + process tree + GUI/foreground window snapshot
    MemoryStats sysStats = QueryMemoryStats();
    auto nodes = SnapshotLiveProcesses();
    ClassifyProcessesForCage(nodes, profCopy, global_excluded);
    std::unordered_set<DWORD> guiPids = CollectVisibleGuiPids();
    DWORD fgPid = QueryForegroundPid();

    bool triggerOverheadDrain = false;
    bool triggerPplCompTrim   = false;
    bool triggerPplWsTrim     = false;
    uint32_t pplCompCapMb     = 64;
    std::wstring pplTrimLogNames;
    std::vector<std::pair<DWORD, uint64_t>> activeMasterExclPids;
    std::vector<DWORD> drainableOtherPids;
    std::unordered_set<std::wstring> masterExclSetLower;
    if (profCopy.inherit_global_exclusions) {
        for (const auto& ge : global_excluded) {
            std::wstring low = ToLowerTrim(ge.name);
            if (!low.empty()) masterExclSetLower.insert(low);
            std::wstring lowPath = ToLowerTrim(ExtractFileNameFromPath(ge.exe_path));
            if (!lowPath.empty()) masterExclSetLower.insert(lowPath);
        }
    }
    if (profCopy.inherit_global_exclusions && !masterExclSetLower.empty()) {
        std::unordered_set<DWORD> masterDirectPids;
        std::unordered_map<DWORD, DWORD> pidToParent;
        for (const auto& n : nodes) {
            pidToParent[n.pid] = n.parent_pid;
            if (masterExclSetLower.find(ToLowerTrim(n.exe_name)) != masterExclSetLower.end()) {
                masterDirectPids.insert(n.pid);
            }
        }
        std::unordered_set<DWORD> masterAllPids = masterDirectPids;
        for (const auto& n : nodes) {
            if (masterAllPids.find(n.pid) != masterAllPids.end()) continue;
            DWORD curP = n.parent_pid;
            for (int depth = 0; depth < 32 && curP > 4; ++depth) {
                if (masterDirectPids.find(curP) != masterDirectPids.end()) {
                    masterAllPids.insert(n.pid);
                    break;
                }
                auto it = pidToParent.find(curP);
                if (it == pidToParent.end() || it->second == curP) break;
                curP = it->second;
            }
        }
        for (const auto& n : nodes) {
            if (masterAllPids.find(n.pid) != masterAllPids.end()) {
                activeMasterExclPids.push_back({ n.pid, n.ws_bytes });
            } else if (n.role != CageRole::OS_CRITICAL && n.pid > 4) {
                drainableOtherPids.push_back(n.pid);
            }
        }
    }
    uint64_t drainModBytes    = sysStats.modified_bytes;
    uint64_t drainCompBytes   = sysStats.comp_ws_bytes;
    int trimmedNow = 0;

    ResourceCageStatus outStatus{};
    {
        std::lock_guard<std::mutex> lk(g_cage_mtx);
        if (!g_cage_active || !g_cage_job || g_cage_generation.load(std::memory_order_acquire) != myGen) {
            return g_cage_status;
        }

        int cagedCnt = 0, exclDirCnt = 0, exclInhCnt = 0, osCritCnt = 0, pplCnt = 0;
        std::unordered_set<std::wstring> pplBlockedSet;
        std::wstring pplBlockedList;
        uint64_t cagedRam = 0, exclRam = 0;
        std::vector<CageProcNode*> cagedList;
        std::unordered_set<DWORD> liveCagedPids;
        bool journalDirty = false;

        DWORD_PTR selfAff = 0, sysAff = 0;
        GetProcessAffinityMask(GetCurrentProcess(), &selfAff, &sysAff);

        for (auto& n : nodes) {
            // v9.6.3 Peripheral & Active-Window Protection:
            // In SYSTEM_WIDE mode, exempt the live foreground window so active typing/clicking never stalls.
            // In ISOLATED_ENTITIES mode, user explicitly targeted this entity (anti-freeze 24MB floor still prevents freezes).
            bool isForegroundExempt = (profCopy.mode == CageMode::SYSTEM_WIDE &&
                                       fgPid > 4 && n.pid == fgPid && n.role == CageRole::CAGED);
            if (n.role == CageRole::OS_CRITICAL || isForegroundExempt) {
                ++osCritCnt;
                if (isForegroundExempt) {
                    g_throttled_ws_caps.erase(n.pid);
                    auto fgSv = g_saved_proc_states.find(n.pid);
                    if (fgSv != g_saved_proc_states.end()) {
                        RestoreTally fgTally{};
                        RestoreSingleProcessState(n.pid, fgSv->second, sysAff, fgTally);
                        g_saved_proc_states.erase(fgSv);
                        journalDirty = true;
                    }
                }
                continue;
            }
            if (n.role == CageRole::EXCLUDED_DIRECT || n.role == CageRole::EXCLUDED_INHERITED) {
                if (n.role == CageRole::EXCLUDED_DIRECT) ++exclDirCnt;
                else ++exclInhCnt;
                exclRam += n.ws_bytes;
                g_throttled_ws_caps.erase(n.pid);
                auto svIt = g_saved_proc_states.find(n.pid);
                if (svIt != g_saved_proc_states.end()) {
                    RestoreTally dummyTally{};
                    RestoreSingleProcessState(n.pid, svIt->second, sysAff, dummyTally);
                    g_saved_proc_states.erase(svIt);
                    journalDirty = true;
                }
                continue;
            }

            // Role == CAGED
            liveCagedPids.insert(n.pid);
            uint32_t entityCpuPct = std::clamp(profCopy.cpu_hard_cap_pct, 1u, 100u);
            if (profCopy.mode == CageMode::ISOLATED_ENTITIES && !profCopy.isolated_rules.empty()) {
                std::wstring lowExe = ToLowerTrim(n.exe_name);
                for (const auto& ir : profCopy.isolated_rules) {
                    if (ToLowerTrim(ir.exe_name) == lowExe && ir.cpu_hard_cap_pct > 0) {
                        entityCpuPct = std::clamp(ir.cpu_hard_cap_pct, 1u, 100u);
                        break;
                    }
                }
            }
            HANDLE targetJob = g_cage_job;
            if (profCopy.mode == CageMode::ISOLATED_ENTITIES && entityCpuPct != std::clamp(profCopy.cpu_hard_cap_pct, 1u, 100u)) {
                auto jit = g_custom_iso_jobs.find(entityCpuPct);
                if (jit == g_custom_iso_jobs.end()) {
                    HANDLE hCustom = CreateJobObjectW(nullptr, nullptr);
                    if (hCustom) {
                        JOBOBJECT_CPU_RATE_CONTROL_INFORMATION cInfo{};
                        cInfo.ControlFlags = JOB_OBJECT_CPU_RATE_CONTROL_ENABLE | JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP;
                        cInfo.CpuRate = entityCpuPct * 100u;
                        if (SetInformationJobObject(hCustom, JobObjectCpuRateControlInformation, &cInfo, sizeof(cInfo))) {
                            g_custom_iso_jobs[entityCpuPct] = hCustom;
                            targetJob = hCustom;
                        } else {
                            CloseHandle(hCustom);
                        }
                    }
                } else {
                    targetJob = jit->second;
                }
            }
            if (g_assigned_job_pids.find(n.pid) == g_assigned_job_pids.end()) {
                SavedProcState& savedSt = CaptureOriginalProcStateLocked(n.pid);
                HANDLE hProc = OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE | PROCESS_SET_INFORMATION, FALSE, n.pid);
                if (hProc) {
                    BOOL assignedPrimary = AssignProcessToJobObject(targetJob, hProc);
                    BOOL assigned = assignedPrimary;
                    if (!assigned && g_cage_job_cpu_only && targetJob == g_cage_job) {
                        assigned = AssignProcessToJobObject(g_cage_job_cpu_only, hProc);
                    }
                    if (assigned) {
                        g_assigned_job_pids.insert(n.pid);
                        if (assignedPrimary && g_cage_status.ecore_pinned) savedSt.affinity_modified = true;
                        if (assignedPrimary && profCopy.lower_priority_io) savedSt.priority_modified = true;
                        journalDirty = true;
                    }
                    // v9.7.2 Issue #64: Do NOT classify sandboxed Chromium/Brave/Gemini child processes as PPL
                    // merely because AssignProcessToJobObject or PROCESS_TERMINATE returned ERROR_ACCESS_DENIED.
                    // True PPL status is verified below only when OpenProcess(PROCESS_SET_QUOTA) actually fails!
                    if (profCopy.lower_priority_io) {
                        if (SetPriorityClass(hProc, BELOW_NORMAL_PRIORITY_CLASS)) {
                            savedSt.priority_modified = true;
                            journalDirty = true;
                        }
                        ApplyLowIoAndPagePriority(hProc);
                        savedSt.io_page_modified = true;
                        journalDirty = true;
                    }
                    CloseHandle(hProc);
                } else {
                    HANDLE hInfo = OpenProcess(PROCESS_SET_INFORMATION, FALSE, n.pid);
                    if (hInfo) {
                        if (profCopy.lower_priority_io) {
                            if (SetPriorityClass(hInfo, BELOW_NORMAL_PRIORITY_CLASS)) {
                                savedSt.priority_modified = true;
                                journalDirty = true;
                            }
                            ApplyLowIoAndPagePriority(hInfo);
                            savedSt.io_page_modified = true;
                            journalDirty = true;
                        }
                        CloseHandle(hInfo);
                    }
                }
            }
            ++cagedCnt;
            cagedRam += n.ws_bytes;
            cagedList.push_back(&n);
        }

        // Prune dead PIDs from tracking sets
        for (auto it = g_assigned_job_pids.begin(); it != g_assigned_job_pids.end(); ) {
            if (liveCagedPids.find(*it) == liveCagedPids.end()) it = g_assigned_job_pids.erase(it);
            else ++it;
        }
        for (auto it = g_throttled_ws_caps.begin(); it != g_throttled_ws_caps.end(); ) {
            if (liveCagedPids.find(it->first) == liveCagedPids.end()) it = g_throttled_ws_caps.erase(it);
            else ++it;
        }
        for (auto it = g_saved_proc_states.begin(); it != g_saved_proc_states.end(); ) {
            if (liveCagedPids.find(it->first) == liveCagedPids.end()) {
                it = g_saved_proc_states.erase(it);
                journalDirty = true;
            } else ++it;
        }

        // 2. Physical RAM Accounting (v9.7.0: Zero artificial lower/upper caps + Per-Entity Isolated Overrides + Anti-Strangulation)
        bool isIsolatedMode = (profCopy.mode == CageMode::ISOLATED_ENTITIES);
        uint64_t rawCapBytes = static_cast<uint64_t>(std::max(1u, profCopy.ram_hard_cap_mb)) * 1024ULL * 1024ULL;
        uint64_t nonExclPhys = 0ULL;
        uint64_t overheadBytes = 0ULL;
        uint64_t cagedBudgetBytes = rawCapBytes;
        bool breached = false;
        bool crushMode = false;
        if (isIsolatedMode) {
            nonExclPhys = cagedRam;
            overheadBytes = 0ULL;
            cagedBudgetBytes = rawCapBytes;
            breached = (cagedRam > rawCapBytes);
            crushMode = false;
        } else {
            nonExclPhys = (sysStats.phys_used > exclRam) ? (sysStats.phys_used - exclRam) : 0ULL;
            if (nonExclPhys < cagedRam) nonExclPhys = cagedRam;
            overheadBytes = (nonExclPhys > cagedRam) ? (nonExclPhys - cagedRam) : 0ULL;
            uint64_t excessComp = (sysStats.comp_ws_bytes > 128ULL * 1024ULL * 1024ULL)
                ? (sysStats.comp_ws_bytes - 128ULL * 1024ULL * 1024ULL)
                : 0ULL;
            uint64_t transientDrainable = sysStats.modified_bytes + excessComp;
            uint64_t effectiveOverhead = (overheadBytes > transientDrainable) ? (overheadBytes - transientDrainable) : 0ULL;
            uint64_t minBudgetSlice = std::min(rawCapBytes, 64ULL * 1024ULL * 1024ULL);
            cagedBudgetBytes = (rawCapBytes > effectiveOverhead) ? (rawCapBytes - effectiveOverhead) : minBudgetSlice;
            breached = (nonExclPhys > rawCapBytes) || (cagedRam > cagedBudgetBytes);
            crushMode = (effectiveOverhead >= rawCapBytes);
        }

        std::sort(cagedList.begin(), cagedList.end(), [](const CageProcNode* a, const CageProcNode* b) {
            return a->ws_bytes > b->ws_bytes;
        });

        uint64_t tickNowMs = GetTickCount64();

        // v9.7.1 Issue #62: Only custom_pinned rules override the global aggregate cap;
        // multi-PID entities divide their entity cap proportionally across all live PIDs.
        std::unordered_map<std::wstring, uint64_t> isoCustomRamBytes;
        if (isIsolatedMode && !profCopy.isolated_rules.empty()) {
            for (const auto& ir : profCopy.isolated_rules) {
                if (ir.custom_pinned && ir.ram_hard_cap_mb > 0) {
                    isoCustomRamBytes[ToLowerTrim(ir.exe_name)] = static_cast<uint64_t>(ir.ram_hard_cap_mb) * 1024ULL * 1024ULL;
                }
            }
        }

        bool anyPplTargetOverCap = false;
        bool hasMemCompTarget    = false;
        if (isIsolatedMode && !cagedList.empty()) {
            std::unordered_map<std::wstring, uint64_t> entityWsSum;
            std::unordered_map<std::wstring, size_t>   entityPidCount;
            uint64_t unpinnedTotalWs = 0;
            size_t   unpinnedPidCount = 0;
            for (CageProcNode* p : cagedList) {
                std::wstring lowExe = ToLowerTrim(p->exe_name);
                entityWsSum[lowExe] += p->ws_bytes;
                entityPidCount[lowExe] += 1;
                if (isoCustomRamBytes.find(lowExe) == isoCustomRamBytes.end()) {
                    unpinnedTotalWs += p->ws_bytes;
                    ++unpinnedPidCount;
                }
                if (lowExe == L"memory compression") {
                    hasMemCompTarget = true;
                    auto mcit = isoCustomRamBytes.find(lowExe);
                    uint64_t mcCapBytes = (mcit != isoCustomRamBytes.end()) ? mcit->second : rawCapBytes;
                    pplCompCapMb = static_cast<uint32_t>(std::clamp<uint64_t>(mcCapBytes / (1024ULL * 1024ULL), 16ULL, 512ULL));
                }
            }

            for (CageProcNode* p : cagedList) {
                std::wstring lowExe = ToLowerTrim(p->exe_name);
                bool isGui = (guiPids.find(p->pid) != guiPids.end());
                uint64_t targetWs = rawCapBytes;
                auto cit = isoCustomRamBytes.find(lowExe);
                if (cit != isoCustomRamBytes.end()) {
                    uint64_t entityCap = std::max(kOsMinSafeHardWsBytes, cit->second);
                    uint64_t grpWs     = entityWsSum[lowExe];
                    size_t   grpCnt    = std::max<size_t>(1, entityPidCount[lowExe]);
                    if (grpCnt == 1) {
                        targetWs = entityCap;
                    } else if (grpWs > entityCap && grpWs > 0) {
                        double share = static_cast<double>(p->ws_bytes) / static_cast<double>(grpWs);
                        targetWs = std::clamp(static_cast<uint64_t>(static_cast<double>(entityCap) * share * 0.92), kMinPidHardWsBytes, entityCap);
                    } else {
                        targetWs = std::clamp(entityCap / grpCnt, kMinPidHardWsBytes, entityCap);
                    }
                } else {
                    uint64_t poolCap = std::max(kOsMinSafeHardWsBytes, rawCapBytes);
                    size_t   uCnt    = std::max<size_t>(1, unpinnedPidCount);
                    if (uCnt == 1) {
                        targetWs = poolCap;
                    } else if (unpinnedTotalWs > poolCap && unpinnedTotalWs > 0) {
                        double share = static_cast<double>(p->ws_bytes) / static_cast<double>(unpinnedTotalWs);
                        targetWs = std::clamp(static_cast<uint64_t>(static_cast<double>(poolCap) * share * 0.92), kMinPidHardWsBytes, poolCap);
                    } else {
                        targetWs = std::clamp(poolCap / uCnt, kMinPidHardWsBytes, poolCap);
                    }
                }

                uint64_t overshootMargin = std::clamp(targetWs / 8ULL, 512ULL * 1024ULL, 4ULL * 1024ULL * 1024ULL);
                bool wsOverTarget = (p->ws_bytes > targetWs + overshootMargin);
                auto capIt = g_throttled_ws_caps.find(p->pid);
                auto adjIt = g_last_ws_adjust_ms.find(p->pid);
                bool inCooldown = (adjIt != g_last_ws_adjust_ms.end() && (tickNowMs - adjIt->second) < kWsAdjustCooldownMs);
                bool capMatches = (capIt != g_throttled_ws_caps.end() &&
                                   capIt->second <= targetWs + overshootMargin &&
                                   capIt->second + overshootMargin >= targetWs);
                if ((capMatches && !wsOverTarget) || (inCooldown && capIt != g_throttled_ws_caps.end())) continue;

                SavedProcState& wsSt = CaptureOriginalProcStateLocked(p->pid);
                bool quotaDenied = false;
                if (ApplyHardWsBarrierToPid(p->pid, p->ws_bytes, targetWs, wsOverTarget, isGui, &quotaDenied)) {
                    wsSt.ws_modified = true;
                    g_throttled_ws_caps[p->pid] = targetWs;
                    g_last_ws_adjust_ms[p->pid] = tickNowMs;
                    journalDirty = true;
                    ++trimmedNow;
                } else if (quotaDenied || wsOverTarget) {
                    if (quotaDenied) {
                        if (wsOverTarget || p->ws_bytes == 0) anyPplTargetOverCap = true;
                        if (pplBlockedSet.insert(lowExe).second) {
                            ++pplCnt;
                            if (!pplBlockedList.empty()) pplBlockedList += L";";
                            pplBlockedList += p->exe_name;
                        }
                    } else if (wsOverTarget) {
                        anyPplTargetOverCap = true;
                    }
                }
            }
        } else if (breached && !cagedList.empty()) {
            double ratio = (cagedRam > 0)
                ? (static_cast<double>(cagedBudgetBytes) / static_cast<double>(cagedRam))
                : 0.50;
            if (ratio > 0.92) ratio = 0.92;
            uint64_t perProcCrushShare = std::max(kMinPidHardWsBytes, cagedBudgetBytes / std::max<size_t>(1, cagedList.size()));

            for (CageProcNode* p : cagedList) {
                bool isGui = (guiPids.find(p->pid) != guiPids.end());
                uint64_t targetWs = crushMode
                    ? perProcCrushShare
                    : static_cast<uint64_t>(static_cast<double>(p->ws_bytes) * ratio);
                if (targetWs < kMinPidHardWsBytes) targetWs = kMinPidHardWsBytes;

                uint64_t overshootMargin = std::clamp(targetWs / 8ULL, 512ULL * 1024ULL, 4ULL * 1024ULL * 1024ULL);
                bool wsOverTarget = (p->ws_bytes > targetWs + overshootMargin);
                auto capIt = g_throttled_ws_caps.find(p->pid);
                auto adjIt = g_last_ws_adjust_ms.find(p->pid);
                bool inCooldown = (adjIt != g_last_ws_adjust_ms.end() && (tickNowMs - adjIt->second) < kWsAdjustCooldownMs);
                bool alreadyTight = (capIt != g_throttled_ws_caps.end() &&
                                     capIt->second <= targetWs + overshootMargin &&
                                     !wsOverTarget);
                if (alreadyTight || (inCooldown && capIt != g_throttled_ws_caps.end())) continue;

                SavedProcState& wsSt = CaptureOriginalProcStateLocked(p->pid);
                if (ApplyHardWsBarrierToPid(p->pid, p->ws_bytes, targetWs, wsOverTarget, isGui)) {
                    wsSt.ws_modified = true;
                    g_throttled_ws_caps[p->pid] = targetWs;
                    g_last_ws_adjust_ms[p->pid] = tickNowMs;
                    journalDirty = true;
                    ++trimmedNow;
                } else if (wsOverTarget) {
                    anyPplTargetOverCap = true;
                }
            }
        } else if (!cagedList.empty()) {
            uint64_t headroom = (rawCapBytes > nonExclPhys) ? (rawCapBytes - nonExclPhys) : 0ULL;
            uint64_t burstAllowance = std::max(16ULL * 1024ULL * 1024ULL, std::min(headroom / 2ULL, rawCapBytes / 4ULL));

            for (CageProcNode* p : cagedList) {
                bool isGui = (guiPids.find(p->pid) != guiPids.end());
                uint64_t maxAllowed = std::max(kOsMinSafeHardWsBytes,
                    std::min(p->ws_bytes + burstAllowance, rawCapBytes));
                auto capIt = g_throttled_ws_caps.find(p->pid);
                auto adjIt = g_last_ws_adjust_ms.find(p->pid);
                bool inCooldown = (adjIt != g_last_ws_adjust_ms.end() && (tickNowMs - adjIt->second) < kWsAdjustCooldownMs);
                if ((capIt == g_throttled_ws_caps.end() || capIt->second > maxAllowed + 8ULL * 1024ULL * 1024ULL) &&
                    (!inCooldown || capIt == g_throttled_ws_caps.end())) {
                    SavedProcState& wsSt = CaptureOriginalProcStateLocked(p->pid);
                    if (ApplyHardWsBarrierToPid(p->pid, p->ws_bytes, maxAllowed, false, isGui)) {
                        wsSt.ws_modified = true;
                        g_throttled_ws_caps[p->pid] = maxAllowed;
                        g_last_ws_adjust_ms[p->pid] = tickNowMs;
                        journalDirty = true;
                        if (p->ws_bytes > maxAllowed) ++trimmedNow;
                    }
                }
            }
        }

        if (journalDirty) {
            SaveCageRecoveryJournalLocked();
        }

        uint64_t nowMs = GetTickCount64();
        // v9.7.1/v9.7.2 Issues #61/#64: Ring-0 PPL Fallback Caging ONLY for genuinely PPL-blocked
        // entities (MsMpEng.exe, Memory Compression, Defender services) whose OpenProcess(PROCESS_SET_QUOTA) failed.
        if (hasMemCompTarget && drainCompBytes > static_cast<uint64_t>(pplCompCapMb) * 1024ULL * 1024ULL) {
            if (g_last_ppl_ring0_trim_ms == 0 || (nowMs - g_last_ppl_ring0_trim_ms) >= kPplRing0TrimCooldownMs) {
                triggerPplCompTrim = true;
            }
        }
        if ((anyPplTargetOverCap || (isIsolatedMode && pplCnt > 0 && breached)) && !IsBgDrainActive()) {
            if (g_last_ppl_ring0_trim_ms == 0 || (nowMs - g_last_ppl_ring0_trim_ms) >= kPplRing0TrimCooldownMs) {
                g_last_ppl_ring0_trim_ms = nowMs;
                triggerPplWsTrim = true;
                pplTrimLogNames = pplBlockedList;
            }
        } else if (triggerPplCompTrim) {
            g_last_ppl_ring0_trim_ms = nowMs;
            pplTrimLogNames = pplBlockedList;
        }

        // v9.7.2 Issue #63: Immediate Post-Cage RAM Drain in BOTH Isolated & System-Wide modes!
        // Trimming working sets moves GBs of dirty private pages into Modified Page List & Compression Store
        // (which Task Manager still counts as "In Use" RAM). FlushModified -> CompTrim -> Post-Compress
        // FlushModified -> PurgeStandby only touches ALREADY-evicted pages (0% impact on Excluded active WS)
        // so total system RAM % drops immediately upon caging without waiting for manual RAM cleaning.
        bool wantPostCageDrain =
            (trimmedNow > 0) ||
            triggerPplWsTrim ||
            triggerPplCompTrim ||
            (drainModBytes >= 64ULL * 1024ULL * 1024ULL) ||
            (drainCompBytes >= 128ULL * 1024ULL * 1024ULL) ||
            (!isIsolatedMode && breached && profCopy.include_kernel_pools_in_cap);
        if (wantPostCageDrain && !IsBgDrainActive()) {
            uint64_t minDrainInterval = (trimmedNow > 0 || triggerPplWsTrim) ? 1500ULL : 3500ULL;
            if (g_last_overhead_drain_ms == 0 || (nowMs - g_last_overhead_drain_ms) >= minDrainInterval) {
                g_last_overhead_drain_ms = nowMs;
                triggerOverheadDrain = true;
            }
        }

        g_cage_status.barrier_breached         = breached;
        g_cage_status.total_phys_bytes         = sysStats.phys_total;
        g_cage_status.non_excl_phys_bytes      = nonExclPhys;
        g_cage_status.overhead_bytes           = overheadBytes;
        g_cage_status.caged_ram_bytes          = cagedRam;
        g_cage_status.excluded_ram_bytes       = exclRam;
        g_cage_status.effective_ram_cap_bytes  = rawCapBytes;
        g_cage_status.caged_budget_bytes       = cagedBudgetBytes;
        g_cage_status.caged_count              = cagedCnt;
        g_cage_status.excluded_direct_count    = exclDirCnt;
        g_cage_status.excluded_inherited_count = exclInhCnt;
        g_cage_status.os_critical_count        = osCritCnt;
        g_cage_status.bypassed_ppl_count       = pplCnt;
        g_cage_status.ppl_blocked_procs        = pplBlockedList;
        g_cage_status.ws_throttled_count       = static_cast<int>(g_throttled_ws_caps.size());
        g_cage_status.trimmed_last_tick        = trimmedNow;
        g_cage_status.mod_flush_count          = g_mod_flush_count;
        g_cage_status.comp_trim_count          = g_comp_trim_count;
        g_cage_status.standby_purge_count      = g_standby_purge_count;
        g_cage_status.ppl_ring0_trim_count     = g_ppl_ring0_trim_count;
        g_cage_status.excl_safe_trim_count     = g_excl_safe_trim_count;
        g_cage_status.last_tick_ms             = nowMs;
        outStatus = g_cage_status;

        bool shouldLog = (trimmedNow > 0 && (g_last_cage_log_ms == 0 || (nowMs - g_last_cage_log_ms) >= 3000ULL)) ||
                         (g_last_cage_log_ms == 0 || (nowMs - g_last_cage_log_ms) >= 15000ULL);
        if (shouldLog) {
            g_last_cage_log_ms = nowMs;
            LogEvent(breached ? LogLevel::INFO : LogLevel::TRACE, L"CAGE",
                     L"Tick [" + profCopy.name + L"] | NonExclSys=" + FormatBytes(static_cast<int64_t>(nonExclPhys)) +
                     L" / " + FormatBytes(static_cast<int64_t>(rawCapBytes)) +
                     L" | CagedRAM=" + FormatBytes(static_cast<int64_t>(cagedRam)) +
                     L" (Budget=" + FormatBytes(static_cast<int64_t>(cagedBudgetBytes)) +
                     L") | Overhead=" + FormatBytes(static_cast<int64_t>(overheadBytes)) +
                     L" | ExclRAM=" + FormatBytes(static_cast<int64_t>(exclRam)) +
                     L" | MasterExcl=" + std::wstring(profCopy.inherit_global_exclusions ? L"ON(" : L"OFF(") +
                     std::to_wstring(activeMasterExclPids.size()) + L")" +
                     L" | Sealed=" + std::to_wstring(g_throttled_ws_caps.size()) +
                     L" Trimmed=" + std::to_wstring(trimmedNow) +
                     L" | Mod=" + FormatBytes(static_cast<int64_t>(drainModBytes)) +
                     L" Comp=" + FormatBytes(static_cast<int64_t>(drainCompBytes)) +
                     (breached ? L" [ENFORCING]" : L" [HOLDING]"));
        }
    }

    // 2.5. Execute Ring-0 PPL Fallback Caging OUTSIDE the mutex (Issues #61/#65, strictly epoch-guarded)
    bool protectMasterExcl = profCopy.inherit_global_exclusions && !activeMasterExclPids.empty();
    if ((triggerPplCompTrim || triggerPplWsTrim) &&
        g_cage_active_atomic.load(std::memory_order_acquire) &&
        g_cage_generation.load(std::memory_order_acquire) == myGen) {
        bool didPplComp     = false;
        bool didPplWs       = false;
        bool didExclSafeWs  = false;
        int  exclSafeTrimmed = 0;
        if (protectMasterExcl) {
            GuardExcludedWorkingSetsForCage(activeMasterExclPids, sysStats.phys_total);
        }
        if (triggerPplCompTrim && g_cage_generation.load(std::memory_order_acquire) == myGen) {
            if (ForceTrimCompressionStoreForCage(pplCompCapMb)) didPplComp = true;
        }
        if (triggerPplWsTrim && g_cage_generation.load(std::memory_order_acquire) == myGen) {
            if (protectMasterExcl) {
                exclSafeTrimmed = TrimNonExcludedWorkingSetsForCage(drainableOtherPids);
                didExclSafeWs = true;
            } else {
                if (EmptyWorkingSetsRing0Direct()) didPplWs = true;
            }
        }
        if (didPplComp || didPplWs || didExclSafeWs) {
            std::lock_guard<std::mutex> lk(g_cage_mtx);
            if (g_cage_active && g_cage_generation.load(std::memory_order_acquire) == myGen) {
                if (didPplComp) ++g_comp_trim_count;
                if (didPplWs || didPplComp) ++g_ppl_ring0_trim_count;
                if (didExclSafeWs) ++g_excl_safe_trim_count;
                g_cage_status.comp_trim_count      = g_comp_trim_count;
                g_cage_status.ppl_ring0_trim_count = g_ppl_ring0_trim_count;
                g_cage_status.excl_safe_trim_count = g_excl_safe_trim_count;
                outStatus = g_cage_status;
                if (didExclSafeWs) {
                    LogEvent(LogLevel::INFO, L"CAGE",
                             L"Exclusion-Safe Parallel WS Drain executed (bypassed global MemoryEmptyWorkingSets to protect " +
                             std::to_wstring(activeMasterExclPids.size()) + L" Master-Excluded PID(s)) | TrimmedOtherProcs=" +
                             std::to_wstring(exclSafeTrimmed) + L" | CompTrim=" + std::wstring(didPplComp ? L"YES" : L"NO") +
                             L" | ExclSafeTrims=" + std::to_wstring(g_excl_safe_trim_count));
                } else {
                    LogEvent(LogLevel::INFO, L"CAGE",
                             L"Ring-0 PPL Fallback Caging executed for [" + pplTrimLogNames +
                             L"] | CompTrim=" + std::wstring(didPplComp ? L"YES" : L"NO") +
                             L" | Ring0WsEmpty=" + std::wstring(didPplWs ? L"YES" : L"NO") +
                             L" | TotalPplTrims=" + std::to_wstring(g_ppl_ring0_trim_count));
                }
            }
        }
    }

    // 3. Execute 4-Stage Post-Cage RAM Drain OUTSIDE the mutex (Issue #63 — BOTH Isolated & System-Wide,
    // strictly epoch-guarded so deactivation aborts immediately):
    // Stage 1: FlushModifiedPageList -> Stage 2: ForceTrimCompressionStore -> Stage 3: Post-Compress
    // FlushModifiedPageList -> Stage 4: PurgeStandbyList (+ SystemFileCache in System-Wide mode).
    if (triggerOverheadDrain &&
        g_cage_active_atomic.load(std::memory_order_acquire) &&
        g_cage_generation.load(std::memory_order_acquire) == myGen) {
        if (protectMasterExcl) {
            GuardExcludedWorkingSetsForCage(activeMasterExclPids, sysStats.phys_total);
        }
        MemoryStats preDrain = QueryMemoryStats();
        bool didMod     = false;
        bool didComp    = false;
        bool didStandby = false;

        // Stage 1: Drain dirty private pages just evicted from caged working sets out of Modified Page List
        if ((preDrain.modified_bytes >= 16ULL * 1024ULL * 1024ULL || trimmedNow > 0 || triggerPplWsTrim) &&
            g_cage_generation.load(std::memory_order_acquire) == myGen) {
            if (FlushModifiedPageListDirect()) didMod = true;
        }

        // Stage 2: Trim Compression Store (which absorbs compressed pages during Stage 1 Modified flush!)
        MemoryStats midDrain = QueryMemoryStats();
        if ((midDrain.comp_ws_bytes > 32ULL * 1024ULL * 1024ULL || didMod || triggerPplCompTrim) &&
            g_cage_generation.load(std::memory_order_acquire) == myGen) {
            if (ForceTrimCompressionStoreForCage(32)) didComp = true;
        }

        // Stage 3: Post-Compress Modified flush (drains pages written out by Compression Store trim)
        if (didComp && g_cage_generation.load(std::memory_order_acquire) == myGen) {
            FlushModifiedPageListDirect();
        }

        // Optional System-Wide File Cache trim
        if (profCopy.mode == CageMode::SYSTEM_WIDE &&
            preDrain.cache_bytes > 128ULL * 1024ULL * 1024ULL &&
            g_cage_generation.load(std::memory_order_acquire) == myGen) {
            TrimSystemFileCacheOnly();
        }

        // Stage 4: Purge Standby List so reclaimed pages move to Free/Zero immediately in Task Manager
        if ((didMod || didComp || trimmedNow > 0 || triggerPplWsTrim || midDrain.standby_bytes >= 128ULL * 1024ULL * 1024ULL) &&
            g_cage_generation.load(std::memory_order_acquire) == myGen) {
            if (PurgeStandbyListDirect()) didStandby = true;
        }

        if (didComp || didMod || didStandby) {
            MemoryStats postDrain = QueryMemoryStats();
            std::lock_guard<std::mutex> lk(g_cage_mtx);
            // v9.6.3 ZERO-LINGER EPOCH GUARD: Never mutate g_cage_status or log if deactivated mid-drain!
            if (g_cage_active && g_cage_generation.load(std::memory_order_acquire) == myGen) {
                if (didComp)    ++g_comp_trim_count;
                if (didMod)     ++g_mod_flush_count;
                if (didStandby) ++g_standby_purge_count;
                g_cage_status.comp_trim_count     = g_comp_trim_count;
                g_cage_status.mod_flush_count     = g_mod_flush_count;
                g_cage_status.standby_purge_count = g_standby_purge_count;
                outStatus = g_cage_status;
                LogEvent(LogLevel::INFO, L"CAGE",
                         L"Post-Cage RAM Drain completed | ModFlush=" + std::wstring(didMod ? L"OK" : L"SKIP") +
                         L" | CompTrim=" + std::wstring(didComp ? L"OK" : L"SKIP") +
                         L" | StandbyPurge=" + std::wstring(didStandby ? L"OK" : L"SKIP") +
                         L" | Mod=" + FormatBytes(static_cast<int64_t>(preDrain.modified_bytes)) +
                         L"->" + FormatBytes(static_cast<int64_t>(postDrain.modified_bytes)) +
                         L" | PhysUsed=" + FormatBytes(static_cast<int64_t>(preDrain.phys_used)) +
                         L"->" + FormatBytes(static_cast<int64_t>(postDrain.phys_used)) +
                         L" (Flushes=" + std::to_wstring(g_mod_flush_count) +
                         L", CompTrims=" + std::to_wstring(g_comp_trim_count) +
                         L", StandbyPurges=" + std::to_wstring(g_standby_purge_count) + L")");
            }
        }
    }

    return outStatus;
}

ResourceCageStatus GetResourceCageStatus() {
    std::lock_guard<std::mutex> lk(g_cage_mtx);
    return g_cage_status;
}

void EvaluateResourceCageAutoTrigger(const std::vector<ResourceCageProfile>& profiles,
                                     const std::vector<ExcludedEntry>& global_excluded) {
    if (g_cage_shutdown.load(std::memory_order_relaxed)) return;

    bool anyAutoTrigger = false;
    for (const auto& p : profiles) {
        if (p.auto_trigger && !p.trigger_procs.empty()) { anyAutoTrigger = true; break; }
    }
    if (!anyAutoTrigger && !g_cage_active_atomic.load(std::memory_order_acquire)) return;

    std::unordered_set<std::wstring> runningExes;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return;
    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do {
            runningExes.insert(ToLowerTrim(pe.szExeFile));
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);

    const ResourceCageProfile* matchedProf = nullptr;
    for (const auto& p : profiles) {
        if (!p.auto_trigger) continue;
        auto triggers = SplitExeListLower(p.trigger_procs);
        for (const auto& t : triggers) {
            if (runningExes.find(t) != runningExes.end()) {
                matchedProf = &p;
                break;
            }
        }
        if (matchedProf) break;
    }

    bool activeNow = false;
    bool autoNow = false;
    {
        std::lock_guard<std::mutex> lk(g_cage_mtx);
        activeNow  = g_cage_active;
        autoNow    = g_cage_auto_triggered;
    }

    if (matchedProf) {
        if (!activeNow) {
            ActivateResourceCage(*matchedProf, global_excluded, true, true);
        }
    } else if (activeNow && autoNow) {
        DeactivateResourceCage();
    }
}

void ShutdownResourceCage() {
    g_cage_shutdown.store(true, std::memory_order_release);
    DeactivateResourceCage();
}

} // namespace smm
