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
#include <mutex>
#include <sstream>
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
constexpr ULONG kMemoryFlushModifiedListCmd = 3;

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
std::unordered_map<DWORD, uint64_t>       g_throttled_ws_caps; // PID -> applied HARDWS_MAX bytes
std::unordered_map<DWORD, SavedProcState> g_saved_proc_states; // PID -> pre-cage state for 100% zero-linger restore
uint64_t                           g_last_overhead_drain_ms = 0;
uint64_t                           g_last_cage_log_ms       = 0;
uint32_t                           g_mod_flush_count        = 0;
uint32_t                           g_comp_trim_count        = 0;
std::atomic<bool>                  g_cage_shutdown{false};
std::atomic<bool>                  g_cage_active_atomic{false};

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

void ApplyLowIoAndPagePriority(HANDLE hProc) {
    auto fn = ResolveNtSetInfoProc();
    if (!fn || !hProc) return;
    ULONG ioPrio = 0; // IoPriorityVeryLow
    fn(hProc, kProcessIoPriority, &ioPrio, sizeof(ioPrio));
    SmmMemoryPriorityInfo memPrio{ 1 }; // MEMORY_PRIORITY_VERY_LOW
    fn(hProc, kProcessPagePriority, &memPrio, sizeof(memPrio));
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

RestoreTally RestoreAllCagedProcessesLocked() {
    RestoreTally tally{};
    DWORD_PTR selfAff = 0, sysAff = 0;
    GetProcessAffinityMask(GetCurrentProcess(), &selfAff, &sysAff);
    for (const auto& kv : g_saved_proc_states) {
        RestoreSingleProcessState(kv.first, kv.second, sysAff, tally);
    }
    g_throttled_ws_caps.clear();
    g_saved_proc_states.clear();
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
    CloseSingleJob(g_cage_job);
    CloseSingleJob(g_cage_job_cpu_only);
    g_assigned_job_pids.clear();
}

bool ApplyHardWsBarrierToPid(DWORD pid, uint64_t currentWs, uint64_t targetMaxWs, bool forceEmptyFirst) {
    constexpr uint64_t kAbsMinWs = 256ULL * 1024ULL;        // 256 KB minimum (64 pages, safe >= 20-page OS floor)
    constexpr uint64_t kAbsMaxWs = 2ULL * 1024ULL * 1024ULL; // 2 MB hard ceiling floor
    uint64_t maxWs = std::max(targetMaxWs, kAbsMaxWs);
    uint64_t minWs = std::clamp(maxWs / 4ULL, kAbsMinWs, 1024ULL * 1024ULL);
    if (minWs >= maxWs) minWs = kAbsMinWs;

    HANDLE hProc = OpenProcess(PROCESS_SET_QUOTA | PROCESS_SET_INFORMATION, FALSE, pid);
    if (!hProc) hProc = OpenProcess(PROCESS_SET_QUOTA, FALSE, pid);
    if (!hProc) return false;

    if (forceEmptyFirst && currentWs > maxWs) {
        // Evict idle/trimmable working set pages immediately before clamping the hard ceiling
        SetProcessWorkingSetSizeEx(hProc, static_cast<SIZE_T>(-1), static_cast<SIZE_T>(-1), 0);
    }

    // Always pair HARDWS_MAX_ENABLE with HARDWS_MIN_DISABLE so prior HARDWS_MIN flags never cause ERROR_INVALID_PARAMETER
    BOOL ok = SetProcessWorkingSetSizeEx(
        hProc,
        static_cast<SIZE_T>(minWs),
        static_cast<SIZE_T>(maxWs),
        QUOTA_LIMITS_HARDWS_MAX_ENABLE | QUOTA_LIMITS_HARDWS_MIN_DISABLE);
    if (!ok) {
        // Fallback: try HARDWS_MAX_ENABLE alone if OS rejects combined flags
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
        // Windows Shell & Input
        { L"explorer.exe",              L"Shell & Input",        L"Desktop, taskbar & Alt-Tab responsiveness" },
        { L"ShellExperienceHost.exe",   L"Shell & Input",        L"Shell overlays & notifications" },
        { L"StartMenuExperienceHost.exe", L"Shell & Input",      L"Start menu & shell input host" },
        { L"TextInputHost.exe",         L"Shell & Input",        L"Windows text input experience" },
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

std::wstring FormatCriticalOsManifestText() {
    std::wostringstream oss;
    oss << L"System Memory Manager v9.6.2 — OS Critical Uncaged Shield Manifest ("
        << GetCriticalOsUncagedManifest().size() << L" entries)\r\n"
        << L"These processes are ALWAYS exempt from CPU/RAM caging so Windows compositor, audio, input, and kernel services never stutter or deadlock.\r\n"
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
    std::unordered_set<std::wstring> exclNames = SplitExeListLower(profile.excluded_procs);
    if (profile.inherit_global_exclusions) {
        for (const auto& ge : global_excluded) {
            std::wstring low = ToLowerTrim(ge.name);
            if (!low.empty()) exclNames.insert(low);
        }
    }

    std::unordered_map<DWORD, size_t> pidToIdx;
    pidToIdx.reserve(nodes.size() * 2 + 1);
    for (size_t i = 0; i < nodes.size(); ++i) {
        pidToIdx[nodes[i].pid] = i;
        nodes[i].role = CageRole::CAGED;
    }

    // Pass 1: Direct user exclusions & OS Critical Shield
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

    // Pass 2: Parent -> child -> grandchild inheritance strictly from user-excluded roots
    // (OS Critical processes like explorer.exe / services.exe NEVER propagate exclusion to spawned apps!)
    for (auto& n : nodes) {
        if (n.role != CageRole::CAGED) continue;
        DWORD curParent = n.parent_pid;
        for (int depth = 0; depth < 32 && curParent > 4; ++depth) {
            if (directExcludedPids.find(curParent) != directExcludedPids.end()) {
                n.role = CageRole::EXCLUDED_INHERITED;
                break;
            }
            auto it = pidToIdx.find(curParent);
            if (it == pidToIdx.end()) break;
            const auto& pNode = nodes[it->second];
            if (pNode.role == CageRole::OS_CRITICAL) break; // Stop at OS boundary (e.g. explorer.exe)
            if (pNode.pid == pNode.parent_pid) break;
            curParent = pNode.parent_pid;
        }
    }
}

ResourceCageProfile MakeDefaultGamingCageProfile() {
    return ResourceCageProfile{};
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
    // Uniform CPU (no hybrid P-core / E-core split)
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
                          bool auto_triggered) {
    if (g_cage_shutdown.load(std::memory_order_relaxed)) return false;

    {
        std::lock_guard<std::mutex> lk(g_cage_mtx);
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

        // 2. Basic Limits: NEVER set KILL_ON_JOB_CLOSE! Optional E-Core Affinity + IDLE priority class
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
            extInfo.BasicLimitInformation.PriorityClass = IDLE_PRIORITY_CLASS;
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

        g_cage_job                = hJob;
        g_cage_job_cpu_only       = hJobCpuOnly;
        g_cage_active             = true;
        g_cage_active_atomic.store(true, std::memory_order_release);
        g_cage_auto_triggered     = auto_triggered;
        g_active_cage_profile     = profile;
        g_last_overhead_drain_ms  = 0;
        g_last_cage_log_ms        = 0;
        g_mod_flush_count         = 0;
        g_comp_trim_count         = 0;
        g_cage_status             = ResourceCageStatus{};
        g_cage_status.active      = true;
        g_cage_status.auto_triggered = auto_triggered;
        g_cage_status.profile_name = profile.name;
        g_cage_status.ram_cap_mb   = std::max(256u, profile.ram_hard_cap_mb);
        g_cage_status.cpu_cap_pct  = clampedCpu;
        g_cage_status.ecore_affinity_mask   = eMask;
        g_cage_status.ecore_pinned          = ePinned;
        g_cage_status.verified_job_cpu_rate = verifiedRate;

        LogEvent(LogLevel::INFO, L"CAGE",
                 L"Resource Cage ACTIVATED [" + profile.name + L"] | SYS_RAM_BARRIER=" +
                 std::to_wstring(g_cage_status.ram_cap_mb) + L" MB | CPU_HARD_CAP=" +
                 std::to_wstring(clampedCpu) + L"% (JobRate=" + std::to_wstring(verifiedRate) +
                 L") | ECorePin=" + (ePinned ? L"ON" : L"OFF") +
                 L" | OverheadDrain=" + (profile.include_kernel_pools_in_cap ? L"ON" : L"OFF") +
                 L" | Auto=" + (auto_triggered ? L"YES" : L"NO"));
    }

    TickResourceCage(global_excluded);
    return true;
}

void DeactivateResourceCage() {
    std::lock_guard<std::mutex> lk(g_cage_mtx);
    if (!g_cage_active && !g_cage_job && !g_cage_job_cpu_only &&
        g_throttled_ws_caps.empty() && g_saved_proc_states.empty()) return;
    std::wstring pname = g_active_cage_profile.name;
    size_t releasedJob = g_assigned_job_pids.size();
    // Flip atomic flag immediately so any in-flight background tick aborts before overhead drain
    g_cage_active = false;
    g_cage_active_atomic.store(false, std::memory_order_release);
    g_cage_auto_triggered = false;
    // CRITICAL ORDER: Clear & close Job Objects FIRST so Windows unblocks affinity/priority restoration!
    CloseCageJobLocked();
    RestoreTally tally = RestoreAllCagedProcessesLocked();
    g_cage_status = ResourceCageStatus{};
    LogEvent(LogLevel::INFO, L"CAGE",
             L"Resource Cage DEACTIVATED [" + pname + L"] | ReleasedJobProcs=" +
             std::to_wstring(releasedJob) + L" | LiftedHardWsCaps=" + std::to_wstring(tally.lifted_ws) +
             L" | RestoredPriority=" + std::to_wstring(tally.restored_prio) +
             L" | RestoredAffinity=" + std::to_wstring(tally.restored_aff) +
             L" | RestoredIoPagePrio=" + std::to_wstring(tally.restored_io));
}

bool IsResourceCageActive() {
    return g_cage_active_atomic.load(std::memory_order_acquire);
}

ResourceCageStatus TickResourceCage(const std::vector<ExcludedEntry>& global_excluded) {
    ResourceCageProfile profCopy{};
    {
        std::lock_guard<std::mutex> lk(g_cage_mtx);
        if (!g_cage_active || !g_cage_job) return g_cage_status;
        profCopy = g_active_cage_profile;
    }

    // 1. Live system-wide physical RAM telemetry + process tree snapshot
    MemoryStats sysStats = QueryMemoryStats();
    auto nodes = SnapshotLiveProcesses();
    ClassifyProcessesForCage(nodes, profCopy, global_excluded);

    bool triggerOverheadDrain = false;
    uint64_t drainModBytes    = sysStats.modified_bytes;
    uint64_t drainCompBytes   = sysStats.comp_ws_bytes;
    uint64_t drainCacheBytes  = sysStats.cache_bytes;
    int trimmedNow = 0;

    ResourceCageStatus outStatus{};
    {
        std::lock_guard<std::mutex> lk(g_cage_mtx);
        if (!g_cage_active || !g_cage_job) return g_cage_status;

        int cagedCnt = 0, exclDirCnt = 0, exclInhCnt = 0, osCritCnt = 0, pplCnt = 0;
        uint64_t cagedRam = 0, exclRam = 0;
        std::vector<CageProcNode*> cagedList;
        std::unordered_set<DWORD> liveCagedPids;

        for (auto& n : nodes) {
            if (n.role == CageRole::OS_CRITICAL) {
                ++osCritCnt;
                continue;
            }
            if (n.role == CageRole::EXCLUDED_DIRECT || n.role == CageRole::EXCLUDED_INHERITED) {
                if (n.role == CageRole::EXCLUDED_DIRECT) ++exclDirCnt;
                else ++exclInhCnt;
                exclRam += n.ws_bytes;
                g_throttled_ws_caps.erase(n.pid);
                auto svIt = g_saved_proc_states.find(n.pid);
                if (svIt != g_saved_proc_states.end()) {
                    DWORD_PTR selfAff = 0, sysAff = 0;
                    GetProcessAffinityMask(GetCurrentProcess(), &selfAff, &sysAff);
                    RestoreTally dummyTally{};
                    RestoreSingleProcessState(n.pid, svIt->second, sysAff, dummyTally);
                    g_saved_proc_states.erase(svIt);
                }
                continue;
            }

            // Role == CAGED: NEVER skip from cagedRam/cagedList even if Job assignment or PROCESS_TERMINATE fails!
            liveCagedPids.insert(n.pid);
            if (g_assigned_job_pids.find(n.pid) == g_assigned_job_pids.end()) {
                SavedProcState& savedSt = CaptureOriginalProcStateLocked(n.pid);
                HANDLE hProc = OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE | PROCESS_SET_INFORMATION, FALSE, n.pid);
                if (hProc) {
                    BOOL assignedPrimary = AssignProcessToJobObject(g_cage_job, hProc);
                    BOOL assigned = assignedPrimary;
                    if (!assigned && g_cage_job_cpu_only) {
                        // Fallback for sandboxed Chrome/Brave renderers already inside an inner Job Object
                        assigned = AssignProcessToJobObject(g_cage_job_cpu_only, hProc);
                    }
                    if (assigned) {
                        g_assigned_job_pids.insert(n.pid);
                        if (assignedPrimary && g_cage_status.ecore_pinned) savedSt.affinity_modified = true;
                        if (assignedPrimary && profCopy.lower_priority_io) savedSt.priority_modified = true;
                    } else if (GetLastError() == ERROR_ACCESS_DENIED) {
                        ++pplCnt;
                    }
                    if (profCopy.lower_priority_io) {
                        if (SetPriorityClass(hProc, IDLE_PRIORITY_CLASS)) savedSt.priority_modified = true;
                        ApplyLowIoAndPagePriority(hProc);
                        savedSt.io_page_modified = true;
                    }
                    CloseHandle(hProc);
                } else {
                    if (GetLastError() == ERROR_ACCESS_DENIED) ++pplCnt;
                    // Still attempt low priority without PROCESS_TERMINATE
                    HANDLE hInfo = OpenProcess(PROCESS_SET_INFORMATION, FALSE, n.pid);
                    if (hInfo) {
                        if (profCopy.lower_priority_io) {
                            if (SetPriorityClass(hInfo, IDLE_PRIORITY_CLASS)) savedSt.priority_modified = true;
                            ApplyLowIoAndPagePriority(hInfo);
                            savedSt.io_page_modified = true;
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
            if (liveCagedPids.find(it->first) == liveCagedPids.end()) it = g_saved_proc_states.erase(it);
            else ++it;
        }

        // 2. System-Wide Non-Excluded Physical RAM Accounting (Inviolable Barrier)
        // NonExclPhysUsed = Total PhysUsed - ExcludedRAM (clamped >= cagedRam)
        // Overhead = NonExclPhysUsed - CagedRAM (Kernel Pools + OS Critical + Modified + MemCompression)
        uint64_t rawCapBytes = static_cast<uint64_t>(std::max(256u, profCopy.ram_hard_cap_mb)) * 1024ULL * 1024ULL;
        uint64_t nonExclPhys = (sysStats.phys_used > exclRam) ? (sysStats.phys_used - exclRam) : 0ULL;
        if (nonExclPhys < cagedRam) nonExclPhys = cagedRam;
        uint64_t overheadBytes = (nonExclPhys > cagedRam) ? (nonExclPhys - cagedRam) : 0ULL;

        constexpr uint64_t kHardFloorBytes  = 2ULL * 1024ULL * 1024ULL;  // 2 MB hard ceiling floor per caged process
        constexpr uint64_t kCrushBudgetMin  = 64ULL * 1024ULL * 1024ULL; // 64 MB aggregate floor when overhead >= cap

        uint64_t cagedBudgetBytes = kCrushBudgetMin;
        if (rawCapBytes > overheadBytes + kCrushBudgetMin) {
            cagedBudgetBytes = rawCapBytes - overheadBytes;
        }

        bool breached = (nonExclPhys > rawCapBytes) || (cagedRam > cagedBudgetBytes);
        bool crushMode = (overheadBytes >= rawCapBytes);

        // Sort caged processes descending by Working Set so largest hogs (Chrome/Brave/Everything) are hit first
        std::sort(cagedList.begin(), cagedList.end(), [](const CageProcNode* a, const CageProcNode* b) {
            return a->ws_bytes > b->ws_bytes;
        });

        if (breached && !cagedList.empty()) {
            double ratio = (cagedRam > 0)
                ? (static_cast<double>(cagedBudgetBytes) / static_cast<double>(cagedRam))
                : 0.1;
            if (ratio > 0.85) ratio = 0.85;

            for (CageProcNode* p : cagedList) {
                uint64_t targetWs = crushMode
                    ? kHardFloorBytes
                    : static_cast<uint64_t>(static_cast<double>(p->ws_bytes) * ratio * 0.85);
                if (targetWs < kHardFloorBytes) targetWs = kHardFloorBytes;

                auto capIt = g_throttled_ws_caps.find(p->pid);
                bool alreadyTight = (capIt != g_throttled_ws_caps.end() &&
                                     capIt->second <= targetWs &&
                                     p->ws_bytes <= targetWs + 1024ULL * 1024ULL);
                if (alreadyTight) continue;

                SavedProcState& wsSt = CaptureOriginalProcStateLocked(p->pid);
                if (ApplyHardWsBarrierToPid(p->pid, p->ws_bytes, targetWs, true)) {
                    wsSt.ws_modified = true;
                    g_throttled_ws_caps[p->pid] = targetWs;
                    ++trimmedNow;
                }
            }
        } else if (!cagedList.empty()) {
            // Preemptive Sealing: lock EVERY newly spawned / uncapped caged process with HARDWS_MAX
            // BEFORE it can burst 2-3 GB (e.g. Chrome/Brave/Gemini tab reload) past the barrier!
            uint64_t headroom = (rawCapBytes > nonExclPhys) ? (rawCapBytes - nonExclPhys) : 0ULL;
            bool nearCap = (nonExclPhys >= (rawCapBytes * 90ULL) / 100ULL);
            uint64_t burstAllowance = nearCap
                ? std::max(kHardFloorBytes * 2ULL, headroom / 4ULL)
                : std::max(kHardFloorBytes * 4ULL, std::min(headroom / 2ULL, rawCapBytes / 8ULL));

            for (CageProcNode* p : cagedList) {
                uint64_t maxAllowed = std::max(kHardFloorBytes * 2ULL,
                    std::min(p->ws_bytes + burstAllowance, cagedBudgetBytes / 2ULL + kHardFloorBytes * 2ULL));
                auto capIt = g_throttled_ws_caps.find(p->pid);
                if (capIt == g_throttled_ws_caps.end() || capIt->second > maxAllowed + 4ULL * 1024ULL * 1024ULL) {
                    SavedProcState& wsSt = CaptureOriginalProcStateLocked(p->pid);
                    if (ApplyHardWsBarrierToPid(p->pid, p->ws_bytes, maxAllowed, p->ws_bytes > maxAllowed)) {
                        wsSt.ws_modified = true;
                        g_throttled_ws_caps[p->pid] = maxAllowed;
                        if (p->ws_bytes > maxAllowed) ++trimmedNow;
                    }
                }
            }
        }

        uint64_t nowMs = GetTickCount64();
        if (breached && profCopy.include_kernel_pools_in_cap && !IsBgDrainActive()) {
            if (g_last_overhead_drain_ms == 0 || (nowMs - g_last_overhead_drain_ms) >= 2500ULL) {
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
        g_cage_status.ws_throttled_count       = static_cast<int>(g_throttled_ws_caps.size());
        g_cage_status.trimmed_last_tick        = trimmedNow;
        g_cage_status.mod_flush_count          = g_mod_flush_count;
        g_cage_status.comp_trim_count          = g_comp_trim_count;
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
                     L" | Sealed=" + std::to_wstring(g_throttled_ws_caps.size()) +
                     L" Trimmed=" + std::to_wstring(trimmedNow) +
                     L" | Mod=" + FormatBytes(static_cast<int64_t>(drainModBytes)) +
                     L" Comp=" + FormatBytes(static_cast<int64_t>(drainCompBytes)) +
                     (breached ? L" [ENFORCING]" : L" [HOLDING]"));
        }
    }

    // 3. Execute Kernel Overhead Drain OUTSIDE the mutex (abort immediately if deactivated mid-tick!)
    if (triggerOverheadDrain && g_cage_active_atomic.load(std::memory_order_acquire)) {
        bool didComp = false;
        bool didMod  = false;
        if (drainCompBytes > 64ULL * 1024ULL * 1024ULL) {
            if (RunCompressionGovernorTick(64, 50.0)) didComp = true;
        }
        if (drainCacheBytes > 128ULL * 1024ULL * 1024ULL) {
            TrimSystemFileCacheOnly();
        }
        if (drainModBytes > 64ULL * 1024ULL * 1024ULL || trimmedNow > 0) {
            if (FlushModifiedPageListDirect()) didMod = true;
        }
        if (didComp || didMod) {
            std::lock_guard<std::mutex> lk(g_cage_mtx);
            if (didComp) ++g_comp_trim_count;
            if (didMod)  ++g_mod_flush_count;
            g_cage_status.comp_trim_count = g_comp_trim_count;
            g_cage_status.mod_flush_count = g_mod_flush_count;
            outStatus = g_cage_status;
            LogEvent(LogLevel::INFO, L"CAGE",
                     L"Overhead Drain completed | CompTrim=" + std::wstring(didComp ? L"OK" : L"SKIP") +
                     L" | ModFlush=" + std::wstring(didMod ? L"OK" : L"SKIP") +
                     L" (TotalModFlushes=" + std::to_wstring(g_mod_flush_count) +
                     L", TotalCompTrims=" + std::to_wstring(g_comp_trim_count) + L")");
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

    // Collect currently running exe names (lowercased)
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
            ActivateResourceCage(*matchedProf, global_excluded, true);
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
