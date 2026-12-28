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
#ifndef QUOTA_LIMITS_HARDWS_MAX_ENABLE
#define QUOTA_LIMITS_HARDWS_MAX_ENABLE 0x00000004
#endif
#ifndef QUOTA_LIMITS_HARDWS_MAX_DISABLE
#define QUOTA_LIMITS_HARDWS_MAX_DISABLE 0x00000008
#endif

namespace smm {

namespace {

using PFN_NtSetInformationProcess = LONG(NTAPI*)(HANDLE, ULONG, PVOID, ULONG);
constexpr ULONG kProcessIoPriority   = 33;
constexpr ULONG kProcessPagePriority = 39;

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

std::mutex                    g_cage_mtx;
HANDLE                        g_cage_job = nullptr;
bool                          g_cage_active = false;
bool                          g_cage_auto_triggered = false;
ResourceCageProfile           g_active_cage_profile{};
ResourceCageStatus            g_cage_status{};
std::unordered_set<DWORD>     g_assigned_job_pids;
std::unordered_set<DWORD>     g_throttled_ws_pids;
std::atomic<bool>             g_cage_shutdown{false};

PFN_NtSetInformationProcess ResolveNtSetInfoProc() {
    static PFN_NtSetInformationProcess fn = []() -> PFN_NtSetInformationProcess {
        HMODULE hNt = GetModuleHandleW(L"ntdll.dll");
        if (!hNt) return nullptr;
        return reinterpret_cast<PFN_NtSetInformationProcess>(GetProcAddress(hNt, "NtSetInformationProcess"));
    }();
    return fn;
}

void ApplyLowIoAndPagePriority(HANDLE hProc) {
    auto fn = ResolveNtSetInfoProc();
    if (!fn || !hProc) return;
    ULONG ioPrio = 0; // IoPriorityVeryLow
    fn(hProc, kProcessIoPriority, &ioPrio, sizeof(ioPrio));
    SmmMemoryPriorityInfo memPrio{ 1 }; // MEMORY_PRIORITY_VERY_LOW
    fn(hProc, kProcessPagePriority, &memPrio, sizeof(memPrio));
}

void RestoreNormalIoAndPagePriority(HANDLE hProc) {
    auto fn = ResolveNtSetInfoProc();
    if (!fn || !hProc) return;
    ULONG ioPrio = 2; // IoPriorityNormal
    fn(hProc, kProcessIoPriority, &ioPrio, sizeof(ioPrio));
    SmmMemoryPriorityInfo memPrio{ 5 }; // MEMORY_PRIORITY_NORMAL
    fn(hProc, kProcessPagePriority, &memPrio, sizeof(memPrio));
}

void ReleaseAllHardWsCapsLocked() {
    for (DWORD pid : g_throttled_ws_pids) {
        HANDLE h = OpenProcess(PROCESS_SET_QUOTA | PROCESS_SET_INFORMATION, FALSE, pid);
        if (h) {
            SetProcessWorkingSetSizeEx(h, 0, 0, QUOTA_LIMITS_HARDWS_MAX_DISABLE);
            RestoreNormalIoAndPagePriority(h);
            CloseHandle(h);
        }
    }
    g_throttled_ws_pids.clear();
}

void CloseCageJobLocked() {
    if (g_cage_job) {
        // Explicitly clear CPU rate control before closing handle so OS releases limits immediately
        JOBOBJECT_CPU_RATE_CONTROL_INFORMATION clrCpu{};
        clrCpu.ControlFlags = 0;
        SetInformationJobObject(g_cage_job, JobObjectCpuRateControlInformation, &clrCpu, sizeof(clrCpu));
        CloseHandle(g_cage_job);
        g_cage_job = nullptr;
    }
    g_assigned_job_pids.clear();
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
    oss << L"System Memory Manager v9.6.0 — OS Critical Uncaged Shield Manifest ("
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
        ReleaseAllHardWsCapsLocked();
        CloseCageJobLocked();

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
                // Retry without affinity if process/system affinity mask rejected it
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
        g_cage_active             = true;
        g_cage_auto_triggered     = auto_triggered;
        g_active_cage_profile     = profile;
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
                 L"Resource Cage ACTIVATED [" + profile.name + L"] | RAM_CAP=" +
                 std::to_wstring(g_cage_status.ram_cap_mb) + L" MB | CPU_HARD_CAP=" +
                 std::to_wstring(clampedCpu) + L"% (JobRate=" + std::to_wstring(verifiedRate) +
                 L") | ECorePin=" + (ePinned ? L"ON" : L"OFF") +
                 L" | Auto=" + (auto_triggered ? L"YES" : L"NO"));
    }

    TickResourceCage(global_excluded);
    return true;
}

void DeactivateResourceCage() {
    std::lock_guard<std::mutex> lk(g_cage_mtx);
    if (!g_cage_active && !g_cage_job && g_throttled_ws_pids.empty()) return;
    std::wstring pname = g_active_cage_profile.name;
    size_t liftedWs = g_throttled_ws_pids.size();
    size_t releasedJob = g_assigned_job_pids.size();
    ReleaseAllHardWsCapsLocked();
    CloseCageJobLocked();
    g_cage_active = false;
    g_cage_auto_triggered = false;
    g_cage_status = ResourceCageStatus{};
    LogEvent(LogLevel::INFO, L"CAGE",
             L"Resource Cage DEACTIVATED [" + pname + L"] | ReleasedJobProcs=" +
             std::to_wstring(releasedJob) + L" | LiftedHardWsCaps=" + std::to_wstring(liftedWs));
}

bool IsResourceCageActive() {
    std::lock_guard<std::mutex> lk(g_cage_mtx);
    return g_cage_active;
}

ResourceCageStatus TickResourceCage(const std::vector<ExcludedEntry>& global_excluded) {
    ResourceCageProfile profCopy{};
    {
        std::lock_guard<std::mutex> lk(g_cage_mtx);
        if (!g_cage_active || !g_cage_job) return g_cage_status;
        profCopy = g_active_cage_profile;
    }

    auto nodes = SnapshotLiveProcesses();
    ClassifyProcessesForCage(nodes, profCopy, global_excluded);

    uint64_t kernelPoolBytes = 0;
    if (profCopy.include_kernel_pools_in_cap) {
        MemoryStats ms = QueryMemoryStats();
        kernelPoolBytes = ms.kernel_nonpaged_bytes + ms.kernel_paged_bytes;
    }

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
        if (n.role == CageRole::EXCLUDED_DIRECT) {
            ++exclDirCnt;
            exclRam += n.ws_bytes;
            // If previously throttled before being added to exclusions, immediately lift cap!
            if (g_throttled_ws_pids.erase(n.pid) > 0) {
                HANDLE hLift = OpenProcess(PROCESS_SET_QUOTA | PROCESS_SET_INFORMATION, FALSE, n.pid);
                if (hLift) {
                    SetProcessWorkingSetSizeEx(hLift, 0, 0, QUOTA_LIMITS_HARDWS_MAX_DISABLE);
                    RestoreNormalIoAndPagePriority(hLift);
                    CloseHandle(hLift);
                }
            }
            continue;
        }
        if (n.role == CageRole::EXCLUDED_INHERITED) {
            ++exclInhCnt;
            exclRam += n.ws_bytes;
            if (g_throttled_ws_pids.erase(n.pid) > 0) {
                HANDLE hLift = OpenProcess(PROCESS_SET_QUOTA | PROCESS_SET_INFORMATION, FALSE, n.pid);
                if (hLift) {
                    SetProcessWorkingSetSizeEx(hLift, 0, 0, QUOTA_LIMITS_HARDWS_MAX_DISABLE);
                    RestoreNormalIoAndPagePriority(hLift);
                    CloseHandle(hLift);
                }
            }
            continue;
        }

        // Role == CAGED
        liveCagedPids.insert(n.pid);
        if (g_assigned_job_pids.find(n.pid) == g_assigned_job_pids.end()) {
            HANDLE hProc = OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE | PROCESS_SET_INFORMATION, FALSE, n.pid);
            if (!hProc) {
                if (GetLastError() == ERROR_ACCESS_DENIED) ++pplCnt;
                continue;
            }
            if (AssignProcessToJobObject(g_cage_job, hProc)) {
                g_assigned_job_pids.insert(n.pid);
                if (profCopy.lower_priority_io) ApplyLowIoAndPagePriority(hProc);
            } else {
                DWORD err = GetLastError();
                if (err == ERROR_ACCESS_DENIED) ++pplCnt;
            }
            CloseHandle(hProc);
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
    for (auto it = g_throttled_ws_pids.begin(); it != g_throttled_ws_pids.end(); ) {
        if (liveCagedPids.find(*it) == liveCagedPids.end()) it = g_throttled_ws_pids.erase(it);
        else ++it;
    }

    // Enforce Aggregate Physical RAM Ceiling via QUOTA_LIMITS_HARDWS_MAX_ENABLE
    uint64_t rawCapBytes = static_cast<uint64_t>(std::max(256u, profCopy.ram_hard_cap_mb)) * 1024ULL * 1024ULL;
    uint64_t effCapBytes = rawCapBytes;
    if (profCopy.include_kernel_pools_in_cap) {
        effCapBytes = (rawCapBytes > kernelPoolBytes + 256ULL * 1024ULL * 1024ULL)
                      ? (rawCapBytes - kernelPoolBytes)
                      : (256ULL * 1024ULL * 1024ULL);
    }

    if (cagedRam > effCapBytes && !cagedList.empty()) {
        std::sort(cagedList.begin(), cagedList.end(), [](const CageProcNode* a, const CageProcNode* b) {
            return a->ws_bytes > b->ws_bytes;
        });
        double ratio = static_cast<double>(effCapBytes) / static_cast<double>(cagedRam);
        constexpr uint64_t kMinFloorBytes = 8ULL * 1024ULL * 1024ULL;  // 8 MB minimum per capped process
        constexpr uint64_t kMinMinWsBytes = 4ULL * 1024ULL * 1024ULL;  // 4 MB soft min

        for (CageProcNode* p : cagedList) {
            if (p->ws_bytes < kMinFloorBytes) break; // Sorted descending
            uint64_t targetWs = static_cast<uint64_t>(static_cast<double>(p->ws_bytes) * ratio * 0.92);
            if (targetWs < kMinFloorBytes) targetWs = kMinFloorBytes;
            uint64_t minWs = std::min(kMinMinWsBytes, targetWs / 2);

            HANDLE hProc = OpenProcess(PROCESS_SET_QUOTA | PROCESS_SET_INFORMATION, FALSE, p->pid);
            if (hProc) {
                if (SetProcessWorkingSetSizeEx(hProc, static_cast<SIZE_T>(minWs),
                                               static_cast<SIZE_T>(targetWs),
                                               QUOTA_LIMITS_HARDWS_MAX_ENABLE)) {
                    g_throttled_ws_pids.insert(p->pid);
                }
                CloseHandle(hProc);
            }
        }
    }

    g_cage_status.caged_ram_bytes          = cagedRam;
    g_cage_status.excluded_ram_bytes       = exclRam;
    g_cage_status.effective_ram_cap_bytes  = effCapBytes;
    g_cage_status.caged_count              = cagedCnt;
    g_cage_status.excluded_direct_count    = exclDirCnt;
    g_cage_status.excluded_inherited_count = exclInhCnt;
    g_cage_status.os_critical_count        = osCritCnt;
    g_cage_status.bypassed_ppl_count       = pplCnt;
    g_cage_status.ws_throttled_count       = static_cast<int>(g_throttled_ws_pids.size());
    g_cage_status.last_tick_ms             = GetTickCount64();
    return g_cage_status;
}

ResourceCageStatus GetResourceCageStatus() {
    std::lock_guard<std::mutex> lk(g_cage_mtx);
    return g_cage_status;
}

void EvaluateResourceCageAutoTrigger(const std::vector<ResourceCageProfile>& profiles,
                                     const std::vector<ExcludedEntry>& global_excluded) {
    if (g_cage_shutdown.load(std::memory_order_relaxed)) return;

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
