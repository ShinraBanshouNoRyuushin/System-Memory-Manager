#pragma once

#include "ntapi_cleaner.h"
#include <windows.h>
#include <cstdint>
#include <string>
#include <vector>

namespace smm {

struct ResourceCageProfile {
    std::wstring name                         = L"Gaming Profile";
    uint32_t     ram_hard_cap_mb              = 5120;  // 5 GB inviolable non-excluded system physical RAM barrier
    uint32_t     cpu_hard_cap_pct             = 10;    // 10% aggregate CPU hard cap via Windows Job Object
    bool         pin_to_ecores                = true;  // Pin caged Job to Efficiency cores on hybrid CPUs (no-op on uniform CPUs)
    bool         lower_priority_io            = true;  // IDLE_PRIORITY_CLASS + VeryLow I/O + PagePriority=1
    bool         inherit_global_exclusions    = true;  // Inherit Tab 4 global Exclusion Shield list
    bool         include_kernel_pools_in_cap  = true;  // Aggressive OS overhead drain (flush Modified Page List + trim MemCompression + FileCache)
    bool         auto_trigger                 = false; // Auto-activate when any trigger_procs exe runs; auto-release on exit
    std::wstring excluded_procs               = L"GenshinImpact.exe;Client-Win64-Shipping.exe;KRSDKExternal.exe;KRWebClient.exe;KRWebRender.exe;InstantReplay.exe;ffmpeg.exe;obs64.exe;vgc.exe;vgtray.exe";
    std::wstring trigger_procs                = L"GenshinImpact.exe;Client-Win64-Shipping.exe;Cyberpunk2077.exe;witcher3.exe;cs2.exe";
};

struct CriticalOsEntry {
    const wchar_t* exe_name;
    const wchar_t* category;
    const wchar_t* reason;
};

enum class CageRole : int {
    CAGED = 0,
    OS_CRITICAL = 1,
    EXCLUDED_DIRECT = 2,
    EXCLUDED_INHERITED = 3
};

struct CageProcNode {
    DWORD        pid        = 0;
    DWORD        parent_pid = 0;
    std::wstring exe_name;
    uint64_t     ws_bytes   = 0;
    CageRole     role       = CageRole::CAGED;
};

struct ResourceCageStatus {
    bool         active                   = false;
    bool         auto_triggered           = false;
    bool         barrier_breached         = false;
    std::wstring profile_name;
    uint32_t     ram_cap_mb               = 0;
    uint32_t     cpu_cap_pct              = 0;
    uint64_t     total_phys_bytes         = 0;
    uint64_t     non_excl_phys_bytes      = 0; // PhysUsed - ExcludedRAM (the true non-excluded machine footprint)
    uint64_t     overhead_bytes           = 0; // Kernel pools + OS Critical + Modified + MemCompression overhead
    uint64_t     caged_ram_bytes          = 0;
    uint64_t     excluded_ram_bytes       = 0;
    uint64_t     effective_ram_cap_bytes  = 0; // Raw profile cap (e.g. 5120 MB)
    uint64_t     caged_budget_bytes       = 0; // Dynamic budget remaining for caged user processes
    int          caged_count              = 0;
    int          excluded_direct_count    = 0;
    int          excluded_inherited_count = 0;
    int          os_critical_count        = 0;
    int          bypassed_ppl_count       = 0;
    int          ws_throttled_count       = 0;
    int          trimmed_last_tick        = 0;
    uint32_t     mod_flush_count          = 0;
    uint32_t     comp_trim_count          = 0;
    DWORD_PTR    ecore_affinity_mask      = 0;
    bool         ecore_pinned             = false;
    uint32_t     verified_job_cpu_rate    = 0; // In 1/100th percent (e.g., 1000 = 10.00%)
    uint64_t     last_tick_ms             = 0;
};

// Built-in auditable manifest of Windows OS processes that must remain uncaged
const std::vector<CriticalOsEntry>& GetCriticalOsUncagedManifest();
bool IsCriticalOsUncagedProcess(DWORD pid, const std::wstring& exe_name);
std::wstring FormatCriticalOsManifestText();

// Pure deterministic process classifier (parent -> child -> grandchild exclusion inheritance; OS Critical never propagates)
void ClassifyProcessesForCage(std::vector<CageProcNode>& nodes,
                              const ResourceCageProfile& profile,
                              const std::vector<ExcludedEntry>& global_excluded);

// Default starter profile factory
ResourceCageProfile MakeDefaultGamingCageProfile();

// Hybrid CPU E-Core affinity mask detector (returns 0 on uniform CPUs)
DWORD_PTR DetectHybridECoreAffinityMask();

// Kernel-enforced Resource Cage lifecycle & enforcement
bool ActivateResourceCage(const ResourceCageProfile& profile,
                          const std::vector<ExcludedEntry>& global_excluded,
                          bool auto_triggered = false);
void DeactivateResourceCage();
bool IsResourceCageActive();
ResourceCageStatus TickResourceCage(const std::vector<ExcludedEntry>& global_excluded);
ResourceCageStatus GetResourceCageStatus();
void EvaluateResourceCageAutoTrigger(const std::vector<ResourceCageProfile>& profiles,
                                     const std::vector<ExcludedEntry>& global_excluded);
void ShutdownResourceCage();

} // namespace smm
