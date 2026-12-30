#pragma once

#include "ntapi_cleaner.h"
#include <windows.h>
#include <cstdint>
#include <string>
#include <vector>

namespace smm {

enum class CageMode : int {
    SYSTEM_WIDE       = 0, // Cages entire non-excluded system; mutually exclusive with ISOLATED_ENTITIES
    ISOLATED_ENTITIES = 1  // Cages ONLY specified target_procs (+ optional children); mutually exclusive with SYSTEM_WIDE
};

struct IsolatedEntityRule {
    std::wstring exe_name;
    uint32_t     ram_hard_cap_mb  = 0;     // Per-entity RAM cap MB (0 = inherit global profile cap)
    uint32_t     cpu_hard_cap_pct = 0;     // Per-entity CPU cap % (0 = inherit global profile cap)
    bool         custom_pinned    = false; // Marked after per-entity edit -> immune to global limit changes until manually unmarked
};

struct ResourceCageProfile {
    std::wstring name                         = L"Gaming Profile";
    CageMode     mode                         = CageMode::SYSTEM_WIDE;
    uint32_t     ram_hard_cap_mb              = 5120;  // System-Wide: non-excluded physical RAM barrier; Isolated: aggregate target RAM cap
    uint32_t     cpu_hard_cap_pct             = 10;    // Aggregate CPU hard cap via Windows Job Object
    bool         pin_to_ecores                = true;  // Pin caged Job to Efficiency cores on hybrid CPUs (no-op on uniform CPUs)
    bool         lower_priority_io            = true;  // BELOW_NORMAL_PRIORITY_CLASS + Low I/O + PagePriority=2 (anti-freeze)
    bool         inherit_global_exclusions    = true;  // Master Global Exclusion Shield (Tab 4): bypasses RAM clean/cage, drain & CPU cap in BOTH modes
    bool         include_kernel_pools_in_cap  = true;  // Aggressive OS overhead drain (System-Wide mode only)
    bool         auto_trigger                 = false; // Auto-activate when any trigger_procs exe runs; auto-release on exit
    bool         include_target_children      = true;  // Isolated mode: also cage child processes spawned by target_procs
    std::wstring excluded_procs               = L"";   // Retired in v9.7.3 (Global Exclusion List Tab 4 is now the single Master Exclusion Shield)
    std::wstring target_procs                 = L"";   // Isolated mode: semicolon-separated exe names to cage exclusively
    std::wstring trigger_procs                = L"GenshinImpact.exe;Client-Win64-Shipping.exe;Cyberpunk2077.exe;witcher3.exe;cs2.exe";
    std::vector<IsolatedEntityRule> isolated_rules; // Isolated mode: per-entity RAM/CPU hard limits + custom_pinned mark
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
    CageMode     active_mode              = CageMode::SYSTEM_WIDE;
    bool         auto_triggered           = false;
    bool         barrier_breached         = false;
    std::wstring profile_name;
    uint32_t     ram_cap_mb               = 0;
    uint32_t     cpu_cap_pct              = 0;
    uint64_t     total_phys_bytes         = 0;
    uint64_t     non_excl_phys_bytes      = 0; // System-Wide: PhysUsed - ExcludedRAM; Isolated: CagedTargetRAM
    uint64_t     overhead_bytes           = 0; // Kernel pools + OS Critical + Modified + MemCompression overhead (0 in Isolated)
    uint64_t     caged_ram_bytes          = 0;
    uint64_t     excluded_ram_bytes       = 0;
    uint64_t     effective_ram_cap_bytes  = 0; // Raw profile cap
    uint64_t     caged_budget_bytes       = 0; // Dynamic budget remaining for caged processes
    int          caged_count              = 0;
    int          excluded_direct_count    = 0;
    int          excluded_inherited_count = 0;
    int          os_critical_count        = 0;
    int          bypassed_ppl_count       = 0;
    int          ws_throttled_count       = 0;
    int          trimmed_last_tick        = 0;
    uint32_t     mod_flush_count          = 0;
    uint32_t     comp_trim_count          = 0;
    uint32_t     standby_purge_count      = 0;
    uint32_t     ppl_ring0_trim_count     = 0;
    uint32_t     excl_safe_trim_count     = 0;
    DWORD_PTR    ecore_affinity_mask      = 0;
    bool         ecore_pinned             = false;
    uint32_t     verified_job_cpu_rate    = 0; // In 1/100th percent (e.g., 1000 = 10.00%)
    uint64_t     last_tick_ms             = 0;
    std::wstring ppl_blocked_procs;       // Semicolon-separated PPL-protected targets blocked by Windows kernel (e.g. MsMpEng.exe)
};

// Built-in auditable manifest of Windows OS & peripheral/HID input processes that must remain uncaged
const std::vector<CriticalOsEntry>& GetCriticalOsUncagedManifest();
bool IsCriticalOsUncagedProcess(DWORD pid, const std::wstring& exe_name);
bool IsBsodOrHidCriticalProcess(DWORD pid, const std::wstring& exe_name);

// Isolated per-entity RAM/CPU hard-limit & custom-pin helpers (v9.7.0)
void SyncIsolatedRulesWithTargets(ResourceCageProfile& profile);
void ApplyGlobalLimitsToUnpinnedIsolatedRules(ResourceCageProfile& profile, uint32_t new_ram_mb, uint32_t new_cpu_pct);
bool SetIsolatedEntityCustomLimits(ResourceCageProfile& profile, const std::wstring& exe_name, uint32_t ram_mb, uint32_t cpu_pct);
bool ClearIsolatedEntityCustomMark(ResourceCageProfile& profile, const std::wstring& exe_name);
std::wstring SerializeIsolatedRules(const std::vector<IsolatedEntityRule>& rules);
std::vector<IsolatedEntityRule> DeserializeIsolatedRules(const std::wstring& serialized);
std::wstring FormatCriticalOsManifestText();

// Pure deterministic process classifier:
// - SYSTEM_WIDE: parent -> child -> grandchild exclusion inheritance; OS Critical never propagates
// - ISOLATED_ENTITIES: ONLY target_procs (+ optional child descendants) are CAGED; all other non-OS procs are EXCLUDED_DIRECT
void ClassifyProcessesForCage(std::vector<CageProcNode>& nodes,
                              const ResourceCageProfile& profile,
                              const std::vector<ExcludedEntry>& global_excluded);

// Default starter profile factories
ResourceCageProfile MakeDefaultGamingCageProfile();
ResourceCageProfile MakeDefaultIsolatedCageProfile();

// Hybrid CPU E-Core affinity mask detector (returns 0 on uniform CPUs)
DWORD_PTR DetectHybridECoreAffinityMask();

// Crash-recovery journal helpers (auto-heals lingering limits after abrupt exit/kill)
std::wstring GetCageRecoveryJournalPath();
size_t RecoverOrphanedCageStateOnStartup();

// Kernel-enforced Resource Cage lifecycle & strict mutual-exclusion enforcement
bool ActivateResourceCage(const ResourceCageProfile& profile,
                          const std::vector<ExcludedEntry>& global_excluded,
                          bool auto_triggered = false,
                          bool async_initial_tick = false);
bool ActivateSystemWideCage(const ResourceCageProfile& profile,
                            const std::vector<ExcludedEntry>& global_excluded,
                            bool auto_triggered = false,
                            bool async_initial_tick = false);
bool ActivateIsolatedEntityCage(const ResourceCageProfile& profile,
                                const std::vector<ExcludedEntry>& global_excluded,
                                bool auto_triggered = false,
                                bool async_initial_tick = false);
bool UpdateActiveCageProfileLive(const ResourceCageProfile& profile);
void DeactivateResourceCage();
bool IsResourceCageActive();
bool IsSystemWideCageActive();
bool IsIsolatedCageActive();
CageMode GetActiveCageMode();
ResourceCageStatus TickResourceCage(const std::vector<ExcludedEntry>& global_excluded);
ResourceCageStatus GetResourceCageStatus();
void EvaluateResourceCageAutoTrigger(const std::vector<ResourceCageProfile>& profiles,
                                     const std::vector<ExcludedEntry>& global_excluded);
void ShutdownResourceCage();

} // namespace smm
