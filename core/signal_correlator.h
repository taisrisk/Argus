#pragma once

#include "handle_monitor.h"
#include "file_identity.h"
#include <cstdint>
#include <string>
#include <vector>
#include <map>
#include <chrono>

namespace argus {

// Forward declarations
class HandleMonitor;
class FileIdentityTracker;

enum class SignalType {
    HandleOpen,
    MemoryRead,
    FileAccess,
    TempStaging,
    NetworkActivity,
    DPAPIAccess,
    EncryptionKeyAccess
};

#define FLAG_UNTRUSTED_PID         (1 << 0)
#define FLAG_SENSITIVE_HANDLE      (1 << 1)
#define FLAG_SUSPICIOUS_MEMORY     (1 << 2)
#define FLAG_TEMP_STAGING          (1 << 3)
#define FLAG_NETWORK_ACTIVITY      (1 << 4)

struct CorrelatedThreat {
    uint32_t pid;
    std::string process_path;
    uint32_t flags;
    std::chrono::system_clock::time_point first_signal;
    std::chrono::system_clock::time_point last_signal;
    std::string classification;
};

class SignalCorrelator {
public:
    SignalCorrelator();
    ~SignalCorrelator();
    
    bool Initialize();
    void Shutdown();
    
    // Register signal sources
    void SetHandleMonitor(HandleMonitor* monitor);
    void SetFileIdentityTracker(FileIdentityTracker* tracker);
    
    // Signal recording
    void RecordSignal(uint32_t pid, uint32_t flag);
    
    // Correlation analysis
    CorrelatedThreat* AnalyzeProcess(uint32_t pid);
    std::vector<CorrelatedThreat> GetCorrelatedThreats();
    
    // Decision logic
    bool ShouldSuspend(uint32_t pid);
    bool ShouldTerminate(uint32_t pid);
    std::string ClassifyThreat(uint32_t pid);
    
    // Cleanup
    void CleanupOldSignals(int max_age_seconds = 300);
    
private:
    bool is_active_;
    HandleMonitor* handle_monitor_;
    FileIdentityTracker* file_tracker_;
    
    std::map<uint32_t, CorrelatedThreat> threats_;
    std::chrono::system_clock::time_point last_cleanup_;
    
    void UpdateThreatClassification(CorrelatedThreat& threat);
};

}
