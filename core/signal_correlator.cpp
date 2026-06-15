#include "signal_correlator.h"
#include <algorithm>
#include <iostream>

namespace argus {

SignalCorrelator::SignalCorrelator() 
    : is_active_(false), handle_monitor_(nullptr), file_tracker_(nullptr) {
}

SignalCorrelator::~SignalCorrelator() {
    if (is_active_) {
        Shutdown();
    }
}

bool SignalCorrelator::Initialize() {
    if (is_active_) {
        return false;
    }
    
    is_active_ = true;
    last_cleanup_ = std::chrono::system_clock::now();
    
    std::cout << "[SignalCorrelator] Multi-signal threat correlation active" << std::endl;
    std::cout << "[SignalCorrelator] Rule: Any single signal can fail - only mesh is authoritative" << std::endl;
    
    return true;
}

void SignalCorrelator::Shutdown() {
    if (!is_active_) {
        return;
    }
    
    is_active_ = false;
    threats_.clear();
}

void SignalCorrelator::SetHandleMonitor(HandleMonitor* monitor) {
    handle_monitor_ = monitor;
}

void SignalCorrelator::SetFileIdentityTracker(FileIdentityTracker* tracker) {
    file_tracker_ = tracker;
}

void SignalCorrelator::RecordSignal(uint32_t pid, uint32_t flag) {
    if (!is_active_) return;
    
    auto now = std::chrono::system_clock::now();
    
    // Initialize threat if not exists
    if (threats_.find(pid) == threats_.end()) {
        CorrelatedThreat threat;
        threat.pid = pid;
        threat.process_path = ""; // Will be filled by caller
        threat.flags = 0;
        threat.first_signal = now;
        threat.last_signal = now;
        threat.classification = "Unknown";
        threats_[pid] = threat;
    }
    
    threats_[pid].flags |= flag;
    threats_[pid].last_signal = now;
    
    UpdateThreatClassification(threats_[pid]);
}

void SignalCorrelator::UpdateThreatClassification(CorrelatedThreat& threat) {
    // Classification logic based on Bitwise flags
    bool untrusted = (threat.flags & FLAG_UNTRUSTED_PID) != 0;
    bool sensitive_handle = (threat.flags & FLAG_SENSITIVE_HANDLE) != 0;
    bool suspicious_memory = (threat.flags & FLAG_SUSPICIOUS_MEMORY) != 0;
    bool temp_staging = (threat.flags & FLAG_TEMP_STAGING) != 0;
    
    if (untrusted && sensitive_handle && temp_staging) {
        threat.classification = "CONFIRMED_STEALER";
    } else if (untrusted && sensitive_handle) {
        threat.classification = "SUSPECTED_THREAT";
    } else if (untrusted && (suspicious_memory || temp_staging)) {
        threat.classification = "SUSPICIOUS_ACTIVITY";
    } else {
        threat.classification = "MONITORING";
    }
}

CorrelatedThreat* SignalCorrelator::AnalyzeProcess(uint32_t pid) {
    auto it = threats_.find(pid);
    if (it != threats_.end()) {
        UpdateThreatClassification(it->second);
        return &it->second;
    }
    return nullptr;
}

std::vector<CorrelatedThreat> SignalCorrelator::GetCorrelatedThreats() {
    std::vector<CorrelatedThreat> result;
    
    for (auto& pair : threats_) {
        if (pair.second.flags != 0) {
            result.push_back(pair.second);
        }
    }
    
    return result;
}

bool SignalCorrelator::ShouldSuspend(uint32_t pid) {
    auto* threat = AnalyzeProcess(pid);
    if (!threat) return false;

    bool untrusted = (threat->flags & FLAG_UNTRUSTED_PID) != 0;
    bool sensitive_handle = (threat->flags & FLAG_SENSITIVE_HANDLE) != 0;

    // Instant suspension via Micro-Windowing
    if (untrusted && sensitive_handle) {
        auto duration = std::chrono::duration_cast<std::chrono::milliseconds>(
            threat->last_signal - threat->first_signal).count();
        if (duration < 5) return true;
    }

    return threat->classification == "CONFIRMED_STEALER" || threat->classification == "SUSPECTED_THREAT";
}

bool SignalCorrelator::ShouldTerminate(uint32_t pid) {
    auto* threat = AnalyzeProcess(pid);
    return threat && threat->classification == "CONFIRMED_STEALER";
}

std::string SignalCorrelator::ClassifyThreat(uint32_t pid) {
    auto* threat = AnalyzeProcess(pid);
    return threat ? threat->classification : "UNKNOWN";
}

void SignalCorrelator::CleanupOldSignals(int max_age_seconds) {
    auto now = std::chrono::system_clock::now();
    
    std::vector<uint32_t> expired_pids;
    for (auto& pair : threats_) {
        auto age = std::chrono::duration_cast<std::chrono::seconds>(now - pair.second.last_signal).count();
        if (age > max_age_seconds) {
            expired_pids.push_back(pair.first);
        }
    }
    
    for (uint32_t pid : expired_pids) {
        threats_.erase(pid);
    }
}

}
