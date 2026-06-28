#include "session_manager.h"
#include <sstream>
#include <iomanip>
#include <random>

namespace argus {

SessionManager::SessionManager() 
    : is_active_(false) {
}

SessionManager::~SessionManager() {
    if (is_active_) {
        Shutdown();
    }
}

bool SessionManager::Initialize() {
    if (is_active_) {
        return false;
    }
    
    session_id_ = GenerateSessionId();
    start_time_ = std::chrono::system_clock::now();
    is_active_ = true;
    
    return true;
}

void SessionManager::Shutdown() {
    if (!is_active_) {
        return;
    }
    
    ExecuteCleanup();
    
    is_active_ = false;
    session_id_.clear();
    cleanup_callbacks_.clear();
}

void SessionManager::RegisterCleanupCallback(std::function<void()> callback) {
    cleanup_callbacks_.push_back(callback);
}

std::string SessionManager::GenerateSessionId() {
    auto now = std::chrono::system_clock::now();
    auto timestamp = std::chrono::duration_cast<std::chrono::milliseconds>(now.time_since_epoch()).count();
    
    std::stringstream ss;
    ss << "argus_" << timestamp << "_";

    // Security Fix: Use std::random_device, which is backed by cryptographically
    // secure OS RNGs on modern platforms, replacing the insecure std::mt19937.
    unsigned char buffer[4] = {0};
    std::random_device rd;

    for (size_t i = 0; i < sizeof(buffer); ++i) {
        buffer[i] = rd() & 0xFF;
    }

    for (size_t i = 0; i < sizeof(buffer); ++i) {
        ss << std::hex << std::setw(2) << std::setfill('0') << (int)buffer[i];
    }
    
    return ss.str();
}

void SessionManager::ExecuteCleanup() {
    for (auto it = cleanup_callbacks_.rbegin(); it != cleanup_callbacks_.rend(); ++it) {
        (*it)();
    }
}

}
