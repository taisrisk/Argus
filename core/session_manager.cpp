#include "session_manager.h"
#include <sstream>
#include <iomanip>
#include <random>
#include <windows.h>
#include <wincrypt.h>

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
    
    unsigned char random_bytes[4] = {0};
    HCRYPTPROV hProv = 0;
    if (CryptAcquireContext(&hProv, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT)) {
        if (!CryptGenRandom(hProv, sizeof(random_bytes), random_bytes)) {
            CryptReleaseContext(hProv, 0);
            throw std::runtime_error("CryptGenRandom failed");
        }
        CryptReleaseContext(hProv, 0);
    } else {
        throw std::runtime_error("CryptAcquireContext failed");
    }
    
    std::stringstream ss;
    ss << "argus_" << timestamp << "_";
    for (int i = 0; i < 4; ++i) {
        ss << std::hex << std::setfill('0') << std::setw(2) << static_cast<int>(random_bytes[i]);
    }
    
    return ss.str();
}

void SessionManager::ExecuteCleanup() {
    for (auto it = cleanup_callbacks_.rbegin(); it != cleanup_callbacks_.rend(); ++it) {
        (*it)();
    }
}

}
