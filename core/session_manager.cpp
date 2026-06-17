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
    
    std::stringstream ss;
    ss << "argus_" << timestamp << "_";

    BYTE randomBytes[4] = {0};
    HCRYPTPROV hProv;
    if (CryptAcquireContext(&hProv, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT)) {
        CryptGenRandom(hProv, sizeof(randomBytes), randomBytes);
        for (int i = 0; i < 4; ++i) {
            ss << std::hex << std::setw(2) << std::setfill('0') << (int)randomBytes[i];
        }
        CryptReleaseContext(hProv, 0);
    }
    
    return ss.str();
}

void SessionManager::ExecuteCleanup() {
    for (auto it = cleanup_callbacks_.rbegin(); it != cleanup_callbacks_.rend(); ++it) {
        (*it)();
    }
}

}
