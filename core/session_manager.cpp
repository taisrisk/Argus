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
    
    uint8_t rand_bytes[8] = {0};
    HCRYPTPROV hProv = 0;
    if (CryptAcquireContextA(&hProv, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT | CRYPT_SILENT)) {
        CryptGenRandom(hProv, sizeof(rand_bytes), (BYTE*)rand_bytes);
        CryptReleaseContext(hProv, 0);
    }
    
    std::stringstream ss;
    ss << "argus_" << timestamp << "_";
    for (int i = 0; i < 8; ++i) {
        ss << std::hex << (int)(rand_bytes[i] % 16);
    }
    
    return ss.str();
}

void SessionManager::ExecuteCleanup() {
    for (auto it = cleanup_callbacks_.rbegin(); it != cleanup_callbacks_.rend(); ++it) {
        (*it)();
    }
}

}
