#include "../authpro.h"

#include <algorithm>
#include <mutex>
#include <thread>

namespace AuthPro {
namespace {

std::mutex lockoutMutex;
unsigned int loginFailures = 0;
std::chrono::steady_clock::time_point blockedUntil{};

}

bool api::lockout_active() {
    std::lock_guard<std::mutex> lock(lockoutMutex);
    return std::chrono::steady_clock::now() < blockedUntil;
}

long long api::lockout_remaining_ms() {
    std::lock_guard<std::mutex> lock(lockoutMutex);
    const auto now = std::chrono::steady_clock::now();
    if (now >= blockedUntil) return 0;
    return std::chrono::ceil<std::chrono::milliseconds>(blockedUntil - now).count();
}

void api::record_login_failure() {
    std::lock_guard<std::mutex> lock(lockoutMutex);
    loginFailures = std::min(loginFailures + 1, 7u);
    const auto seconds = std::min(1u << (loginFailures - 1), 60u);
    blockedUntil = std::chrono::steady_clock::now() + std::chrono::seconds(seconds);
}

void api::reset_lockout() {
    std::lock_guard<std::mutex> lock(lockoutMutex);
    loginFailures = 0;
    blockedUntil = std::chrono::steady_clock::time_point{};
}

}
