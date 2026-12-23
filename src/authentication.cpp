#include "../authpro.h"

#include "internal/http.h"
#include "internal/json.h"

#include <windows.h>

#include <algorithm>
#include <iterator>
#include <utility>

#pragma comment(lib, "advapi32.lib")  // GetUserNameW

namespace AuthPro {

namespace detail = authpro::detail;
using detail::FindArrayField;
using detail::FindBoolField;
using detail::FindIntegerField;
using detail::FindObjectField;
using detail::FindStringField;
using detail::HttpResponse;
using detail::JsonEscape;
using detail::JsonRange;

namespace {

std::string Field(const char* name, const std::string& value) {
    return std::string(",\"") + name + "\":" + JsonEscape(value);
}

std::string LocalTime(const std::string& utc) {
    if (utc.empty()) return "Lifetime";
    const std::string local = detail::FormatUtcAsLocal(utc);
    return local.empty() ? utc : local;
}

std::string WindowsUserName() {
    wchar_t buffer[257]{};
    DWORD size = static_cast<DWORD>(std::size(buffer));
    if (!GetUserNameW(buffer, &size) || size == 0) return {};
    std::wstring name(buffer);
    if (name.size() > 128) name.resize(128);
    return detail::WideToUtf8(name);
}

bool IsRevokedStatus(long status) {
    return status == 401 || status == 403 || status == 404 || status == 426;
}

}

api::api(std::string name_, std::string ownerid_, std::string version_, std::string url_, std::string public_key_)
    : name(std::move(name_)), ownerid(std::move(ownerid_)), version(std::move(version_)),
      url(std::move(url_)), public_key(std::move(public_key_)) {
    while (!url.empty() && url.back() == '/') url.pop_back();
}

api::~api() {
    stop_session_monitor();
    if (monitor_thread_.joinable()) monitor_thread_.detach();  // only reachable when destroyed from its own callback
}

void api::fail(const char* message) {
    response.success = false;
    response.message = message;
}

HttpResponse api::post(const char* path, const std::string& fields) {
    detail::RequestOptions options;
    options.signing_public_key_hex = public_key;
    const std::string body = "{\"project_id\":" + JsonEscape(app_id_) +
        Field("client_version", version) + fields + "}";
    return detail::SendRequest(url, path, L"POST", body, options);
}

// Ensures init() succeeded (and a login exists when needed); sets response on failure.
bool api::ready(bool need_session) {
    response.channeldata.clear();
    if (app_id_.empty()) {
        fail("Application is not initialized; call init() first");
        return false;
    }
    if (need_session) {
        std::lock_guard<std::mutex> lock(session_mutex_);
        if (session_token_.empty()) {
            fail("Not logged in");
            return false;
        }
    }
    return true;
}

std::string api::session_fields() {
    std::lock_guard<std::mutex> lock(session_mutex_);
    return Field("session_token", session_token_) + Field("hwid", hwid_);
}

// Copies the server's verdict into response. Returns true for a 2xx JSON object reply.
bool api::finish(const HttpResponse& reply) {
    response.success = false;
    if (reply.signature_invalid) {
        response.message = "Server response signature is invalid";
        return false;
    }
    if (reply.status_code == 0) {
        response.message = "Could not connect to the server";
        return false;
    }
    if (!detail::IsJsonObject(reply.body)) {
        response.message = "Invalid server response";
        return false;
    }
    response.message = FindStringField(reply.body, 0, "message");
    if (reply.status_code == 426) {
        app_data.downloadLink = FindStringField(reply.body, 0, "download_url");
    }
    response.success = reply.status_code >= 200 && reply.status_code < 300;
    if (!response.success && response.message.empty()) {
        response.message = "Request failed";
    }
    return response.success;
}

void api::finish_login(const HttpResponse& reply, const std::string& license_key) {
    if (!finish(reply)) return;
    const std::string& body = reply.body;
    const std::string token = FindStringField(body, 0, "session_token");
    if (token.empty()) {
        fail("Invalid server response");
        return;
    }
    stop_session_monitor();  // a monitor on the previous session must not clear the new token
    {
        std::lock_guard<std::mutex> lock(session_mutex_);
        session_token_ = token;
    }
    revoked_->store(false);

    user_data = userdata{};
    user_data.ip = FindStringField(body, 0, "ip_address");
    user_data.hwid = FindStringField(body, 0, "hardware_id");
    user_data.createdate = LocalTime(FindStringField(body, 0, "first_used_at"));
    JsonRange profile;
    if (FindObjectField(body, 0, "user_profile", profile)) {
        user_data.username = FindStringField(body, profile.begin, "username");
        user_data.createdate = LocalTime(FindStringField(body, profile.begin, "created_at"));
        user_data.lastlogin = LocalTime(FindStringField(body, profile.begin, "last_seen"));
    } else {
        user_data.username = license_key;  // license-only logins have no account name
        user_data.lastlogin = LocalTime(FindStringField(body, 0, "server_time"));
    }

    const std::string list = FindArrayField(body, 0, "subscriptions");
    const std::string server_time = FindStringField(body, 0, "server_time");
    for (const size_t start : detail::ArrayElementStarts(list)) {
        const std::string expires_at = FindStringField(list, start, "expires_at");
        // Both are UTC RFC 3339 from the server, so the first 19 chars compare as times to the second.
        const bool unexpired = expires_at.empty() || expires_at.compare(0, 19, server_time, 0, 19) > 0;
        user_data.subscriptions.push_back({ FindStringField(list, start, "level"), LocalTime(expires_at),
            detail::FindBoolField(list, start, "enabled") && unexpired });
    }
    if (user_data.subscriptions.empty()) {
        JsonRange subscription;
        std::string level;
        std::string expiry = FindStringField(body, 0, "expires_at");
        if (FindObjectField(body, 0, "subscription", subscription)) {
            level = FindStringField(body, subscription.begin, "level");
            const std::string subscription_expiry = FindStringField(body, subscription.begin, "expires_at");
            if (!subscription_expiry.empty()) expiry = subscription_expiry;
        }
        user_data.subscriptions.push_back({ level.empty() ? "default" : level, LocalTime(expiry) });
    }
    if (response.message.empty() || response.message == "authenticated") {
        response.message = "Logged in!";
    }
}

bool api::has_level(const std::string& level) const {
    return std::any_of(user_data.subscriptions.begin(), user_data.subscriptions.end(),
        [&](const subscriptions_class& subscription) { return subscription.active && subscription.name == level; });
}

void api::init() {
    try {
        app_id_.clear();
        app_data = appdata{};
        if (public_key.empty() && !detail::InsecureLocalhostAllowed()) {
            fail("A public key is required (dashboard > Settings > Application credentials)");
            return;
        }
        if (detail::UrlParts parts; !detail::ParseUrl(url, "", detail::InsecureLocalhostAllowed(), parts)) {
            fail("url must start with https:// (plain http://localhost needs a Debug build of the example)");
            return;
        }
        try {
            hwid_ = get_hwid();
        } catch (...) {
            fail("Could not read the hardware ID");
            return;
        }
        detail::RequestOptions options;
        options.signing_public_key_hex = public_key;
        const std::string body = "{\"name\":" + JsonEscape(name) + Field("ownerid", ownerid) +
            Field("client_version", version) + "}";
        const HttpResponse reply = detail::SendRequest(url, "/v1/project/status", L"POST", body, options);
        if (reply.signature_invalid) {
            // An unknown name/ownerid gets an unsigned reply, so it lands here too.
            fail("Server response signature is invalid; check name, ownerid and public_key (dashboard > Settings > Application credentials)");
            return;
        }
        if (!finish(reply)) return;

        app_data.version = FindStringField(reply.body, 0, "version");
        if (FindBoolField(reply.body, 0, "version_mismatch")) {
            app_data.downloadLink = FindStringField(reply.body, 0, "download_url");
            fail("Application is outdated; download the latest version");
            if (const std::string message = FindStringField(reply.body, 0, "message"); !message.empty()) {
                response.message = message;
            }
            return;
        }
        if (FindStringField(reply.body, 0, "status") != "active") {
            const std::string message = FindStringField(reply.body, 0, "message");
            fail("Application is currently unavailable");
            if (!message.empty()) response.message = message;
            return;
        }
        app_id_ = FindStringField(reply.body, 0, "project_id");
        if (app_id_.empty()) {
            fail("Invalid server response");
            return;
        }
        response.message = "Initialized";
    } catch (...) {
        fail("Invalid input");
    }
}

void api::login(std::string username, std::string password) {
    if (!ready(false)) return;
    try {
        finish_login(post("/v1/user/login", Field("username", username) + Field("password", password) +
            Field("hwid", hwid_)), {});
    } catch (...) {
        fail("Invalid input");
    }
}

void api::regstr(std::string username, std::string password, std::string key) {
    if (!ready(false)) return;
    try {
        finish_login(post("/v1/user/register-key", Field("username", username) + Field("password", password) +
            Field("code", key) + Field("hwid", hwid_)), {});
    } catch (...) {
        fail("Invalid input");
    }
}

void api::upgrade(std::string username, std::string password, std::string key) {
    if (!ready(false)) return;
    try {
        if (finish(post("/v1/user/redeem", Field("username", username) + Field("password", password) +
                Field("hwid", hwid_) + Field("code", key))) && response.message.empty()) {
            response.message = "Upgraded successfully";
        }
    } catch (...) {
        fail("Invalid input");
    }
}

void api::license(std::string key) {
    if (!ready(false)) return;
    try {
        finish_login(post("/v1/auth", Field("key", key) + Field("hwid", hwid_)), key);
    } catch (...) {
        fail("Invalid input");
    }
}

void api::check() {
    if (!ready(true)) return;
    try {
        if (finish(post("/v1/session/check", session_fields())) && response.message.empty()) {
            response.message = "Session is valid";
        }
    } catch (...) {
        fail("Invalid input");
    }
}

bool api::checkblack() {
    if (!ready(false)) return false;
    try {
        const HttpResponse reply = post("/v1/client/blacklist-check", Field("hwid", hwid_));
        return finish(reply) && FindBoolField(reply.body, 0, "blacklisted");
    } catch (...) {
        fail("Invalid input");
        return false;
    }
}

std::string api::var(std::string varid) {
    if (!ready(true)) return {};
    try {
        const HttpResponse reply = post("/v1/variable/get", Field("name", varid) + session_fields());
        return finish(reply) ? FindStringField(reply.body, 0, "value") : std::string{};
    } catch (...) {
        fail("Invalid input");
        return {};
    }
}

std::string api::getvar(std::string var_name) {
    if (!ready(true)) return {};
    try {
        const HttpResponse reply = post("/v1/user/variable/get", Field("name", var_name) + session_fields());
        return finish(reply) ? FindStringField(reply.body, 0, "value") : std::string{};
    } catch (...) {
        fail("Invalid input");
        return {};
    }
}

void api::setvar(std::string var_name, std::string vardata) {
    if (!ready(true)) return;
    try {
        finish(post("/v1/user/variable/set", Field("name", var_name) + Field("value", vardata) + session_fields()));
    } catch (...) {
        fail("Invalid input");
    }
}

void api::ban(std::string reason) {
    if (!ready(true)) return;
    try {
        if (finish(post("/v1/user/ban", Field("reason", reason) + session_fields()))) {
            std::lock_guard<std::mutex> lock(session_mutex_);
            session_token_.clear();
        }
    } catch (...) {
        fail("Invalid input");
    }
}

void api::log(std::string message) {
    if (!ready(true)) return;
    try {
        finish(post("/v1/log", Field("message", message) + Field("pc_user", WindowsUserName()) + session_fields()));
    } catch (...) {
        fail("Invalid input");
    }
}

std::vector<unsigned char> api::download(std::string fileid) {
    if (!ready(true)) return {};
    try {
        const HttpResponse reply = post("/v1/files/download", Field("file_id", fileid) + session_fields());
        if (reply.status_code == 200 && !reply.signature_invalid) {
            response.success = true;
            response.message = "Downloaded";
            return std::vector<unsigned char>(reply.body.begin(), reply.body.end());
        }
        finish(reply);
        response.success = false;
        return {};
    } catch (...) {
        fail("Invalid input");
        return {};
    }
}

std::string api::webhook(std::string id, std::string json_body) {
    if (!ready(true)) return {};
    if (!detail::IsJsonObject(json_body) || !detail::IsValidUtf8(json_body)) {
        fail("Webhook body must be a JSON object");
        return {};
    }
    try {
        const HttpResponse reply = post("/v1/webhooks/call", Field("webhook_id", id) +
            ",\"payload\":" + json_body + session_fields());
        if (!finish(reply)) return {};
        long long receiver_status = 0;
        if (FindIntegerField(reply.body, 0, "status_code", receiver_status) && receiver_status >= 400) {
            fail("Webhook receiver returned an error");
        }
        return FindStringField(reply.body, 0, "body");
    } catch (...) {
        fail("Invalid input");
        return {};
    }
}

void api::chatget(std::string channel) {
    if (!ready(true)) return;
    try {
        const HttpResponse reply = post("/v1/chat/read", Field("room", channel) + ",\"limit\":100" + session_fields());
        if (reply.status_code != 200 || reply.signature_invalid || !detail::IsJsonArray(reply.body)) {
            finish(reply);
            response.success = false;
            return;
        }
        for (const size_t start : detail::ArrayElementStarts(reply.body)) {
            response.channeldata.push_back({ FindStringField(reply.body, start, "sender"),
                FindStringField(reply.body, start, "message"),
                LocalTime(FindStringField(reply.body, start, "created_at")) });
        }
        response.success = true;
        response.message = "Loaded messages";
    } catch (...) {
        fail("Invalid input");
    }
}

bool api::chatsend(std::string message, std::string channel) {
    if (!ready(true)) return false;
    try {
        return finish(post("/v1/chat/send", Field("room", channel) + Field("message", message) + session_fields()));
    } catch (...) {
        fail("Invalid input");
        return false;
    }
}

void api::changeUsername(std::string newusername) {
    if (!ready(true)) return;
    try {
        if (finish(post("/v1/user/change-username", Field("new_username", newusername) + session_fields()))) {
            // The server ends every session of a renamed account.
            stop_session_monitor();
            std::lock_guard<std::mutex> lock(session_mutex_);
            session_token_.clear();
        }
    } catch (...) {
        fail("Invalid input");
    }
}

void api::changePassword(std::string current_password, std::string new_password) {
    if (!ready(true)) return;
    try {
        finish(post("/v1/user/change-password", Field("current_password", current_password) +
            Field("new_password", new_password) + session_fields()));
    } catch (...) {
        fail("Invalid input");
    }
}

void api::fetchstats() {
    if (!ready(true)) return;
    try {
        const HttpResponse reply = post("/v1/stats", session_fields());
        if (!finish(reply)) return;
        const auto number = [&reply](const char* field) {
            long long value = 0;
            return FindIntegerField(reply.body, 0, field, value) ? std::to_string(value) : std::string("0");
        };
        app_data.numUsers = number("users");
        app_data.numKeys = number("keys");
        app_data.numOnlineUsers = number("online_users");
    } catch (...) {
        fail("Invalid input");
    }
}

void api::logout() {
    stop_session_monitor();
    if (!ready(true)) return;
    try {
        finish(post("/v1/session/end", session_fields()));
    } catch (...) {
        fail("Invalid input");
    }
    std::lock_guard<std::mutex> lock(session_mutex_);
    session_token_.clear();  // forgotten locally even if the server was unreachable
}

bool api::session_revoked() const {
    return revoked_->load();
}

void api::start_session_monitor(int interval_seconds, std::function<void()> on_revoked) {
    stop_session_monitor();
    const std::string fields = session_fields();
    {
        std::lock_guard<std::mutex> lock(session_mutex_);
        if (session_token_.empty() || app_id_.empty()) return;
    }
    const auto interval = std::chrono::seconds((std::clamp)(interval_seconds, 5, 86400));
    // Blocking the server or tampering with its answers must not keep a session alive forever.
    const auto offline_limit = (std::max)(interval * 3, std::chrono::seconds(300));
    const auto running = monitor_running_;
    const auto revoked = revoked_;
    running->store(true);
    monitor_thread_ = std::thread([this, running, revoked, fields, interval, offline_limit, on_revoked = std::move(on_revoked)]() {
        auto wait = interval;
        auto backoff = std::chrono::seconds(5);
        auto last_verified = std::chrono::steady_clock::now();
        while (running->load()) {
            for (auto left = std::chrono::duration_cast<std::chrono::milliseconds>(wait);
                 running->load() && left > std::chrono::milliseconds::zero(); left -= std::chrono::milliseconds(250)) {
                std::this_thread::sleep_for(std::chrono::milliseconds(250));
            }
            if (!running->load()) return;
            HttpResponse reply;
            try {
                reply = post("/v1/session/check", fields);
            } catch (...) {
            }
            if (!running->load()) return;
            if (reply.status_code >= 200 && reply.status_code < 300) {
                wait = interval;
                backoff = std::chrono::seconds(5);
                last_verified = std::chrono::steady_clock::now();
                continue;
            }
            if (IsRevokedStatus(reply.status_code) ||
                std::chrono::steady_clock::now() - last_verified >= offline_limit) {
                running->store(false);
                revoked->store(true);
                {
                    std::lock_guard<std::mutex> lock(session_mutex_);
                    session_token_.clear();
                }
                if (on_revoked) {
                    try { on_revoked(); } catch (...) {}
                }
                return;  // the callback may have destroyed this api object
            }
            // Network error, bad signature, 429 or 5xx: transient, retry with backoff.
            wait = (std::min)(backoff, interval);
            if (reply.retry_after_seconds > 0) {
                wait = (std::max)(wait, std::chrono::seconds((std::min)(reply.retry_after_seconds, 3600L)));
            }
            backoff = (std::min)(backoff * 2, interval);
        }
    });
}

void api::stop_session_monitor() {
    monitor_running_->store(false);
    if (monitor_thread_.joinable() && monitor_thread_.get_id() != std::this_thread::get_id()) {
        monitor_thread_.join();
    }
}

}
