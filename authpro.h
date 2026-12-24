#pragma once

#include <atomic>
#include <chrono>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

// Links the matching prebuilt library automatically: AuthPro_x64.lib, AuthPro_x64_debug.lib,
// AuthPro_x86.lib or AuthPro_x86_debug.lib. Keep them in the same folder as this header and add that
// folder to Linker > General > Additional Library Directories. Define AUTHPRO_NO_AUTOLINK to link one yourself.
#if defined(_MSC_VER) && !defined(AUTHPRO_NO_AUTOLINK) && !defined(AUTHPRO_BUILDING_LIBRARY)
#if defined(_M_X64) && defined(_DEBUG)
#pragma comment(lib, "AuthPro_x64_debug.lib")
#elif defined(_M_X64)
#pragma comment(lib, "AuthPro_x64.lib")
#elif defined(_M_IX86) && defined(_DEBUG)
#pragma comment(lib, "AuthPro_x86_debug.lib")
#elif defined(_M_IX86)
#pragma comment(lib, "AuthPro_x86.lib")
#else
#error "The prebuilt AuthPro library is for x64 and x86 only."
#endif
#endif

// AuthPro C++ library. Usage:
//
//   AuthPro::api AuthProApp(name, ownerid, version, url, public_key);
//   AuthProApp.init();
//   if (!AuthProApp.response.success) { /* show AuthProApp.response.message */ }
//   AuthProApp.license(key);  // or login / regstr / upgrade
//
// Every call reports its outcome in `response.success` / `response.message` and never throws.
// The library never prints anything.
//
// Copy the five values from the dashboard: Settings > Application credentials.
//
//   name       - Application name.
//   ownerid    - Owner ID: the account that created the application. Invited developers use the
//                same value, not their own User ID.
//   version    - Version; must match the dashboard when "Require version match" is on.
//   url        - URL of the AuthPro server, e.g. "https://auth.example.com".
//   public_key - Public key. Every server response is verified against it, so a fake server
//                cannot answer "logged in". Required: init() fails without it unless
//                AUTHPRO_ALLOW_INSECURE_LOCALHOST is defined.
//
// HTTPS is required. Plain http://localhost is accepted only when the application defines
// AUTHPRO_ALLOW_INSECURE_LOCALHOST before including this header (development builds only).

namespace authpro::detail {
    struct HttpResponse;
    void EnableInsecureLocalhostForDevelopment() noexcept;
#ifdef AUTHPRO_ALLOW_INSECURE_LOCALHOST
    namespace {
        struct InsecureLocalhostHook {
            InsecureLocalhostHook() noexcept { EnableInsecureLocalhostForDevelopment(); }
        };
        const InsecureLocalhostHook insecure_localhost_hook{};
    }
#endif
}

namespace AuthPro {

    struct channel_struct {
        std::string author;
        std::string message;
        std::string timestamp;
    };

    class api {
    public:
        std::string name, ownerid, version, url, public_key;

        api(std::string name, std::string ownerid, std::string version, std::string url, std::string public_key);
        ~api();
        api(const api&) = delete;
        api& operator=(const api&) = delete;

        // Connects to the server and checks the application status and version.
        // On an outdated version response.success is false and app_data.downloadLink is set.
        void init();

        void login(std::string username, std::string password);
        // Creates an account with a license key and logs it in.
        void regstr(std::string username, std::string password, std::string key);
        // Adds a license key's time to an existing account. The account password is required:
        // the server never lets a key be redeemed onto an account without it.
        void upgrade(std::string username, std::string password, std::string key);
        // License-key-only login.
        void license(std::string key);

        // Validates the current session (ban, expiry, HWID, blacklist).
        void check();
        // True when this machine's HWID or IP is blacklisted.
        bool checkblack();

        // Global application variable (requires a login).
        std::string var(std::string varid);
        // Per-user variables (account logins only).
        std::string getvar(std::string var);
        void setvar(std::string var, std::string vardata);

        // Bans the logged-in user or license and blacklists this HWID.
        void ban(std::string reason = "");
        void log(std::string message);
        std::vector<unsigned char> download(std::string fileid);
        // Calls a dashboard webhook through the server; json_body must be a JSON object.
        // Returns the receiver's response body.
        std::string webhook(std::string id, std::string json_body = "{}");
        void chatget(std::string channel);
        bool chatsend(std::string message, std::string channel);
        // Renames the logged-in account. The server ends all its sessions: log in again afterwards.
        void changeUsername(std::string newusername);
        void changePassword(std::string current_password, std::string new_password);
        void fetchstats();
        void logout();

        // Background session check. on_revoked runs on the monitor thread once, when the server
        // rejects the session (ban, expiry, deletion, version change) or when no verified answer has
        // arrived for 5 minutes (or 3 intervals, if longer); shorter network errors are retried.
        // It must not touch response / user_data (they belong to the calling thread).
        void start_session_monitor(int interval_seconds = 45, std::function<void()> on_revoked = {});
        void stop_session_monitor();
        bool session_revoked() const;

        // "<MachineGuid>:<user SID>", the HWID sent to the server.
        static std::string get_hwid();

        // Process-local login retry backoff (server rate limits stay authoritative).
        static bool lockout_active();
        static long long lockout_remaining_ms();
        static void record_login_failure();
        static void reset_lockout();

        class subscriptions_class {
        public:
            std::string name;    // the level, e.g. "default" or "premium" (set on the license key)
            std::string expiry;  // local time "YYYY-MM-DD HH:MM:SS", or "Lifetime"
            bool active{ true }; // enabled and unexpired at login (an account may list expired levels)
        };

        // True when the logged-in key or account holds this level and it was active at login.
        bool has_level(const std::string& level) const;

        class userdata {
        public:
            std::string username;
            std::string ip;
            std::string hwid;
            std::string createdate;
            std::string lastlogin;
            std::vector<subscriptions_class> subscriptions;
        };

        class appdata {
        public:
            std::string numUsers;
            std::string numOnlineUsers;
            std::string numKeys;
            std::string version;
            std::string downloadLink;
        };

        class responsedata {
        public:
            std::vector<channel_struct> channeldata;
            bool success{ false };
            std::string message;
        };

        userdata user_data;
        appdata app_data;
        responsedata response;

    private:
        authpro::detail::HttpResponse post(const char* path, const std::string& fields);
        bool ready(bool need_session);
        bool finish(const authpro::detail::HttpResponse& reply);
        void finish_login(const authpro::detail::HttpResponse& reply, const std::string& license_key);
        std::string session_fields();
        void fail(const char* message);

        std::string app_id_;  // internal ID returned by init(), sent with every later call
        std::string hwid_;
        mutable std::mutex session_mutex_;
        std::string session_token_;
        std::shared_ptr<std::atomic<bool>> monitor_running_{ std::make_shared<std::atomic<bool>>(false) };
        std::shared_ptr<std::atomic<bool>> revoked_{ std::make_shared<std::atomic<bool>>(false) };
        std::thread monitor_thread_;
    };

}
