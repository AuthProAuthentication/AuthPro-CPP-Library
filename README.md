# AuthPro C++ Library

C++ library for [AuthPro](https://authpro.cc), the hosted license key and account system. Build it to get the `AuthPro` folder you add to your own program. For a ready-to-run program and every call, see the [AuthPro C++ Example](https://github.com/OfficialAuthPro/AuthPro-CPP-Example).

[Documentation](https://authpro.cc/docs#cpp-library) · [Dashboard](https://authpro.cc/dashboard) · [GitHub](https://github.com/OfficialAuthPro)

## Support

We provide **no support** for adding AuthPro to your applications. If this page and the documentation aren't enough, learn more about C++ first.

AuthPro is hosted only. It can't be self-hosted.

## Requirements

- Windows 10 or 11.
- Visual Studio 2022 or 2026 with the **Desktop development with C++** workload.
- C++20. No third-party dependencies.

## Build

Open `AuthProLib.slnx` and choose **Build > Batch Build > Select All > Build**. The `builds\AuthPro\` folder then holds `authpro.h`, `AuthPro_x64.lib`, `AuthPro_x64_debug.lib`, `AuthPro_x86.lib` and `AuthPro_x86_debug.lib`.

## Add it to your program

1. Copy the `AuthPro` folder into your project's folder.
2. In your project's properties, with **All Configurations** and **All Platforms** selected, add `$(ProjectDir)AuthPro` to **C/C++ > General > Additional Include Directories** and **Linker > General > Additional Library Directories**.
3. Set the language standard to C++20.
4. `#include "authpro.h"`. It links the right library for x64 or x86, Debug or Release, plus `winhttp.lib`, `bcrypt.lib` and `advapi32.lib`.

The libraries use the default runtime (`/MD`, or `/MDd` in Debug). If your project uses `/MT`, set the library project to the same and rebuild.

## Usage

```cpp
#include "authpro.h"

AuthPro::api AuthProApp(name, ownerid, version, url, public_key);

AuthProApp.init();
if (!AuthProApp.response.success) {
    std::cout << AuthProApp.response.message;
    return 1;
}
AuthProApp.license(key); // or login(user, pass), regstr(user, pass, key), upgrade(user, pass, key)
if (AuthProApp.response.success && AuthProApp.has_level("premium")) {
    // ...
}
```

Copy the five values from **Settings > Application credentials** in the [dashboard](https://authpro.cc/dashboard).
