/*******************************************************************************
 *     ___                  _   ____  ____
 *    / _ \ _   _  ___  ___| |_|  _ \| __ )
 *   | | | | | | |/ _ \/ __| __| | | |  _ \
 *   | |_| | |_| |  __/\__ \ |_| |_| | |_) |
 *    \__\_\\__,_|\___||___/\__|____/|____/
 *
 *  Copyright (c) 2014-2019 Appsicle
 *  Copyright (c) 2019-2025 QuestDB
 *
 *  Licensed under the Apache License, Version 2.0 (the "License");
 *  you may not use this file except in compliance with the License.
 *  You may obtain a copy of the License at
 *
 *  http://www.apache.org/licenses/LICENSE-2.0
 *
 ******************************************************************************/

// An OIDC device auth with a file token store, still alive when `main`
// returns, whose credential static destruction loads and clears. Both take
// the store's lock, whose owner stamp carries a random nonce. With the client
// linked statically, AWS-LC's exit hook, which locks its random generator,
// can run before this program's static destructors, so a nonce drawn from it
// aborted the process. The test passes when the program exits with status 0.

#include <questdb/client.hpp>

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <exception>
#include <filesystem>
#include <optional>
#include <random>
#include <string>
#include <system_error>
#include <thread>

namespace
{
struct store_directory
{
    std::filesystem::path path;
    ~store_directory()
    {
        if (!path.empty())
        {
            std::error_code ignored;
            std::filesystem::remove_all(path, ignored);
        }
    }
};

struct clear_at_exit
{
    std::optional<questdb::oidc::device_auth> auth;
    ~clear_at_exit()
    {
        if (!auth)
            return;
        try
        {
            // Nothing is stored, so this reports that a sign-in is needed.
            (void)auth->token();
        }
        catch (const std::exception&)
        {
        }
        try
        {
            auth->clear();
        }
        catch (const std::exception& e)
        {
#if defined(_WIN32)
            // The bundled file store rejects clear on non-Unix platforms.
            (void)e;
#else
            std::fprintf(stderr, "clear() at exit failed: %s\n", e.what());
            std::_Exit(3);
#endif
        }
    }
};

// Namespace-scope, not function-local: their destructors are registered
// during static initialization, ahead of the library's exit hook. They run
// in reverse order, so the store is removed after the clear.
store_directory g_store;
clear_at_exit g_clear;
} // namespace

int main()
{
    // A clear that blocks at exit fails the test instead of hanging it.
    std::thread{[] {
        std::this_thread::sleep_for(std::chrono::seconds{60});
        std::fputs("clearing the OIDC credential at exit hung\n", stderr);
        std::_Exit(2);
    }}.detach();

    const auto suffix =
        std::to_string(std::random_device{}()) + "-" +
        std::to_string(
            std::chrono::steady_clock::now().time_since_epoch().count());
    g_store.path = std::filesystem::temp_directory_path() /
                   ("questdb-oidc-static-exit-" + suffix);
    g_clear.auth.emplace(
        questdb::oidc::builder{}
            .client_id("questdb-cpp")
            .token_endpoint("https://idp.example/token")
            .device_authorization_endpoint("https://idp.example/device")
            .file_token_store(g_store.path.string())
            .build());
    return 0;
}
