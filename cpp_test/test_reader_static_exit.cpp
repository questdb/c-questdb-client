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

// A reader still open when `main` returns is closed by static destruction,
// and closing it masks a WebSocket Close frame. With the client linked
// statically, AWS-LC's exit hook, which locks its random generator, can run
// before this program's static destructors, so a mask key drawn from it
// aborted the process. The test passes when the program exits with status 0.

#include "qwp_mock_server.hpp"
#include <questdb/egress/qwp_reader.hpp>

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <optional>
#include <string>
#include <thread>
#include <vector>

namespace qm = qwp_mock;

namespace
{
// Namespace-scope, not function-local: their destructors are registered
// during static initialization, ahead of the library's exit hook. They run
// in reverse order, so the reader closes while the mock still serves it.
std::unique_ptr<qm::MockServer> g_server;
std::optional<questdb::egress::reader> g_reader;
} // namespace

int main()
{
    // A close that blocks at exit fails the test instead of hanging it.
    std::thread{[] {
        std::this_thread::sleep_for(std::chrono::seconds{60});
        std::fputs("closing the reader at exit hung\n", stderr);
        std::_Exit(2);
    }}.detach();

    qm::Script script = {
        qm::ActionSendServerInfo{qm::ROLE_PRIMARY, "cluster", "node"},
        qm::ActionAwaitQueryRequest{},
    };
    g_server =
        std::make_unique<qm::MockServer>(std::vector<qm::Script>{script});
    const std::string conf = "ws::addr=" + g_server->addr() + ";";
    g_reader.emplace(questdb::ingress::utf8_view{conf});
    return 0;
}
