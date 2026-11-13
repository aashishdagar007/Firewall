#pragma once

#include <functional>

namespace fw::app {

// Runs the firewall runtime until capture is stopped or startup fails.
int run_core_service(const std::function<void()>& on_ready = {});

// Requests an orderly stop of the active capture runtime.
void request_stop();

} // namespace fw::app