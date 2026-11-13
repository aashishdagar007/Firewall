#include "kernel/driver_comm.hpp"

#include <gtest/gtest.h>

#ifndef _WIN32
TEST(DriverCommTest, DoesNotReportSuccessWithoutKernelDriver) {
  fw::kernel::DriverComm bridge;

  EXPECT_FALSE(bridge.initialize());
}
#endif
