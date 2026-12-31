cmake_minimum_required(VERSION 3.20)
project(strikehound_agent LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release CACHE STRING "" FORCE)
endif()

include(FetchContent)
FetchContent_Declare(
  nlohmann_json
  URL https://github.com/nlohmann/json/releases/download/v3.11.3/json.tar.xz
)
FetchContent_MakeAvailable(nlohmann_json)

find_package(Threads REQUIRED)

add_executable(agent
  src/main.cpp
  src/transport.cpp
  src/commands.cpp
  src/sysinfo.cpp
  src/scan.cpp
  src/exec.cpp
  src/crypto.cpp
  src/frame.cpp
  src/terminal.cpp
  src/config.cpp
  src/config_blob.cpp
)

# gdiplus has no exported CMake target; link by name on both toolchains.
target_link_libraries(agent PRIVATE
  nlohmann_json::nlohmann_json
  winhttp
  ws2_32
  bcrypt
  gdiplus
  gdi32
  iphlpapi
  advapi32
  user32
  ole32
  shell32
  ntdll
  Threads::Threads
)

# 0x0A00 is required for WinHttpWebSocket* (Windows 8+).
target_compile_definitions(agent PRIVATE
  WIN32_LEAN_AND_MEAN
  NOMINMAX
  UNICODE
  _UNICODE
  _WIN32_WINNT=0x0A00
)

if(MSVC)
  target_compile_options(agent PRIVATE /W4 /permissive-)
else()
  target_compile_options(agent PRIVATE -Wall -Wextra -Wno-unused-parameter)
endif()

if(MINGW)
  target_link_options(agent PRIVATE -static -static-libgcc -static-libstdc++)
endif()

set_target_properties(agent PROPERTIES OUTPUT_NAME "strikehound-agent")
