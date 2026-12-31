cmake_minimum_required(VERSION 3.20)
project(strikehound_core LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release CACHE STRING "" FORCE)
endif()

find_package(OpenSSL REQUIRED)
find_package(SQLite3 REQUIRED)
find_package(Threads REQUIRED)
find_package(ZLIB REQUIRED)

add_executable(c2core
  src/main.cpp
  src/api.cpp
  src/auth.cpp
  src/store.cpp
  src/config.cpp
  src/crypto.cpp
  src/protocol.cpp
  src/beacon.cpp
  src/terminal.cpp
  src/builder.cpp
  src/listeners.cpp
  src/hound/hound_store.cpp
  src/hound/hound_analysis.cpp
  src/hound/hound_registry.cpp
  src/hound/hound_zip.cpp
  src/hound/hound_ingest.cpp
  src/hound/hound_api.cpp
)

target_include_directories(c2core PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/third_party ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_compile_definitions(c2core PRIVATE CPPHTTPLIB_OPENSSL_SUPPORT CPPHTTPLIB_THREAD_POOL_COUNT=64)
target_link_libraries(c2core PRIVATE
  OpenSSL::SSL
  OpenSSL::Crypto
  SQLite::SQLite3
  ZLIB::ZLIB
  Threads::Threads
)

if(MSVC)
  target_compile_options(c2core PRIVATE /W4 /permissive-)
else()
  target_compile_options(c2core PRIVATE -Wall -Wextra -Wno-unused-parameter)
endif()
