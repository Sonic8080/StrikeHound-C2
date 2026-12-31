#pragma once

#include <string>

namespace rc {

struct ExecResult {
  std::string output;
  int exit_code = 0;
  bool timed_out = false;
};

// Runs a command line through cmd.exe /c with captured stdout+stderr.
ExecResult run_shell(const std::string& cmd, int timeout_ms);

// Runs a PowerShell command with captured output.
ExecResult run_powershell(const std::string& cmd, int timeout_ms);

// Starts a process and returns immediately.
bool spawn_detached(const std::string& path, const std::string& args, int& pid,
                    std::string& err);

// Runs a command line with `input` written to the child's stdin while capturing
// stdout+stderr. Used by mem_exec so payloads travel over the pipe, never a file.
ExecResult run_with_stdin(const std::wstring& line, const std::string& input, int timeout_ms);

}  // namespace rc
