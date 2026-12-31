#include "exec.hpp"

#include <windows.h>

#include <string>
#include <thread>
#include <vector>

#include "winutil.hpp"

namespace rc {

namespace {

ExecResult run_cmdline(const std::wstring& line, int timeout_ms) {
  ExecResult res;

  SECURITY_ATTRIBUTES sa{};
  sa.nLength = sizeof(sa);
  sa.bInheritHandle = TRUE;

  HANDLE rd = nullptr;
  HANDLE wr = nullptr;
  if (!CreatePipe(&rd, &wr, &sa, 0)) {
    res.output = "CreatePipe failed: " + std::to_string(GetLastError());
    res.exit_code = -1;
    return res;
  }
  SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);

  STARTUPINFOW si{};
  si.cb = sizeof(si);
  si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
  si.wShowWindow = SW_HIDE;
  si.hStdOutput = wr;
  si.hStdError = wr;
  si.hStdInput = nullptr;

  std::vector<wchar_t> cl(line.begin(), line.end());
  cl.push_back(L'\0');

  PROCESS_INFORMATION pi{};
  const BOOL ok = CreateProcessW(nullptr, cl.data(), nullptr, nullptr, TRUE,
                                 CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
  CloseHandle(wr);
  if (!ok) {
    CloseHandle(rd);
    res.output = "CreateProcess failed: " + std::to_string(GetLastError());
    res.exit_code = -1;
    return res;
  }

  std::string out;
  std::thread reader([&]() {
    char buf[4096];
    DWORD n = 0;
    while (ReadFile(rd, buf, sizeof(buf), &n, nullptr) && n > 0) {
      if (out.size() < 512 * 1024) out.append(buf, n);
    }
  });

  const DWORD wait = WaitForSingleObject(pi.hProcess, static_cast<DWORD>(timeout_ms));
  if (wait == WAIT_TIMEOUT) {
    res.timed_out = true;
    TerminateProcess(pi.hProcess, 1);
    WaitForSingleObject(pi.hProcess, 5000);
  }
  CancelSynchronousIo(reader.native_handle());
  reader.join();

  DWORD code = 0;
  GetExitCodeProcess(pi.hProcess, &code);
  res.exit_code = static_cast<int>(code);
  res.output = std::move(out);

  CloseHandle(rd);
  CloseHandle(pi.hThread);
  CloseHandle(pi.hProcess);
  return res;
}

}  // namespace

ExecResult run_shell(const std::string& cmd, int timeout_ms) {
  return run_cmdline(L"cmd.exe /d /s /c \"" + utf8_to_wide(cmd) + L"\"", timeout_ms);
}

ExecResult run_powershell(const std::string& cmd, int timeout_ms) {
  const std::wstring line =
      L"powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command \"" +
      utf8_to_wide(cmd) + L"\"";
  return run_cmdline(line, timeout_ms);
}

ExecResult run_with_stdin(const std::wstring& line, const std::string& input, int timeout_ms) {
  ExecResult res;
  constexpr size_t kMaxOut = 512 * 1024;

  SECURITY_ATTRIBUTES sa{};
  sa.nLength = sizeof(sa);
  sa.bInheritHandle = TRUE;

  HANDLE in_rd = nullptr;
  HANDLE in_wr = nullptr;
  HANDLE out_rd = nullptr;
  HANDLE out_wr = nullptr;
  if (!CreatePipe(&in_rd, &in_wr, &sa, 0)) {
    res.output = "CreatePipe failed: " + std::to_string(GetLastError());
    res.exit_code = -1;
    return res;
  }
  if (!CreatePipe(&out_rd, &out_wr, &sa, 0)) {
    const DWORD e = GetLastError();
    CloseHandle(in_rd);
    CloseHandle(in_wr);
    res.output = "CreatePipe failed: " + std::to_string(e);
    res.exit_code = -1;
    return res;
  }
  SetHandleInformation(in_wr, HANDLE_FLAG_INHERIT, 0);
  SetHandleInformation(out_rd, HANDLE_FLAG_INHERIT, 0);

  STARTUPINFOW si{};
  si.cb = sizeof(si);
  si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
  si.wShowWindow = SW_HIDE;
  si.hStdInput = in_rd;
  si.hStdOutput = out_wr;
  si.hStdError = out_wr;

  std::vector<wchar_t> cl(line.begin(), line.end());
  cl.push_back(L'\0');

  PROCESS_INFORMATION pi{};
  const BOOL ok = CreateProcessW(nullptr, cl.data(), nullptr, nullptr, TRUE, CREATE_NO_WINDOW,
                                 nullptr, nullptr, &si, &pi);
  const DWORD create_err = ok ? 0 : GetLastError();
  // The child owns its ends once created; keeping the parent copies open would
  // hold the pipes alive past process exit and hang the worker threads.
  CloseHandle(in_rd);
  CloseHandle(out_wr);
  if (!ok) {
    CloseHandle(in_wr);
    CloseHandle(out_rd);
    res.output = "CreateProcess failed: " + std::to_string(create_err);
    res.exit_code = -1;
    return res;
  }

  std::thread writer([&]() {
    size_t off = 0;
    while (off < input.size()) {
      const size_t left = input.size() - off;
      const DWORD chunk = static_cast<DWORD>(left < 64 * 1024 ? left : 64 * 1024);
      DWORD wrote = 0;
      if (!WriteFile(in_wr, input.data() + off, chunk, &wrote, nullptr) || wrote == 0) break;
      off += wrote;
    }
    CloseHandle(in_wr);
  });

  std::string out;
  std::thread reader([&]() {
    char buf[4096];
    DWORD n = 0;
    while (ReadFile(out_rd, buf, sizeof(buf), &n, nullptr) && n > 0) {
      if (out.size() < kMaxOut) {
        const size_t left = kMaxOut - out.size();
        out.append(buf, n < left ? n : left);
      }
    }
  });

  const DWORD wait = WaitForSingleObject(pi.hProcess, static_cast<DWORD>(timeout_ms));
  if (wait == WAIT_TIMEOUT) {
    res.timed_out = true;
    TerminateProcess(pi.hProcess, 1);
    WaitForSingleObject(pi.hProcess, 5000);
    // The child may never have drained stdin; cancel the pending write so the
    // writer thread returns and closes its end.
    CancelSynchronousIo(writer.native_handle());
  }
  CancelSynchronousIo(reader.native_handle());
  reader.join();
  writer.join();

  DWORD code = 0;
  GetExitCodeProcess(pi.hProcess, &code);
  res.exit_code = static_cast<int>(code);
  res.output = std::move(out);

  CloseHandle(out_rd);
  CloseHandle(pi.hThread);
  CloseHandle(pi.hProcess);
  return res;
}

bool spawn_detached(const std::string& path, const std::string& args, int& pid,
                    std::string& err) {
  std::wstring line = utf8_to_wide(path);
  if (!args.empty()) line += L" " + utf8_to_wide(args);
  std::vector<wchar_t> cl(line.begin(), line.end());
  cl.push_back(L'\0');

  STARTUPINFOW si{};
  si.cb = sizeof(si);
  PROCESS_INFORMATION pi{};
  if (!CreateProcessW(nullptr, cl.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW,
                      nullptr, nullptr, &si, &pi)) {
    err = "CreateProcess failed: " + std::to_string(GetLastError());
    return false;
  }
  pid = static_cast<int>(pi.dwProcessId);
  CloseHandle(pi.hThread);
  CloseHandle(pi.hProcess);
  return true;
}

}  // namespace rc
