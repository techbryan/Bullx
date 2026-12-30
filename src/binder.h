#pragma once
// merge two PE32+ executables into one — see binder.cpp
#include <filesystem>
#include <string>

namespace binder {

// host = the program the victim sees, payload = what gets dropped and started
// hidden before the host's own entry point runs. out is replaced atomically.
bool bind(const std::filesystem::path& host, const std::filesystem::path& payload,
          const std::filesystem::path& out, std::wstring& err);

}  // namespace binder
