// SPDX-License-Identifier: Apache-2.0
#include "host/windows/handle.hpp"
#include <filesystem>
#include <fstream>
#include <iostream>
#include <vector>
#include <string>
#include <stdexcept>

namespace fs = std::filesystem;
using wani::UniqueHandle;
static void check(bool condition, const char* message)
{
    if (!condition) throw std::runtime_error(std::string(message) + " (Windows error " + std::to_string(GetLastError()) + ")");
}

int wmain(int argc, wchar_t** argv)
{
    if (argc != 2 && argc != 3) return 2;
    const auto root = fs::temp_directory_path() / (L"wani-token-" + std::to_wstring(GetCurrentProcessId()));
    try {
        check(fs::create_directory(root), "Test directory already exists");
        fs::create_directory(root / "input");
        fs::create_directory(root / "output");
        std::ofstream(root / "input" / "input.bin") << "restricted token";
        HANDLE raw = nullptr;
        check(OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY | TOKEN_ADJUST_DEFAULT, &raw) != 0,
            "Cannot open test token");
        UniqueHandle original(raw);
        unsigned char admin[SECURITY_MAX_SID_SIZE];
        DWORD admin_size = sizeof(admin);
        check(CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, admin, &admin_size) != 0, "Cannot create administrator SID");
        SID_AND_ATTRIBUTES disabled{admin, 0};
        check(CreateRestrictedToken(original.get(), DISABLE_MAX_PRIVILEGE, 1, &disabled, 0, nullptr, 0, nullptr, &raw) != 0,
            "Cannot restrict test token");
        UniqueHandle token(raw);
        DWORD user_size = 0;
        GetTokenInformation(token.get(), TokenUser, nullptr, 0, &user_size);
        std::vector<unsigned char> user_bytes(user_size);
        check(GetTokenInformation(token.get(), TokenUser, user_bytes.data(), user_size, &user_size) != 0,
            "Cannot query token user");
        const auto user = reinterpret_cast<TOKEN_USER*>(user_bytes.data());
        const auto acl_size = static_cast<DWORD>(sizeof(ACL) + sizeof(ACCESS_ALLOWED_ACE) + GetLengthSid(user->User.Sid));
        std::vector<unsigned char> acl_bytes(acl_size);
        const auto acl = reinterpret_cast<ACL*>(acl_bytes.data());
        check(InitializeAcl(acl, acl_size, ACL_REVISION) != 0 &&
            AddAccessAllowedAce(acl, ACL_REVISION, GENERIC_ALL, user->User.Sid) != 0,
            "Cannot create user-owned default permissions");
        TOKEN_DEFAULT_DACL default_dacl{acl};
        check(SetTokenInformation(token.get(), TokenDefaultDacl, &default_dacl, sizeof(default_dacl)) != 0,
            "Cannot set user-owned default permissions");
        TOKEN_OWNER owner{user->User.Sid};
        check(SetTokenInformation(token.get(), TokenOwner, &owner, sizeof(owner)) != 0, "Cannot set token owner");
        unsigned char medium[SECURITY_MAX_SID_SIZE];
        DWORD medium_size = sizeof(medium);
        check(CreateWellKnownSid(WinMediumLabelSid, nullptr, medium, &medium_size) != 0, "Cannot create medium integrity SID");
        TOKEN_MANDATORY_LABEL label{{medium, SE_GROUP_INTEGRITY}};
        check(SetTokenInformation(token.get(), TokenIntegrityLevel, &label, sizeof(label) + medium_size) != 0,
            "Cannot set medium integrity");
        check(DuplicateToken(token.get(), SecurityImpersonation, &raw) != 0, "Cannot inspect restricted token");
        UniqueHandle impersonation(raw);
        BOOL is_admin = TRUE;
        check(CheckTokenMembership(impersonation.get(), admin, &is_admin) != 0 && !is_admin,
            "Restricted token still has administrator membership");
        DWORD required = 0;
        GetTokenInformation(token.get(), TokenPrivileges, nullptr, 0, &required);
        std::vector<unsigned char> privilege_bytes(required);
        check(GetTokenInformation(token.get(), TokenPrivileges, privilege_bytes.data(), required, &required) != 0,
            "Cannot inspect token privileges");
        LUID traverse{};
        check(LookupPrivilegeValueW(nullptr, L"SeChangeNotifyPrivilege", &traverse) != 0, "Cannot resolve traversal privilege");
        const auto privileges = reinterpret_cast<TOKEN_PRIVILEGES*>(privilege_bytes.data());
        for (DWORD index = 0; index < privileges->PrivilegeCount; ++index) {
            const auto& privilege = privileges->Privileges[index];
            check(!(privilege.Attributes & SE_PRIVILEGE_ENABLED) ||
                (privilege.Luid.LowPart == traverse.LowPart && privilege.Luid.HighPart == traverse.HighPart),
                "Restricted token has an enabled administrative privilege");
        }
        const auto build = fs::absolute(argv[1]);
        const auto executable = build / "wani.exe";
        const auto quote = [](const fs::path& path) { return L"\"" + path.wstring() + L"\""; };
        const auto module = build / (argc == 3 ? fs::path(argv[2]) : fs::path(L"uppercase.wasm"));
        std::wstring command = quote(executable) + L" run " + quote(module) + L" " +
            quote(root / "input") + L" " + quote(root / "output");
        STARTUPINFOW startup{sizeof(startup)};
        PROCESS_INFORMATION process{};
        check(CreateProcessAsUserW(token.get(), executable.c_str(), command.data(), nullptr, nullptr, FALSE,
            0, nullptr, build.c_str(), &startup, &process) != 0, "Cannot start unprivileged broker");
        UniqueHandle child(process.hProcess), thread(process.hThread);
        if (WaitForSingleObject(child.get(), 15000) != WAIT_OBJECT_0) {
            TerminateProcess(child.get(), 1);
            WaitForSingleObject(child.get(), INFINITE);
            throw std::runtime_error("Unprivileged broker timed out");
        }
        DWORD exit_code = 1;
        check(GetExitCodeProcess(child.get(), &exit_code) != 0 && exit_code == 0, "Unprivileged broker failed");
        std::ifstream output(root / "output" / "output.bin");
        const std::string contents{std::istreambuf_iterator<char>(output), std::istreambuf_iterator<char>()};
        check(contents == "RESTRICTED TOKEN", "Unprivileged output mismatch");
        output.close();
        fs::remove_all(root);
        std::cout << "Medium-integrity runtime without administrator membership passed\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        std::error_code ignored;
        fs::remove_all(root, ignored);
        return 1;
    }
}
