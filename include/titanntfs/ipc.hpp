#pragma once

#include "titanntfs/types.hpp"
#include <string>
#include <vector>
#include <functional>
#include <thread>
#include <atomic>
#include <chrono>
#include <cstring>
#include <iostream>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <sddl.h>
#else
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include <poll.h>
#endif

namespace titanntfs {

// ============================================================================
// IPC Commands & Wire Protocol
// ============================================================================

inline constexpr uint32_t MAX_IPC_PAYLOAD_SIZE = 1048576u; // 1 MiB ceiling

enum IpcCommand : uint32_t {
    IpcCmdPing          = 0,
    IpcCmdVolumeStatus  = 1,
    IpcCmdVolumeMount   = 2,
    IpcCmdVolumeUnmount = 3,
    IpcCmdScrubStart    = 4,
    IpcCmdScrubStatus   = 5,
    IpcCmdServiceStatus = 6,
    IpcCmdListMounts    = 7
};

#pragma pack(push, 1)
struct IpcHeader {
    uint64_t magic{0x4E54465349504331ULL}; // "NTFSIPC1"
    uint32_t command{0};
    uint32_t payloadLength{0};
};

struct IpcResponseHeader {
    uint64_t magic{0x4E54465349504331ULL};
    uint32_t statusCode{0};
    uint32_t payloadLength{0};
};
#pragma pack(pop)

using IpcHandler = std::function<int(uint32_t cmd, const std::string& request, std::string& response)>;

// ============================================================================
// IPC Client
// ============================================================================

class IpcClient {
public:
    static bool isServerRunning(uint32_t timeoutMs = 150) {
#ifdef _WIN32
        const wchar_t* pipeName = L"\\\\.\\pipe\\titanntfs_ipc";
        if (WaitNamedPipeW(pipeName, timeoutMs)) {
            return true;
        }
        DWORD err = GetLastError();
        return (err == ERROR_SEM_TIMEOUT || err == ERROR_PIPE_BUSY || err == ERROR_ACCESS_DENIED);
#else
        (void)timeoutMs;
        const char* sockPath = "/tmp/titanntfs_ipc.sock";
        int s = socket(AF_UNIX, SOCK_STREAM, 0);
        if (s < 0) return false;
        struct sockaddr_un addr{};
        addr.sun_family = AF_UNIX;
        std::strncpy(addr.sun_path, sockPath, sizeof(addr.sun_path) - 1);
        bool ok = (connect(s, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) == 0);
        close(s);
        return ok;
#endif
    }

    static int send(uint32_t cmd, const std::string& request, std::string& response, uint32_t timeoutMs = 5000) {
        if (request.size() > MAX_IPC_PAYLOAD_SIZE) {
            return -1;
        }
#ifdef _WIN32
        const wchar_t* pipeName = L"\\\\.\\pipe\\titanntfs_ipc";
        if (!WaitNamedPipeW(pipeName, timeoutMs)) {
            if (GetLastError() != ERROR_PIPE_BUSY) return -1;
            if (!WaitNamedPipeW(pipeName, timeoutMs)) return -1;
        }

        HANDLE hPipe = CreateFileW(
            pipeName,
            GENERIC_READ | GENERIC_WRITE,
            0,
            nullptr,
            OPEN_EXISTING,
            0,
            nullptr
        );

        if (hPipe == INVALID_HANDLE_VALUE) {
            std::this_thread::sleep_for(std::chrono::milliseconds(25));
            hPipe = CreateFileW(pipeName, GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
            if (hPipe == INVALID_HANDLE_VALUE) return -1;
        }

        IpcHeader reqHdr{
            .magic = 0x4E54465349504331ULL,
            .command = cmd,
            .payloadLength = static_cast<uint32_t>(request.size())
        };

        auto writeExact = [](HANDLE h, const void* buf, size_t len) -> bool {
            const uint8_t* p = static_cast<const uint8_t*>(buf);
            size_t total = 0;
            while (total < len) {
                DWORD w = 0;
                if (!WriteFile(h, p + total, static_cast<DWORD>(len - total), &w, nullptr) || w == 0) {
                    return false;
                }
                total += w;
            }
            return true;
        };

        auto readExact = [](HANDLE h, void* buf, size_t len) -> bool {
            uint8_t* p = static_cast<uint8_t*>(buf);
            size_t total = 0;
            while (total < len) {
                DWORD r = 0;
                if (!ReadFile(h, p + total, static_cast<DWORD>(len - total), &r, nullptr) || r == 0) {
                    return false;
                }
                total += r;
            }
            return true;
        };

        if (!writeExact(hPipe, &reqHdr, sizeof(reqHdr)) ||
            (!request.empty() && !writeExact(hPipe, request.data(), request.size()))) {
            CloseHandle(hPipe);
            return -1;
        }

        IpcResponseHeader respHdr{};
        if (!readExact(hPipe, &respHdr, sizeof(respHdr)) ||
            respHdr.magic != 0x4E54465349504331ULL ||
            respHdr.payloadLength > MAX_IPC_PAYLOAD_SIZE) {
            CloseHandle(hPipe);
            return -1;
        }

        if (respHdr.payloadLength > 0) {
            response.resize(respHdr.payloadLength);
            if (!readExact(hPipe, response.data(), respHdr.payloadLength)) {
                CloseHandle(hPipe);
                return -1;
            }
        } else {
            response.clear();
        }

        CloseHandle(hPipe);
        return static_cast<int>(respHdr.statusCode);
#else
        (void)timeoutMs;
        const char* sockPath = "/tmp/titanntfs_ipc.sock";
        int s = socket(AF_UNIX, SOCK_STREAM, 0);
        if (s < 0) return -1;

        struct sockaddr_un addr{};
        addr.sun_family = AF_UNIX;
        std::strncpy(addr.sun_path, sockPath, sizeof(addr.sun_path) - 1);

        if (connect(s, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) < 0) {
            close(s);
            return -1;
        }

        IpcHeader reqHdr{
            .magic = 0x4E54465349504331ULL,
            .command = cmd,
            .payloadLength = static_cast<uint32_t>(request.size())
        };

        if (::write(s, &reqHdr, sizeof(reqHdr)) != sizeof(reqHdr)) {
            close(s);
            return -1;
        }

        if (!request.empty()) {
            if (::write(s, request.data(), request.size()) != static_cast<ssize_t>(request.size())) {
                close(s);
                return -1;
            }
        }

        IpcResponseHeader respHdr{};
        if (::read(s, &respHdr, sizeof(respHdr)) != sizeof(respHdr) ||
            respHdr.magic != 0x4E54465349504331ULL ||
            respHdr.payloadLength > MAX_IPC_PAYLOAD_SIZE) {
            close(s);
            return -1;
        }

        if (respHdr.payloadLength > 0) {
            response.resize(respHdr.payloadLength);
            size_t total = 0;
            while (total < respHdr.payloadLength) {
                ssize_t n = ::read(s, response.data() + total, respHdr.payloadLength - total);
                if (n <= 0) {
                    close(s);
                    return -1;
                }
                total += static_cast<size_t>(n);
            }
        } else {
            response.clear();
        }

        close(s);
        return static_cast<int>(respHdr.statusCode);
#endif
    }
};

// ============================================================================
// IPC Server
// ============================================================================

class IpcServer {
public:
    IpcServer() = default;
    ~IpcServer() { stop(); }

    bool start(IpcHandler handler) {
        if (running_) return true;
        handler_ = std::move(handler);
#ifdef _WIN32
        hStopEvent_ = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!hStopEvent_) return false;
#endif
        running_ = true;
        serverThread_ = std::thread(&IpcServer::listenLoop, this);
        return true;
    }

    void stop() {
        if (!running_) return;
        running_ = false;

#ifdef _WIN32
        if (hStopEvent_) {
            SetEvent(hStopEvent_);
        }
#endif

        if (serverThread_.joinable()) {
            serverThread_.join();
        }
#ifdef _WIN32
        if (hStopEvent_) {
            CloseHandle(hStopEvent_);
            hStopEvent_ = nullptr;
        }
#else
        unlink("/tmp/titanntfs_ipc.sock");
#endif
    }

    [[nodiscard]] bool isRunning() const noexcept { return running_; }

private:
#ifdef _WIN32
    bool readExactOverlapped(HANDLE hPipe, void* buf, size_t len, HANDLE hIoEvent) {
        uint8_t* p = static_cast<uint8_t*>(buf);
        size_t total = 0;
        while (total < len && running_) {
            OVERLAPPED ov{};
            ov.hEvent = hIoEvent;
            ResetEvent(hIoEvent);
            DWORD chunk = 0;
            BOOL ok = ReadFile(hPipe, p + total, static_cast<DWORD>(len - total), &chunk, &ov);
            if (!ok) {
                DWORD err = GetLastError();
                if (err != ERROR_IO_PENDING) return false;
                HANDLE waits[2] = { hIoEvent, hStopEvent_ };
                DWORD wr = WaitForMultipleObjects(2, waits, FALSE, 5000);
                if (wr != WAIT_OBJECT_0) {
                    CancelIo(hPipe);
                    return false;
                }
                if (!GetOverlappedResult(hPipe, &ov, &chunk, FALSE)) return false;
            }
            if (chunk == 0) return false;
            total += chunk;
        }
        return total == len;
    }

    bool writeExactOverlapped(HANDLE hPipe, const void* buf, size_t len, HANDLE hIoEvent) {
        const uint8_t* p = static_cast<const uint8_t*>(buf);
        size_t total = 0;
        while (total < len && running_) {
            OVERLAPPED ov{};
            ov.hEvent = hIoEvent;
            ResetEvent(hIoEvent);
            DWORD chunk = 0;
            BOOL ok = WriteFile(hPipe, p + total, static_cast<DWORD>(len - total), &chunk, &ov);
            if (!ok) {
                DWORD err = GetLastError();
                if (err != ERROR_IO_PENDING) return false;
                HANDLE waits[2] = { hIoEvent, hStopEvent_ };
                DWORD wr = WaitForMultipleObjects(2, waits, FALSE, 5000);
                if (wr != WAIT_OBJECT_0) {
                    CancelIo(hPipe);
                    return false;
                }
                if (!GetOverlappedResult(hPipe, &ov, &chunk, FALSE)) return false;
            }
            if (chunk == 0) return false;
            total += chunk;
        }
        return total == len;
    }
#endif

    void listenLoop() {
#ifdef _WIN32
        const wchar_t* pipeName = L"\\\\.\\pipe\\titanntfs_ipc";

        // Enforce explicit Admin + LocalSystem DACL (fail-closed)
        PSECURITY_DESCRIPTOR pSD = nullptr;
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
                L"D:P(A;;GA;;;SY)(A;;GA;;;BA)", SDDL_REVISION_1, &pSD, nullptr)) {
            return;
        }
        SECURITY_ATTRIBUTES sa{};
        sa.nLength = sizeof(sa);
        sa.lpSecurityDescriptor = pSD;
        sa.bInheritHandle = FALSE;

        HANDLE hPipe = CreateNamedPipeW(
            pipeName,
            PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
            PIPE_UNLIMITED_INSTANCES,
            65536,
            65536,
            1000,
            &sa
        );
        LocalFree(pSD);

        if (hPipe == INVALID_HANDLE_VALUE) {
            return;
        }

        HANDLE hIoEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!hIoEvent) {
            CloseHandle(hPipe);
            return;
        }

        while (running_) {
            OVERLAPPED connOv{};
            connOv.hEvent = hIoEvent;
            ResetEvent(hIoEvent);

            BOOL connected = ConnectNamedPipe(hPipe, &connOv);
            if (!connected) {
                DWORD err = GetLastError();
                if (err == ERROR_IO_PENDING) {
                    HANDLE waits[2] = { hIoEvent, hStopEvent_ };
                    DWORD wr = WaitForMultipleObjects(2, waits, FALSE, INFINITE);
                    if (wr != WAIT_OBJECT_0) {
                        CancelIo(hPipe);
                        break;
                    }
                    DWORD dummy = 0;
                    if (!GetOverlappedResult(hPipe, &connOv, &dummy, FALSE)) {
                        continue;
                    }
                } else if (err != ERROR_PIPE_CONNECTED) {
                    std::this_thread::sleep_for(std::chrono::milliseconds(20));
                    continue;
                }
            }
            if (!running_) break;

            IpcHeader reqHdr{};
            if (readExactOverlapped(hPipe, &reqHdr, sizeof(reqHdr), hIoEvent) &&
                reqHdr.magic == 0x4E54465349504331ULL &&
                reqHdr.payloadLength <= MAX_IPC_PAYLOAD_SIZE) {
                std::string requestStr;
                bool payloadOk = true;
                if (reqHdr.payloadLength > 0) {
                    requestStr.resize(reqHdr.payloadLength);
                    payloadOk = readExactOverlapped(hPipe, requestStr.data(), reqHdr.payloadLength, hIoEvent);
                }

                if (payloadOk) {
                    std::string responseStr;
                    int statusCode = 0;
                    if (handler_) {
                        statusCode = handler_(reqHdr.command, requestStr, responseStr);
                    }
                    if (responseStr.size() > MAX_IPC_PAYLOAD_SIZE) {
                        responseStr.resize(MAX_IPC_PAYLOAD_SIZE);
                    }

                    IpcResponseHeader respHdr{
                        .magic = 0x4E54465349504331ULL,
                        .statusCode = static_cast<uint32_t>(statusCode),
                        .payloadLength = static_cast<uint32_t>(responseStr.size())
                    };

                    if (writeExactOverlapped(hPipe, &respHdr, sizeof(respHdr), hIoEvent) &&
                        !responseStr.empty()) {
                        writeExactOverlapped(hPipe, responseStr.data(), responseStr.size(), hIoEvent);
                    }
                    FlushFileBuffers(hPipe);
                }
            }

            DisconnectNamedPipe(hPipe);
        }

        CloseHandle(hIoEvent);
        CloseHandle(hPipe);
#else
        const char* sockPath = "/tmp/titanntfs_ipc.sock";
        unlink(sockPath);

        int serverFd = socket(AF_UNIX, SOCK_STREAM, 0);
        if (serverFd < 0) return;

        struct sockaddr_un addr{};
        addr.sun_family = AF_UNIX;
        std::strncpy(addr.sun_path, sockPath, sizeof(addr.sun_path) - 1);

        if (bind(serverFd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) < 0) {
            close(serverFd);
            return;
        }

        if (listen(serverFd, 10) < 0) {
            close(serverFd);
            return;
        }

        while (running_) {
            struct pollfd pfd{ .fd = serverFd, .events = POLLIN, .revents = 0 };
            int pollRet = poll(&pfd, 1, 500);
            if (pollRet <= 0 || !(pfd.revents & POLLIN)) continue;

            int clientFd = accept(serverFd, nullptr, nullptr);
            if (clientFd < 0) continue;

            IpcHeader reqHdr{};
            if (::read(clientFd, &reqHdr, sizeof(reqHdr)) == sizeof(reqHdr) &&
                reqHdr.magic == 0x4E54465349504331ULL &&
                reqHdr.payloadLength <= MAX_IPC_PAYLOAD_SIZE) {
                std::string reqStr;
                bool payloadOk = true;
                if (reqHdr.payloadLength > 0) {
                    reqStr.resize(reqHdr.payloadLength);
                    size_t total = 0;
                    while (total < reqHdr.payloadLength) {
                        ssize_t n = ::read(clientFd, reqStr.data() + total, reqHdr.payloadLength - total);
                        if (n <= 0) {
                            payloadOk = false;
                            break;
                        }
                        total += static_cast<size_t>(n);
                    }
                }

                if (payloadOk) {
                    std::string respStr;
                    int statusCode = 0;
                    if (handler_) {
                        statusCode = handler_(reqHdr.command, reqStr, respStr);
                    }
                    if (respStr.size() > MAX_IPC_PAYLOAD_SIZE) {
                        respStr.resize(MAX_IPC_PAYLOAD_SIZE);
                    }

                    IpcResponseHeader respHdr{
                        .magic = 0x4E54465349504331ULL,
                        .statusCode = static_cast<uint32_t>(statusCode),
                        .payloadLength = static_cast<uint32_t>(respStr.size())
                    };

                    if (::write(clientFd, &respHdr, sizeof(respHdr)) > 0 && !respStr.empty()) {
                        ssize_t writtenPayload = ::write(clientFd, respStr.data(), respStr.size());
                        (void)writtenPayload;
                    }
                }
            }
            close(clientFd);
        }
        close(serverFd);
        unlink(sockPath);
#endif
    }

    std::atomic<bool> running_{false};
    std::thread serverThread_;
    IpcHandler handler_;
#ifdef _WIN32
    HANDLE hStopEvent_{nullptr};
#endif
};

} // namespace titanntfs
