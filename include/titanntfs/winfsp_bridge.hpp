#pragma once

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <winternl.h>
#include <string>
#include <vector>
#include <memory>
#include <mutex>
#include <algorithm>
#include <iostream>
#include <cstring>
#include <cstdint>
#include <cstddef>
#include "titanntfs/types.hpp"
#include "titanntfs/ntfs.hpp"

namespace titanntfs {

// ============================================================================
// NTSTATUS Codes
// ============================================================================

#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS                   ((NTSTATUS)0x00000000L)
#endif
#ifndef STATUS_OBJECT_NAME_NOT_FOUND
#define STATUS_OBJECT_NAME_NOT_FOUND     ((NTSTATUS)0xC0000034L)
#endif
#ifndef STATUS_OBJECT_NAME_COLLISION
#define STATUS_OBJECT_NAME_COLLISION     ((NTSTATUS)0xC0000035L)
#endif
#ifndef STATUS_ACCESS_DENIED
#define STATUS_ACCESS_DENIED             ((NTSTATUS)0xC0000022L)
#endif
#ifndef STATUS_END_OF_FILE
#define STATUS_END_OF_FILE               ((NTSTATUS)0xC0000011L)
#endif
#ifndef STATUS_BUFFER_TOO_SMALL
#define STATUS_BUFFER_TOO_SMALL          ((NTSTATUS)0xC0000023L)
#endif
#ifndef STATUS_MEDIA_WRITE_PROTECTED
#define STATUS_MEDIA_WRITE_PROTECTED     ((NTSTATUS)0xC00000A2L)
#endif
#ifndef STATUS_FILE_IS_A_DIRECTORY
#define STATUS_FILE_IS_A_DIRECTORY       ((NTSTATUS)0xC00000BAL)
#endif
#ifndef STATUS_NOT_A_DIRECTORY
#define STATUS_NOT_A_DIRECTORY           ((NTSTATUS)0xC0000103L)
#endif
#ifndef STATUS_DIRECTORY_NOT_EMPTY
#define STATUS_DIRECTORY_NOT_EMPTY       ((NTSTATUS)0xC0000101L)
#endif
#ifndef STATUS_INVALID_PARAMETER
#define STATUS_INVALID_PARAMETER         ((NTSTATUS)0xC000000DL)
#endif

// ============================================================================
// Canonical WinFsp 2.1 Binary ABI Definitions (Naturally Aligned!)
// ============================================================================

struct FSP_FSCTL_VOLUME_INFO {
    UINT64 TotalSize;
    UINT64 FreeSize;
    UINT16 VolumeLabelLength;
    WCHAR  VolumeLabel[32];
};
static_assert(sizeof(FSP_FSCTL_VOLUME_INFO) == 88, "FSP_FSCTL_VOLUME_INFO must be 88 bytes");

struct FSP_FSCTL_FILE_INFO {
    UINT32 FileAttributes;
    UINT32 ReparseTag;
    UINT64 AllocationSize;
    UINT64 FileSize;
    UINT64 CreationTime;
    UINT64 LastAccessTime;
    UINT64 LastWriteTime;
    UINT64 ChangeTime;
    UINT64 IndexNumber;
    UINT32 HardLinks;
    UINT32 EaSize;
};
static_assert(sizeof(FSP_FSCTL_FILE_INFO) == 72, "FSP_FSCTL_FILE_INFO must be 72 bytes");

struct FSP_FSCTL_DIR_INFO {
    UINT16 Size;
    FSP_FSCTL_FILE_INFO FileInfo;
    union {
        UINT64 NextOffset;
        UINT8  Padding[24];
    };
    WCHAR  FileNameBuf[1];
};
static_assert(offsetof(FSP_FSCTL_DIR_INFO, FileInfo) == 8, "FSP_FSCTL_DIR_INFO::FileInfo must be at offset 8");
static_assert(offsetof(FSP_FSCTL_DIR_INFO, FileNameBuf) == 104, "FSP_FSCTL_DIR_INFO::FileNameBuf must be at offset 104");

struct FSP_FSCTL_VOLUME_PARAMS {
    UINT16 Version;
    UINT16 SectorSize;
    UINT16 SectorsPerAllocationUnit;
    UINT16 MaxComponentLength;
    UINT64 VolumeCreationTime;
    UINT32 VolumeSerialNumber;
    UINT32 TransactTimeout;
    UINT32 IrpTimeout;
    UINT32 IrpCapacity;
    UINT32 FileInfoTimeout;
    UINT32 Flags;
    WCHAR  Prefix[192];
    WCHAR  FileSystemName[16];
    // WinFsp 2.x V1 extension fields (48 bytes)
    UINT32 VolumeInfoTimeout;
    UINT32 DirInfoTimeout;
    UINT32 SecurityTimeout;
    UINT32 StreamInfoTimeout;
    UINT32 EaTimeout;
    UINT32 FsextControlCode;
    UINT32 Flags2;
    UINT32 Reserved32[5];
};
static_assert(offsetof(FSP_FSCTL_VOLUME_PARAMS, Prefix) == 40, "FSP_FSCTL_VOLUME_PARAMS::Prefix must be at offset 40");
static_assert(offsetof(FSP_FSCTL_VOLUME_PARAMS, FileSystemName) == 424, "FSP_FSCTL_VOLUME_PARAMS::FileSystemName must be at offset 424");
static_assert(sizeof(FSP_FSCTL_VOLUME_PARAMS) == 504, "FSP_FSCTL_VOLUME_PARAMS must be exactly 504 bytes");

struct _FSP_FILE_SYSTEM {
    UINT16 Version;
    PVOID  UserContext;
};
typedef struct _FSP_FILE_SYSTEM FSP_FILE_SYSTEM;
static_assert(offsetof(_FSP_FILE_SYSTEM, UserContext) == 8, "_FSP_FILE_SYSTEM::UserContext must be at offset 8 on x64");

struct FSP_FILE_SYSTEM_INTERFACE {
    NTSTATUS (*GetVolumeInfo)(FSP_FILE_SYSTEM *FileSystem, FSP_FSCTL_VOLUME_INFO *VolumeInfo);
    NTSTATUS (*SetVolumeLabel)(FSP_FILE_SYSTEM *FileSystem, PWSTR VolumeLabel, FSP_FSCTL_VOLUME_INFO *VolumeInfo);
    NTSTATUS (*GetSecurityByName)(FSP_FILE_SYSTEM *FileSystem, PWSTR FileName, PUINT32 PFileAttributes, PSECURITY_DESCRIPTOR SecurityDescriptor, SIZE_T *PSecurityDescriptorSize);
    NTSTATUS (*Create)(FSP_FILE_SYSTEM *FileSystem, PWSTR FileName, UINT32 CreateOptions, UINT32 GrantedAccess, UINT32 FileAttributes, PSECURITY_DESCRIPTOR SecurityDescriptor, UINT64 AllocationSize, PVOID *PFileContext, FSP_FSCTL_FILE_INFO *FileInfo);
    NTSTATUS (*Open)(FSP_FILE_SYSTEM *FileSystem, PWSTR FileName, UINT32 CreateOptions, UINT32 GrantedAccess, PVOID *PFileContext, FSP_FSCTL_FILE_INFO *FileInfo);
    NTSTATUS (*Overwrite)(FSP_FILE_SYSTEM *FileSystem, PVOID FileContext, UINT32 FileAttributes, BOOLEAN ReplaceFileAttributes, UINT64 AllocationSize, FSP_FSCTL_FILE_INFO *FileInfo);
    VOID     (*Cleanup)(FSP_FILE_SYSTEM *FileSystem, PVOID FileContext, PWSTR FileName, ULONG Flags);
    VOID     (*Close)(FSP_FILE_SYSTEM *FileSystem, PVOID FileContext);
    NTSTATUS (*Read)(FSP_FILE_SYSTEM *FileSystem, PVOID FileContext, PVOID Buffer, UINT64 Offset, ULONG Length, PULONG PBytesTransferred);
    NTSTATUS (*Write)(FSP_FILE_SYSTEM *FileSystem, PVOID FileContext, PVOID Buffer, UINT64 Offset, ULONG Length, BOOLEAN WriteToEndOfFile, BOOLEAN ConstrainedIo, PULONG PBytesTransferred, FSP_FSCTL_FILE_INFO *FileInfo);
    NTSTATUS (*Flush)(FSP_FILE_SYSTEM *FileSystem, PVOID FileContext, FSP_FSCTL_FILE_INFO *FileInfo);
    NTSTATUS (*GetFileInfo)(FSP_FILE_SYSTEM *FileSystem, PVOID FileContext, FSP_FSCTL_FILE_INFO *FileInfo);
    NTSTATUS (*SetBasicInfo)(FSP_FILE_SYSTEM *FileSystem, PVOID FileContext, UINT32 FileAttributes, UINT64 CreationTime, UINT64 LastAccessTime, UINT64 LastWriteTime, UINT64 ChangeTime, FSP_FSCTL_FILE_INFO *FileInfo);
    NTSTATUS (*SetFileSize)(FSP_FILE_SYSTEM *FileSystem, PVOID FileContext, UINT64 NewSize, BOOLEAN SetAllocationSize, FSP_FSCTL_FILE_INFO *FileInfo);
    NTSTATUS (*CanDelete)(FSP_FILE_SYSTEM *FileSystem, PVOID FileContext, PWSTR FileName);
    NTSTATUS (*Rename)(FSP_FILE_SYSTEM *FileSystem, PVOID FileContext, PWSTR FileName, PWSTR NewFileName, BOOLEAN ReplaceIfExists);
    NTSTATUS (*GetSecurity)(FSP_FILE_SYSTEM *FileSystem, PVOID FileContext, PSECURITY_DESCRIPTOR SecurityDescriptor, SIZE_T *PSecurityDescriptorSize);
    NTSTATUS (*SetSecurity)(FSP_FILE_SYSTEM *FileSystem, PVOID FileContext, SECURITY_INFORMATION SecurityInformation, PSECURITY_DESCRIPTOR ModificationDescriptor);
    NTSTATUS (*ReadDirectory)(FSP_FILE_SYSTEM *FileSystem, PVOID FileContext, PWSTR Pattern, PWSTR Marker, PVOID Buffer, ULONG Length, PULONG PBytesTransferred);
    NTSTATUS (*ResolveReparsePoints)(FSP_FILE_SYSTEM *FileSystem, PWSTR FileName, UINT32 ReparsePointIndex, BOOLEAN ResolveLastPathComponent, PIO_STATUS_BLOCK PIoStatus, PVOID Buffer, PSIZE_T PSize);
    NTSTATUS (*GetReparsePoint)(FSP_FILE_SYSTEM *FileSystem, PVOID FileContext, PWSTR FileName, PVOID Buffer, PSIZE_T PSize);
    NTSTATUS (*SetReparsePoint)(FSP_FILE_SYSTEM *FileSystem, PVOID FileContext, PWSTR FileName, PVOID Buffer, SIZE_T Size);
    NTSTATUS (*DeleteReparsePoint)(FSP_FILE_SYSTEM *FileSystem, PVOID FileContext, PWSTR FileName, PVOID Buffer, SIZE_T Size);
    NTSTATUS (*GetStreamInfo)(FSP_FILE_SYSTEM *FileSystem, PVOID FileContext, PVOID Buffer, ULONG Length, PULONG PBytesTransferred);
    NTSTATUS (*GetDirInfoByName)(FSP_FILE_SYSTEM *FileSystem, PVOID FileContext, PWSTR FileName, FSP_FSCTL_DIR_INFO *DirInfo);
    NTSTATUS (*Control)(FSP_FILE_SYSTEM *FileSystem, PVOID FileContext, UINT32 ControlCode, PVOID InputBuffer, ULONG InputBufferLength, PVOID OutputBuffer, ULONG OutputBufferLength, PULONG PBytesTransferred);
    NTSTATUS (*SetDelete)(FSP_FILE_SYSTEM *FileSystem, PVOID FileContext, PWSTR FileName, BOOLEAN DeleteFile);
    PVOID    CreateEx;
    PVOID    OverwriteEx;
    PVOID    GetEa;
    PVOID    SetEa;
    PVOID    Obsolete0;
    VOID     (*DispatcherStopped)(FSP_FILE_SYSTEM *FileSystem, BOOLEAN Normally);
    PVOID    Reserved[31];
};
static_assert(sizeof(FSP_FILE_SYSTEM_INTERFACE) == 64 * sizeof(void*), "FSP_FILE_SYSTEM_INTERFACE must be 64 pointers");
static_assert(offsetof(FSP_FILE_SYSTEM_INTERFACE, SetBasicInfo) == 12 * sizeof(void*), "SetBasicInfo slot must be 12");
static_assert(offsetof(FSP_FILE_SYSTEM_INTERFACE, SetFileSize) == 13 * sizeof(void*), "SetFileSize slot must be 13");
static_assert(offsetof(FSP_FILE_SYSTEM_INTERFACE, CanDelete) == 14 * sizeof(void*), "CanDelete slot must be 14");
static_assert(offsetof(FSP_FILE_SYSTEM_INTERFACE, Rename) == 15 * sizeof(void*), "Rename slot must be 15");
static_assert(offsetof(FSP_FILE_SYSTEM_INTERFACE, GetSecurity) == 16 * sizeof(void*), "GetSecurity slot must be 16");
static_assert(offsetof(FSP_FILE_SYSTEM_INTERFACE, ReadDirectory) == 18 * sizeof(void*), "ReadDirectory slot must be 18");
static_assert(offsetof(FSP_FILE_SYSTEM_INTERFACE, SetDelete) == 26 * sizeof(void*), "SetDelete slot must be 26");

inline constexpr const wchar_t* WINFSP_DISK_DEVICE_NAME = L"WinFsp.Disk";

typedef BOOLEAN (*PFN_FspFileSystemAddDirInfo)(
    FSP_FSCTL_DIR_INFO *DirInfo,
    PVOID Buffer,
    ULONG Length,
    PULONG PBytesTransferred);

// ============================================================================
// Dynamic WinFsp API Loader
// ============================================================================

class WinFspApi {
public:
    static WinFspApi& Get() {
        static WinFspApi instance;
        return instance;
    }

    [[nodiscard]] bool isAvailable() const noexcept { return hModule_ != nullptr; }

    NTSTATUS Create(PWSTR DevicePath, const FSP_FSCTL_VOLUME_PARAMS* VolumeParams, const FSP_FILE_SYSTEM_INTERFACE* Interface, FSP_FILE_SYSTEM** PFileSystem) {
        if (!fnCreate_) return ((NTSTATUS)0xC0000001L);
        return fnCreate_(DevicePath, VolumeParams, Interface, PFileSystem);
    }

    VOID Delete(FSP_FILE_SYSTEM* FileSystem) {
        if (fnDelete_) fnDelete_(FileSystem);
    }

    NTSTATUS StartDispatcher(FSP_FILE_SYSTEM* FileSystem, ULONG ThreadCount) {
        if (!fnStartDispatcher_) return ((NTSTATUS)0xC0000001L);
        return fnStartDispatcher_(FileSystem, ThreadCount);
    }

    VOID StopDispatcher(FSP_FILE_SYSTEM* FileSystem) {
        if (fnStopDispatcher_) fnStopDispatcher_(FileSystem);
    }

    NTSTATUS SetMountPoint(FSP_FILE_SYSTEM* FileSystem, PWSTR MountPoint) {
        if (!fnSetMountPoint_) return ((NTSTATUS)0xC0000001L);
        return fnSetMountPoint_(FileSystem, MountPoint);
    }

    VOID RemoveMountPoint(FSP_FILE_SYSTEM* FileSystem) {
        if (fnRemoveMountPoint_) fnRemoveMountPoint_(FileSystem);
    }

    BOOLEAN AddDirInfo(FSP_FSCTL_DIR_INFO* DirInfo, PVOID Buffer, ULONG Length, PULONG PBytesTransferred) {
        if (!fnAddDirInfo_) return FALSE;
        return fnAddDirInfo_(DirInfo, Buffer, Length, PBytesTransferred);
    }

    PFN_FspFileSystemAddDirInfo getAddDirInfoFn() const noexcept { return fnAddDirInfo_; }

private:
    static HMODULE tryLoadFromRegKey(HKEY root, const wchar_t* subkey, REGSAM extraFlags) {
        HKEY hKey = nullptr;
        if (RegOpenKeyExW(root, subkey, 0, KEY_READ | extraFlags, &hKey) != ERROR_SUCCESS) {
            return nullptr;
        }
        HMODULE mod = nullptr;
        const wchar_t* valueNames[] = { L"InstallDir", L"SxsDir" };
        for (const wchar_t* valName : valueNames) {
            wchar_t dirBuf[MAX_PATH] = {};
            DWORD dirLen = sizeof(dirBuf) - sizeof(wchar_t);
            DWORD type = 0;
            if (RegQueryValueExW(hKey, valName, nullptr, &type,
                                 reinterpret_cast<LPBYTE>(dirBuf), &dirLen) == ERROR_SUCCESS &&
                (type == REG_SZ || type == REG_EXPAND_SZ)) {
                std::wstring base(dirBuf);
                if (!base.empty() && base.back() != L'\\') base.push_back(L'\\');
                std::wstring dllPath = base + L"bin\\winfsp-x64.dll";
                mod = LoadLibraryW(dllPath.c_str());
                if (!mod) {
                    dllPath = base + L"winfsp-x64.dll";
                    mod = LoadLibraryW(dllPath.c_str());
                }
                if (mod) break;
            }
        }
        RegCloseKey(hKey);
        return mod;
    }

    WinFspApi() {
        hModule_ = LoadLibraryW(L"winfsp-x64.dll");
        if (!hModule_) {
            hModule_ = tryLoadFromRegKey(HKEY_LOCAL_MACHINE, L"SOFTWARE\\WinFsp", KEY_WOW64_32KEY);
        }
        if (!hModule_) {
            hModule_ = tryLoadFromRegKey(HKEY_LOCAL_MACHINE, L"SOFTWARE\\WinFsp", 0);
        }
        if (!hModule_) {
            hModule_ = tryLoadFromRegKey(HKEY_LOCAL_MACHINE, L"SOFTWARE\\WOW6432Node\\WinFsp", 0);
        }
        if (!hModule_) {
            hModule_ = LoadLibraryW(L"C:\\Program Files (x86)\\WinFsp\\bin\\winfsp-x64.dll");
        }

        if (hModule_) {
            fnCreate_ = reinterpret_cast<FnCreate>(GetProcAddress(hModule_, "FspFileSystemCreate"));
            fnDelete_ = reinterpret_cast<FnDelete>(GetProcAddress(hModule_, "FspFileSystemDelete"));
            fnStartDispatcher_ = reinterpret_cast<FnStartDispatcher>(GetProcAddress(hModule_, "FspFileSystemStartDispatcher"));
            fnStopDispatcher_ = reinterpret_cast<FnStopDispatcher>(GetProcAddress(hModule_, "FspFileSystemStopDispatcher"));
            fnSetMountPoint_ = reinterpret_cast<FnSetMountPoint>(GetProcAddress(hModule_, "FspFileSystemSetMountPoint"));
            fnRemoveMountPoint_ = reinterpret_cast<FnRemoveMountPoint>(GetProcAddress(hModule_, "FspFileSystemRemoveMountPoint"));
            fnAddDirInfo_ = reinterpret_cast<PFN_FspFileSystemAddDirInfo>(GetProcAddress(hModule_, "FspFileSystemAddDirInfo"));

            if (!fnCreate_ || !fnDelete_ || !fnStartDispatcher_ || !fnStopDispatcher_ ||
                !fnSetMountPoint_ || !fnRemoveMountPoint_ || !fnAddDirInfo_) {
                FreeLibrary(hModule_);
                hModule_ = nullptr;
            }
        }
    }

    ~WinFspApi() {
        if (hModule_) {
            FreeLibrary(hModule_);
            hModule_ = nullptr;
        }
    }

    typedef NTSTATUS (*FnCreate)(PWSTR, const FSP_FSCTL_VOLUME_PARAMS*, const FSP_FILE_SYSTEM_INTERFACE*, FSP_FILE_SYSTEM**);
    typedef VOID (*FnDelete)(FSP_FILE_SYSTEM*);
    typedef NTSTATUS (*FnStartDispatcher)(FSP_FILE_SYSTEM*, ULONG);
    typedef VOID (*FnStopDispatcher)(FSP_FILE_SYSTEM*);
    typedef NTSTATUS (*FnSetMountPoint)(FSP_FILE_SYSTEM*, PWSTR);
    typedef VOID (*FnRemoveMountPoint)(FSP_FILE_SYSTEM*);

    HMODULE hModule_{nullptr};
    FnCreate fnCreate_{nullptr};
    FnDelete fnDelete_{nullptr};
    FnStartDispatcher fnStartDispatcher_{nullptr};
    FnStopDispatcher fnStopDispatcher_{nullptr};
    FnSetMountPoint fnSetMountPoint_{nullptr};
    FnRemoveMountPoint fnRemoveMountPoint_{nullptr};
    PFN_FspFileSystemAddDirInfo fnAddDirInfo_{nullptr};
};

// ============================================================================
// File Context for Active Handles (supports Alternate Data Streams)
// ============================================================================

struct NtfsFileContext {
    mutable std::mutex pathMutex;
    std::wstring basePath;
    std::wstring streamName; // Empty for primary :$DATA stream, e.g. ":Zone.Identifier"
    bool isDirectory{false};
    bool deleteOnClose{false};

    std::wstring getBasePath() const {
        std::lock_guard<std::mutex> lk(pathMutex);
        return basePath;
    }

    void setBasePath(std::wstring p) {
        std::lock_guard<std::mutex> lk(pathMutex);
        basePath = std::move(p);
    }
};

// ============================================================================
// WinFspMountSession: User-Mode NTFS Filesystem Mount Driver
// ============================================================================

class WinFspMountSession {
public:
    WinFspMountSession() = default;
    ~WinFspMountSession() { unmount(); }

    WinFspMountSession(const WinFspMountSession&) = delete;
    WinFspMountSession& operator=(const WinFspMountSession&) = delete;

    // Self-relative world-accessible Security Descriptor (Owner=BA, Group=BA, DACL=Everyone Full Control @ 0x34)
    static const unsigned char* getDefaultSecurityDescriptor(size_t& outSize) noexcept {
        static const unsigned char kDefaultSD[] = {
            0x01, 0x00, 0x04, 0x80, 0x14, 0x00, 0x00, 0x00,
            0x24, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x34, 0x00, 0x00, 0x00, 0x01, 0x02, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x05, 0x20, 0x00, 0x00, 0x00,
            0x20, 0x02, 0x00, 0x00, 0x01, 0x02, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x05, 0x20, 0x00, 0x00, 0x00,
            0x20, 0x02, 0x00, 0x00, 0x02, 0x00, 0x1C, 0x00,
            0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x14, 0x00,
            0xFF, 0x01, 0x1F, 0x00, 0x01, 0x01, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00
        };
        outSize = sizeof(kDefaultSD);
        return kDefaultSD;
    }

    bool mount(std::shared_ptr<NtfsFileSystem> fs, const std::wstring& mountPoint) {
        if (!fs || mountPoint.empty()) return false;
        if (mounted_) return true;

        auto& fsp = WinFspApi::Get();
        if (!fsp.isAvailable()) return false;

        fs_ = std::move(fs);
        mountPoint_ = mountPoint;

        FSP_FSCTL_VOLUME_PARAMS params{};
        params.Version = sizeof(params);
        params.SectorSize = 512;
        const uint32_t cs = fs_->getClusterSize();
        params.SectorsPerAllocationUnit = static_cast<UINT16>(cs >= 512 ? (cs / 512) : 8);
        params.MaxComponentLength = 255;
        params.VolumeSerialNumber = static_cast<UINT32>(fs_->getVolumeSerialNumber());
        params.Flags = 0;
        const wchar_t fsName[] = L"NTFS";
        std::memcpy(params.FileSystemName, fsName, sizeof(fsName));

        // Store interface table as persistent class member (WinFsp retains the pointer)
        std::memset(&iface_, 0, sizeof(iface_));
        iface_.GetVolumeInfo = &WinFspMountSession::CbGetVolumeInfo;
        iface_.SetVolumeLabel = &WinFspMountSession::CbSetVolumeLabel;
        iface_.GetSecurityByName = &WinFspMountSession::CbGetSecurityByName;
        iface_.Create = &WinFspMountSession::CbCreate;
        iface_.Open = &WinFspMountSession::CbOpen;
        iface_.Overwrite = &WinFspMountSession::CbOverwrite;
        iface_.Cleanup = &WinFspMountSession::CbCleanup;
        iface_.Close = &WinFspMountSession::CbClose;
        iface_.Read = &WinFspMountSession::CbRead;
        iface_.Write = &WinFspMountSession::CbWrite;
        iface_.Flush = &WinFspMountSession::CbFlush;
        iface_.GetFileInfo = &WinFspMountSession::CbGetFileInfo;
        iface_.SetBasicInfo = &WinFspMountSession::CbSetBasicInfo;
        iface_.SetFileSize = &WinFspMountSession::CbSetFileSize;
        iface_.CanDelete = &WinFspMountSession::CbCanDelete;
        iface_.Rename = &WinFspMountSession::CbRename;
        iface_.GetSecurity = &WinFspMountSession::CbGetSecurity;
        iface_.ReadDirectory = &WinFspMountSession::CbReadDirectory;
        iface_.SetDelete = &WinFspMountSession::CbSetDelete;

        NTSTATUS status = fsp.Create(const_cast<PWSTR>(WINFSP_DISK_DEVICE_NAME), &params, &iface_, &fileSystem_);
        if (status != STATUS_SUCCESS || !fileSystem_) {
            return false;
        }

        fileSystem_->UserContext = this;

        status = fsp.SetMountPoint(fileSystem_, mountPoint_.data());
        if (status != STATUS_SUCCESS) {
            fsp.Delete(fileSystem_);
            fileSystem_ = nullptr;
            return false;
        }

        status = fsp.StartDispatcher(fileSystem_, 0);
        if (status != STATUS_SUCCESS) {
            fsp.RemoveMountPoint(fileSystem_);
            fsp.Delete(fileSystem_);
            fileSystem_ = nullptr;
            return false;
        }

        mounted_ = true;
        return true;
    }

    void unmount() {
        if (!mounted_ || !fileSystem_) return;
        auto& fsp = WinFspApi::Get();
        if (fsp.isAvailable()) {
            fsp.StopDispatcher(fileSystem_);
            fsp.RemoveMountPoint(fileSystem_);
            fsp.Delete(fileSystem_);
        }
        fileSystem_ = nullptr;
        mounted_ = false;
    }

    [[nodiscard]] bool isMounted() const noexcept { return mounted_; }
    [[nodiscard]] const std::wstring& getMountPoint() const noexcept { return mountPoint_; }
    [[nodiscard]] std::shared_ptr<NtfsFileSystem> getFileSystem() const noexcept { return fs_; }

    void attachForTesting(std::shared_ptr<NtfsFileSystem> fs, PFN_FspFileSystemAddDirInfo customAddDirInfo = nullptr) {
        fs_ = std::move(fs);
        customAddDirInfo_ = customAddDirInfo;
    }

    static void splitPathAndStream(const std::wstring& fullPath, std::wstring& basePath, std::wstring& streamName) {
        size_t colon = fullPath.find(L':');
        if (colon != std::wstring::npos) {
            basePath = fullPath.substr(0, colon);
            std::wstring s = fullPath.substr(colon);
            // Strip trailing :$DATA if present
            if (s.ends_with(L":$DATA")) {
                s = s.substr(0, s.size() - 6);
            }
            if (s == L":") {
                s.clear();
            }
            streamName = s;
        } else {
            basePath = fullPath;
            streamName = L"";
        }
    }

    void populateFileInfo(const std::wstring& basePath, const std::wstring& streamName, FSP_FSCTL_FILE_INFO* info) const {
        if (!info) return;
        std::memset(info, 0, sizeof(*info));
        NtfsFileRecord rec;
        if (fs_ && fs_->getFileRecord(basePath, rec)) {
            info->FileAttributes = rec.attributes;
            if (rec.flags & MFT_RECORD_DIRECTORY) {
                info->FileAttributes |= FILE_ATTRIBUTE_DIRECTORY;
            }

            if (streamName.empty()) {
                info->FileSize = rec.fileSize;
            } else {
                auto sIt = rec.alternateStreams.find(streamName);
                if (sIt != rec.alternateStreams.end()) {
                    info->FileSize = sIt->second.size();
                } else {
                    info->FileSize = 0;
                }
            }

            const uint64_t cs = fs_->getClusterSize() ? static_cast<uint64_t>(fs_->getClusterSize()) : 4096ULL;
            info->AllocationSize = info->FileSize ? ((((info->FileSize - 1) / cs) + 1) * cs) : 0;
            info->CreationTime = 133400000000000000ULL;
            info->LastAccessTime = 133400000000000000ULL;
            info->LastWriteTime = 133400000000000000ULL;
            info->ChangeTime = 133400000000000000ULL;
            info->IndexNumber = rec.recordNumber ? rec.recordNumber : 5;
            info->HardLinks = 1;
        } else if (basePath == L"\\") {
            info->FileAttributes = FILE_ATTRIBUTE_DIRECTORY;
            info->IndexNumber = 5;
            info->HardLinks = 1;
        }
    }

    static NTSTATUS CbGetVolumeInfo(FSP_FILE_SYSTEM* FileSystem, FSP_FSCTL_VOLUME_INFO* VolumeInfo) {
        auto* session = reinterpret_cast<WinFspMountSession*>(FileSystem->UserContext);
        if (!session || !session->fs_ || !VolumeInfo) return STATUS_ACCESS_DENIED;

        const uint64_t totalBytes = session->fs_->getTotalSectors() * 512ULL;
        const uint64_t usedBytes = session->fs_->getUsedBytes();
        VolumeInfo->TotalSize = totalBytes;
        VolumeInfo->FreeSize = (totalBytes > usedBytes) ? (totalBytes - usedBytes) : 0;

        std::wstring label = session->fs_->getVolumeLabel();
        size_t cch = (std::min)(label.size(), size_t(31));
        std::memset(VolumeInfo->VolumeLabel, 0, sizeof(VolumeInfo->VolumeLabel));
        if (cch > 0) {
            std::memcpy(VolumeInfo->VolumeLabel, label.c_str(), cch * sizeof(WCHAR));
        }
        VolumeInfo->VolumeLabelLength = static_cast<UINT16>(cch * sizeof(WCHAR));

        return STATUS_SUCCESS;
    }

    static NTSTATUS CbSetVolumeLabel(FSP_FILE_SYSTEM* FileSystem, PWSTR VolumeLabel, FSP_FSCTL_VOLUME_INFO* VolumeInfo) {
        auto* session = reinterpret_cast<WinFspMountSession*>(FileSystem->UserContext);
        if (!session || !session->fs_) return STATUS_ACCESS_DENIED;
        session->fs_->setVolumeLabel(VolumeLabel ? std::wstring_view(VolumeLabel) : std::wstring_view(L""));
        return VolumeInfo ? CbGetVolumeInfo(FileSystem, VolumeInfo) : STATUS_SUCCESS;
    }

    static NTSTATUS CbGetSecurityByName(FSP_FILE_SYSTEM* FileSystem, PWSTR FileName, PUINT32 PFileAttributes, PSECURITY_DESCRIPTOR SecurityDescriptor, SIZE_T* PSecurityDescriptorSize) {
        auto* session = reinterpret_cast<WinFspMountSession*>(FileSystem->UserContext);
        if (!session || !session->fs_) return STATUS_ACCESS_DENIED;

        std::wstring fullPath = (FileName && FileName[0]) ? FileName : L"\\";
        std::wstring basePath, streamName;
        splitPathAndStream(fullPath, basePath, streamName);

        NtfsFileRecord rec;
        if (session->fs_->getFileRecord(basePath, rec)) {
            if (!streamName.empty()) {
                if ((rec.flags & MFT_RECORD_DIRECTORY) ||
                    rec.alternateStreams.find(streamName) == rec.alternateStreams.end()) {
                    return STATUS_OBJECT_NAME_NOT_FOUND;
                }
            }
            if (PFileAttributes) {
                *PFileAttributes = rec.attributes;
                if (rec.flags & MFT_RECORD_DIRECTORY) *PFileAttributes |= FILE_ATTRIBUTE_DIRECTORY;
            }
        } else if (basePath == L"\\" && streamName.empty()) {
            if (PFileAttributes) *PFileAttributes = FILE_ATTRIBUTE_DIRECTORY;
        } else {
            return STATUS_OBJECT_NAME_NOT_FOUND;
        }

        size_t sdSize = 0;
        const unsigned char* sd = getDefaultSecurityDescriptor(sdSize);
        if (PSecurityDescriptorSize) {
            if (*PSecurityDescriptorSize < sdSize) {
                *PSecurityDescriptorSize = sdSize;
                return STATUS_BUFFER_TOO_SMALL;
            }
            *PSecurityDescriptorSize = sdSize;
            if (SecurityDescriptor) {
                std::memcpy(SecurityDescriptor, sd, sdSize);
            }
        }
        return STATUS_SUCCESS;
    }

    static NTSTATUS CbGetSecurity(FSP_FILE_SYSTEM* FileSystem, PVOID FileContext, PSECURITY_DESCRIPTOR SecurityDescriptor, SIZE_T* PSecurityDescriptorSize) {
        (void)FileSystem;
        if (!FileContext) return STATUS_ACCESS_DENIED;

        size_t sdSize = 0;
        const unsigned char* sd = getDefaultSecurityDescriptor(sdSize);
        if (PSecurityDescriptorSize) {
            if (*PSecurityDescriptorSize < sdSize) {
                *PSecurityDescriptorSize = sdSize;
                return STATUS_BUFFER_TOO_SMALL;
            }
            *PSecurityDescriptorSize = sdSize;
            if (SecurityDescriptor) {
                std::memcpy(SecurityDescriptor, sd, sdSize);
            }
        }
        return STATUS_SUCCESS;
    }

    static NTSTATUS CbCreate(FSP_FILE_SYSTEM* FileSystem, PWSTR FileName, UINT32 CreateOptions, UINT32 GrantedAccess, UINT32 FileAttributes, PSECURITY_DESCRIPTOR SecurityDescriptor, UINT64 AllocationSize, PVOID* PFileContext, FSP_FSCTL_FILE_INFO* FileInfo) {
        (void)GrantedAccess; (void)SecurityDescriptor; (void)AllocationSize;
        auto* session = reinterpret_cast<WinFspMountSession*>(FileSystem->UserContext);
        if (!session || !session->fs_) return STATUS_ACCESS_DENIED;

        std::wstring basePath, streamName;
        splitPathAndStream(FileName ? FileName : L"", basePath, streamName);

        bool isDir = (CreateOptions & 0x00000001 /* FILE_DIRECTORY_FILE */) != 0;
        if (isDir && !streamName.empty()) {
            return STATUS_NOT_A_DIRECTORY;
        }

        if (isDir) {
            auto st = session->fs_->createDirectory(basePath);
            if (st == Status::ObjectNameCollision) return STATUS_OBJECT_NAME_COLLISION;
            if (!IsSuccess(st)) return STATUS_ACCESS_DENIED;
        } else {
            if (streamName.empty()) {
                auto st = session->fs_->createFile(basePath, FileAttributes, 0);
                if (st == Status::ObjectNameCollision) return STATUS_OBJECT_NAME_COLLISION;
                if (st == Status::InvalidParameter) return STATUS_INVALID_PARAMETER;
                if (!IsSuccess(st)) return STATUS_ACCESS_DENIED;
            } else {
                // Ensure base file exists
                if (!session->fs_->fileExists(basePath)) {
                    auto st = session->fs_->createFile(basePath, FILE_ATTRIBUTE_ARCHIVE, 0);
                    if (!IsSuccess(st)) return STATUS_ACCESS_DENIED;
                }
                size_t written = 0;
                auto st = session->fs_->writeFile(basePath, streamName, 0, {}, written);
                if (!IsSuccess(st)) return STATUS_ACCESS_DENIED;
            }
        }

        auto* ctx = new NtfsFileContext();
        ctx->basePath = basePath;
        ctx->streamName = streamName;
        ctx->isDirectory = isDir;
        *PFileContext = ctx;

        session->populateFileInfo(basePath, streamName, FileInfo);
        return STATUS_SUCCESS;
    }

    static NTSTATUS CbOpen(FSP_FILE_SYSTEM* FileSystem, PWSTR FileName, UINT32 CreateOptions, UINT32 GrantedAccess, PVOID* PFileContext, FSP_FSCTL_FILE_INFO* FileInfo) {
        (void)GrantedAccess;
        auto* session = reinterpret_cast<WinFspMountSession*>(FileSystem->UserContext);
        if (!session || !session->fs_) return STATUS_ACCESS_DENIED;

        std::wstring fullPath = (FileName && FileName[0]) ? FileName : L"\\";
        std::wstring basePath, streamName;
        splitPathAndStream(fullPath, basePath, streamName);

        NtfsFileRecord rec;
        bool exists = session->fs_->getFileRecord(basePath, rec);
        if (!exists && basePath != L"\\") {
            return STATUS_OBJECT_NAME_NOT_FOUND;
        }

        bool isDir = (basePath == L"\\") || ((rec.flags & MFT_RECORD_DIRECTORY) != 0);
        if (isDir && !streamName.empty()) {
            return STATUS_OBJECT_NAME_NOT_FOUND;
        }
        if ((CreateOptions & FILE_NON_DIRECTORY_FILE) && isDir) {
            return STATUS_FILE_IS_A_DIRECTORY;
        }
        if ((CreateOptions & FILE_DIRECTORY_FILE) && !isDir) {
            return STATUS_NOT_A_DIRECTORY;
        }

        // Verify Alternate Data Stream actually exists when opening an ADS
        if (!streamName.empty()) {
            if (!exists || rec.alternateStreams.find(streamName) == rec.alternateStreams.end()) {
                return STATUS_OBJECT_NAME_NOT_FOUND;
            }
        }

        auto* ctx = new NtfsFileContext();
        ctx->basePath = basePath;
        ctx->streamName = streamName;
        ctx->isDirectory = isDir;
        *PFileContext = ctx;

        session->populateFileInfo(basePath, streamName, FileInfo);
        return STATUS_SUCCESS;
    }

    static NTSTATUS CbOverwrite(FSP_FILE_SYSTEM* FileSystem, PVOID FileContext, UINT32 FileAttributes, BOOLEAN ReplaceFileAttributes, UINT64 AllocationSize, FSP_FSCTL_FILE_INFO* FileInfo) {
        (void)ReplaceFileAttributes; (void)AllocationSize;
        auto* session = reinterpret_cast<WinFspMountSession*>(FileSystem->UserContext);
        auto* ctx = reinterpret_cast<NtfsFileContext*>(FileContext);
        if (!session || !ctx || !session->fs_) return STATUS_ACCESS_DENIED;
        if (ctx->isDirectory) return STATUS_FILE_IS_A_DIRECTORY;

        std::wstring basePath = ctx->getBasePath();
        auto st = session->fs_->setStreamSize(basePath, ctx->streamName, 0);
        if (!IsSuccess(st)) return STATUS_ACCESS_DENIED;
        if (ctx->streamName.empty() && FileAttributes != 0 && FileAttributes != INVALID_FILE_ATTRIBUTES) {
            session->fs_->setFileAttributes(basePath, FileAttributes);
        }
        session->populateFileInfo(basePath, ctx->streamName, FileInfo);
        return STATUS_SUCCESS;
    }

    static VOID CbClose(FSP_FILE_SYSTEM* FileSystem, PVOID FileContext) {
        (void)FileSystem;
        auto* ctx = reinterpret_cast<NtfsFileContext*>(FileContext);
        delete ctx;
    }

    static VOID CbCleanup(FSP_FILE_SYSTEM* FileSystem, PVOID FileContext, PWSTR FileName, ULONG Flags) {
        (void)FileName; (void)Flags;
        auto* session = reinterpret_cast<WinFspMountSession*>(FileSystem->UserContext);
        auto* ctx = reinterpret_cast<NtfsFileContext*>(FileContext);
        if (!session || !ctx || !session->fs_) return;

        if (ctx->deleteOnClose) {
            std::wstring basePath = ctx->getBasePath();
            if (ctx->isDirectory) {
                session->fs_->removeDirectory(basePath);
            } else if (!ctx->streamName.empty()) {
                session->fs_->deleteStream(basePath, ctx->streamName);
            } else {
                session->fs_->deleteFile(basePath);
            }
        }
    }

    static NTSTATUS CbFlush(FSP_FILE_SYSTEM* FileSystem, PVOID FileContext, FSP_FSCTL_FILE_INFO* FileInfo) {
        auto* session = reinterpret_cast<WinFspMountSession*>(FileSystem->UserContext);
        if (!session || !session->fs_) return STATUS_ACCESS_DENIED;
        if (auto dev = session->fs_->getDevice()) {
            dev->flush();
        }
        if (FileContext && FileInfo) {
            auto* ctx = reinterpret_cast<NtfsFileContext*>(FileContext);
            session->populateFileInfo(ctx->getBasePath(), ctx->streamName, FileInfo);
        }
        return STATUS_SUCCESS;
    }

    static NTSTATUS CbGetFileInfo(FSP_FILE_SYSTEM* FileSystem, PVOID FileContext, FSP_FSCTL_FILE_INFO* FileInfo) {
        auto* session = reinterpret_cast<WinFspMountSession*>(FileSystem->UserContext);
        auto* ctx = reinterpret_cast<NtfsFileContext*>(FileContext);
        if (!session || !ctx || !session->fs_) return STATUS_ACCESS_DENIED;

        session->populateFileInfo(ctx->getBasePath(), ctx->streamName, FileInfo);
        return STATUS_SUCCESS;
    }

    static NTSTATUS CbRead(FSP_FILE_SYSTEM* FileSystem, PVOID FileContext, PVOID Buffer, UINT64 Offset, ULONG Length, PULONG PBytesTransferred) {
        auto* session = reinterpret_cast<WinFspMountSession*>(FileSystem->UserContext);
        auto* ctx = reinterpret_cast<NtfsFileContext*>(FileContext);
        if (!session || !ctx || !session->fs_) return STATUS_ACCESS_DENIED;
        if (ctx->isDirectory) return STATUS_FILE_IS_A_DIRECTORY;
        if (PBytesTransferred) *PBytesTransferred = 0;

        std::wstring basePath = ctx->getBasePath();
        NtfsFileRecord rec;
        if (!session->fs_->getFileRecord(basePath, rec)) {
            return STATUS_OBJECT_NAME_NOT_FOUND;
        }
        uint64_t curSize = 0;
        if (ctx->streamName.empty()) {
            curSize = rec.fileSize;
        } else {
            auto sIt = rec.alternateStreams.find(ctx->streamName);
            if (sIt == rec.alternateStreams.end()) return STATUS_OBJECT_NAME_NOT_FOUND;
            curSize = sIt->second.size();
        }
        if (Offset >= curSize) {
            return STATUS_END_OF_FILE;
        }
        if (Length == 0) {
            return STATUS_SUCCESS;
        }

        size_t bytesRead = 0;
        std::span<uint8_t> dst(reinterpret_cast<uint8_t*>(Buffer), Length);
        auto st = session->fs_->readFile(basePath, ctx->streamName, Offset, dst, bytesRead);

        if (!IsSuccess(st)) {
            if (st == Status::NoSuchFile) return STATUS_OBJECT_NAME_NOT_FOUND;
            return STATUS_ACCESS_DENIED;
        }
        if (bytesRead == 0) {
            return STATUS_END_OF_FILE;
        }

        if (PBytesTransferred) *PBytesTransferred = static_cast<ULONG>(bytesRead);
        return STATUS_SUCCESS;
    }

    static NTSTATUS CbWrite(FSP_FILE_SYSTEM* FileSystem, PVOID FileContext, PVOID Buffer, UINT64 Offset, ULONG Length, BOOLEAN WriteToEndOfFile, BOOLEAN ConstrainedIo, PULONG PBytesTransferred, FSP_FSCTL_FILE_INFO* FileInfo) {
        auto* session = reinterpret_cast<WinFspMountSession*>(FileSystem->UserContext);
        auto* ctx = reinterpret_cast<NtfsFileContext*>(FileContext);
        if (!session || !ctx || !session->fs_) return STATUS_ACCESS_DENIED;
        if (ctx->isDirectory) return STATUS_FILE_IS_A_DIRECTORY;
        if (PBytesTransferred) *PBytesTransferred = 0;

        std::wstring basePath = ctx->getBasePath();
        uint64_t curSize = 0;
        NtfsFileRecord rec;
        if (session->fs_->getFileRecord(basePath, rec)) {
            if (ctx->streamName.empty()) {
                curSize = rec.fileSize;
            } else {
                auto sIt = rec.alternateStreams.find(ctx->streamName);
                curSize = (sIt != rec.alternateStreams.end()) ? sIt->second.size() : 0;
            }
        }

        uint64_t targetOffset = Offset;
        ULONG writeLen = Length;
        if (WriteToEndOfFile) {
            targetOffset = curSize;
        }

        if (ConstrainedIo) {
            if (targetOffset >= curSize) {
                session->populateFileInfo(basePath, ctx->streamName, FileInfo);
                return STATUS_SUCCESS;
            }
            const uint64_t maxRemaining = curSize - targetOffset;
            if (static_cast<uint64_t>(writeLen) > maxRemaining) {
                writeLen = static_cast<ULONG>(maxRemaining);
            }
        }

        if (writeLen == 0) {
            session->populateFileInfo(basePath, ctx->streamName, FileInfo);
            return STATUS_SUCCESS;
        }

        size_t bytesWritten = 0;
        std::span<const uint8_t> src(reinterpret_cast<const uint8_t*>(Buffer), writeLen);
        auto st = session->fs_->writeFile(basePath, ctx->streamName, targetOffset, src, bytesWritten);

        if (st == Status::InvalidParameter) return STATUS_INVALID_PARAMETER;
        if (!IsSuccess(st)) return STATUS_ACCESS_DENIED;

        if (PBytesTransferred) *PBytesTransferred = static_cast<ULONG>(bytesWritten);
        session->populateFileInfo(basePath, ctx->streamName, FileInfo);
        return STATUS_SUCCESS;
    }

    static NTSTATUS CbSetFileSize(FSP_FILE_SYSTEM* FileSystem, PVOID FileContext, UINT64 NewSize, BOOLEAN SetAllocationSize, FSP_FSCTL_FILE_INFO* FileInfo) {
        (void)SetAllocationSize;
        auto* session = reinterpret_cast<WinFspMountSession*>(FileSystem->UserContext);
        auto* ctx = reinterpret_cast<NtfsFileContext*>(FileContext);
        if (!session || !ctx || !session->fs_) return STATUS_ACCESS_DENIED;
        if (ctx->isDirectory) return STATUS_FILE_IS_A_DIRECTORY;

        std::wstring basePath = ctx->getBasePath();
        auto st = session->fs_->setStreamSize(basePath, ctx->streamName, NewSize);
        if (st == Status::NoSuchFile) return STATUS_OBJECT_NAME_NOT_FOUND;
        if (st == Status::InvalidParameter) return STATUS_INVALID_PARAMETER;
        if (!IsSuccess(st)) return STATUS_ACCESS_DENIED;

        session->populateFileInfo(basePath, ctx->streamName, FileInfo);
        return STATUS_SUCCESS;
    }

    static NTSTATUS CbSetBasicInfo(FSP_FILE_SYSTEM* FileSystem, PVOID FileContext, UINT32 FileAttributes, UINT64 CreationTime, UINT64 LastAccessTime, UINT64 LastWriteTime, UINT64 ChangeTime, FSP_FSCTL_FILE_INFO* FileInfo) {
        (void)CreationTime; (void)LastAccessTime; (void)LastWriteTime; (void)ChangeTime;
        auto* session = reinterpret_cast<WinFspMountSession*>(FileSystem->UserContext);
        auto* ctx = reinterpret_cast<NtfsFileContext*>(FileContext);
        if (!session || !ctx || !session->fs_) return STATUS_ACCESS_DENIED;

        std::wstring basePath = ctx->getBasePath();
        if (FileAttributes != 0 && FileAttributes != INVALID_FILE_ATTRIBUTES) {
            session->fs_->setFileAttributes(basePath, FileAttributes);
        }

        session->populateFileInfo(basePath, ctx->streamName, FileInfo);
        return STATUS_SUCCESS;
    }

    static NTSTATUS CbCanDelete(FSP_FILE_SYSTEM* FileSystem, PVOID FileContext, PWSTR FileName) {
        (void)FileName;
        auto* session = reinterpret_cast<WinFspMountSession*>(FileSystem->UserContext);
        auto* ctx = reinterpret_cast<NtfsFileContext*>(FileContext);
        if (!session || !ctx || !session->fs_) return STATUS_ACCESS_DENIED;

        std::wstring basePath = ctx->getBasePath();
        if (basePath == L"\\") return STATUS_ACCESS_DENIED;

        if (ctx->isDirectory) {
            std::vector<NtfsFileRecord> children;
            if (session->fs_->listDirectory(basePath, children) && !children.empty()) {
                return STATUS_DIRECTORY_NOT_EMPTY;
            }
        }
        return STATUS_SUCCESS;
    }

    static NTSTATUS CbRename(FSP_FILE_SYSTEM* FileSystem, PVOID FileContext, PWSTR FileName, PWSTR NewFileName, BOOLEAN ReplaceIfExists) {
        (void)FileName;
        auto* session = reinterpret_cast<WinFspMountSession*>(FileSystem->UserContext);
        auto* ctx = reinterpret_cast<NtfsFileContext*>(FileContext);
        if (!session || !ctx || !session->fs_) return STATUS_ACCESS_DENIED;

        std::wstring oldBase = ctx->getBasePath();
        std::wstring newBase, newStream;
        splitPathAndStream(NewFileName ? NewFileName : L"", newBase, newStream);

        auto st = session->fs_->renameFile(oldBase, newBase, ReplaceIfExists != 0);
        if (!IsSuccess(st)) {
            if (st == Status::ObjectNameCollision) return STATUS_OBJECT_NAME_COLLISION;
            if (st == Status::FileIsADirectory) return STATUS_FILE_IS_A_DIRECTORY;
            if (st == Status::InvalidParameter) return STATUS_INVALID_PARAMETER;
            return STATUS_ACCESS_DENIED;
        }

        ctx->setBasePath(newBase);
        return STATUS_SUCCESS;
    }

    static NTSTATUS CbSetDelete(FSP_FILE_SYSTEM* FileSystem, PVOID FileContext, PWSTR FileName, BOOLEAN DeleteFile) {
        auto* ctx = reinterpret_cast<NtfsFileContext*>(FileContext);
        if (!ctx) return STATUS_ACCESS_DENIED;
        if (DeleteFile != 0) {
            NTSTATUS canSt = CbCanDelete(FileSystem, FileContext, FileName);
            if (canSt != STATUS_SUCCESS) return canSt;
        }
        ctx->deleteOnClose = (DeleteFile != 0);
        return STATUS_SUCCESS;
    }

    static NTSTATUS CbReadDirectory(FSP_FILE_SYSTEM* FileSystem, PVOID FileContext, PWSTR Pattern, PWSTR Marker, PVOID Buffer, ULONG Length, PULONG PBytesTransferred) {
        (void)Pattern;
        auto* session = reinterpret_cast<WinFspMountSession*>(FileSystem->UserContext);
        auto* ctx = reinterpret_cast<NtfsFileContext*>(FileContext);
        if (!session || !ctx || !session->fs_) return STATUS_ACCESS_DENIED;
        if (!ctx->isDirectory) return STATUS_NOT_A_DIRECTORY;

        PFN_FspFileSystemAddDirInfo addDirInfo = session->customAddDirInfo_;
        if (!addDirInfo) {
            addDirInfo = WinFspApi::Get().getAddDirInfoFn();
        }
        if (!addDirInfo) return STATUS_ACCESS_DENIED;

        if (PBytesTransferred) *PBytesTransferred = 0;

        std::wstring basePath = ctx->getBasePath();
        std::vector<NtfsFileRecord> children;
        if (!session->fs_->listDirectory(basePath, children) && basePath != L"\\") {
            return STATUS_OBJECT_NAME_NOT_FOUND;
        }

        struct DirEntry {
            std::wstring name;
            NtfsFileRecord rec;
        };
        std::vector<DirEntry> entries;

        DirEntry dot;
        dot.name = L".";
        dot.rec.flags = MFT_RECORD_DIRECTORY;
        dot.rec.attributes = FILE_ATTRIBUTE_DIRECTORY;
        entries.push_back(dot);

        DirEntry dotdot;
        dotdot.name = L"..";
        dotdot.rec.flags = MFT_RECORD_DIRECTORY;
        dotdot.rec.attributes = FILE_ATTRIBUTE_DIRECTORY;
        entries.push_back(dotdot);

        for (auto& c : children) {
            size_t slash = c.fileName.find_last_of(L'\\');
            std::wstring base = (slash != std::wstring::npos) ? c.fileName.substr(slash + 1) : c.fileName;
            DirEntry de;
            de.name = std::move(base);
            de.rec = std::move(c);
            entries.push_back(std::move(de));
        }

        // Marker pagination
        size_t startIdx = 0;
        if (Marker && Marker[0]) {
            std::wstring wMarker(Marker);
            for (size_t i = 0; i < entries.size(); ++i) {
                if (entries[i].name == wMarker) {
                    startIdx = i + 1;
                    break;
                }
            }
        }

        const uint64_t cs = session->fs_->getClusterSize() ? static_cast<uint64_t>(session->fs_->getClusterSize()) : 4096ULL;
        std::vector<uint8_t> dirBuf;
        bool reachedEnd = true;
        for (size_t i = startIdx; i < entries.size(); ++i) {
            const auto& ent = entries[i];
            const size_t nameBytes = ent.name.size() * sizeof(WCHAR);
            const size_t recSize = offsetof(FSP_FSCTL_DIR_INFO, FileNameBuf) + nameBytes;
            if (recSize > UINT16_MAX) {
                continue;
            }
            const size_t allocSize = (std::max)(sizeof(FSP_FSCTL_DIR_INFO), recSize + sizeof(WCHAR));
            if (dirBuf.size() < allocSize) {
                dirBuf.resize(allocSize);
            }
            std::memset(dirBuf.data(), 0, allocSize);

            auto* pDirInfo = reinterpret_cast<FSP_FSCTL_DIR_INFO*>(dirBuf.data());
            pDirInfo->Size = static_cast<UINT16>(recSize);
            pDirInfo->FileInfo.FileAttributes = ent.rec.attributes;
            if (ent.rec.flags & MFT_RECORD_DIRECTORY) pDirInfo->FileInfo.FileAttributes |= FILE_ATTRIBUTE_DIRECTORY;
            pDirInfo->FileInfo.FileSize = ent.rec.fileSize;
            pDirInfo->FileInfo.AllocationSize = ent.rec.fileSize ? ((((ent.rec.fileSize - 1) / cs) + 1) * cs) : 0;
            pDirInfo->FileInfo.CreationTime = 133400000000000000ULL;
            pDirInfo->FileInfo.LastAccessTime = 133400000000000000ULL;
            pDirInfo->FileInfo.LastWriteTime = 133400000000000000ULL;
            pDirInfo->FileInfo.ChangeTime = 133400000000000000ULL;
            pDirInfo->FileInfo.IndexNumber = ent.rec.recordNumber ? ent.rec.recordNumber : 5;
            pDirInfo->FileInfo.HardLinks = 1;

            if (nameBytes > 0) {
                std::memcpy(pDirInfo->FileNameBuf, ent.name.c_str(), nameBytes);
            }

            if (!addDirInfo(pDirInfo, Buffer, Length, PBytesTransferred)) {
                reachedEnd = false;
                break;
            }
        }

        if (reachedEnd) {
            addDirInfo(nullptr, Buffer, Length, PBytesTransferred);
        }

        return STATUS_SUCCESS;
    }

private:
    bool mounted_{false};
    std::wstring mountPoint_;
    std::shared_ptr<NtfsFileSystem> fs_;
    FSP_FILE_SYSTEM_INTERFACE iface_{};
    FSP_FILE_SYSTEM* fileSystem_{nullptr};
    PFN_FspFileSystemAddDirInfo customAddDirInfo_{nullptr};
};

} // namespace titanntfs
#endif
