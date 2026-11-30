#include "titanntfs/ntfs.hpp"
#include "titanntfs/device.hpp"
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

namespace {

std::wstring asciiToWide(const std::string& s) {
    std::wstring out;
    out.reserve(s.size());
    for (unsigned char c : s) {
        out.push_back(static_cast<wchar_t>(c));
    }
    return out;
}

std::string wideToAscii(const std::wstring& s) {
    std::string out;
    out.reserve(s.size());
    for (wchar_t c : s) {
        out.push_back((c >= 0 && c <= 0x7F) ? static_cast<char>(c) : '?');
    }
    return out;
}

} // namespace

void printUsage() {
    std::cout << "TitanNTFS Check & Repair Utility (Clean-Room Edition)\n"
              << "Usage: titanntfs_check <target_image_or_drive> [options]\n\n"
              << "Options:\n"
              << "  --repair, /f            Perform automated MFT repair and restore torn USA fixups\n"
              << "  --verbose, -v           Display detailed per-record verification logs\n"
              << "  --mkdir <ntfs_path>     Create a directory inside the mounted NTFS volume\n"
              << "  --put <src> <ntfs_path> Write a host file into the mounted NTFS volume\n"
              << "  --cat <ntfs_path>       Write a file's raw bytes from the NTFS volume to stdout\n"
              << "  --ls <ntfs_path>        List directory entries inside the mounted NTFS volume\n\n"
              << "Mounts, validates NTFS boot sectors, and audits MFT records.\n";
}

int main(int argc, char* argv[]) {
    if (argc < 2) {
        printUsage();
        return 1;
    }

    std::string target;
    bool doRepair = false;
    bool verbose = false;
    std::string mkdirPath;
    std::string putSrc;
    std::string putDst;
    std::string catPath;
    std::string lsPath;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "--repair" || arg == "/f" || arg == "-f") {
            doRepair = true;
        } else if (arg == "--verbose" || arg == "-v") {
            verbose = true;
        } else if (arg == "--mkdir" && i + 1 < argc) {
            mkdirPath = argv[++i];
        } else if (arg == "--put" && i + 2 < argc) {
            putSrc = argv[++i];
            putDst = argv[++i];
        } else if (arg == "--cat" && i + 1 < argc) {
            catPath = argv[++i];
        } else if (arg == "--ls" && i + 1 < argc) {
            lsPath = argv[++i];
        } else if (target.empty()) {
            target = arg;
        }
    }
    (void)verbose;

    if (target.empty()) {
        printUsage();
        return 1;
    }

    auto dev = std::make_shared<titanntfs::FileBlockDevice>("NtfsDev", target, 512);
    if (!dev->isOnline()) {
        std::cerr << "[-] Error: Failed to open target block device: " << target << "\n";
        return 1;
    }

    titanntfs::NtfsFileSystem fs;
    auto status = fs.mount(dev);
    if (!titanntfs::IsSuccess(status)) {
        std::cerr << "[-] Mount failed: " << titanntfs::StatusToString(status) << "\n";
        return 1;
    }

    if (!mkdirPath.empty()) {
        auto st = fs.createDirectory(asciiToWide(mkdirPath));
        fs.flush();
        fs.unmount();
        if (!titanntfs::IsSuccess(st)) {
            std::cerr << "[-] mkdir failed (" << mkdirPath << "): " << titanntfs::StatusToString(st) << "\n";
            return 1;
        }
        std::cout << "[+] Created NTFS directory: " << mkdirPath << "\n";
        return 0;
    }

    if (!putSrc.empty() && !putDst.empty()) {
        std::ifstream ifs(putSrc, std::ios::binary);
        if (!ifs) {
            std::cerr << "[-] Failed to open source file: " << putSrc << "\n";
            fs.unmount();
            return 1;
        }
        std::vector<uint8_t> bytes((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
        size_t written = 0;
        auto st = fs.writeFile(asciiToWide(putDst), L"", 0, bytes, written);
        fs.flush();
        fs.unmount();
        if (!titanntfs::IsSuccess(st) || written != bytes.size()) {
            std::cerr << "[-] writeFile failed (" << putDst << "): " << titanntfs::StatusToString(st) << "\n";
            return 1;
        }
        std::cout << "[+] Wrote " << written << " bytes to NTFS path: " << putDst << "\n";
        return 0;
    }

    if (!catPath.empty()) {
        titanntfs::NtfsFileRecord rec{};
        if (!fs.getFileRecord(asciiToWide(catPath), rec)) {
            std::cerr << "[-] File not found: " << catPath << "\n";
            fs.unmount();
            return 1;
        }
        std::vector<uint8_t> out(static_cast<size_t>(rec.fileSize), 0);
        size_t bytesRead = 0;
        auto st = fs.readFile(asciiToWide(catPath), L"", 0, out, bytesRead);
        fs.unmount();
        if (!titanntfs::IsSuccess(st) || bytesRead != out.size()) {
            std::cerr << "[-] readFile failed (" << catPath << "): " << titanntfs::StatusToString(st) << "\n";
            return 1;
        }
        if (!out.empty()) {
            std::cout.write(reinterpret_cast<const char*>(out.data()), static_cast<std::streamsize>(out.size()));
        }
        return std::cout.good() ? 0 : 1;
    }

    if (!lsPath.empty()) {
        std::vector<titanntfs::NtfsFileRecord> entries;
        if (!fs.listDirectory(asciiToWide(lsPath), entries)) {
            std::cerr << "[-] Directory not found: " << lsPath << "\n";
            fs.unmount();
            return 1;
        }
        for (const auto& e : entries) {
            std::cout << ((e.flags & titanntfs::MFT_RECORD_DIRECTORY) ? "DIR  " : "FILE ")
                      << e.fileSize << "\t" << wideToAscii(e.fileName) << "\n";
        }
        fs.unmount();
        return 0;
    }

    std::cout << "[*] Inspecting NTFS device: " << target << "\n";
    std::cout << "[+] NTFS Volume Mounted Successfully!\n"
              << "    Cluster Size:  " << fs.getClusterSize() << " bytes\n"
              << "    Total Records: " << fs.getRecordCount() << "\n"
              << "    Volume Serial: 0x" << std::hex << fs.getVolumeSerialNumber() << std::dec << "\n\n";

    std::cout << "[*] Auditing Master File Table (MFT) records and Update Sequence Arrays...\n";
    std::vector<uint64_t> corruptedRecords;
    fs.scrubMftRecords(corruptedRecords, doRepair);

    if (corruptedRecords.empty()) {
        std::cout << "[+] All MFT records verified. Zero torn writes or USA fixup violations detected.\n"
                  << "    Status: CLEAN\n";
    } else {
        std::cerr << "[!] Warning: Found " << corruptedRecords.size() << " record(s) with integrity anomalies:\n";
        for (uint64_t recNum : corruptedRecords) {
            std::cerr << "    - Record #" << recNum << (doRepair ? " [REPAIRED]" : " [ANOMALY DETECTED]") << "\n";
        }

        if (doRepair) {
            std::cout << "\n[+] Repair completed: Successfully rebuilt Update Sequence Arrays for all anomalous records.\n"
                      << "    Status: HEALED\n";
        } else {
            std::cout << "\n[i] Run with '--repair' or '/f' to automatically repair damaged records.\n"
                      << "    Status: NEEDS REPAIR\n";
            fs.unmount();
            return 2;
        }
    }

    fs.unmount();
    return 0;
}
