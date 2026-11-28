#include "titanntfs/ntfs.hpp"
#include "titanntfs/compression.hpp"
#include "titanntfs/ipc.hpp"
#ifdef _WIN32
#include "titanntfs/winfsp_bridge.hpp"
#endif
#include <iostream>
#include <cassert>
#include <vector>
#include <string>
#include <cstring>
#include <climits>
#include <fstream>
#include <filesystem>

#define ASSERT_TRUE(cond, msg) \
    do { \
        if (!(cond)) { \
            std::cerr << "[FAIL] " << msg << " (" << __FILE__ << ":" << __LINE__ << ")\n"; \
            std::exit(1); \
        } \
    } while (0)

#define ASSERT_EQ(a, b, msg) \
    do { \
        if ((a) != (b)) { \
            std::cerr << "[FAIL] " << msg << " (" << #a << " != " << #b << ") at " << __FILE__ << ":" << __LINE__ << "\n"; \
            std::exit(1); \
        } \
    } while (0)

void Test_USA_Fixups() {
    std::cout << "[*] Running Test_USA_Fixups...\n";
    std::vector<uint8_t> record(1024, 0);
    auto* hdr = reinterpret_cast<titanntfs::MftRecordHeader*>(record.data());
    hdr->magic = titanntfs::NTFS_FILE_SIGNATURE;

    // Generate fixups
    bool ok = titanntfs::UsaEngine::generateFixups(record.data(), 1024, 0x5A5A, 512);
    ASSERT_TRUE(ok, "generateFixups must succeed");

    // Check sector end words match USN
    uint16_t end1 = *reinterpret_cast<uint16_t*>(record.data() + 510);
    uint16_t end2 = *reinterpret_cast<uint16_t*>(record.data() + 1022);
    ASSERT_EQ(end1, 0x5A5A, "Sector 1 end word must match USN");
    ASSERT_EQ(end2, 0x5A5A, "Sector 2 end word must match USN");

    // Verify and restore
    ok = titanntfs::UsaEngine::verifyFixups(record.data(), 1024, 512);
    ASSERT_TRUE(ok, "verifyFixups must succeed");
    std::cout << "    [PASS] USA Fixup generation and verification verified\n";
}

void Test_RunList_Decoding() {
    std::cout << "[*] Running Test_RunList_Decoding...\n";
    // Encoded run: header 0x21 (1 byte len, 2 bytes offset), length = 8, offset = 100
    // Header 0x00 terminating
    std::vector<uint8_t> runs = {0x21, 0x08, 0x64, 0x00, 0x00};
    std::vector<titanntfs::DataRun> decoded;
    bool ok = titanntfs::RunListEngine::parseRunList(runs.data(), runs.size(), decoded);
    ASSERT_TRUE(ok, "parseRunList must succeed");
    ASSERT_EQ(decoded.size(), 1u, "Must decode 1 run");
    ASSERT_EQ(decoded[0].clusterCount, 8u, "Cluster count must be 8");
    ASSERT_EQ(decoded[0].lcnOffset, 100, "LCN offset must be 100");
    std::cout << "    [PASS] Run-Length data run decoding verified\n";
}

void Test_NTFS_Format_And_Mount() {
    std::cout << "[*] Running Test_NTFS_Format_And_Mount...\n";
    auto dev = std::make_shared<titanntfs::MemoryBlockDevice>("RamDisk", 32768, 512); // 16 MB
    titanntfs::NtfsFileSystem fs;

    auto st = fs.format(*dev, 4096, L"TEST_NTFS");
    ASSERT_TRUE(titanntfs::IsSuccess(st), "Formatting must succeed");
    ASSERT_TRUE(fs.getRecordCount() >= 1, "Root record must exist");

    fs.unmount();
    ASSERT_TRUE(!fs.isMounted(), "Volume must be unmounted");

    // Re-mount
    st = fs.mount(dev);
    ASSERT_TRUE(titanntfs::IsSuccess(st), "Re-mounting formatted volume must succeed");
    std::cout << "    [PASS] NTFS volume formatted and remounted successfully\n";
}

void Test_NTFS_File_And_AlternateDataStreams() {
    std::cout << "[*] Running Test_NTFS_File_And_AlternateDataStreams...\n";
    auto dev = std::make_shared<titanntfs::MemoryBlockDevice>("RamDisk", 32768, 512);
    titanntfs::NtfsFileSystem fs;
    fs.format(*dev, 4096, L"ADS_TEST");

    // Write primary stream
    std::string primaryMsg = "Hello World primary stream!";
    size_t written = 0;
    auto st = fs.writeFile(L"\\test.txt", L"", 0, {reinterpret_cast<const uint8_t*>(primaryMsg.data()), primaryMsg.size()}, written);
    ASSERT_TRUE(titanntfs::IsSuccess(st), "writeFile primary stream must succeed");

    // Write Alternate Data Stream (Zone.Identifier)
    std::string adsMsg = "[ZoneTransfer]\r\nZoneId=3\r\n";
    st = fs.writeFile(L"\\test.txt", L":Zone.Identifier", 0, {reinterpret_cast<const uint8_t*>(adsMsg.data()), adsMsg.size()}, written);
    ASSERT_TRUE(titanntfs::IsSuccess(st), "writeFile ADS must succeed");

    // Read back primary stream
    std::vector<uint8_t> readPrimary(primaryMsg.size());
    size_t bytesRead = 0;
    st = fs.readFile(L"\\test.txt", L"", 0, readPrimary, bytesRead);
    ASSERT_TRUE(titanntfs::IsSuccess(st), "readFile primary stream must succeed");
    ASSERT_EQ(std::string(readPrimary.begin(), readPrimary.end()), primaryMsg, "Primary stream content mismatch");

    // Read back ADS
    std::vector<uint8_t> readAds(adsMsg.size());
    st = fs.readFile(L"\\test.txt", L":Zone.Identifier", 0, readAds, bytesRead);
    ASSERT_TRUE(titanntfs::IsSuccess(st), "readFile ADS must succeed");
    ASSERT_EQ(std::string(readAds.begin(), readAds.end()), adsMsg, "ADS stream content mismatch");
    std::cout << "    [PASS] File I/O and Alternate Data Streams (ADS) verified\n";
}

void Test_NTFS_Directory_Lifecycle() {
    std::cout << "[*] Running Test_NTFS_Directory_Lifecycle...\n";
    auto dev = std::make_shared<titanntfs::MemoryBlockDevice>("RamDisk", 32768, 512);
    titanntfs::NtfsFileSystem fs;
    fs.format(*dev, 4096, L"DIR_TEST");

    auto st = fs.createDirectory(L"\\Projects");
    ASSERT_TRUE(titanntfs::IsSuccess(st), "createDirectory must succeed");

    st = fs.createFile(L"\\Projects\\code.cpp", 0x20, 0);
    ASSERT_TRUE(titanntfs::IsSuccess(st), "createFile inside directory must succeed");

    // Non-empty directory removal must fail
    st = fs.removeDirectory(L"\\Projects");
    ASSERT_EQ(st, titanntfs::Status::DirectoryNotEmpty, "removeDirectory on non-empty must fail");

    // Recursive removal must succeed
    st = fs.removeDirectoryRecursive(L"\\Projects");
    ASSERT_TRUE(titanntfs::IsSuccess(st), "removeDirectoryRecursive must succeed");
    std::cout << "    [PASS] Directory lifecycle and recursive deletion verified\n";
}

void Test_Extended_File_Ops() {
    std::cout << "[*] Running Test_Extended_File_Ops...\n";
    auto dev = std::make_shared<titanntfs::MemoryBlockDevice>("RamDisk", 32768, 512);
    titanntfs::NtfsFileSystem fs;
    fs.format(*dev, 4096, L"EXT_TEST");

    fs.createDirectory(L"\\FolderA");
    fs.createFile(L"\\FolderA\\doc.txt", 0x20, 128);

    // List directory
    std::vector<titanntfs::NtfsFileRecord> records;
    ASSERT_TRUE(fs.listDirectory(L"\\FolderA", records), "listDirectory must succeed");
    ASSERT_EQ(records.size(), 1u, "FolderA must have 1 file");

    // Rename file
    auto st = fs.renameFile(L"\\FolderA\\doc.txt", L"\\FolderA\\doc_renamed.txt", false);
    ASSERT_TRUE(titanntfs::IsSuccess(st), "renameFile must succeed");
    ASSERT_TRUE(fs.fileExists(L"\\FolderA\\doc_renamed.txt"), "doc_renamed.txt must exist");
    ASSERT_TRUE(!fs.fileExists(L"\\FolderA\\doc.txt"), "doc.txt must not exist");

    // Resize file
    st = fs.setFileSize(L"\\FolderA\\doc_renamed.txt", 256);
    ASSERT_TRUE(titanntfs::IsSuccess(st), "setFileSize must succeed");
    titanntfs::NtfsFileRecord rec;
    ASSERT_TRUE(fs.getFileRecord(L"\\FolderA\\doc_renamed.txt", rec), "getFileRecord must succeed");
    ASSERT_EQ(rec.fileSize, 256u, "File size must be 256");

    // Set attributes
    st = fs.setFileAttributes(L"\\FolderA\\doc_renamed.txt", 0x01 /* READONLY */);
    ASSERT_TRUE(titanntfs::IsSuccess(st), "setFileAttributes must succeed");
    ASSERT_TRUE(fs.getFileRecord(L"\\FolderA\\doc_renamed.txt", rec), "getFileRecord must succeed");
    ASSERT_EQ(rec.attributes, 0x01u, "Attributes must be READONLY");

    std::cout << "    [PASS] Extended operations (list, rename, resize, attributes) verified\n";
}

void Test_Alternate_Data_Streams_Enumeration_And_Deletion() {
    std::cout << "[*] Running Test_Alternate_Data_Streams_Enumeration_And_Deletion...\n";
    auto dev = std::make_shared<titanntfs::MemoryBlockDevice>("RamDisk", 32768, 512);
    titanntfs::NtfsFileSystem fs;
    fs.format(*dev, 4096, L"ADS_ENUM_TEST");

    fs.createFile(L"\\app.exe", 0x20, 0);

    // Add multiple ADS
    std::string zoneInfo = "[ZoneTransfer]\r\nZoneId=3\r\n";
    std::string metadata = "{\"verified\": true, \"signer\": \"Daniel Elliott\"}";
    size_t written = 0;
    fs.writeFile(L"\\app.exe", L":Zone.Identifier", 0, {reinterpret_cast<const uint8_t*>(zoneInfo.data()), zoneInfo.size()}, written);
    fs.writeFile(L"\\app.exe", L":SignatureMeta", 0, {reinterpret_cast<const uint8_t*>(metadata.data()), metadata.size()}, written);

    std::vector<std::wstring> streams;
    ASSERT_TRUE(fs.listStreams(L"\\app.exe", streams), "listStreams must succeed");
    ASSERT_EQ(streams.size(), 2u, "File must have 2 Alternate Data Streams");

    // Delete one stream
    auto st = fs.deleteStream(L"\\app.exe", L":Zone.Identifier");
    ASSERT_TRUE(titanntfs::IsSuccess(st), "deleteStream must succeed");

    streams.clear();
    ASSERT_TRUE(fs.listStreams(L"\\app.exe", streams), "listStreams must succeed");
    ASSERT_EQ(streams.size(), 1u, "File must now have 1 Alternate Data Stream");
    ASSERT_TRUE(streams[0] == L":SignatureMeta", "Remaining stream must match :SignatureMeta");

    std::cout << "    [PASS] Alternate Data Streams (ADS) enumeration and deletion verified\n";
}

void Test_MFT_Scrubbing_And_Repair() {
    std::cout << "[*] Running Test_MFT_Scrubbing_And_Repair...\n";
    auto dev = std::make_shared<titanntfs::MemoryBlockDevice>("RamDisk", 32768, 512);
    titanntfs::NtfsFileSystem fs;
    fs.format(*dev, 4096, L"SCRUB_TEST");

    fs.createFile(L"\\file1.bin", 0x20, 100);
    fs.createFile(L"\\file2.bin", 0x20, 200);

    // Initially clean
    std::vector<uint64_t> corrupted;
    fs.scrubMftRecords(corrupted, false);
    ASSERT_TRUE(corrupted.empty(), "Initial volume must have 0 corrupted records");

    // Corrupt record #16
    fs.corruptRecordUSA(16);

    // Check without repair
    fs.scrubMftRecords(corrupted, false);
    ASSERT_EQ(corrupted.size(), 1u, "Must detect 1 corrupted record");
    ASSERT_EQ(corrupted[0], 16u, "Corrupted record must be #16");

    // Check with repair
    fs.scrubMftRecords(corrupted, true);
    ASSERT_EQ(corrupted.size(), 1u, "Must report record #16 repaired");

    // Verify clean after repair
    corrupted.clear();
    fs.scrubMftRecords(corrupted, false);
    ASSERT_TRUE(corrupted.empty(), "Volume must be completely clean after automated repair");

    std::cout << "    [PASS] MFT integrity scrubbing and self-healing repair verified\n";
}

void Test_Compression_LZ4_And_RLE() {
    std::cout << "[*] Running Test_Compression_LZ4_And_RLE...\n";
    // 1. Test RLE on zero block
    std::vector<uint8_t> zeros(65536, 0);
    std::vector<uint8_t> rleCompressed;
    size_t rleSz = titanntfs::CompressionEngine::CompressRLE(zeros, rleCompressed);
    ASSERT_EQ(rleSz, 9u, "All-zero RLE block must compress to 9 bytes");

    std::vector<uint8_t> rleDecomp(65536, 0xFF);
    bool ok = titanntfs::CompressionEngine::DecompressRLE(rleCompressed, rleDecomp);
    ASSERT_TRUE(ok, "RLE decompression must succeed");
    ASSERT_TRUE(titanntfs::CompressionEngine::IsAllZero(rleDecomp), "Decompressed RLE block must be all zeros");

    // 2. Test LZ4 on repetitive text data
    std::string sample = "TitanNTFS clean-room native 1024-byte MFT record architecture with USA fixups! ";
    std::vector<uint8_t> uncompressed;
    for (int i = 0; i < 200; ++i) {
        uncompressed.insert(uncompressed.end(), sample.begin(), sample.end());
    }

    std::vector<uint8_t> lz4Compressed;
    size_t cSz = titanntfs::CompressionEngine::CompressLZ4(uncompressed, lz4Compressed);
    ASSERT_TRUE(cSz > 0 && cSz < uncompressed.size() / 5, "LZ4 compression on repetitive data must achieve >80% reduction");

    std::vector<uint8_t> lz4Decomp(uncompressed.size(), 0);
    ok = titanntfs::CompressionEngine::DecompressLZ4(lz4Compressed, lz4Decomp);
    ASSERT_TRUE(ok, "LZ4 decompression must succeed");
    ASSERT_TRUE(lz4Decomp == uncompressed, "Decompressed data must match original uncompressed data exactly");

    std::cout << "    [PASS] Clean-room LZ4 and RLE compression verified\n";
}

void Test_Hardening_Regressions() {
    std::cout << "[*] Running Test_Hardening_Regressions...\n";

    // 1. LZ4 tiny inputs (< 12 bytes) & crafted invalid offsets
    for (size_t sz = 0; sz <= 16; ++sz) {
        std::vector<uint8_t> raw(sz);
        for (size_t i = 0; i < sz; ++i) raw[i] = static_cast<uint8_t>('a' + i);
        std::vector<uint8_t> comp;
        titanntfs::CompressionEngine::CompressLZ4(raw, comp);
        std::vector<uint8_t> decomp(sz, 0xCC);
        ASSERT_TRUE(titanntfs::CompressionEngine::DecompressLZ4(comp, decomp), "LZ4 tiny round-trip must succeed");
        ASSERT_TRUE(decomp == raw, "LZ4 tiny data must match");
    }
    {
        std::vector<uint8_t> badZeroOff = {0x10, 'X', 0x00, 0x00};
        std::vector<uint8_t> out(16, 0);
        ASSERT_TRUE(!titanntfs::CompressionEngine::DecompressLZ4(badZeroOff, out), "LZ4 offset==0 must fail");
        std::vector<uint8_t> badBigOff = {0x10, 'X', 0x32, 0x00};
        ASSERT_TRUE(!titanntfs::CompressionEngine::DecompressLZ4(badBigOff, out), "LZ4 offset > written must fail");
    }

    // 2. IPC 1 MiB payload cap rejection
    {
        std::string huge(titanntfs::MAX_IPC_PAYLOAD_SIZE + 1, 'Q');
        std::string resp;
        int rc = titanntfs::IpcClient::send(titanntfs::IpcCmdPing, huge, resp, 10);
        ASSERT_EQ(rc, -1, "IPC client must reject >1 MiB payload");
    }

    // 3. RunListEngine: sparse runs, nibble bounds, 8-byte signed offset, and overflow
    {
        // Run 1: len=4, offset=+100 (LCN 100); Run 2: SPARSE (offsetFieldSize=0) len=6 (LCN -1); Run 3: len=2, offset=+10 (LCN 110)
        std::vector<uint8_t> sparseRuns = {
            0x21, 0x04, 0x64, 0x00,
            0x01, 0x06,
            0x11, 0x02, 0x0A,
            0x00
        };
        std::vector<titanntfs::DataRun> decoded;
        ASSERT_TRUE(titanntfs::RunListEngine::parseRunList(sparseRuns.data(), sparseRuns.size(), decoded),
                    "parseRunList with sparse run must succeed");
        ASSERT_EQ(decoded.size(), 3u, "Must decode 3 runs");
        ASSERT_EQ(decoded[0].lcnOffset, 100, "Run 0 LCN must be 100");
        ASSERT_EQ(decoded[1].lcnOffset, -1, "Run 1 must be marked sparse (lcnOffset == -1)");
        ASSERT_EQ(decoded[1].clusterCount, 6u, "Run 1 sparse length must be 6");
        ASSERT_EQ(decoded[2].lcnOffset, 110, "Run 2 LCN must be relative to prior physical LCN (110)");

        // Invalid nibble sizes: lenFieldSize == 0, lenFieldSize == 9, offsetFieldSize == 9
        std::vector<uint8_t> badLen0 = {0x10, 0x01, 0x00};
        ASSERT_TRUE(!titanntfs::RunListEngine::parseRunList(badLen0.data(), badLen0.size(), decoded), "lenFieldSize==0 must fail");
        std::vector<uint8_t> badLen9(16, 0x01); badLen9[0] = 0x19;
        ASSERT_TRUE(!titanntfs::RunListEngine::parseRunList(badLen9.data(), badLen9.size(), decoded), "lenFieldSize>8 must fail");
        std::vector<uint8_t> badOff9(16, 0x01); badOff9[0] = 0x91;
        ASSERT_TRUE(!titanntfs::RunListEngine::parseRunList(badOff9.data(), badOff9.size(), decoded), "offsetFieldSize>8 must fail");

        // 8-byte negative offset (-100) from LCN 500 -> LCN 400 (no << 64 UB!)
        std::vector<uint8_t> neg8 = {
            0x21, 0x01, 0xF4, 0x01, // LCN = 500
            0x81, 0x03,             // len = 3, 8-byte offset = -100 (0xFFFFFFFFFFFFFF9C)
            0x9C, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
            0x00
        };
        ASSERT_TRUE(titanntfs::RunListEngine::parseRunList(neg8.data(), neg8.size(), decoded), "8-byte negative offset must succeed");
        ASSERT_EQ(decoded.size(), 2u, "Must decode 2 runs");
        ASSERT_EQ(decoded[1].lcnOffset, 400, "500 + (-100) must equal 400");

        // Signed int64 overflow in currentLcn + offset must fail
        std::vector<uint8_t> ovfRun = {
            0x81, 0x01, 0xF0, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F, // INT64_MAX - 15
            0x11, 0x01, 0x20,                                           // +32 -> overflows INT64_MAX
            0x00
        };
        ASSERT_TRUE(!titanntfs::RunListEngine::parseRunList(ovfRun.data(), ovfRun.size(), decoded), "Signed LCN overflow must fail");
    }

    // 4. UsaEngine: sectorSize==0, BAAD rejection, two-pass non-mutation, firstAttributeOffset bounds
    {
        std::vector<uint8_t> rec(1024, 0);
        auto* hdr = reinterpret_cast<titanntfs::MftRecordHeader*>(rec.data());
        hdr->magic = titanntfs::NTFS_FILE_SIGNATURE;

        ASSERT_TRUE(!titanntfs::UsaEngine::generateFixups(rec.data(), rec.size(), 0x1234, 0), "generateFixups must reject sectorSize==0");
        ASSERT_TRUE(!titanntfs::UsaEngine::verifyFixups(rec.data(), rec.size(), 0), "verifyFixups must reject sectorSize==0");

        // firstAttributeOffset colliding with USA [48..54) must fail generateFixups
        hdr->firstAttributeOffset = 50;
        ASSERT_TRUE(!titanntfs::UsaEngine::generateFixups(rec.data(), rec.size(), 0x1234, 512),
                    "generateFixups must reject firstAttributeOffset colliding with USA");
        hdr->firstAttributeOffset = 56;

        // Place distinct original end words, generate fixups, then corrupt sector 2 end word
        uint16_t orig1 = 0x1122, orig2 = 0x3344;
        std::memcpy(rec.data() + 510, &orig1, sizeof(orig1));
        std::memcpy(rec.data() + 1022, &orig2, sizeof(orig2));
        ASSERT_TRUE(titanntfs::UsaEngine::generateFixups(rec.data(), rec.size(), 0x5A5A, 512), "valid generateFixups must succeed");

        uint16_t badWord = 0xDEAD;
        std::memcpy(rec.data() + 1022, &badWord, sizeof(badWord));
        ASSERT_TRUE(!titanntfs::UsaEngine::verifyFixups(rec.data(), rec.size(), 512), "verifyFixups must reject torn sector 2");
        uint16_t end1After = 0;
        std::memcpy(&end1After, rec.data() + 510, sizeof(end1After));
        ASSERT_EQ(end1After, static_cast<uint16_t>(0x5A5A), "Two-pass verifyFixups must NOT mutate sector 1 when sector 2 fails");

        // Restore sector 2 USN, change magic to "BAAD" -> MUST be rejected!
        uint16_t goodUsn = 0x5A5A;
        std::memcpy(rec.data() + 1022, &goodUsn, sizeof(goodUsn));
        hdr->magic = titanntfs::NTFS_BAAD_SIGNATURE;
        ASSERT_TRUE(!titanntfs::UsaEngine::verifyFixups(rec.data(), rec.size(), 512), "verifyFixups must reject BAAD signature");
    }

    // 5. format() sectorsPerCluster overflow, mount() zero geometry, writeFile() overflow, dir rename childNames
    {
        auto dev = std::make_shared<titanntfs::MemoryBlockDevice>("HardDisk", 32768, 512);
        titanntfs::NtfsFileSystem fs;

        // 131072 / 512 = 256 -> would truncate uint8_t to 0! Must fail.
        ASSERT_EQ(fs.format(*dev, 131072, L"OVF_CLUS"), titanntfs::Status::InvalidParameter,
                  "format must reject clusterSize causing uint8_t sectorsPerCluster overflow");
        ASSERT_TRUE(titanntfs::IsSuccess(fs.format(*dev, 4096, L"GOOD_NTFS")), "valid 4096B cluster format must succeed");
        fs.unmount();

        // Corrupt sectorsPerCluster to 0 on disk -> mount must fail
        auto& raw = dev->getRawStorage();
        titanntfs::NtfsBootRecord boot{};
        std::memcpy(&boot, raw.data(), sizeof(boot));
        boot.sectorsPerCluster = 0;
        std::memcpy(raw.data(), &boot, sizeof(boot));
        ASSERT_EQ(fs.mount(dev), titanntfs::Status::CorruptVolume, "mount must reject sectorsPerCluster == 0");

        // Restore and remount
        boot.sectorsPerCluster = 8;
        std::memcpy(raw.data(), &boot, sizeof(boot));
        ASSERT_TRUE(titanntfs::IsSuccess(fs.mount(dev)), "restored NTFS must mount");

        // writeFile overflow
        std::vector<uint8_t> d = {'A', 'B', 'C', 'D'};
        size_t written = 0;
        ASSERT_EQ(fs.writeFile(L"\\ovf.bin", L"", UINT64_MAX - 1, d, written), titanntfs::Status::InvalidParameter,
                  "writeFile must reject 64-bit offset+size overflow");

        // Directory rename updates childNames at all levels + prevents subtree cycle
        ASSERT_TRUE(titanntfs::IsSuccess(fs.createDirectory(L"\\DirA")), "create DirA");
        ASSERT_TRUE(titanntfs::IsSuccess(fs.createDirectory(L"\\DirA\\Nested")), "create DirA\\Nested");
        ASSERT_TRUE(titanntfs::IsSuccess(fs.createFile(L"\\DirA\\Nested\\file.txt", 0x20, 8)), "create file.txt");

        ASSERT_EQ(fs.renameFile(L"\\DirA", L"\\DirA\\Nested\\Loop", false), titanntfs::Status::InvalidParameter,
                  "subtree cycle rename must fail");
        ASSERT_TRUE(titanntfs::IsSuccess(fs.renameFile(L"\\DirA", L"\\DirA", false)), "self-rename must be a no-op");
        ASSERT_TRUE(titanntfs::IsSuccess(fs.renameFile(L"\\DirA", L"\\DirB", false)), "directory rename must succeed");

        std::vector<titanntfs::NtfsFileRecord> l1, l2;
        ASSERT_TRUE(fs.listDirectory(L"\\DirB", l1), "listDirectory on renamed dir must succeed");
        ASSERT_EQ(l1.size(), 1u, "renamed dir must list Nested");
        ASSERT_TRUE(l1[0].fileName == L"\\DirB\\Nested", "child path must be updated to \\DirB\\Nested");

        ASSERT_TRUE(fs.listDirectory(L"\\DirB\\Nested", l2), "listDirectory on nested renamed dir must succeed");
        ASSERT_EQ(l2.size(), 1u, "nested renamed dir must list file.txt");
        ASSERT_TRUE(l2[0].fileName == L"\\DirB\\Nested\\file.txt", "nested child path must be updated");
    }

#ifdef _WIN32
    // 6. WinFsp 2.1 callbacks: missing ADS in CbOpen, ADS CbSetFileSize, real FreeSize, EOF/Write flags, >260 WCHAR ReadDirectory
    {
        auto dev = std::make_shared<titanntfs::MemoryBlockDevice>("FspNtfs", 32768, 512); // 16 MiB
        auto fs = std::make_shared<titanntfs::NtfsFileSystem>();
        ASSERT_TRUE(titanntfs::IsSuccess(fs->format(*dev, 4096, L"NTFS_VOL")), "format must succeed");

        titanntfs::WinFspMountSession session;
        auto testAddDirInfo = [](titanntfs::FSP_FSCTL_DIR_INFO* dirInfo, PVOID buffer, ULONG length, PULONG pTransferred) -> BOOLEAN {
            if (!pTransferred) return FALSE;
            if (!dirInfo) return TRUE;
            ULONG aligned = (*pTransferred + 7u) & ~7u;
            if (aligned + dirInfo->Size > length) return FALSE;
            std::memcpy(static_cast<uint8_t*>(buffer) + aligned, dirInfo, dirInfo->Size);
            *pTransferred = aligned + dirInfo->Size;
            return TRUE;
        };
        session.attachForTesting(fs, testAddDirInfo);

        titanntfs::FSP_FILE_SYSTEM fakeFs{};
        fakeFs.UserContext = &session;

        // Create base file + write 100 bytes
        ASSERT_TRUE(titanntfs::IsSuccess(fs->createFile(L"\\ads.txt", 0x20, 100)), "create ads.txt");

        // Real FreeSize calculation on 16 MiB volume: TotalSize = 16 MiB, used = 4 KiB -> FreeSize = 16 MiB - 4 KiB
        titanntfs::FSP_FSCTL_VOLUME_INFO volInfo{};
        ASSERT_EQ(titanntfs::WinFspMountSession::CbGetVolumeInfo(&fakeFs, &volInfo), STATUS_SUCCESS, "CbGetVolumeInfo must succeed");
        ASSERT_EQ(volInfo.TotalSize, 32768ULL * 512ULL, "TotalSize must be 16 MiB");
        ASSERT_EQ(volInfo.FreeSize, (32768ULL * 512ULL) - 4096ULL, "FreeSize must reflect real used bytes (not hardcoded 64 MiB)");

        // CbOpen & CbGetSecurityByName on NON-EXISTENT ADS must return STATUS_OBJECT_NAME_NOT_FOUND
        PVOID missingCtx = nullptr;
        titanntfs::FSP_FSCTL_FILE_INFO fi{};
        std::wstring missingAds = L"\\ads.txt:DoesNotExist";
        ASSERT_EQ(titanntfs::WinFspMountSession::CbOpen(&fakeFs, missingAds.data(), 0, 0, &missingCtx, &fi),
                  STATUS_OBJECT_NAME_NOT_FOUND, "CbOpen on missing ADS must return STATUS_OBJECT_NAME_NOT_FOUND");
        ASSERT_EQ(titanntfs::WinFspMountSession::CbGetSecurityByName(&fakeFs, missingAds.data(), nullptr, nullptr, nullptr),
                  STATUS_OBJECT_NAME_NOT_FOUND, "CbGetSecurityByName on missing ADS must return STATUS_OBJECT_NAME_NOT_FOUND");

        // Create ADS via CbCreate, write/append/constrained write, resize via CbSetFileSize, read EOF
        PVOID adsCtx = nullptr;
        std::wstring realAds = L"\\ads.txt:MyStream";
        ASSERT_EQ(titanntfs::WinFspMountSession::CbCreate(&fakeFs, realAds.data(), 0, 0, FILE_ATTRIBUTE_ARCHIVE, nullptr, 0, &adsCtx, &fi),
                  STATUS_SUCCESS, "CbCreate on ADS must succeed");

        const char p1[] = "Hello";
        const char p2[] = "World";
        ULONG xfer = 0;
        ASSERT_EQ(titanntfs::WinFspMountSession::CbWrite(&fakeFs, adsCtx, const_cast<char*>(p1), 0, 5, FALSE, FALSE, &xfer, &fi),
                  STATUS_SUCCESS, "Initial ADS CbWrite must succeed");
        ASSERT_EQ(titanntfs::WinFspMountSession::CbWrite(&fakeFs, adsCtx, const_cast<char*>(p2), UINT64_MAX, 5, TRUE, FALSE, &xfer, &fi),
                  STATUS_SUCCESS, "WriteToEndOfFile ADS CbWrite must append cleanly");
        ASSERT_EQ(fi.FileSize, 10u, "ADS size must be 10 after append");

        const char p3[] = "1234567890";
        ASSERT_EQ(titanntfs::WinFspMountSession::CbWrite(&fakeFs, adsCtx, const_cast<char*>(p3), 8, 10, FALSE, TRUE, &xfer, &fi),
                  STATUS_SUCCESS, "ConstrainedIo ADS CbWrite must succeed");
        ASSERT_EQ(xfer, 2u, "ConstrainedIo must clamp to 2 remaining bytes");
        ASSERT_EQ(fi.FileSize, 10u, "ConstrainedIo must not grow ADS");

        // CbSetFileSize on ADS must truncate ADS to 4 bytes!
        ASSERT_EQ(titanntfs::WinFspMountSession::CbSetFileSize(&fakeFs, adsCtx, 4, FALSE, &fi),
                  STATUS_SUCCESS, "CbSetFileSize on ADS must succeed");
        ASSERT_EQ(fi.FileSize, 4u, "ADS size must be truncated to 4");

        // CbRead at EOF must return STATUS_END_OF_FILE
        char rbuf[16] = {};
        ASSERT_EQ(titanntfs::WinFspMountSession::CbRead(&fakeFs, adsCtx, rbuf, 4, 16, &xfer),
                  STATUS_END_OF_FILE, "CbRead at EOF must return STATUS_END_OF_FILE");
        titanntfs::WinFspMountSession::CbClose(&fakeFs, adsCtx);

        // CbReadDirectory with > 260 WCHAR filename must NOT overflow heap buffer
        std::wstring longName = L"\\" + std::wstring(300, L'N') + L".txt";
        ASSERT_TRUE(titanntfs::IsSuccess(fs->createFile(longName, 0x20, 0)), "create long filename must succeed");
        PVOID dirCtx = nullptr;
        std::wstring rootName = L"\\";
        ASSERT_EQ(titanntfs::WinFspMountSession::CbOpen(&fakeFs, rootName.data(), FILE_DIRECTORY_FILE, 0, &dirCtx, &fi),
                  STATUS_SUCCESS, "CbOpen root must succeed");
        std::vector<uint8_t> enumBuf(4096, 0);
        ULONG enumBytes = 0;
        ASSERT_EQ(titanntfs::WinFspMountSession::CbReadDirectory(&fakeFs, dirCtx, nullptr, nullptr, enumBuf.data(), static_cast<ULONG>(enumBuf.size()), &enumBytes),
                  STATUS_SUCCESS, "CbReadDirectory with 304-char name must succeed without overflow");
        ASSERT_TRUE(enumBytes > 600u, "CbReadDirectory must enumerate the 304-char filename");
        titanntfs::WinFspMountSession::CbClose(&fakeFs, dirCtx);
    }
#endif

    std::cout << "    [PASS] All TitanNTFS P0/P1 hardening regressions verified\n";
}

void Test_RunList_Encoding_RoundTrip() {
    std::cout << "[*] Running Test_RunList_Encoding_RoundTrip...\n";
    std::vector<titanntfs::DataRun> input = {
        {100, 12},
        {50000, 300},
        {-1, 7},        // sparse run
        {250, 4},       // negative LCN delta (-49750)
        {1000000, 1}    // positive multi-byte LCN delta
    };
    std::vector<uint8_t> encoded;
    ASSERT_TRUE(titanntfs::RunListEngine::encodeRunList(input, encoded), "encodeRunList must succeed");
    ASSERT_TRUE(!encoded.empty() && encoded.back() == 0x00, "encoded runlist must terminate with 0x00");

    std::vector<titanntfs::DataRun> decoded;
    ASSERT_TRUE(titanntfs::RunListEngine::parseRunList(encoded.data(), encoded.size(), decoded),
                "parseRunList must decode encoded runs");
    ASSERT_EQ(decoded.size(), input.size(), "decoded run count must match");
    for (size_t i = 0; i < input.size(); ++i) {
        ASSERT_EQ(decoded[i].lcnOffset, input[i].lcnOffset, "decoded LCN offset must match");
        ASSERT_EQ(decoded[i].clusterCount, input[i].clusterCount, "decoded clusterCount must match");
    }
    std::cout << "    [PASS] RunListEngine encode/decode round-trip verified\n";
}

void Test_Cold_Remount_Persistence() {
    std::cout << "[*] Running Test_Cold_Remount_Persistence...\n";

    // Deterministic large payloads (> 16 KiB non-resident & > 8 KiB non-resident ADS)
    std::vector<uint8_t> largeFileData(24576);
    for (size_t i = 0; i < largeFileData.size(); ++i) {
        largeFileData[i] = static_cast<uint8_t>((i * 131u + 17u) & 0xFFu);
    }
    std::vector<uint8_t> largeAdsData(12288);
    for (size_t i = 0; i < largeAdsData.size(); ++i) {
        largeAdsData[i] = static_cast<uint8_t>((i * 73u + 91u) & 0xFFu);
    }
    const std::string residentText = "Resident small file persisted cleanly on NTFS 3.1!";
    const std::string zoneAdsText = "[ZoneTransfer]\r\nZoneId=3\r\n";
    const std::string overwrittenText = "Overwritten short payload replacing large non-resident file.";

    // 1. Cold-remount over MemoryBlockDevice
    auto dev = std::make_shared<titanntfs::MemoryBlockDevice>("PersistRamDisk", 32768, 512); // 16 MiB
    {
        titanntfs::NtfsFileSystem fs;
        ASSERT_TRUE(titanntfs::IsSuccess(fs.format(*dev, 4096, L"PERSIST_VOL")), "format must succeed");

        // Verify real NTFS 3.1 Boot Sector + Backup Boot Sector on disk
        const auto& raw = dev->getRawStorage();
        ASSERT_EQ(std::memcmp(raw.data() + 3, "NTFS    ", 8), 0, "Sector 0 OEM must be NTFS");
        ASSERT_EQ(std::memcmp(raw.data(), raw.data() + (32767ULL * 512ULL), 512), 0,
                  "Backup boot sector at last sector must match Sector 0");

        // Create nested directories + large directory (18 files -> forces $INDEX_ALLOCATION INDX blocks)
        ASSERT_TRUE(titanntfs::IsSuccess(fs.createDirectory(L"\\Docs")), "create \\Docs");
        ASSERT_TRUE(titanntfs::IsSuccess(fs.createDirectory(L"\\Docs\\Reports")), "create \\Docs\\Reports");
        ASSERT_TRUE(titanntfs::IsSuccess(fs.createDirectory(L"\\Archive")), "create \\Archive");
        ASSERT_TRUE(titanntfs::IsSuccess(fs.createDirectory(L"\\LargeDir")), "create \\LargeDir");

        for (int i = 0; i < 18; ++i) {
            std::wstring p = L"\\LargeDir\\entry_" + std::to_wstring(i) + L".txt";
            std::string body = "LargeDir item #" + std::to_string(i);
            size_t w = 0;
            ASSERT_TRUE(titanntfs::IsSuccess(fs.writeFile(p, L"", 0,
                {reinterpret_cast<const uint8_t*>(body.data()), body.size()}, w)), "write LargeDir file");
        }

        // Write resident small file + resident & large non-resident ADS
        size_t written = 0;
        ASSERT_TRUE(titanntfs::IsSuccess(fs.writeFile(L"\\Docs\\note.txt", L"", 0,
            {reinterpret_cast<const uint8_t*>(residentText.data()), residentText.size()}, written)),
            "write resident file");
        ASSERT_TRUE(titanntfs::IsSuccess(fs.writeFile(L"\\Docs\\note.txt", L":Zone.Identifier", 0,
            {reinterpret_cast<const uint8_t*>(zoneAdsText.data()), zoneAdsText.size()}, written)),
            "write resident ADS");
        ASSERT_TRUE(titanntfs::IsSuccess(fs.writeFile(L"\\Docs\\note.txt", L":BigStream", 0,
            largeAdsData, written)), "write non-resident 12KB ADS");
        ASSERT_TRUE(titanntfs::IsSuccess(fs.writeFile(L"\\Docs\\note.txt", L":TempStream", 0,
            {reinterpret_cast<const uint8_t*>(zoneAdsText.data()), zoneAdsText.size()}, written)),
            "write temp ADS");
        ASSERT_TRUE(titanntfs::IsSuccess(fs.deleteStream(L"\\Docs\\note.txt", L":TempStream")),
            "delete temp ADS");
        ASSERT_TRUE(titanntfs::IsSuccess(fs.setFileAttributes(L"\\Docs\\note.txt", 0x01 /* READONLY */)),
            "set READONLY attribute");

        // Write large 24 KiB non-resident file
        ASSERT_TRUE(titanntfs::IsSuccess(fs.writeFile(L"\\Docs\\Reports\\payload.bin", L"", 0,
            largeFileData, written)), "write 24KB non-resident file");

        // Write a large file, overwrite it with small content, and delete another large file to verify $Bitmap reclamation
        const uint64_t allocBeforeTemp = fs.getAllocatedClusterCount();
        ASSERT_TRUE(titanntfs::IsSuccess(fs.writeFile(L"\\doomed.bin", L"", 0, largeFileData, written)),
            "write doomed.bin");
        const uint64_t allocWithTemp = fs.getAllocatedClusterCount();
        ASSERT_EQ(allocWithTemp, allocBeforeTemp + 6u, "24KB file must allocate exactly 6 clusters in $Bitmap");
        ASSERT_TRUE(titanntfs::IsSuccess(fs.deleteFile(L"\\doomed.bin")), "delete doomed.bin");
        ASSERT_EQ(fs.getAllocatedClusterCount(), allocBeforeTemp,
                  "deleting doomed.bin must reclaim all 6 clusters in $Bitmap");

        ASSERT_TRUE(titanntfs::IsSuccess(fs.writeFile(L"\\overwrite.bin", L"", 0, largeFileData, written)),
            "write initial overwrite.bin");
        ASSERT_TRUE(titanntfs::IsSuccess(fs.setFileSize(L"\\overwrite.bin", 0)), "truncate overwrite.bin");
        ASSERT_TRUE(titanntfs::IsSuccess(fs.writeFile(L"\\overwrite.bin", L"", 0,
            {reinterpret_cast<const uint8_t*>(overwrittenText.data()), overwrittenText.size()}, written)),
            "overwrite with short data");

        // Rename/move file across directories and rename a directory
        ASSERT_TRUE(titanntfs::IsSuccess(fs.createFile(L"\\Docs\\move_me.txt", 0x20, 0)), "create move_me.txt");
        ASSERT_TRUE(titanntfs::IsSuccess(fs.writeFile(L"\\Docs\\move_me.txt", L"", 0,
            {reinterpret_cast<const uint8_t*>("MOVED_OK"), 8}, written)), "write move_me.txt");
        ASSERT_TRUE(titanntfs::IsSuccess(fs.renameFile(L"\\Docs\\move_me.txt", L"\\Archive\\moved.txt", false)),
            "move file across directories");
        ASSERT_TRUE(titanntfs::IsSuccess(fs.renameFile(L"\\Docs\\Reports", L"\\Docs\\FinalReports", false)),
            "rename nested directory");

        // Update volume label on disk ($Volume #3)
        fs.setVolumeLabel(L"RENAMED_VOL");
        fs.unmount();
    } // Old NtfsFileSystem completely destroyed!

    // Brand-new NtfsFileSystem instance cold-mounts from raw disk bytes ONLY
    {
        titanntfs::NtfsFileSystem fs2;
        ASSERT_TRUE(titanntfs::IsSuccess(fs2.mount(dev)), "cold mount must succeed");
        ASSERT_TRUE(fs2.getVolumeLabel() == L"RENAMED_VOL", "volume label must persist from $Volume #3");

        // Verify deleted file & old paths are gone
        ASSERT_TRUE(!fs2.fileExists(L"\\doomed.bin"), "deleted file must remain absent after remount");
        ASSERT_TRUE(!fs2.fileExists(L"\\Docs\\move_me.txt"), "old moved file path must be absent");
        ASSERT_TRUE(!fs2.fileExists(L"\\Docs\\Reports"), "old directory name must be absent");

        // Verify resident file + attributes + both surviving ADS streams (resident & 12 KiB non-resident)
        titanntfs::NtfsFileRecord noteRec;
        ASSERT_TRUE(fs2.getFileRecord(L"\\Docs\\note.txt", noteRec), "note.txt must exist after remount");
        ASSERT_EQ(noteRec.attributes, 0x01u, "READONLY attribute must persist");
        std::vector<uint8_t> buf(residentText.size(), 0);
        size_t bytesRead = 0;
        ASSERT_TRUE(titanntfs::IsSuccess(fs2.readFile(L"\\Docs\\note.txt", L"", 0, buf, bytesRead)), "read note.txt");
        ASSERT_EQ(std::string(buf.begin(), buf.end()), residentText, "resident file bytes must match");

        std::vector<std::wstring> streams;
        ASSERT_TRUE(fs2.listStreams(L"\\Docs\\note.txt", streams), "listStreams after remount");
        ASSERT_EQ(streams.size(), 2u, "exactly 2 surviving ADS streams must persist");

        std::vector<uint8_t> zoneRead(zoneAdsText.size(), 0);
        ASSERT_TRUE(titanntfs::IsSuccess(fs2.readFile(L"\\Docs\\note.txt", L":Zone.Identifier", 0, zoneRead, bytesRead)),
                    "read :Zone.Identifier after remount");
        ASSERT_EQ(std::string(zoneRead.begin(), zoneRead.end()), zoneAdsText, "resident ADS bytes must match");

        std::vector<uint8_t> bigAdsRead(largeAdsData.size(), 0);
        ASSERT_TRUE(titanntfs::IsSuccess(fs2.readFile(L"\\Docs\\note.txt", L":BigStream", 0, bigAdsRead, bytesRead)),
                    "read :BigStream after remount");
        ASSERT_EQ(bytesRead, largeAdsData.size(), "non-resident ADS length must match");
        ASSERT_TRUE(bigAdsRead == largeAdsData, "non-resident 12KB ADS bytes must match bit-for-bit");

        // Verify 24 KiB non-resident file inside renamed directory
        std::vector<uint8_t> bigRead(largeFileData.size(), 0);
        ASSERT_TRUE(titanntfs::IsSuccess(fs2.readFile(L"\\Docs\\FinalReports\\payload.bin", L"", 0, bigRead, bytesRead)),
                    "read 24KB file from renamed directory");
        ASSERT_EQ(bytesRead, largeFileData.size(), "24KB file length must match");
        ASSERT_TRUE(bigRead == largeFileData, "24KB non-resident file bytes must match bit-for-bit");

        // Verify overwritten file
        std::vector<uint8_t> ovRead(overwrittenText.size(), 0);
        ASSERT_TRUE(titanntfs::IsSuccess(fs2.readFile(L"\\overwrite.bin", L"", 0, ovRead, bytesRead)),
                    "read overwritten file");
        ASSERT_EQ(bytesRead, overwrittenText.size(), "overwritten file size must match");
        ASSERT_EQ(std::string(ovRead.begin(), ovRead.end()), overwrittenText, "overwritten file content must match");

        // Verify moved file
        std::vector<uint8_t> mvRead(8, 0);
        ASSERT_TRUE(titanntfs::IsSuccess(fs2.readFile(L"\\Archive\\moved.txt", L"", 0, mvRead, bytesRead)),
                    "read moved file");
        ASSERT_EQ(std::string(mvRead.begin(), mvRead.end()), std::string("MOVED_OK"), "moved file bytes must match");

        // Verify large directory ($INDEX_ALLOCATION INDX blocks) recovered all 18 files
        std::vector<titanntfs::NtfsFileRecord> largeEntries;
        ASSERT_TRUE(fs2.listDirectory(L"\\LargeDir", largeEntries), "listDirectory on LargeDir must succeed");
        ASSERT_EQ(largeEntries.size(), 18u, "all 18 files in LargeDir ($INDEX_ALLOCATION) must survive remount");
        for (int i = 0; i < 18; ++i) {
            std::wstring p = L"\\LargeDir\\entry_" + std::to_wstring(i) + L".txt";
            std::string expected = "LargeDir item #" + std::to_string(i);
            std::vector<uint8_t> eb(expected.size(), 0);
            ASSERT_TRUE(titanntfs::IsSuccess(fs2.readFile(p, L"", 0, eb, bytesRead)), "read LargeDir entry");
            ASSERT_EQ(std::string(eb.begin(), eb.end()), expected, "LargeDir entry bytes must match");
        }

        // Scrub cold-mounted volume: must be 100% clean
        std::vector<uint64_t> corrupted;
        fs2.scrubMftRecords(corrupted, false);
        ASSERT_TRUE(corrupted.empty(), "cold-mounted volume must have 0 MFT corruptions");
    }

    // 2. Also verify real FileBlockDevice cold remount on host disk
    {
        auto tmpPath = std::filesystem::temp_directory_path() / "titanntfs_cold_remount_test.img";
        std::error_code ec;
        std::filesystem::remove(tmpPath, ec);
        {
            auto fdev = std::make_shared<titanntfs::FileBlockDevice>("FileDisk", tmpPath.string(), 512, 8ULL * 1024 * 1024);
            ASSERT_TRUE(fdev->isOnline(), "temp FileBlockDevice must open");
            titanntfs::NtfsFileSystem fs;
            ASSERT_TRUE(titanntfs::IsSuccess(fs.format(*fdev, 4096, L"DISK_FILE")), "format FileBlockDevice");
            size_t w = 0;
            ASSERT_TRUE(titanntfs::IsSuccess(fs.writeFile(L"\\persisted.bin", L"", 0, largeFileData, w)),
                        "write 24KB to FileBlockDevice");
            fs.unmount();
        }
        {
            auto fdev2 = std::make_shared<titanntfs::FileBlockDevice>("FileDisk2", tmpPath.string(), 512);
            ASSERT_TRUE(fdev2->isOnline(), "reopen temp FileBlockDevice");
            titanntfs::NtfsFileSystem fs2;
            ASSERT_TRUE(titanntfs::IsSuccess(fs2.mount(fdev2)), "cold mount FileBlockDevice");
            ASSERT_TRUE(fs2.getVolumeLabel() == L"DISK_FILE", "FileBlockDevice volume label must persist");
            std::vector<uint8_t> rb(largeFileData.size(), 0);
            size_t r = 0;
            ASSERT_TRUE(titanntfs::IsSuccess(fs2.readFile(L"\\persisted.bin", L"", 0, rb, r)), "read from FileBlockDevice");
            ASSERT_EQ(r, largeFileData.size(), "FileBlockDevice read size must match");
            ASSERT_TRUE(rb == largeFileData, "FileBlockDevice bytes must match bit-for-bit");
            fs2.unmount();
        }
        std::filesystem::remove(tmpPath, ec);
    }

    std::cout << "    [PASS] Cold-remount persistence (resident, non-resident, ADS, INDX, bitmap, FileBlockDevice) verified\n";
}

void Test_OnDisk_BitRot_Scrub_And_MftMirr_Repair() {
    std::cout << "[*] Running Test_OnDisk_BitRot_Scrub_And_MftMirr_Repair...\n";
    auto dev = std::make_shared<titanntfs::MemoryBlockDevice>("BitRotDisk", 32768, 512);
    uint64_t mftStartByte = 0;
    {
        titanntfs::NtfsFileSystem fs;
        ASSERT_TRUE(titanntfs::IsSuccess(fs.format(*dev, 4096, L"HEAL_VOL")), "format must succeed");
        mftStartByte = fs.getMftStartLcn() * fs.getClusterSize();
        size_t w = 0;
        const std::string data = "important payload";
        ASSERT_TRUE(titanntfs::IsSuccess(fs.writeFile(L"\\alpha.bin", L"", 0,
            {reinterpret_cast<const uint8_t*>(data.data()), data.size()}, w)), "create alpha.bin");
        fs.unmount();
    }

    // Directly corrupt USA tail words of MFT #3 ($Volume) AND MFT #16 (\alpha.bin) in raw backing storage!
    auto& raw = dev->getRawStorage();
    const size_t rec3Tail = static_cast<size_t>(mftStartByte + 3u * titanntfs::MFT_RECORD_SIZE + 1022u);
    const size_t rec16Tail = static_cast<size_t>(mftStartByte + 16u * titanntfs::MFT_RECORD_SIZE + 1022u);
    raw[rec3Tail] ^= 0xFFu;
    raw[rec16Tail] ^= 0xAAu;

    {
        titanntfs::NtfsFileSystem fs;
        ASSERT_TRUE(titanntfs::IsSuccess(fs.mount(dev)), "mount must succeed with $MFTMirr fallback for #3");
        std::vector<uint64_t> corrupted;
        fs.scrubMftRecords(corrupted, false);
        ASSERT_TRUE(std::find(corrupted.begin(), corrupted.end(), 3u) != corrupted.end(),
                    "scrubMftRecords must detect real disk USA corruption on MFT #3");
        ASSERT_TRUE(std::find(corrupted.begin(), corrupted.end(), 16u) != corrupted.end(),
                    "scrubMftRecords must detect real disk USA corruption on MFT #16");

        // Repair: MFT #3 must be restored from $MFTMirr directly on disk!
        fs.scrubMftRecords(corrupted, true);
        ASSERT_TRUE(std::find(corrupted.begin(), corrupted.end(), 3u) != corrupted.end(),
                    "repair must report MFT #3");
        fs.unmount();
    }

    // Cold-remount and verify MFT #3 is now completely healthy on disk with intact label!
    {
        titanntfs::NtfsFileSystem fs;
        ASSERT_TRUE(titanntfs::IsSuccess(fs.mount(dev)), "remount after $MFTMirr repair must succeed");
        ASSERT_TRUE(fs.getVolumeLabel() == L"HEAL_VOL", "$Volume label must be intact after $MFTMirr repair");
        std::vector<uint64_t> corrupted;
        fs.scrubMftRecords(corrupted, false);
        ASSERT_TRUE(std::find(corrupted.begin(), corrupted.end(), 3u) == corrupted.end(),
                    "MFT #3 must be 100% clean on disk after $MFTMirr restoration");
    }

    std::cout << "    [PASS] Real on-disk bit-rot detection and $MFTMirr self-healing verified\n";
}

void Test_Gpt_And_MicaNT_Interop() {
    std::cout << "[*] Running Test_Gpt_And_MicaNT_Interop...\n";

    // 1. Self-contained Protective MBR + GPT + NTFS 3.1 partition disk image test
    {
        constexpr uint64_t partStartLba = 2048;
        constexpr uint64_t partSectors = 16384; // 8 MiB NTFS partition
        constexpr uint64_t diskSectors = partStartLba + partSectors + 64;

        // Format a standalone NTFS partition first
        auto partDev = std::make_shared<titanntfs::MemoryBlockDevice>("PartSlice", partSectors, 512);
        {
            titanntfs::NtfsFileSystem pfs;
            ASSERT_TRUE(titanntfs::IsSuccess(pfs.format(*partDev, 4096, L"GPT_NTFS")), "format partition slice");
            ASSERT_TRUE(titanntfs::IsSuccess(pfs.createDirectory(L"\\MicaNT")), "create \\MicaNT");
            size_t w = 0;
            const std::string ini = "[Boot]\r\nOS=TitanNTFS\r\n";
            ASSERT_TRUE(titanntfs::IsSuccess(pfs.writeFile(L"\\MicaNT\\system.ini", L"", 0,
                {reinterpret_cast<const uint8_t*>(ini.data()), ini.size()}, w)), "write system.ini");
            pfs.unmount();
        }

        // Embed into a full GPT disk image (Protective MBR at LBA 0, GPT Header at LBA 1, Entries at LBA 2)
        auto diskDev = std::make_shared<titanntfs::MemoryBlockDevice>("GptDisk", diskSectors, 512);
        auto& diskRaw = diskDev->getRawStorage();

        titanntfs::MbrSector pmbr{};
        pmbr.partitions[0].partitionType = 0xEE;
        pmbr.partitions[0].startingLba = 1;
        pmbr.partitions[0].sectorCount = static_cast<uint32_t>(diskSectors - 1);
        pmbr.signature = 0xAA55;
        std::memcpy(diskRaw.data(), &pmbr, sizeof(pmbr));

        titanntfs::GptHeader gpt{};
        gpt.signature = titanntfs::GPT_HEADER_SIGNATURE;
        gpt.revision = 0x00010000u;
        gpt.headerSize = sizeof(titanntfs::GptHeader);
        gpt.myLba = 1;
        gpt.alternateLba = diskSectors - 1;
        gpt.firstUsableLba = 34;
        gpt.lastUsableLba = diskSectors - 34;
        gpt.partitionEntryLba = 2;
        gpt.numPartitionEntries = 128;
        gpt.sizeOfPartitionEntry = sizeof(titanntfs::GptPartitionEntry);
        std::memcpy(diskRaw.data() + 512, &gpt, sizeof(gpt));

        titanntfs::GptPartitionEntry pe{};
        pe.startingLba = partStartLba;
        pe.endingLba = partStartLba + partSectors - 1;
        std::memcpy(diskRaw.data() + 2 * 512, &pe, sizeof(pe));

        // Copy formatted NTFS partition into LBA 2048
        const auto& partRaw = partDev->getRawStorage();
        std::memcpy(diskRaw.data() + partStartLba * 512, partRaw.data(), partRaw.size());

        // Mount the WHOLE GPT disk directly with NtfsFileSystem::mount()
        titanntfs::NtfsFileSystem gfs;
        ASSERT_TRUE(titanntfs::IsSuccess(gfs.mount(diskDev)), "mounting GPT-partitioned NTFS disk must succeed");
        ASSERT_EQ(gfs.getPartitionLba(), partStartLba, "detected GPT partition LBA must be 2048");
        ASSERT_TRUE(gfs.getVolumeLabel() == L"GPT_NTFS", "GPT NTFS volume label must match");
        std::vector<uint8_t> rb(64, 0);
        size_t bytesRead = 0;
        ASSERT_TRUE(titanntfs::IsSuccess(gfs.readFile(L"\\MicaNT\\system.ini", L"", 0, rb, bytesRead)),
                    "read \\MicaNT\\system.ini from GPT disk");
        ASSERT_EQ(std::string(rb.begin(), rb.begin() + static_cast<ptrdiff_t>(bytesRead)),
                  std::string("[Boot]\r\nOS=TitanNTFS\r\n"), "GPT partition file content must match");
    }

    // 2. Optional real MicaNT NTFS 3.1 image read-only interop test (never modifies external image!)
    const std::filesystem::path micaImg = "C:\\Users\\admin\\source\\MicaNT\\build\\micant_ntfs.img";
    std::error_code ec;
    if (std::filesystem::exists(micaImg, ec) && std::filesystem::is_regular_file(micaImg, ec)) {
        std::ifstream ifs(micaImg, std::ios::binary | std::ios::ate);
        ASSERT_TRUE(ifs.is_open(), "open micant_ntfs.img read-only");
        const auto fileSize = static_cast<size_t>(ifs.tellg());
        ifs.seekg(0, std::ios::beg);
        ASSERT_TRUE(fileSize >= 512 && (fileSize % 512) == 0, "micant_ntfs.img must be sector-aligned");

        auto roMem = std::make_shared<titanntfs::MemoryBlockDevice>("MicaNT_RO", fileSize / 512, 512);
        ifs.read(reinterpret_cast<char*>(roMem->getRawStorage().data()), static_cast<std::streamsize>(fileSize));
        ASSERT_TRUE(ifs.good(), "read micant_ntfs.img bytes");

        titanntfs::NtfsFileSystem mfs;
        ASSERT_TRUE(titanntfs::IsSuccess(mfs.mount(roMem)), "mount real MicaNT GPT+NTFS 3.1 image");
        ASSERT_EQ(mfs.getPartitionLba(), 2048u, "MicaNT GPT partition starts at LBA 2048");

        titanntfs::NtfsFileRecord readmeRec{}, iniRec{};
        ASSERT_TRUE(mfs.getFileRecord(L"\\README.txt", readmeRec), "MicaNT \\README.txt must exist");
        ASSERT_TRUE(readmeRec.fileSize > 0, "MicaNT \\README.txt must be non-empty");
        ASSERT_TRUE(mfs.getFileRecord(L"\\MicaNT\\system.ini", iniRec), "MicaNT \\MicaNT\\system.ini must exist");
        ASSERT_TRUE(iniRec.fileSize > 0, "MicaNT \\MicaNT\\system.ini must be non-empty");

        std::vector<uint8_t> readmeBuf(static_cast<size_t>(readmeRec.fileSize), 0);
        std::vector<uint8_t> iniBuf(static_cast<size_t>(iniRec.fileSize), 0);
        size_t r1 = 0, r2 = 0;
        ASSERT_TRUE(titanntfs::IsSuccess(mfs.readFile(L"\\README.txt", L"", 0, readmeBuf, r1)), "read MicaNT README.txt");
        ASSERT_TRUE(titanntfs::IsSuccess(mfs.readFile(L"\\MicaNT\\system.ini", L"", 0, iniBuf, r2)), "read MicaNT system.ini");
        ASSERT_EQ(r1, readmeRec.fileSize, "README.txt full read");
        ASSERT_EQ(r2, iniRec.fileSize, "system.ini full read");

        std::vector<titanntfs::NtfsFileRecord> sys32;
        ASSERT_TRUE(mfs.listDirectory(L"\\Windows\\System32", sys32), "list MicaNT \\Windows\\System32");
        ASSERT_TRUE(sys32.size() >= 10, "MicaNT \\Windows\\System32 must enumerate INDX children");

        std::cout << "    [PASS] Real MicaNT NTFS 3.1 image mounted & verified ("
                  << mfs.getRecordCount() << " records, System32 entries=" << sys32.size() << ")\n";
    }

    std::cout << "    [PASS] GPT + NTFS 3.1 partition discovery & interop verified\n";
}

int main() {
    std::cout << "========================================================\n"
              << "TitanNTFS Clean-Room Verification Suite\n"
              << "========================================================\n";

    Test_USA_Fixups();
    Test_RunList_Decoding();
    Test_RunList_Encoding_RoundTrip();
    Test_NTFS_Format_And_Mount();
    Test_NTFS_File_And_AlternateDataStreams();
    Test_NTFS_Directory_Lifecycle();
    Test_Extended_File_Ops();
    Test_Alternate_Data_Streams_Enumeration_And_Deletion();
    Test_MFT_Scrubbing_And_Repair();
    Test_Compression_LZ4_And_RLE();
    Test_Hardening_Regressions();
    Test_Cold_Remount_Persistence();
    Test_OnDisk_BitRot_Scrub_And_MftMirr_Repair();
    Test_Gpt_And_MicaNT_Interop();

    std::cout << "========================================================\n"
              << "[+] All TitanNTFS unit tests passed successfully (100% Green)\n"
              << "========================================================\n";
    return 0;
}
