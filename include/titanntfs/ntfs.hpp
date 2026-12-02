#pragma once

#include "titanntfs/types.hpp"
#include "titanntfs/device.hpp"
#include <cwctype>
#include <mutex>
#include <unordered_map>
#include <unordered_set>
#include <map>
#include <queue>
#include <vector>
#include <string>
#include <string_view>
#include <memory>
#include <algorithm>
#include <cstring>
#include <cstddef>

namespace titanntfs {

// ============================================================================
// Update Sequence Array (USA) Fixup Engine
// ============================================================================

class UsaEngine {
public:
    static bool verifyBlockFixups(
        uint8_t* blockData,
        size_t blockSize,
        uint32_t expectedMagic,
        size_t minHeaderSize,
        uint32_t sectorSize = NTFS_SECTOR_SIZE
    ) {
        if (!blockData || sectorSize < sizeof(uint16_t)) return false;
        if (blockSize < minHeaderSize || blockSize < sectorSize || (blockSize % sectorSize) != 0) {
            return false;
        }

        uint32_t magic = 0;
        uint16_t usaOffset = 0;
        uint16_t usaCount = 0;
        std::memcpy(&magic, blockData, sizeof(magic));
        std::memcpy(&usaOffset, blockData + 4, sizeof(usaOffset));
        std::memcpy(&usaCount, blockData + 6, sizeof(usaCount));

        if (magic != expectedMagic) {
            return false;
        }

        const size_t numSectors = blockSize / sectorSize;
        if (numSectors == 0 || numSectors >= UINT16_MAX) return false;
        if (usaCount < numSectors + 1) return false;

        const size_t usaByteOffset = usaOffset;
        const size_t usaBytes = static_cast<size_t>(usaCount) * sizeof(uint16_t);
        if (usaByteOffset < minHeaderSize ||
            usaByteOffset > blockSize ||
            usaBytes > blockSize - usaByteOffset ||
            usaByteOffset + usaBytes > sectorSize - sizeof(uint16_t)) {
            return false;
        }

        uint16_t usn = 0;
        std::memcpy(&usn, blockData + usaByteOffset, sizeof(uint16_t));

        // Pass 1: Verify ALL sector end words before mutating ANY byte in blockData
        for (size_t i = 0; i < numSectors; ++i) {
            const size_t sectorEndOffset = ((i + 1) * sectorSize) - sizeof(uint16_t);
            uint16_t sectorEndWord = 0;
            std::memcpy(&sectorEndWord, blockData + sectorEndOffset, sizeof(uint16_t));
            if (sectorEndWord != usn) {
                return false; // Fixup validation failed: disk sector torn or corrupt
            }
        }

        // Pass 2: Restore all original words now that every sector passed verification
        for (size_t i = 0; i < numSectors; ++i) {
            const size_t sectorEndOffset = ((i + 1) * sectorSize) - sizeof(uint16_t);
            uint16_t origWord = 0;
            std::memcpy(&origWord, blockData + usaByteOffset + ((i + 1) * sizeof(uint16_t)), sizeof(uint16_t));
            std::memcpy(blockData + sectorEndOffset, &origWord, sizeof(uint16_t));
        }

        return true;
    }

    static bool generateBlockFixups(
        uint8_t* blockData,
        size_t blockSize,
        uint16_t usaOffset,
        uint16_t newUsn,
        uint32_t sectorSize = NTFS_SECTOR_SIZE
    ) {
        if (!blockData || sectorSize < sizeof(uint16_t)) return false;
        if (blockSize < 8 || blockSize < sectorSize || (blockSize % sectorSize) != 0) {
            return false;
        }

        const size_t numSectors = blockSize / sectorSize;
        if (numSectors == 0 || numSectors >= UINT16_MAX) return false;

        const size_t usaBytes = (numSectors + 1) * sizeof(uint16_t);
        if (usaOffset < 8 ||
            usaOffset + usaBytes > blockSize ||
            usaOffset + usaBytes > sectorSize - sizeof(uint16_t)) {
            return false;
        }

        const uint16_t usaCount = static_cast<uint16_t>(numSectors + 1);
        std::memcpy(blockData + 4, &usaOffset, sizeof(usaOffset));
        std::memcpy(blockData + 6, &usaCount, sizeof(usaCount));
        std::memcpy(blockData + usaOffset, &newUsn, sizeof(uint16_t));

        for (size_t i = 0; i < numSectors; ++i) {
            const size_t sectorEndOffset = ((i + 1) * sectorSize) - sizeof(uint16_t);
            uint16_t origWord = 0;
            std::memcpy(&origWord, blockData + sectorEndOffset, sizeof(uint16_t));
            std::memcpy(blockData + usaOffset + ((i + 1) * sizeof(uint16_t)), &origWord, sizeof(uint16_t));
            std::memcpy(blockData + sectorEndOffset, &newUsn, sizeof(uint16_t));
        }

        return true;
    }

    static bool verifyFixups(uint8_t* recordData, size_t recordSize, uint32_t sectorSize = 512) {
        // Reject corrupt "BAAD" records and any unknown signature (support both NTFS 1.2 42B and NTFS 3.1 48B headers)
        if (recordSize < sizeof(MftRecordHeader)) return false;
        return verifyBlockFixups(recordData, recordSize, NTFS_FILE_SIGNATURE, 42, sectorSize);
    }

    static bool generateFixups(uint8_t* recordData, size_t recordSize, uint16_t newUsn, uint32_t sectorSize = 512) {
        if (!recordData || sectorSize < sizeof(uint16_t)) return false;
        if (recordSize < sizeof(MftRecordHeader) || recordSize < sectorSize || (recordSize % sectorSize) != 0) {
            return false;
        }

        const size_t numSectors = recordSize / sectorSize;
        if (numSectors == 0 || numSectors >= UINT16_MAX) return false;

        MftRecordHeader hdr{};
        std::memcpy(&hdr, recordData, sizeof(hdr));

        const size_t usaOffset = sizeof(MftRecordHeader);
        const size_t usaBytes = (numSectors + 1) * sizeof(uint16_t);
        if (usaOffset + usaBytes > recordSize ||
            usaOffset + usaBytes > sectorSize - sizeof(uint16_t)) {
            return false;
        }
        if (hdr.firstAttributeOffset != 0 && usaOffset + usaBytes > hdr.firstAttributeOffset) {
            return false;
        }

        return generateBlockFixups(recordData, recordSize, static_cast<uint16_t>(usaOffset), newUsn, sectorSize);
    }
};

// ============================================================================
// Run-Length Encoded Data Runs (LCN / VCN Extent Mapper)
// ============================================================================

struct DataRun {
    int64_t lcnOffset{0}; // -1 denotes a sparse run (no physical cluster allocation)
    uint64_t clusterCount{0};
};

class RunListEngine {
public:
    static bool parseRunList(const uint8_t* runList, size_t maxLen, std::vector<DataRun>& outRuns) {
        outRuns.clear();
        if (!runList || maxLen == 0) return false;

        size_t pos = 0;
        int64_t currentLcn = 0;
        uint64_t totalVcnClusters = 0;
        bool sawTerminator = false;

        while (pos < maxLen) {
            uint8_t header = runList[pos++];
            if (header == 0) {
                sawTerminator = true;
                break; // Terminating byte
            }

            const uint8_t lenFieldSize = header & 0x0F;
            const uint8_t offsetFieldSize = (header >> 4) & 0x0F;

            // Validate nibble bounds: length is 1..8 bytes, offset is 0..8 bytes (0 = sparse)
            if (lenFieldSize == 0 || lenFieldSize > 8 || offsetFieldSize > 8) {
                outRuns.clear();
                return false;
            }
            const size_t needed = static_cast<size_t>(lenFieldSize) + static_cast<size_t>(offsetFieldSize);
            if (needed > maxLen - pos) {
                outRuns.clear();
                return false;
            }

            // Decode unsigned length safely
            uint64_t length = 0;
            for (uint8_t i = 0; i < lenFieldSize; ++i) {
                length |= (static_cast<uint64_t>(runList[pos++]) << (static_cast<unsigned>(i) * 8u));
            }
            if (length == 0 || length > UINT64_MAX - totalVcnClusters) {
                outRuns.clear();
                return false;
            }
            totalVcnClusters += length;

            // Sparse run: offsetFieldSize == 0 -> lcnOffset = -1 without modifying currentLcn
            if (offsetFieldSize == 0) {
                outRuns.push_back({-1, length});
                continue;
            }

            // Decode unsigned offset and sign-extend without signed-shift UB
            uint64_t rawOffset = 0;
            for (uint8_t i = 0; i < offsetFieldSize; ++i) {
                rawOffset |= (static_cast<uint64_t>(runList[pos++]) << (static_cast<unsigned>(i) * 8u));
            }
            if (offsetFieldSize < 8) {
                const unsigned bits = static_cast<unsigned>(offsetFieldSize) * 8u;
                const uint64_t signBit = 1ULL << (bits - 1u);
                if ((rawOffset & signBit) != 0) {
                    rawOffset |= (~0ULL << bits);
                }
            }
            const int64_t offset = static_cast<int64_t>(rawOffset);

            // Checked signed addition for currentLcn + offset
            if ((offset > 0 && currentLcn > INT64_MAX - offset) ||
                (offset < 0 && currentLcn < INT64_MIN - offset)) {
                outRuns.clear();
                return false;
            }
            const int64_t nextLcn = currentLcn + offset;
            if (nextLcn < 0 || static_cast<uint64_t>(nextLcn) > UINT64_MAX - length) {
                outRuns.clear();
                return false;
            }
            currentLcn = nextLcn;
            outRuns.push_back({currentLcn, length});
        }

        if (!sawTerminator) {
            outRuns.clear();
            return false;
        }
        return true;
    }

    static bool encodeRunList(const std::vector<DataRun>& runs, std::vector<uint8_t>& outBytes) {
        outBytes.clear();
        int64_t prevLcn = 0;

        for (const auto& run : runs) {
            if (run.clusterCount == 0 || run.lcnOffset < -1) {
                outBytes.clear();
                return false;
            }

            uint8_t lenBuf[8]{};
            uint8_t lenSize = 0;
            uint64_t lenVal = run.clusterCount;
            do {
                lenBuf[lenSize++] = static_cast<uint8_t>(lenVal & 0xFFu);
                lenVal >>= 8u;
            } while (lenVal > 0 && lenSize < 8);

            uint8_t offBuf[8]{};
            uint8_t offSize = 0;
            if (run.lcnOffset >= 0) {
                const int64_t delta = run.lcnOffset - prevLcn;
                prevLcn = run.lcnOffset;

                if (delta >= 0) {
                    uint64_t u = static_cast<uint64_t>(delta);
                    do {
                        offBuf[offSize++] = static_cast<uint8_t>(u & 0xFFu);
                        u >>= 8u;
                    } while (u > 0 && offSize < 8);
                    if ((offBuf[offSize - 1] & 0x80u) != 0 && offSize < 8) {
                        offBuf[offSize++] = 0x00;
                    }
                } else {
                    const uint64_t u = static_cast<uint64_t>(delta);
                    for (uint8_t sz = 1; sz <= 8; ++sz) {
                        offBuf[sz - 1] = static_cast<uint8_t>((u >> ((sz - 1u) * 8u)) & 0xFFu);
                        offSize = sz;
                        if (sz == 8) break;
                        const uint64_t rem = u >> (static_cast<unsigned>(sz) * 8u);
                        const uint64_t allOnes = (~0ULL) >> (static_cast<unsigned>(sz) * 8u);
                        if (rem == allOnes && (offBuf[sz - 1] & 0x80u) != 0) {
                            break;
                        }
                    }
                }
            }

            const uint8_t header = static_cast<uint8_t>((lenSize & 0x0Fu) | ((offSize & 0x0Fu) << 4u));
            outBytes.push_back(header);
            for (uint8_t i = 0; i < lenSize; ++i) outBytes.push_back(lenBuf[i]);
            for (uint8_t i = 0; i < offSize; ++i) outBytes.push_back(offBuf[i]);
        }

        outBytes.push_back(0x00);
        return true;
    }
};

// ============================================================================
// NTFS File Record Representation
// ============================================================================

struct NtfsFileRecord {
    std::wstring fileName;
    uint64_t recordNumber{0};
    uint16_t flags{MFT_RECORD_IN_USE};
    uint32_t attributes{0x20}; // ARCHIVE
    uint64_t fileSize{0};
    std::vector<uint8_t> primaryData;
    std::unordered_map<std::wstring, std::vector<uint8_t>> alternateStreams;
    std::vector<std::wstring> childNames;
};

// ============================================================================
// Standalone Persistent NTFS 3.1 File System Engine
// ============================================================================

class NtfsFileSystem {
public:
    NtfsFileSystem() = default;

    /**
     * @brief Synthesize and format a spec-compliant on-disk NTFS 3.1 volume on a block device.
     */
    Status format(
        IBlockDevice& dev,
        uint32_t clusterSize = DEFAULT_CLUSTER_SIZE,
        std::wstring_view volumeLabel = L"Local Disk"
    ) {
        std::lock_guard<std::mutex> lock(mutex_);
        device_.reset();
        return formatLocked(dev, clusterSize, volumeLabel);
    }

    /**
     * @brief Overload accepting a shared_ptr block device to retain ownership after formatting.
     */
    Status format(
        std::shared_ptr<IBlockDevice> dev,
        uint32_t clusterSize = DEFAULT_CLUSTER_SIZE,
        std::wstring_view volumeLabel = L"Local Disk"
    ) {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!dev) return Status::InvalidParameter;
        Status st = formatLocked(*dev, clusterSize, volumeLabel);
        if (IsSuccess(st)) {
            device_ = std::move(dev);
            rawDevice_ = device_.get();
        }
        return st;
    }

    /**
     * @brief Mount an existing on-disk NTFS 3.1 volume (raw partition OR GPT/MBR partitioned image).
     */
    Status mount(std::shared_ptr<IBlockDevice> dev) {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!dev) return Status::InvalidParameter;

        const uint64_t secSize = dev->getBlockSize();
        if (secSize < sizeof(NtfsBootRecord) || (secSize != 512 && secSize != 4096)) {
            return Status::InvalidParameter;
        }
        const uint64_t devBlocks = dev->getTotalBlocks();
        if (devBlocks == 0) return Status::NoSuchDevice;

        // 1. Locate NTFS Boot Sector (direct at LBA 0 first, then GPT, then MBR)
        uint64_t partLba = 0;
        NtfsBootRecord boot{};
        bool foundNtfs = false;

        std::vector<uint8_t> secBuf(static_cast<size_t>(secSize), 0);
        Status st = dev->readBlock(0, secBuf);
        if (!IsSuccess(st)) return st;

        std::memcpy(&boot, secBuf.data(), sizeof(boot));
        if (std::memcmp(boot.oemId, "NTFS    ", 8) == 0 && boot.signature == 0xAA55) {
            partLba = 0;
            foundNtfs = true;
        }

        // Probe GPT partition table at LBA 1 if Sector 0 is not raw NTFS
        if (!foundNtfs && secSize == 512 && devBlocks >= 34) {
            std::vector<uint8_t> gptBuf(512, 0);
            if (IsSuccess(dev->readBlock(1, gptBuf))) {
                GptHeader gpt{};
                std::memcpy(&gpt, gptBuf.data(), sizeof(gpt));
                if (gpt.signature == GPT_HEADER_SIGNATURE &&
                    gpt.sizeOfPartitionEntry >= sizeof(GptPartitionEntry) &&
                    gpt.sizeOfPartitionEntry <= 512 &&
                    gpt.numPartitionEntries > 0 &&
                    gpt.partitionEntryLba < devBlocks) {
                    const uint32_t gptNumEntries = gpt.numPartitionEntries;
                    const uint32_t maxEntries = (std::min)(gptNumEntries, 128u);
                    const uint64_t totalEntryBytes = static_cast<uint64_t>(maxEntries) * gpt.sizeOfPartitionEntry;
                    const uint64_t entrySectors = (totalEntryBytes + 511u) / 512u;
                    std::vector<uint8_t> peBuf(static_cast<size_t>(entrySectors * 512u), 0);
                    bool readOk = true;
                    for (uint64_t s = 0; s < entrySectors; ++s) {
                        if (gpt.partitionEntryLba + s >= devBlocks ||
                            !IsSuccess(dev->readBlock(gpt.partitionEntryLba + s, std::span<uint8_t>(peBuf.data() + s * 512u, 512u)))) {
                            readOk = false;
                            break;
                        }
                    }
                    if (readOk) {
                        for (uint32_t i = 0; i < maxEntries; ++i) {
                            const size_t off = static_cast<size_t>(i) * gpt.sizeOfPartitionEntry;
                            if (off + sizeof(GptPartitionEntry) > peBuf.size()) break;
                            GptPartitionEntry pe{};
                            std::memcpy(&pe, peBuf.data() + off, sizeof(pe));
                            if (pe.startingLba != 0 && pe.endingLba > pe.startingLba && pe.startingLba < devBlocks) {
                                std::vector<uint8_t> cand(512, 0);
                                if (IsSuccess(dev->readBlock(pe.startingLba, cand))) {
                                    NtfsBootRecord candBoot{};
                                    std::memcpy(&candBoot, cand.data(), sizeof(candBoot));
                                    if (std::memcmp(candBoot.oemId, "NTFS    ", 8) == 0 && candBoot.signature == 0xAA55) {
                                        partLba = pe.startingLba;
                                        boot = candBoot;
                                        foundNtfs = true;
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        // Probe legacy MBR partition entries at LBA 0
        if (!foundNtfs && secSize == 512) {
            MbrSector mbr{};
            std::memcpy(&mbr, secBuf.data(), sizeof(mbr));
            if (mbr.signature == 0xAA55) {
                for (int i = 0; i < 4; ++i) {
                    const auto& p = mbr.partitions[i];
                    if (p.startingLba != 0 && p.sectorCount != 0 && p.partitionType != 0xEE && p.startingLba < devBlocks) {
                        std::vector<uint8_t> cand(512, 0);
                        if (IsSuccess(dev->readBlock(p.startingLba, cand))) {
                            NtfsBootRecord candBoot{};
                            std::memcpy(&candBoot, cand.data(), sizeof(candBoot));
                            if (std::memcmp(candBoot.oemId, "NTFS    ", 8) == 0 && candBoot.signature == 0xAA55) {
                                partLba = p.startingLba;
                                boot = candBoot;
                                foundNtfs = true;
                                break;
                            }
                        }
                    }
                }
            }
        }

        if (!foundNtfs) {
            return Status::VolumeNotMounted;
        }

        // 2. Validate NTFS Boot Sector geometry
        if ((boot.bytesPerSector != 512 && boot.bytesPerSector != 4096) ||
            boot.sectorsPerCluster == 0 ||
            boot.sectorsPerCluster > 128 ||
            (boot.sectorsPerCluster & (boot.sectorsPerCluster - 1)) != 0 ||
            boot.totalSectors64 == 0) {
            return Status::CorruptVolume;
        }
        const uint64_t clusBytes = static_cast<uint64_t>(boot.bytesPerSector) * boot.sectorsPerCluster;
        if (clusBytes == 0 || clusBytes > (64ULL * 1024 * 1024)) {
            return Status::CorruptVolume;
        }

        uint32_t mftRecSz = MFT_RECORD_SIZE;
        if (boot.clustersPerMftRecord < 0) {
            const int shift = -static_cast<int>(boot.clustersPerMftRecord);
            if (shift < 9 || shift > 16) return Status::CorruptVolume;
            mftRecSz = 1u << static_cast<unsigned>(shift);
        } else if (boot.clustersPerMftRecord > 0) {
            const uint64_t sz = static_cast<uint64_t>(boot.clustersPerMftRecord) * clusBytes;
            if (sz < 512 || sz > 65536) return Status::CorruptVolume;
            mftRecSz = static_cast<uint32_t>(sz);
        } else {
            return Status::CorruptVolume;
        }

        uint32_t idxBlkSz = 4096;
        if (boot.clustersPerIndexBlock < 0) {
            const int shift = -static_cast<int>(boot.clustersPerIndexBlock);
            if (shift >= 9 && shift <= 16) {
                idxBlkSz = 1u << static_cast<unsigned>(shift);
            }
        } else if (boot.clustersPerIndexBlock > 0) {
            const uint64_t sz = static_cast<uint64_t>(boot.clustersPerIndexBlock) * clusBytes;
            if (sz >= 512 && sz <= 65536) {
                idxBlkSz = static_cast<uint32_t>(sz);
            }
        }

        const uint64_t totalClusters = boot.totalSectors64 / boot.sectorsPerCluster;
        if (devBlocks <= partLba || (devBlocks - partLba) > UINT64_MAX / secSize) {
            return Status::CorruptVolume;
        }
        const uint64_t availPartBytes = (devBlocks - partLba) * secSize;
        if (boot.totalSectors64 > availPartBytes / boot.bytesPerSector) {
            return Status::CorruptVolume;
        }
        if (totalClusters == 0 || boot.mftStartLcn >= totalClusters) {
            return Status::CorruptVolume;
        }

        // Bind geometry and device
        device_ = dev;
        rawDevice_ = dev.get();
        partitionLba_ = partLba;
        sectorSize_ = boot.bytesPerSector;
        sectorsPerCluster_ = boot.sectorsPerCluster;
        clusterSize_ = static_cast<uint32_t>(clusBytes);
        totalSectors_ = boot.totalSectors64;
        totalClusters_ = totalClusters;
        mftStartLcn_ = boot.mftStartLcn;
        mftMirrStartLcn_ = boot.mftMirrStartLcn;
        mftRecordSize_ = mftRecSz;
        indexBlockSize_ = idxBlkSz;
        volumeSerialNumber_ = boot.volumeSerialNumber;
        volumeLabel_ = L"Local Disk";
        volumeMajorVersion_ = 3;
        volumeMinorVersion_ = 1;
        mftRuns_.clear();
        mftBitmapRuns_.clear();
        mftBitmap_.clear();
        mftBitmapNonResident_ = false;
        mftBitmapDataSize_ = 0;
        mftBitmapAllocSize_ = 0;
        protectedSystemRuns_.clear();
        rootSystemIndexEntries_.clear();
        bitmapRuns_.clear();
        clusterBitmap_.clear();
        bitmapDataSize_ = 0;
        mftRecordCount_ = 0;
        logStartLcn_ = 0;
        logClusters_ = 0;
        bootClusters_ = (clusterSize_ >= 4096) ? ((8192u + clusterSize_ - 1u) / clusterSize_) : 1u;
        mftMirrClusters_ = (4u * mftRecordSize_ + clusterSize_ - 1u) / clusterSize_;
        corruptedRecordSet_.clear();
        records_.clear();

        // 3. Read MFT Record #0 ($MFT) to decode its runlist (fallback to $MFTMirr #0 if MFT #0 is damaged)
        std::vector<uint8_t> mft0(mftRecordSize_, 0);
        bool mft0Valid = false;
        if (IsSuccess(readPartitionBytesLocked(mftStartLcn_ * clusterSize_, mft0.data(), mft0.size()))) {
            mft0Valid = UsaEngine::verifyFixups(mft0.data(), mft0.size(), NTFS_SECTOR_SIZE);
        }
        if (!mft0Valid && mftMirrStartLcn_ > 0 && mftMirrStartLcn_ < totalClusters_) {
            if (IsSuccess(readPartitionBytesLocked(mftMirrStartLcn_ * clusterSize_, mft0.data(), mft0.size()))) {
                mft0Valid = UsaEngine::verifyFixups(mft0.data(), mft0.size(), NTFS_SECTOR_SIZE);
            }
        }
        if (!mft0Valid) {
            device_.reset();
            rawDevice_ = nullptr;
            mounted_ = false;
            return Status::CorruptVolume;
        }

        // Extract $MFT #0's non-resident $DATA runlist, total record count, and $BITMAP (0xB0)
        {
            MftRecordHeader hdr0{};
            std::memcpy(&hdr0, mft0.data(), sizeof(hdr0));
            size_t off = hdr0.firstAttributeOffset;
            while (off + sizeof(AttributeHeader) <= mft0.size()) {
                AttributeHeader ah{};
                std::memcpy(&ah, mft0.data() + off, sizeof(ah));
                if (ah.type == ATTR_END_MARKER || ah.length < sizeof(AttributeHeader) || off + ah.length > mft0.size()) {
                    break;
                }
                if (ah.type == ATTR_DATA && ah.nameLength == 0 && ah.nonResident != 0 &&
                    ah.length >= sizeof(NonResidentAttributeHeader)) {
                    NonResidentAttributeHeader nr{};
                    std::memcpy(&nr, mft0.data() + off, sizeof(nr));
                    if (nr.runListOffset < ah.length) {
                        RunListEngine::parseRunList(mft0.data() + off + nr.runListOffset,
                                                    ah.length - nr.runListOffset, mftRuns_);
                    }
                    if (nr.dataSize > 0) {
                        mftRecordCount_ = nr.dataSize / mftRecordSize_;
                    }
                } else if (ah.type == ATTR_BITMAP && ah.nameLength == 0) {
                    if (ah.nonResident != 0 && ah.length >= sizeof(NonResidentAttributeHeader)) {
                        NonResidentAttributeHeader nr{};
                        std::memcpy(&nr, mft0.data() + off, sizeof(nr));
                        if (nr.runListOffset < ah.length &&
                            RunListEngine::parseRunList(mft0.data() + off + nr.runListOffset,
                                                        ah.length - nr.runListOffset, mftBitmapRuns_)) {
                            mftBitmapNonResident_ = true;
                            mftBitmapDataSize_ = nr.dataSize ? nr.dataSize : nr.allocatedSize;
                            mftBitmapAllocSize_ = nr.allocatedSize;
                            readNonResidentRunsLocked(mftBitmapRuns_, mftBitmapDataSize_, mftBitmap_);
                        }
                    } else if (ah.nonResident == 0 && ah.length >= sizeof(ResidentAttributeHeader)) {
                        ResidentAttributeHeader res{};
                        std::memcpy(&res, mft0.data() + off, sizeof(res));
                        if (res.valueOffset <= ah.length && res.valueLength <= ah.length - res.valueOffset) {
                            mftBitmapNonResident_ = false;
                            mftBitmapDataSize_ = res.valueLength;
                            mftBitmapAllocSize_ = res.valueLength;
                            mftBitmap_.assign(mft0.data() + off + res.valueOffset,
                                              mft0.data() + off + res.valueOffset + res.valueLength);
                        }
                    }
                }
                off += ah.length;
            }
            if (mftRecordCount_ == 0 && !mftRuns_.empty()) {
                uint64_t totalMftClus = 0;
                for (const auto& r : mftRuns_) totalMftClus += r.clusterCount;
                mftRecordCount_ = (totalMftClus * clusterSize_) / mftRecordSize_;
            }
            if (mftRecordCount_ < MFT_REC_USER_START) {
                mftRecordCount_ = 64;
            }
            const size_t minMftBmBytes = align8((std::max)(static_cast<size_t>((mftRecordCount_ + 7u) / 8u), size_t(8)));
            if (mftBitmap_.size() < minMftBmBytes) {
                mftBitmap_.resize(minMftBmBytes, 0);
            }
            if (mftBitmap_.size() >= 2) {
                mftBitmap_[0] = 0xFFu;
                mftBitmap_[1] = 0xFFu;
            }
        }

        // 4. Read $Volume (Record #3) for authentic volume label & NTFS version
        {
            std::vector<uint8_t> volBuf;
            bool volOk = readMftRecordVerifiedLocked(MFT_REC_VOLUME, volBuf);
            if (!volOk && mftMirrStartLcn_ > 0 && mftMirrStartLcn_ < totalClusters_) {
                volBuf.assign(mftRecordSize_, 0);
                if (IsSuccess(readPartitionBytesLocked(mftMirrStartLcn_ * clusterSize_ + MFT_REC_VOLUME * mftRecordSize_,
                                                       volBuf.data(), volBuf.size()))) {
                    volOk = UsaEngine::verifyFixups(volBuf.data(), volBuf.size(), NTFS_SECTOR_SIZE);
                }
            }
            if (volOk) {
                MftRecordHeader vhdr{};
                std::memcpy(&vhdr, volBuf.data(), sizeof(vhdr));
                size_t off = vhdr.firstAttributeOffset;
                while (off + sizeof(AttributeHeader) <= volBuf.size()) {
                    AttributeHeader ah{};
                    std::memcpy(&ah, volBuf.data() + off, sizeof(ah));
                    if (ah.type == ATTR_END_MARKER || ah.length < sizeof(AttributeHeader) || off + ah.length > volBuf.size()) {
                        break;
                    }
                    if (ah.type == ATTR_VOLUME_NAME && ah.nonResident == 0 &&
                        ah.length >= sizeof(ResidentAttributeHeader)) {
                        ResidentAttributeHeader res{};
                        std::memcpy(&res, volBuf.data() + off, sizeof(res));
                        if (res.valueOffset <= ah.length && res.valueLength <= ah.length - res.valueOffset) {
                            volumeLabel_ = readUtf16Le(volBuf.data() + off + res.valueOffset, res.valueLength / 2u);
                        }
                    } else if (ah.type == ATTR_VOLUME_INFORMATION && ah.nonResident == 0 &&
                               ah.length >= sizeof(ResidentAttributeHeader)) {
                        ResidentAttributeHeader res{};
                        std::memcpy(&res, volBuf.data() + off, sizeof(res));
                        if (res.valueLength >= sizeof(VolumeInformationAttr) &&
                            res.valueOffset + sizeof(VolumeInformationAttr) <= ah.length) {
                            VolumeInformationAttr vi{};
                            std::memcpy(&vi, volBuf.data() + off + res.valueOffset, sizeof(vi));
                            volumeMajorVersion_ = vi.majorVersion;
                            volumeMinorVersion_ = vi.minorVersion;
                        }
                    }
                    off += ah.length;
                }
            }
        }

        // 5. Read $Bitmap (Record #6) to track real allocated/free clusters
        {
            const uint64_t expectedBmBytes = (totalClusters_ + 7u) / 8u;
            std::vector<uint8_t> bmRec;
            if (readMftRecordVerifiedLocked(MFT_REC_BITMAP, bmRec)) {
                MftRecordHeader bhdr{};
                std::memcpy(&bhdr, bmRec.data(), sizeof(bhdr));
                size_t off = bhdr.firstAttributeOffset;
                while (off + sizeof(AttributeHeader) <= bmRec.size()) {
                    AttributeHeader ah{};
                    std::memcpy(&ah, bmRec.data() + off, sizeof(ah));
                    if (ah.type == ATTR_END_MARKER || ah.length < sizeof(AttributeHeader) || off + ah.length > bmRec.size()) {
                        break;
                    }
                    if (ah.type == ATTR_DATA && ah.nameLength == 0) {
                        if (ah.nonResident != 0 && ah.length >= sizeof(NonResidentAttributeHeader)) {
                            NonResidentAttributeHeader nr{};
                            std::memcpy(&nr, bmRec.data() + off, sizeof(nr));
                            if (nr.runListOffset < ah.length &&
                                RunListEngine::parseRunList(bmRec.data() + off + nr.runListOffset,
                                                            ah.length - nr.runListOffset, bitmapRuns_)) {
                                bitmapDataSize_ = nr.dataSize ? nr.dataSize : expectedBmBytes;
                                readNonResidentRunsLocked(bitmapRuns_, bitmapDataSize_, clusterBitmap_);
                            }
                        } else if (ah.nonResident == 0 && ah.length >= sizeof(ResidentAttributeHeader)) {
                            ResidentAttributeHeader res{};
                            std::memcpy(&res, bmRec.data() + off, sizeof(res));
                            if (res.valueOffset <= ah.length && res.valueLength <= ah.length - res.valueOffset) {
                                bitmapDataSize_ = res.valueLength;
                                clusterBitmap_.assign(bmRec.data() + off + res.valueOffset,
                                                      bmRec.data() + off + res.valueOffset + res.valueLength);
                            }
                        }
                        break;
                    }
                    off += ah.length;
                }
            }
            if (clusterBitmap_.size() < expectedBmBytes) {
                clusterBitmap_.resize(static_cast<size_t>(expectedBmBytes), 0);
            }
        }

        // Read $LogFile (#2) bounds if present (with $MFTMirr fallback for metadata cluster protection)
        {
            std::vector<uint8_t> logRec;
            if (readMftRecordWithMirrorFallbackLocked(MFT_REC_LOGFILE, logRec)) {
                MftRecordHeader lhdr{};
                std::memcpy(&lhdr, logRec.data(), sizeof(lhdr));
                size_t off = lhdr.firstAttributeOffset;
                while (off + sizeof(AttributeHeader) <= logRec.size()) {
                    AttributeHeader ah{};
                    std::memcpy(&ah, logRec.data() + off, sizeof(ah));
                    if (ah.type == ATTR_END_MARKER || ah.length < sizeof(AttributeHeader) || off + ah.length > logRec.size()) {
                        break;
                    }
                    if (ah.type == ATTR_DATA && ah.nameLength == 0 && ah.nonResident != 0 &&
                        ah.length >= sizeof(NonResidentAttributeHeader)) {
                        NonResidentAttributeHeader nr{};
                        std::memcpy(&nr, logRec.data() + off, sizeof(nr));
                        std::vector<DataRun> lRuns;
                        if (nr.runListOffset < ah.length &&
                            RunListEngine::parseRunList(logRec.data() + off + nr.runListOffset,
                                                        ah.length - nr.runListOffset, lRuns) &&
                            !lRuns.empty() && lRuns[0].lcnOffset >= 0) {
                            logStartLcn_ = static_cast<uint64_t>(lRuns[0].lcnOffset);
                            logClusters_ = lRuns[0].clusterCount;
                        }
                        break;
                    }
                    off += ah.length;
                }
            }
        }

        // Collect non-resident cluster runs of all system metadata records (#0..#15, excluding Root #5)
        // so allocator / reclamation can never touch $Boot, $AttrDef, $BadClus, $Secure, $UpCase, $Extend, etc.
        for (uint64_t sysRec = 0; sysRec < MFT_REC_USER_START; ++sysRec) {
            if (sysRec == MFT_REC_ROOT) continue;
            std::vector<DataRun> sysRuns;
            collectRecordNonResidentRunsLocked(sysRec, true, sysRuns, sysRec < 4);
            for (const auto& sr : sysRuns) {
                if (sr.lcnOffset >= 0 && sr.clusterCount > 0) {
                    protectedSystemRuns_.push_back(sr);
                }
            }
        }

        // 6. Hydrate Root Directory (#5) and walk real on-disk $I30 trees & active $MFT records
        hydrateFromDiskLocked();

        mounted_ = true;
        return Status::Success;
    }

    void unmount() {
        std::lock_guard<std::mutex> lock(mutex_);
        if (IBlockDevice* dev = activeDeviceLocked()) {
            dev->flush();
        }
        device_.reset();
        rawDevice_ = nullptr;
        mounted_ = false;
    }

    Status flush() {
        std::lock_guard<std::mutex> lock(mutex_);
        if (IBlockDevice* dev = activeDeviceLocked()) {
            return dev->flush();
        }
        return Status::Success;
    }

    [[nodiscard]] bool isMounted() const noexcept {
        return mounted_;
    }

    /**
     * @brief Create a file on the NTFS volume and commit to disk.
     */
    Status createFile(std::wstring_view path, uint32_t attributes = 0x20, uint64_t initialSize = 0) {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!mounted_) return Status::VolumeNotMounted;
        if (initialSize > (256ULL * 1024 * 1024)) return Status::InvalidParameter;

        std::wstring canon = canonicalizePath(path);
        if (canon == L"\\") return Status::ObjectNameCollision;
        for (const auto& [num, rec] : records_) {
            if (rec.fileName == canon) return Status::ObjectNameCollision;
        }

        uint64_t newRecNum = 0;
        if (!allocateMftRecordSlotLocked(newRecNum)) {
            return Status::DiskFull;
        }

        std::wstring parentPath = getParentPath(canon);
        uint64_t parentMft = findDirectoryRecordNumberLocked(parentPath);

        NtfsFileRecord rec;
        rec.fileName = canon;
        rec.recordNumber = newRecNum;
        rec.flags = MFT_RECORD_IN_USE;
        rec.attributes = attributes;
        rec.fileSize = initialSize;
        rec.primaryData.resize(static_cast<size_t>(initialSize), 0);

        records_[newRecNum] = std::move(rec);

        auto pIt = records_.find(parentMft);
        if (pIt != records_.end() && (pIt->second.flags & MFT_RECORD_DIRECTORY)) {
            pIt->second.childNames.push_back(canon);
        }

        if (activeDeviceLocked()) {
            Status st = commitFileRecordOnDiskLocked(newRecNum, parentMft);
            if (!IsSuccess(st)) {
                records_.erase(newRecNum);
                if (pIt != records_.end()) std::erase(pIt->second.childNames, canon);
                setMftRecordBitLocked(newRecNum, false);
                flushMftBitmapToDiskLocked();
                return st;
            }
            st = commitDirectoryRecordOnDiskLocked(parentMft);
            if (!IsSuccess(st)) return st;
        }

        return Status::Success;
    }

    /**
     * @brief Read data from primary stream or Alternate Data Stream (ADS).
     */
    Status readFile(std::wstring_view path, std::wstring_view streamName,
                     uint64_t offset, std::span<uint8_t> buffer, size_t& bytesRead) {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!mounted_) return Status::VolumeNotMounted;

        std::wstring canon = canonicalizePath(path);
        NtfsFileRecord* target = findRecordByPathLocked(canon);

        if (!target) return Status::NoSuchFile;
        if (target->flags & MFT_RECORD_DIRECTORY) return Status::FileIsADirectory;

        const std::vector<uint8_t>* stream = nullptr;
        if (streamName.empty()) {
            stream = &target->primaryData;
        } else {
            auto sIt = target->alternateStreams.find(std::wstring(streamName));
            if (sIt == target->alternateStreams.end()) return Status::NoSuchFile;
            stream = &sIt->second;
        }

        if (offset >= stream->size()) {
            bytesRead = 0;
            return Status::Success;
        }

        size_t available = static_cast<size_t>(stream->size() - offset);
        size_t toCopy = (std::min)(buffer.size(), available);
        std::memcpy(buffer.data(), stream->data() + offset, toCopy);
        bytesRead = toCopy;
        return Status::Success;
    }

    /**
     * @brief Write data to primary stream or Alternate Data Stream (ADS) and persist on disk.
     */
    Status writeFile(std::wstring_view path, std::wstring_view streamName,
                      uint64_t offset, std::span<const uint8_t> buffer, size_t& bytesWritten) {
        std::lock_guard<std::mutex> lock(mutex_);
        bytesWritten = 0;
        if (!mounted_) return Status::VolumeNotMounted;

        if (offset > UINT64_MAX - buffer.size()) {
            return Status::InvalidParameter;
        }
        const uint64_t endPos = offset + buffer.size();
        if (endPos > (256ULL * 1024 * 1024)) {
            return Status::InvalidParameter;
        }

        std::wstring canon = canonicalizePath(path);
        std::wstring parentPath = getParentPath(canon);
        uint64_t parentMft = findDirectoryRecordNumberLocked(parentPath);

        NtfsFileRecord* target = findRecordByPathLocked(canon);
        bool newlyCreated = false;
        uint64_t targetRecNum = 0;

        if (!target) {
            if (!allocateMftRecordSlotLocked(targetRecNum)) {
                return Status::DiskFull;
            }
            NtfsFileRecord rec;
            rec.fileName = canon;
            rec.recordNumber = targetRecNum;
            rec.flags = MFT_RECORD_IN_USE;
            rec.attributes = 0x20;
            records_[targetRecNum] = std::move(rec);
            target = &records_[targetRecNum];
            newlyCreated = true;

            auto pIt = records_.find(parentMft);
            if (pIt != records_.end() && (pIt->second.flags & MFT_RECORD_DIRECTORY)) {
                pIt->second.childNames.push_back(canon);
            }
        } else {
            targetRecNum = target->recordNumber;
        }

        if (target->flags & MFT_RECORD_DIRECTORY) return Status::FileIsADirectory;

        const uint64_t oldPrimarySize = target->fileSize;
        const bool hadAdsBefore = !streamName.empty() && target->alternateStreams.contains(std::wstring(streamName));
        std::vector<uint8_t> savedStreamBackup;
        std::vector<uint8_t>* stream = nullptr;
        if (streamName.empty()) {
            stream = &target->primaryData;
            if (!newlyCreated) savedStreamBackup = *stream;
        } else {
            stream = &target->alternateStreams[std::wstring(streamName)];
            if (!newlyCreated && hadAdsBefore) savedStreamBackup = *stream;
        }

        if (endPos > stream->size()) {
            stream->resize(static_cast<size_t>(endPos), 0);
            if (streamName.empty()) {
                target->fileSize = endPos;
            }
        }

        if (!buffer.empty()) {
            std::memcpy(stream->data() + offset, buffer.data(), buffer.size());
        }

        if (activeDeviceLocked()) {
            Status st = commitFileRecordOnDiskLocked(targetRecNum, parentMft);
            if (!IsSuccess(st)) {
                if (newlyCreated) {
                    records_.erase(targetRecNum);
                    auto pIt = records_.find(parentMft);
                    if (pIt != records_.end()) std::erase(pIt->second.childNames, canon);
                    setMftRecordBitLocked(targetRecNum, false);
                    flushMftBitmapToDiskLocked();
                } else if (streamName.empty()) {
                    target->primaryData = std::move(savedStreamBackup);
                    target->fileSize = oldPrimarySize;
                } else if (hadAdsBefore) {
                    target->alternateStreams[std::wstring(streamName)] = std::move(savedStreamBackup);
                } else {
                    target->alternateStreams.erase(std::wstring(streamName));
                }
                return st;
            }
            if (newlyCreated || target->fileSize != oldPrimarySize) {
                st = commitDirectoryRecordOnDiskLocked(parentMft);
                if (!IsSuccess(st)) return st;
            }
        }

        bytesWritten = buffer.size();
        return Status::Success;
    }

    /**
     * @brief Create a directory on the NTFS volume and commit to disk.
     */
    Status createDirectory(std::wstring_view path) {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!mounted_) return Status::VolumeNotMounted;

        std::wstring canon = canonicalizePath(path);
        if (canon == L"\\") return Status::ObjectNameCollision;
        for (const auto& [num, rec] : records_) {
            if (rec.fileName == canon) return Status::ObjectNameCollision;
        }

        uint64_t newRecNum = 0;
        if (!allocateMftRecordSlotLocked(newRecNum)) {
            return Status::DiskFull;
        }

        std::wstring parentPath = getParentPath(canon);
        uint64_t parentMft = findDirectoryRecordNumberLocked(parentPath);

        NtfsFileRecord rec;
        rec.fileName = canon;
        rec.recordNumber = newRecNum;
        rec.flags = MFT_RECORD_IN_USE | MFT_RECORD_DIRECTORY;
        rec.attributes = 0x10;
        records_[newRecNum] = std::move(rec);

        auto pIt = records_.find(parentMft);
        if (pIt != records_.end() && (pIt->second.flags & MFT_RECORD_DIRECTORY)) {
            pIt->second.childNames.push_back(canon);
        }

        if (activeDeviceLocked()) {
            Status st = commitDirectoryRecordOnDiskLocked(newRecNum);
            if (!IsSuccess(st)) {
                records_.erase(newRecNum);
                if (pIt != records_.end()) std::erase(pIt->second.childNames, canon);
                setMftRecordBitLocked(newRecNum, false);
                flushMftBitmapToDiskLocked();
                return st;
            }
            st = commitDirectoryRecordOnDiskLocked(parentMft);
            if (!IsSuccess(st)) return st;
        }

        return Status::Success;
    }

    /**
     * @brief Remove an empty directory and persist on disk.
     */
    Status removeDirectory(std::wstring_view path) {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!mounted_) return Status::VolumeNotMounted;

        std::wstring canon = canonicalizePath(path);
        if (canon == L"\\") return Status::AccessDenied;

        auto it = std::find_if(records_.begin(), records_.end(), [&](const auto& pair) {
            return pair.second.fileName == canon;
        });

        if (it == records_.end()) return Status::NoSuchFile;
        if (!(it->second.flags & MFT_RECORD_DIRECTORY)) return Status::NotADirectory;
        if (!it->second.childNames.empty()) return Status::DirectoryNotEmpty;

        const uint64_t targetRecNum = it->first;
        std::wstring parentPath = getParentPath(canon);
        uint64_t parentMft = findDirectoryRecordNumberLocked(parentPath);

        if (activeDeviceLocked()) {
            reclaimRecordClustersOnDiskLocked(targetRecNum, true);
        }

        auto pIt = records_.find(parentMft);
        if (pIt != records_.end()) {
            std::erase(pIt->second.childNames, canon);
        }

        records_.erase(it);

        if (activeDeviceLocked()) {
            markMftRecordFreeOnDiskLocked(targetRecNum);
            commitDirectoryRecordOnDiskLocked(parentMft);
        }

        return Status::Success;
    }

    /**
     * @brief Recursively remove a directory tree and reclaim all disk clusters & MFT records.
     */
    Status removeDirectoryRecursive(std::wstring_view path) {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!mounted_) return Status::VolumeNotMounted;

        std::wstring canon = canonicalizePath(path);
        if (canon == L"\\") return Status::AccessDenied;

        auto it = std::find_if(records_.begin(), records_.end(), [&](const auto& pair) {
            return pair.second.fileName == canon;
        });

        if (it == records_.end()) return Status::NoSuchFile;
        if (!(it->second.flags & MFT_RECORD_DIRECTORY)) return Status::NotADirectory;

        const uint64_t targetRecNum = it->first;
        std::wstring parentPath = getParentPath(canon);
        uint64_t parentMft = findDirectoryRecordNumberLocked(parentPath);

        std::wstring prefix = canon + L"\\";
        std::vector<uint64_t> toFree;
        for (const auto& [num, rec] : records_) {
            if (num == targetRecNum || rec.fileName.starts_with(prefix)) {
                toFree.push_back(num);
            }
        }

        if (activeDeviceLocked()) {
            for (uint64_t recNum : toFree) {
                reclaimRecordClustersOnDiskLocked(recNum, true);
            }
        }

        for (uint64_t recNum : toFree) {
            records_.erase(recNum);
        }

        auto pIt = records_.find(parentMft);
        if (pIt != records_.end()) {
            std::erase(pIt->second.childNames, canon);
        }

        if (activeDeviceLocked()) {
            for (uint64_t recNum : toFree) {
                markMftRecordFreeOnDiskLocked(recNum);
            }
            commitDirectoryRecordOnDiskLocked(parentMft);
        }

        return Status::Success;
    }

    /**
     * @brief Delete a single file, reclaiming clusters in $Bitmap, freeing MFT record, and updating parent $I30.
     */
    Status deleteFile(std::wstring_view path) {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!mounted_) return Status::VolumeNotMounted;

        std::wstring canon = canonicalizePath(path);
        auto it = std::find_if(records_.begin(), records_.end(), [&](const auto& pair) {
            return pair.second.fileName == canon;
        });

        if (it == records_.end()) return Status::NoSuchFile;
        if (it->second.flags & MFT_RECORD_DIRECTORY) return Status::FileIsADirectory;

        const uint64_t targetRecNum = it->first;
        std::wstring parentPath = getParentPath(canon);
        uint64_t parentMft = findDirectoryRecordNumberLocked(parentPath);

        if (activeDeviceLocked()) {
            reclaimRecordClustersOnDiskLocked(targetRecNum, false);
        }

        auto pIt = records_.find(parentMft);
        if (pIt != records_.end()) {
            std::erase(pIt->second.childNames, canon);
        }

        records_.erase(it);

        if (activeDeviceLocked()) {
            markMftRecordFreeOnDiskLocked(targetRecNum);
            commitDirectoryRecordOnDiskLocked(parentMft);
        }

        return Status::Success;
    }

    [[nodiscard]] size_t getRecordCount() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return records_.size();
    }

    /**
     * @brief Query file metadata record by path.
     */
    bool getFileRecord(std::wstring_view path, NtfsFileRecord& outRec) const {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!mounted_) return false;
        std::wstring canon = canonicalizePath(path);
        for (const auto& [num, rec] : records_) {
            if (rec.fileName == canon) {
                outRec = rec;
                return true;
            }
        }
        return false;
    }

    /**
     * @brief Enumerate children records of a directory.
     */
    bool listDirectory(std::wstring_view path, std::vector<NtfsFileRecord>& outRecords) const {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!mounted_) return false;
        std::wstring canon = canonicalizePath(path);
        const NtfsFileRecord* dirRec = nullptr;
        for (const auto& [num, rec] : records_) {
            if (rec.fileName == canon && (rec.flags & MFT_RECORD_DIRECTORY)) {
                dirRec = &rec;
                break;
            }
        }
        if (!dirRec) return false;

        outRecords.clear();
        for (const auto& childName : dirRec->childNames) {
            for (const auto& [num, rec] : records_) {
                if (rec.fileName == childName) {
                    outRecords.push_back(rec);
                    break;
                }
            }
        }
        return true;
    }

    /**
     * @brief Check if file or directory exists.
     */
    bool fileExists(std::wstring_view path) const {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!mounted_) return false;
        std::wstring canon = canonicalizePath(path);
        for (const auto& [num, rec] : records_) {
            if (rec.fileName == canon) return true;
        }
        return false;
    }

    /**
     * @brief Rename or move a file/directory and commit $FILE_NAME + parent $I30 updates to disk.
     */
    Status renameFile(std::wstring_view oldPath, std::wstring_view newPath, bool replaceIfExists) {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!mounted_) return Status::VolumeNotMounted;

        std::wstring oldCanon = canonicalizePath(oldPath);
        std::wstring newCanon = canonicalizePath(newPath);

        if (oldCanon == L"\\" || newCanon == L"\\") {
            return Status::InvalidParameter;
        }

        NtfsFileRecord* target = findRecordByPathLocked(oldCanon);
        if (!target) return Status::NoSuchFile;
        const uint64_t targetRecNum = target->recordNumber;

        if (oldCanon == newCanon) {
            return Status::Success;
        }

        // Prevent moving a directory into its own subtree
        if (target->flags & MFT_RECORD_DIRECTORY) {
            std::wstring oldPrefix = oldCanon + L"\\";
            if (newCanon.starts_with(oldPrefix)) {
                return Status::InvalidParameter;
            }
        }

        std::wstring oldParentPath = getParentPath(oldCanon);
        std::wstring newParentPath = getParentPath(newCanon);
        uint64_t oldParentMft = findDirectoryRecordNumberLocked(oldParentPath);
        uint64_t newParentMft = findDirectoryRecordNumberLocked(newParentPath);

        // Check if destination exists
        auto destIt = std::find_if(records_.begin(), records_.end(), [&](const auto& pair) {
            return pair.second.fileName == newCanon;
        });

        if (destIt != records_.end()) {
            if (!replaceIfExists) return Status::ObjectNameCollision;
            if (destIt->second.flags & MFT_RECORD_DIRECTORY) return Status::FileIsADirectory;

            const uint64_t destRecNum = destIt->first;
            if (activeDeviceLocked()) {
                reclaimRecordClustersOnDiskLocked(destRecNum, false);
            }

            auto dpIt = records_.find(newParentMft);
            if (dpIt != records_.end()) {
                std::erase(dpIt->second.childNames, newCanon);
            }
            records_.erase(destIt);
            if (activeDeviceLocked()) {
                markMftRecordFreeOnDiskLocked(destRecNum);
            }
            target = &records_[targetRecNum];
        }

        // Remove from old parent
        auto opIt = records_.find(oldParentMft);
        if (opIt != records_.end()) {
            std::erase(opIt->second.childNames, oldCanon);
        }

        target->fileName = newCanon;

        // If directory, update all recursive child prefixes AND childNames vectors
        if (target->flags & MFT_RECORD_DIRECTORY) {
            std::wstring oldPrefix = oldCanon + L"\\";
            std::wstring newPrefix = newCanon + L"\\";

            auto rewriteChildNames = [&](std::vector<std::wstring>& children) {
                for (auto& cn : children) {
                    if (cn.starts_with(oldPrefix)) {
                        cn = newPrefix + cn.substr(oldPrefix.size());
                    }
                }
            };

            rewriteChildNames(target->childNames);

            for (auto& [num, rec] : records_) {
                if (rec.fileName.starts_with(oldPrefix)) {
                    rec.fileName = newPrefix + rec.fileName.substr(oldPrefix.size());
                    if (rec.flags & MFT_RECORD_DIRECTORY) {
                        rewriteChildNames(rec.childNames);
                    }
                }
            }
        }

        // Add to new parent
        auto npIt = records_.find(newParentMft);
        if (npIt != records_.end() && (npIt->second.flags & MFT_RECORD_DIRECTORY)) {
            npIt->second.childNames.push_back(newCanon);
        }

        // Persist updated MFT record ($FILE_NAME + parentDirectory) and parent $I30 indexes on disk
        if (activeDeviceLocked()) {
            Status st = Status::Success;
            if (target->flags & MFT_RECORD_DIRECTORY) {
                st = commitDirectoryRecordOnDiskLocked(targetRecNum);
            } else {
                st = commitFileRecordOnDiskLocked(targetRecNum, newParentMft);
            }
            if (!IsSuccess(st)) return st;

            st = commitDirectoryRecordOnDiskLocked(oldParentMft);
            if (!IsSuccess(st)) return st;
            if (newParentMft != oldParentMft) {
                st = commitDirectoryRecordOnDiskLocked(newParentMft);
                if (!IsSuccess(st)) return st;
            }
        }

        return Status::Success;
    }

    /**
     * @brief Truncate or extend primary file size.
     */
    Status setFileSize(std::wstring_view path, uint64_t newSize) {
        return setStreamSize(path, L"", newSize);
    }

    /**
     * @brief Truncate or extend primary stream or Alternate Data Stream (ADS) size and persist on disk.
     */
    Status setStreamSize(std::wstring_view path, std::wstring_view streamName, uint64_t newSize) {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!mounted_) return Status::VolumeNotMounted;
        if (newSize > (256ULL * 1024 * 1024)) return Status::InvalidParameter;

        std::wstring canon = canonicalizePath(path);
        NtfsFileRecord* rec = findRecordByPathLocked(canon);
        if (!rec) return Status::NoSuchFile;
        if (rec->flags & MFT_RECORD_DIRECTORY) return Status::FileIsADirectory;

        const uint64_t parentMft = findDirectoryRecordNumberLocked(getParentPath(canon));

        if (streamName.empty()) {
            rec->primaryData.resize(static_cast<size_t>(newSize), 0);
            rec->fileSize = newSize;
            if (activeDeviceLocked()) {
                Status st = commitFileRecordOnDiskLocked(rec->recordNumber, parentMft);
                if (!IsSuccess(st)) return st;
                st = commitDirectoryRecordOnDiskLocked(parentMft);
                if (!IsSuccess(st)) return st;
            }
            return Status::Success;
        }

        auto sIt = rec->alternateStreams.find(std::wstring(streamName));
        if (sIt == rec->alternateStreams.end()) {
            return Status::NoSuchFile;
        }
        sIt->second.resize(static_cast<size_t>(newSize), 0);
        if (activeDeviceLocked()) {
            Status st = commitFileRecordOnDiskLocked(rec->recordNumber, parentMft);
            if (!IsSuccess(st)) return st;
        }
        return Status::Success;
    }

    /**
     * @brief Set file attributes and persist to disk.
     */
    Status setFileAttributes(std::wstring_view path, uint32_t attributes) {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!mounted_) return Status::VolumeNotMounted;

        std::wstring canon = canonicalizePath(path);
        NtfsFileRecord* rec = findRecordByPathLocked(canon);
        if (!rec) return Status::NoSuchFile;

        rec->attributes = attributes;
        if (activeDeviceLocked()) {
            const uint64_t parentMft = findDirectoryRecordNumberLocked(getParentPath(canon));
            if (rec->flags & MFT_RECORD_DIRECTORY) {
                commitDirectoryRecordOnDiskLocked(rec->recordNumber);
            } else {
                commitFileRecordOnDiskLocked(rec->recordNumber, parentMft);
            }
            if (rec->recordNumber != MFT_REC_ROOT) {
                commitDirectoryRecordOnDiskLocked(parentMft);
            }
        }
        return Status::Success;
    }

    /**
     * @brief List Alternate Data Streams for a file.
     */
    bool listStreams(std::wstring_view path, std::vector<std::wstring>& outStreams) const {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!mounted_) return false;

        std::wstring canon = canonicalizePath(path);
        for (const auto& [num, rec] : records_) {
            if (rec.fileName == canon) {
                outStreams.clear();
                for (const auto& [sName, _] : rec.alternateStreams) {
                    outStreams.push_back(sName);
                }
                return true;
            }
        }
        return false;
    }

    /**
     * @brief Delete an Alternate Data Stream and persist to disk.
     */
    Status deleteStream(std::wstring_view path, std::wstring_view streamName) {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!mounted_) return Status::VolumeNotMounted;

        std::wstring canon = canonicalizePath(path);
        NtfsFileRecord* rec = findRecordByPathLocked(canon);
        if (!rec) return Status::NoSuchFile;

        auto it = rec->alternateStreams.find(std::wstring(streamName));
        if (it == rec->alternateStreams.end()) {
            return Status::NoSuchFile;
        }
        rec->alternateStreams.erase(it);
        if (activeDeviceLocked()) {
            const uint64_t parentMft = findDirectoryRecordNumberLocked(getParentPath(canon));
            Status st = commitFileRecordOnDiskLocked(rec->recordNumber, parentMft);
            if (!IsSuccess(st)) return st;
        }
        return Status::Success;
    }

    /**
     * @brief Real on-disk MFT scrub: reads in-use MFT records from storage, verifies "FILE" magic,
     *        USA fixups, attribute layout, and non-resident runlist bounds; repairs records < 4 from
     *        $MFTMirr and rebuilds user/directory records on disk when repair == true.
     */
    void scrubMftRecords(std::vector<uint64_t>& corruptedRecords, bool repair = false) {
        std::lock_guard<std::mutex> lock(mutex_);
        corruptedRecords.clear();

        IBlockDevice* dev = activeDeviceLocked();
        if (!dev) {
            for (auto& [num, rec] : records_) {
                bool recordCorrupt = rec.fileName.empty() || corruptedRecordSet_.contains(num);
                if (recordCorrupt) {
                    corruptedRecords.push_back(num);
                    if (repair) corruptedRecordSet_.erase(num);
                }
            }
            return;
        }

        uint64_t scanLimit = (std::max)(mftRecordCount_, static_cast<uint64_t>(MFT_REC_USER_START));
        for (const auto& [num, _] : records_) {
            if (num + 1 > scanLimit) scanLimit = num + 1;
        }

        bool anyRepaired = false;
        for (uint64_t r = 0; r < scanLimit; ++r) {
            std::vector<uint8_t> raw;
            const bool expectedInUse = (r <= MFT_REC_BOOT) || records_.contains(r);
            if (!readMftRecordRawLocked(r, raw)) {
                if (expectedInUse) {
                    corruptedRecords.push_back(r);
                }
                continue;
            }

            // Skip completely empty / unused slots that aren't expected in use
            bool allZero = std::all_of(raw.begin(), raw.end(), [](uint8_t b) { return b == 0; });
            if (allZero && !expectedInUse) {
                continue;
            }

            MftRecordHeader hdr{};
            std::memcpy(&hdr, raw.data(), sizeof(hdr));

            if (hdr.magic == NTFS_FILE_SIGNATURE && (hdr.flags & MFT_RECORD_IN_USE) == 0 && !expectedInUse) {
                continue; // Cleanly freed slot
            }

            bool corrupt = false;
            if (corruptedRecordSet_.contains(r)) {
                corrupt = true;
            }
            if (expectedInUse && (hdr.flags & MFT_RECORD_IN_USE) == 0) {
                corrupt = true;
            }
            if (auto it = records_.find(r); it != records_.end() && it->second.fileName.empty()) {
                corrupt = true;
            }

            // 1. Verify "FILE" magic and USA fixups on a working copy
            std::vector<uint8_t> verified = raw;
            if (!corrupt) {
                if (hdr.magic != NTFS_FILE_SIGNATURE ||
                    !UsaEngine::verifyFixups(verified.data(), mftRecordSize_, NTFS_SECTOR_SIZE)) {
                    corrupt = true;
                }
            }

            // 2. Verify attribute structure and non-resident runlist bounds
            if (!corrupt) {
                if (hdr.firstAttributeOffset < sizeof(MftRecordHeader) ||
                    hdr.firstAttributeOffset >= mftRecordSize_ ||
                    (hdr.firstAttributeOffset % 8u) != 0) {
                    corrupt = true;
                } else {
                    size_t off = hdr.firstAttributeOffset;
                    bool foundEnd = false;
                    while (off + sizeof(uint32_t) <= mftRecordSize_) {
                        uint32_t attrType = 0;
                        std::memcpy(&attrType, verified.data() + off, sizeof(attrType));
                        if (attrType == ATTR_END_MARKER) {
                            foundEnd = true;
                            break;
                        }
                        if (off + sizeof(AttributeHeader) > mftRecordSize_) {
                            corrupt = true;
                            break;
                        }
                        AttributeHeader ah{};
                        std::memcpy(&ah, verified.data() + off, sizeof(ah));
                        if (ah.length < sizeof(AttributeHeader) ||
                            off + ah.length > mftRecordSize_ ||
                            (ah.length % 8u) != 0) {
                            corrupt = true;
                            break;
                        }
                        if (ah.nonResident != 0) {
                            if (ah.length < sizeof(NonResidentAttributeHeader)) {
                                corrupt = true;
                                break;
                            }
                            NonResidentAttributeHeader nr{};
                            std::memcpy(&nr, verified.data() + off, sizeof(nr));
                            if (nr.runListOffset >= ah.length) {
                                corrupt = true;
                                break;
                            }
                            std::vector<DataRun> runs;
                            if (!RunListEngine::parseRunList(verified.data() + off + nr.runListOffset,
                                                             ah.length - nr.runListOffset, runs)) {
                                corrupt = true;
                                break;
                            }
                            for (const auto& run : runs) {
                                if (run.lcnOffset >= 0) {
                                    const uint64_t start = static_cast<uint64_t>(run.lcnOffset);
                                    if (start >= totalClusters_ || run.clusterCount > totalClusters_ - start) {
                                        corrupt = true;
                                        break;
                                    }
                                }
                            }
                            if (corrupt) break;
                        }
                        off += ah.length;
                    }
                    if (!foundEnd) {
                        corrupt = true;
                    }
                }
            }

            if (corrupt) {
                corruptedRecords.push_back(r);
                if (repair) {
                    corruptedRecordSet_.erase(r);
                    if (r < 4 && mftMirrStartLcn_ > 0 && mftMirrStartLcn_ < totalClusters_) {
                        // Restore system record #0..#3 directly from $MFTMirr on disk
                        std::vector<uint8_t> mirrRaw(mftRecordSize_, 0);
                        const uint64_t mirrOff = mftMirrStartLcn_ * clusterSize_ + r * mftRecordSize_;
                        if (IsSuccess(readPartitionBytesLocked(mirrOff, mirrRaw.data(), mirrRaw.size()))) {
                            std::vector<uint8_t> mirrCheck = mirrRaw;
                            if (UsaEngine::verifyFixups(mirrCheck.data(), mftRecordSize_, NTFS_SECTOR_SIZE)) {
                                uint64_t dstOff = 0;
                                if (mftRecordToRelByteOffsetLocked(r, dstOff)) {
                                    if (IsSuccess(writePartitionBytesLocked(dstOff, mirrRaw.data(), mirrRaw.size()))) {
                                        anyRepaired = true;
                                    }
                                }
                            }
                        }
                    } else if (auto it = records_.find(r); it != records_.end()) {
                        // Re-serialize authoritative in-memory record with fresh USA fixups to disk
                        if (it->second.flags & MFT_RECORD_DIRECTORY) {
                            if (IsSuccess(commitDirectoryRecordOnDiskLocked(r))) {
                                anyRepaired = true;
                            }
                        } else {
                            const uint64_t parentMft = findDirectoryRecordNumberLocked(getParentPath(it->second.fileName));
                            if (IsSuccess(commitFileRecordOnDiskLocked(r, parentMft))) {
                                anyRepaired = true;
                            }
                        }
                    } else if (r == MFT_REC_BITMAP && !bitmapRuns_.empty()) {
                        if (IsSuccess(writeBitmapMftRecordLocked())) {
                            anyRepaired = true;
                        }
                    }
                }
            }
        }

        if (anyRepaired) {
            dev->flush();
        }
    }

    /**
     * @brief Corrupt an MFT record's on-disk USA fixup tail word for bit-rot / scrubber testing.
     */
    void corruptRecordUSA(uint64_t recordNumber) {
        std::lock_guard<std::mutex> lock(mutex_);
        if (activeDeviceLocked()) {
            std::vector<uint8_t> raw;
            uint64_t relOff = 0;
            if (readMftRecordRawLocked(recordNumber, raw) &&
                mftRecordToRelByteOffsetLocked(recordNumber, relOff) &&
                raw.size() >= NTFS_SECTOR_SIZE) {
                raw[raw.size() - 2] ^= 0xFFu;
                raw[raw.size() - 1] ^= 0x5Au;
                writePartitionBytesLocked(relOff, raw.data(), raw.size());
                return;
            }
        }
        corruptedRecordSet_.insert(recordNumber);
    }

    [[nodiscard]] uint64_t getUsedBytes() const {
        std::lock_guard<std::mutex> lock(mutex_);
        uint64_t used = 0;
        const uint64_t cs = clusterSize_ ? static_cast<uint64_t>(clusterSize_) : 4096ULL;
        auto alignCluster = [cs](uint64_t sz) -> uint64_t {
            if (sz == 0) return 0;
            return (((sz - 1) / cs) + 1) * cs;
        };
        for (const auto& [num, rec] : records_) {
            used += alignCluster(rec.primaryData.size());
            for (const auto& [sName, sData] : rec.alternateStreams) {
                used += alignCluster(sData.size());
            }
        }
        return used;
    }

    [[nodiscard]] std::wstring getVolumeLabel() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return volumeLabel_;
    }

    void setVolumeLabel(std::wstring_view label) {
        std::lock_guard<std::mutex> lock(mutex_);
        volumeLabel_ = label;
        if (mounted_ && activeDeviceLocked()) {
            writeVolumeMftRecordLocked();
        }
    }

    [[nodiscard]] uint64_t getVolumeSerialNumber() const noexcept {
        return volumeSerialNumber_;
    }

    [[nodiscard]] uint64_t getTotalSectors() const noexcept {
        return totalSectors_;
    }

    [[nodiscard]] uint32_t getClusterSize() const noexcept {
        return clusterSize_;
    }

    [[nodiscard]] std::shared_ptr<IBlockDevice> getDevice() const noexcept {
        return device_;
    }

    [[nodiscard]] uint64_t getPartitionLba() const noexcept {
        return partitionLba_;
    }

    [[nodiscard]] uint64_t getMftStartLcn() const noexcept {
        return mftStartLcn_;
    }

    [[nodiscard]] uint64_t getMftMirrStartLcn() const noexcept {
        return mftMirrStartLcn_;
    }

    [[nodiscard]] uint32_t getMftRecordSize() const noexcept {
        return mftRecordSize_;
    }

    [[nodiscard]] uint64_t getAllocatedClusterCount() const {
        std::lock_guard<std::mutex> lock(mutex_);
        uint64_t count = 0;
        for (uint64_t c = 0; c < totalClusters_; ++c) {
            const size_t byteIdx = static_cast<size_t>(c >> 3u);
            if (byteIdx < clusterBitmap_.size() &&
                (clusterBitmap_[byteIdx] & static_cast<uint8_t>(1u << (c & 7u))) != 0) {
                ++count;
            }
        }
        return count;
    }

    [[nodiscard]] uint64_t getMftRecordCount() const noexcept {
        return mftRecordCount_;
    }

    [[nodiscard]] uint64_t getAllocatedMftRecordCount() const {
        std::lock_guard<std::mutex> lock(mutex_);
        uint64_t count = 0;
        const uint64_t limit = (std::max)(mftRecordCount_, static_cast<uint64_t>(mftBitmap_.size()) * 8u);
        for (uint64_t r = 0; r < limit; ++r) {
            if (isMftRecordBitSetLocked(r)) {
                ++count;
            }
        }
        return count;
    }

    [[nodiscard]] bool isMftRecordAllocated(uint64_t recNum) const {
        std::lock_guard<std::mutex> lock(mutex_);
        return isMftRecordBitSetLocked(recNum);
    }

private:
    static constexpr size_t align8(size_t v) noexcept {
        return (v + 7u) & ~size_t(7u);
    }

    static uint64_t makeFileReference(uint64_t recordNumber, uint16_t seqNum = 1) noexcept {
        return (static_cast<uint64_t>(seqNum) << 48u) | (recordNumber & 0x0000FFFFFFFFFFFFULL);
    }

    static void writeUtf16Le(uint8_t* dst, std::wstring_view text, size_t maxUnits) noexcept {
        const size_t n = (std::min)(text.size(), maxUnits);
        for (size_t i = 0; i < n; ++i) {
            const uint16_t ch = static_cast<uint16_t>(text[i]);
            dst[i * 2u] = static_cast<uint8_t>(ch & 0xFFu);
            dst[i * 2u + 1u] = static_cast<uint8_t>((ch >> 8u) & 0xFFu);
        }
    }

    static std::wstring readUtf16Le(const uint8_t* src, size_t numUnits) {
        std::wstring out;
        out.reserve(numUnits);
        for (size_t i = 0; i < numUnits; ++i) {
            const uint16_t ch = static_cast<uint16_t>(src[i * 2u]) |
                                (static_cast<uint16_t>(src[i * 2u + 1u]) << 8u);
            out.push_back(static_cast<wchar_t>(ch));
        }
        return out;
    }

    static bool lessIgnoreCase(std::wstring_view a, std::wstring_view b) noexcept {
        const size_t n = (std::min)(a.size(), b.size());
        for (size_t i = 0; i < n; ++i) {
            const wint_t ca = std::towupper(static_cast<wint_t>(a[i]));
            const wint_t cb = std::towupper(static_cast<wint_t>(b[i]));
            if (ca != cb) return ca < cb;
        }
        return a.size() < b.size();
    }

    static std::wstring canonicalizePath(std::wstring_view path) {
        std::wstring s(path);
        for (auto& c : s) {
            if (c == L'/') c = L'\\';
        }
        if (!s.starts_with(L"\\")) {
            s = L"\\" + s;
        }
        while (s.size() > 1 && s[1] == L'\\') {
            s.erase(0, 1);
        }
        while (s.size() > 1 && s.back() == L'\\') {
            s.pop_back();
        }
        return s;
    }

    static std::wstring getParentPath(std::wstring_view path) {
        size_t idx = path.find_last_of(L'\\');
        if (idx == std::wstring_view::npos || idx == 0) return L"\\";
        return std::wstring(path.substr(0, idx));
    }

    static std::wstring getLeafName(std::wstring_view path) {
        size_t idx = path.find_last_of(L'\\');
        if (idx == std::wstring_view::npos) return std::wstring(path);
        return std::wstring(path.substr(idx + 1));
    }

    IBlockDevice* activeDeviceLocked() const noexcept {
        return device_ ? device_.get() : rawDevice_;
    }

    uint16_t nextUsnLocked() noexcept {
        ++usnCounter_;
        if (usnCounter_ == 0 || usnCounter_ == 0xFFFFu) {
            usnCounter_ = 1;
        }
        return usnCounter_;
    }

    uint64_t alignClusterSizeLocked(uint64_t sz) const noexcept {
        if (sz == 0) return 0;
        const uint64_t cs = clusterSize_ ? static_cast<uint64_t>(clusterSize_) : DEFAULT_CLUSTER_SIZE;
        return (((sz - 1u) / cs) + 1u) * cs;
    }

    NtfsFileRecord* findRecordByPathLocked(std::wstring_view canon) {
        for (auto& [num, rec] : records_) {
            if (rec.fileName == canon) return &rec;
        }
        return nullptr;
    }

    uint64_t findDirectoryRecordNumberLocked(std::wstring_view dirCanon) const {
        for (const auto& [num, rec] : records_) {
            if (rec.fileName == dirCanon && (rec.flags & MFT_RECORD_DIRECTORY)) {
                return num;
            }
        }
        return MFT_REC_ROOT;
    }

    // ------------------------------------------------------------------------
    // Low-Level Partition Byte I/O (sector-aligned with automatic RMW fallback)
    // ------------------------------------------------------------------------

    Status readPartitionBytesLocked(uint64_t relByteOffset, uint8_t* dst, size_t len) const {
        IBlockDevice* dev = activeDeviceLocked();
        if (!dev) return Status::NoSuchDevice;
        if (len == 0) return Status::Success;

        const uint64_t blkSz = dev->getBlockSize();
        const uint64_t totalBlks = dev->getTotalBlocks();
        if (blkSz == 0 || totalBlks == 0) return Status::DeviceError;

        const uint64_t absBaseBytes = partitionLba_ * blkSz;
        if (relByteOffset > UINT64_MAX - absBaseBytes) return Status::InvalidParameter;
        uint64_t curByte = absBaseBytes + relByteOffset;
        size_t copied = 0;
        std::vector<uint8_t> secBuf(static_cast<size_t>(blkSz), 0);

        while (copied < len) {
            const uint64_t lba = curByte / blkSz;
            const size_t inSec = static_cast<size_t>(curByte % blkSz);
            if (lba >= totalBlks) return Status::DeviceError;

            const size_t chunk = (std::min)(len - copied, static_cast<size_t>(blkSz) - inSec);
            if (inSec == 0 && chunk == blkSz) {
                Status st = dev->readBlock(lba, std::span<uint8_t>(dst + copied, static_cast<size_t>(blkSz)));
                if (!IsSuccess(st)) return st;
            } else {
                Status st = dev->readBlock(lba, secBuf);
                if (!IsSuccess(st)) return st;
                std::memcpy(dst + copied, secBuf.data() + inSec, chunk);
            }
            curByte += chunk;
            copied += chunk;
        }
        return Status::Success;
    }

    Status writePartitionBytesLocked(uint64_t relByteOffset, const uint8_t* src, size_t len) const {
        IBlockDevice* dev = activeDeviceLocked();
        if (!dev) return Status::NoSuchDevice;
        if (len == 0) return Status::Success;

        const uint64_t blkSz = dev->getBlockSize();
        const uint64_t totalBlks = dev->getTotalBlocks();
        if (blkSz == 0 || totalBlks == 0) return Status::DeviceError;

        const uint64_t absBaseBytes = partitionLba_ * blkSz;
        if (relByteOffset > UINT64_MAX - absBaseBytes) return Status::InvalidParameter;
        uint64_t curByte = absBaseBytes + relByteOffset;
        size_t written = 0;
        std::vector<uint8_t> secBuf(static_cast<size_t>(blkSz), 0);

        while (written < len) {
            const uint64_t lba = curByte / blkSz;
            const size_t inSec = static_cast<size_t>(curByte % blkSz);
            if (lba >= totalBlks) return Status::DeviceError;

            const size_t chunk = (std::min)(len - written, static_cast<size_t>(blkSz) - inSec);
            if (inSec == 0 && chunk == blkSz) {
                Status st = dev->writeBlock(lba, std::span<const uint8_t>(src + written, static_cast<size_t>(blkSz)));
                if (!IsSuccess(st)) return st;
            } else {
                Status st = dev->readBlock(lba, secBuf);
                if (!IsSuccess(st)) return st;
                std::memcpy(secBuf.data() + inSec, src + written, chunk);
                st = dev->writeBlock(lba, secBuf);
                if (!IsSuccess(st)) return st;
            }
            curByte += chunk;
            written += chunk;
        }
        return Status::Success;
    }

    Status zeroPartitionRangeLocked(uint64_t relByteOffset, uint64_t len) const {
        std::vector<uint8_t> zeros(static_cast<size_t>((std::min)(len, static_cast<uint64_t>(65536u))), 0);
        uint64_t done = 0;
        while (done < len) {
            const size_t chunk = static_cast<size_t>((std::min)(len - done, static_cast<uint64_t>(zeros.size())));
            Status st = writePartitionBytesLocked(relByteOffset + done, zeros.data(), chunk);
            if (!IsSuccess(st)) return st;
            done += chunk;
        }
        return Status::Success;
    }

    // ------------------------------------------------------------------------
    // MFT Record Addressing & USA-Protected Read/Write
    // ------------------------------------------------------------------------

    bool mftRecordToRelByteOffsetLocked(uint64_t recordNumber, uint64_t& outRelByteOffset) const noexcept {
        if (mftRecordSize_ == 0 || clusterSize_ == 0) return false;
        if (recordNumber > UINT64_MAX / mftRecordSize_) return false;

        const uint64_t byteOffset = recordNumber * mftRecordSize_;
        const uint64_t vcn = byteOffset / clusterSize_;
        const uint64_t inCluster = byteOffset % clusterSize_;

        if (!mftRuns_.empty()) {
            uint64_t curVcn = 0;
            for (const auto& run : mftRuns_) {
                if (vcn >= curVcn && vcn < curVcn + run.clusterCount) {
                    if (run.lcnOffset < 0) return false;
                    const uint64_t lcn = static_cast<uint64_t>(run.lcnOffset) + (vcn - curVcn);
                    if (lcn >= totalClusters_) return false;
                    outRelByteOffset = lcn * clusterSize_ + inCluster;
                    return true;
                }
                curVcn += run.clusterCount;
            }
            return false;
        }

        const uint64_t linearOff = mftStartLcn_ * clusterSize_ + byteOffset;
        if (linearOff + mftRecordSize_ > totalClusters_ * clusterSize_) return false;
        outRelByteOffset = linearOff;
        return true;
    }

    bool readMftRecordRawLocked(uint64_t recordNumber, std::vector<uint8_t>& outBuf) const {
        uint64_t relOff = 0;
        if (!mftRecordToRelByteOffsetLocked(recordNumber, relOff)) return false;
        outBuf.assign(mftRecordSize_, 0);
        return IsSuccess(readPartitionBytesLocked(relOff, outBuf.data(), outBuf.size()));
    }

    bool readMftRecordVerifiedLocked(uint64_t recordNumber, std::vector<uint8_t>& outBuf) const {
        if (!readMftRecordRawLocked(recordNumber, outBuf)) return false;
        return UsaEngine::verifyFixups(outBuf.data(), mftRecordSize_, NTFS_SECTOR_SIZE);
    }

    bool readMftRecordWithMirrorFallbackLocked(uint64_t recordNumber, std::vector<uint8_t>& outBuf) const {
        if (readMftRecordVerifiedLocked(recordNumber, outBuf)) return true;
        if (recordNumber < 4 && mftMirrStartLcn_ > 0 && mftMirrStartLcn_ < totalClusters_) {
            outBuf.assign(mftRecordSize_, 0);
            const uint64_t mirrOff = mftMirrStartLcn_ * clusterSize_ + recordNumber * mftRecordSize_;
            if (IsSuccess(readPartitionBytesLocked(mirrOff, outBuf.data(), outBuf.size()))) {
                return UsaEngine::verifyFixups(outBuf.data(), mftRecordSize_, NTFS_SECTOR_SIZE);
            }
        }
        return false;
    }

    Status writeMftRecordSealedLocked(uint64_t recordNumber, std::vector<uint8_t>& recBuf) {
        if (recBuf.size() != mftRecordSize_) return Status::InvalidParameter;
        if (!UsaEngine::generateFixups(recBuf.data(), mftRecordSize_, nextUsnLocked(), NTFS_SECTOR_SIZE)) {
            return Status::CorruptVolume;
        }
        uint64_t relOff = 0;
        if (!mftRecordToRelByteOffsetLocked(recordNumber, relOff)) {
            return Status::DiskFull;
        }
        Status st = writePartitionBytesLocked(relOff, recBuf.data(), recBuf.size());
        if (!IsSuccess(st)) return st;

        // Keep $MFTMirr (#0..#3) strictly synchronized on disk
        if (recordNumber < 4 && mftMirrStartLcn_ > 0 && mftMirrStartLcn_ < totalClusters_) {
            const uint64_t mirrOff = mftMirrStartLcn_ * clusterSize_ + recordNumber * mftRecordSize_;
            Status mirrSt = writePartitionBytesLocked(mirrOff, recBuf.data(), recBuf.size());
            if (!IsSuccess(mirrSt)) return mirrSt;
        }
        return Status::Success;
    }

    uint16_t readCurrentSequenceNumberLocked(uint64_t recordNumber) const {
        std::vector<uint8_t> raw;
        if (readMftRecordRawLocked(recordNumber, raw) && raw.size() >= sizeof(MftRecordHeader)) {
            MftRecordHeader hdr{};
            std::memcpy(&hdr, raw.data(), sizeof(hdr));
            if (hdr.magic == NTFS_FILE_SIGNATURE && hdr.sequenceNumber > 0) {
                return hdr.sequenceNumber;
            }
        }
        return 1;
    }

    // ------------------------------------------------------------------------
    // $Bitmap Cluster Allocator & Reclamation
    // ------------------------------------------------------------------------

    void setBitmapBitLocked(uint64_t cluster, bool used) {
        const size_t byteIdx = static_cast<size_t>(cluster >> 3u);
        if (byteIdx >= clusterBitmap_.size()) return;
        const uint8_t mask = static_cast<uint8_t>(1u << (cluster & 7u));
        if (used) {
            clusterBitmap_[byteIdx] |= mask;
        } else {
            clusterBitmap_[byteIdx] &= static_cast<uint8_t>(~mask);
        }
    }

    bool isClusterUsedLocked(uint64_t cluster) const noexcept {
        const size_t byteIdx = static_cast<size_t>(cluster >> 3u);
        if (byteIdx >= clusterBitmap_.size()) return true;
        return (clusterBitmap_[byteIdx] & static_cast<uint8_t>(1u << (cluster & 7u))) != 0;
    }

    void setMftRecordBitLocked(uint64_t recNum, bool used) {
        const size_t byteIdx = static_cast<size_t>(recNum >> 3u);
        if (byteIdx >= mftBitmap_.size()) {
            if (!used) return;
            mftBitmap_.resize(align8(byteIdx + 1u), 0);
        }
        const uint8_t mask = static_cast<uint8_t>(1u << (recNum & 7u));
        if (used) {
            mftBitmap_[byteIdx] |= mask;
        } else {
            mftBitmap_[byteIdx] &= static_cast<uint8_t>(~mask);
        }
    }

    bool isMftRecordBitSetLocked(uint64_t recNum) const noexcept {
        const size_t byteIdx = static_cast<size_t>(recNum >> 3u);
        if (byteIdx >= mftBitmap_.size()) return false;
        return (mftBitmap_[byteIdx] & static_cast<uint8_t>(1u << (recNum & 7u))) != 0;
    }

    Status flushMftBitmapToDiskLocked() {
        if (!activeDeviceLocked()) return Status::Success;
        if (mftBitmapNonResident_ && !mftBitmapRuns_.empty()) {
            uint64_t totalClus = 0;
            for (const auto& r : mftBitmapRuns_) totalClus += r.clusterCount;
            const uint64_t capBytes = totalClus * clusterSize_;
            if (mftBitmap_.size() > capBytes) {
                const uint64_t extraClus = (mftBitmap_.size() - capBytes + clusterSize_ - 1u) / clusterSize_;
                std::vector<DataRun> extraRuns;
                if (!allocateClustersLocked(extraClus, extraRuns)) return Status::DiskFull;
                mftBitmapRuns_.insert(mftBitmapRuns_.end(), extraRuns.begin(), extraRuns.end());
                mftBitmapAllocSize_ = (totalClus + extraClus) * clusterSize_;
                mftBitmapDataSize_ = mftBitmap_.size();
                Status st = writeRunsDataLocked(mftBitmapRuns_, mftBitmap_.data(), mftBitmap_.size());
                if (!IsSuccess(st)) return st;
                return writeMftSelfRecordLocked();
            }
            const size_t writeLen = static_cast<size_t>((std::min)(static_cast<uint64_t>(mftBitmap_.size()), capBytes));
            Status st = writeRunsDataLocked(mftBitmapRuns_, mftBitmap_.data(), writeLen);
            if (!IsSuccess(st)) return st;
            if (mftBitmap_.size() > mftBitmapDataSize_) {
                mftBitmapDataSize_ = mftBitmap_.size();
                return writeMftSelfRecordLocked();
            }
            return Status::Success;
        }
        return writeMftSelfRecordLocked();
    }

    bool isProtectedMetadataClusterLocked(uint64_t cluster) const noexcept {
        if (cluster < bootClusters_ || cluster >= totalClusters_ - 1) return true;
        for (const auto& r : mftRuns_) {
            if (r.lcnOffset >= 0) {
                const uint64_t s = static_cast<uint64_t>(r.lcnOffset);
                if (cluster >= s && cluster < s + r.clusterCount) return true;
            }
        }
        for (const auto& r : mftBitmapRuns_) {
            if (r.lcnOffset >= 0) {
                const uint64_t s = static_cast<uint64_t>(r.lcnOffset);
                if (cluster >= s && cluster < s + r.clusterCount) return true;
            }
        }
        for (const auto& r : bitmapRuns_) {
            if (r.lcnOffset >= 0) {
                const uint64_t s = static_cast<uint64_t>(r.lcnOffset);
                if (cluster >= s && cluster < s + r.clusterCount) return true;
            }
        }
        for (const auto& r : protectedSystemRuns_) {
            if (r.lcnOffset >= 0) {
                const uint64_t s = static_cast<uint64_t>(r.lcnOffset);
                if (cluster >= s && cluster < s + r.clusterCount) return true;
            }
        }
        if (logClusters_ > 0 && cluster >= logStartLcn_ && cluster < logStartLcn_ + logClusters_) {
            return true;
        }
        if (mftMirrStartLcn_ > 0 && cluster >= mftMirrStartLcn_ && cluster < mftMirrStartLcn_ + mftMirrClusters_) {
            return true;
        }
        return false;
    }

    Status writeRunsDataLocked(const std::vector<DataRun>& runs, const uint8_t* data, size_t dataSize) const {
        size_t written = 0;
        std::vector<uint8_t> clusBuf(clusterSize_, 0);

        for (const auto& run : runs) {
            if (run.lcnOffset < 0) {
                if (clusterSize_ > 0 && run.clusterCount > UINT64_MAX / clusterSize_) {
                    written = dataSize;
                } else {
                    const uint64_t skip = run.clusterCount * clusterSize_;
                    written = (skip < dataSize - written) ? (written + static_cast<size_t>(skip)) : dataSize;
                }
                continue;
            }
            for (uint64_t c = 0; c < run.clusterCount; ++c) {
                const uint64_t lcn = static_cast<uint64_t>(run.lcnOffset) + c;
                if (lcn >= totalClusters_) return Status::CorruptVolume;
                const uint64_t relOff = lcn * clusterSize_;
                if (data && written < dataSize) {
                    const size_t avail = dataSize - written;
                    if (avail >= clusterSize_) {
                        Status st = writePartitionBytesLocked(relOff, data + written, clusterSize_);
                        if (!IsSuccess(st)) return st;
                        written += clusterSize_;
                    } else {
                        std::memset(clusBuf.data(), 0, clusterSize_);
                        std::memcpy(clusBuf.data(), data + written, avail);
                        Status st = writePartitionBytesLocked(relOff, clusBuf.data(), clusterSize_);
                        if (!IsSuccess(st)) return st;
                        written += avail;
                    }
                } else {
                    std::memset(clusBuf.data(), 0, clusterSize_);
                    Status st = writePartitionBytesLocked(relOff, clusBuf.data(), clusterSize_);
                    if (!IsSuccess(st)) return st;
                }
            }
        }
        return Status::Success;
    }

    bool readNonResidentRunsLocked(const std::vector<DataRun>& runs, uint64_t dataSize, std::vector<uint8_t>& outData) const {
        if (dataSize > (256ULL * 1024 * 1024)) return false;
        outData.assign(static_cast<size_t>(dataSize), 0);
        if (dataSize == 0) return true;
        if (clusterSize_ == 0) return false;

        size_t copied = 0;
        const size_t targetSize = static_cast<size_t>(dataSize);
        for (const auto& run : runs) {
            if (copied >= targetSize) break;
            const uint64_t remBytes = static_cast<uint64_t>(targetSize - copied);
            const uint64_t runBytes64 =
                (run.clusterCount > UINT64_MAX / clusterSize_) ? remBytes : (run.clusterCount * clusterSize_);
            const size_t toCopy = static_cast<size_t>((std::min)(runBytes64, remBytes));
            if (run.lcnOffset < 0) {
                // Sparse run: already zeroed
                copied += toCopy;
                continue;
            }
            const uint64_t startLcn = static_cast<uint64_t>(run.lcnOffset);
            if (startLcn >= totalClusters_ || run.clusterCount > totalClusters_ - startLcn) {
                return false;
            }
            if (!IsSuccess(readPartitionBytesLocked(startLcn * clusterSize_, outData.data() + copied, toCopy))) {
                return false;
            }
            copied += toCopy;
        }
        return true;
    }

    Status flushBitmapToDiskLocked() const {
        if (bitmapRuns_.empty() || !activeDeviceLocked()) return Status::Success;
        return writeRunsDataLocked(bitmapRuns_, clusterBitmap_.data(), clusterBitmap_.size());
    }

    bool allocateClustersLocked(uint64_t clusterCount, std::vector<DataRun>& outRuns) {
        outRuns.clear();
        if (clusterCount == 0 || totalClusters_ <= 1) return false;

        // Pass 1: Prefer a single contiguous extent
        const uint64_t usableLimit = totalClusters_ - 1; // Reserve last cluster for backup boot sector
        const uint64_t searchStart = (std::max)(bootClusters_, static_cast<uint64_t>(2u));
        uint64_t runStart = 0;
        uint64_t runLen = 0;
        for (uint64_t c = searchStart; c < usableLimit; ++c) {
            if (!isClusterUsedLocked(c) && !isProtectedMetadataClusterLocked(c)) {
                if (runLen == 0) runStart = c;
                ++runLen;
                if (runLen >= clusterCount) {
                    for (uint64_t k = 0; k < clusterCount; ++k) {
                        setBitmapBitLocked(runStart + k, true);
                    }
                    outRuns.push_back({static_cast<int64_t>(runStart), clusterCount});
                    return IsSuccess(flushBitmapToDiskLocked());
                }
            } else {
                runLen = 0;
            }
        }

        // Pass 2: Fragmented multi-run allocation across all free clusters
        uint64_t remaining = clusterCount;
        std::vector<DataRun> multiRuns;
        uint64_t curStart = 0;
        uint64_t curLen = 0;
        for (uint64_t c = searchStart; c < usableLimit && remaining > 0; ++c) {
            if (!isClusterUsedLocked(c) && !isProtectedMetadataClusterLocked(c)) {
                if (curLen == 0) curStart = c;
                ++curLen;
                --remaining;
                if (remaining == 0) {
                    multiRuns.push_back({static_cast<int64_t>(curStart), curLen});
                }
            } else if (curLen > 0) {
                multiRuns.push_back({static_cast<int64_t>(curStart), curLen});
                curLen = 0;
            }
        }

        if (remaining > 0) {
            return false; // Disk full
        }

        for (const auto& r : multiRuns) {
            for (uint64_t k = 0; k < r.clusterCount; ++k) {
                setBitmapBitLocked(static_cast<uint64_t>(r.lcnOffset) + k, true);
            }
        }
        outRuns = std::move(multiRuns);
        return IsSuccess(flushBitmapToDiskLocked());
    }

    void freeClustersLocked(const std::vector<DataRun>& runs) {
        bool changed = false;
        for (const auto& run : runs) {
            if (run.lcnOffset < 0) continue;
            for (uint64_t k = 0; k < run.clusterCount; ++k) {
                const uint64_t c = static_cast<uint64_t>(run.lcnOffset) + k;
                if (c < totalClusters_ && !isProtectedMetadataClusterLocked(c)) {
                    setBitmapBitLocked(c, false);
                    changed = true;
                }
            }
        }
        if (changed) {
            flushBitmapToDiskLocked();
        }
    }

    void markClustersUsedLocked(const std::vector<DataRun>& runs) {
        bool changed = false;
        for (const auto& run : runs) {
            if (run.lcnOffset < 0) continue;
            for (uint64_t k = 0; k < run.clusterCount; ++k) {
                const uint64_t c = static_cast<uint64_t>(run.lcnOffset) + k;
                if (c < totalClusters_) {
                    setBitmapBitLocked(c, true);
                    changed = true;
                }
            }
        }
        if (changed) {
            flushBitmapToDiskLocked();
        }
    }

    void collectRecordNonResidentRunsLocked(uint64_t recordNumber,
                                            bool includeIndexAlloc,
                                            std::vector<DataRun>& outRuns,
                                            bool allowMirrorFallback = false) const {
        outRuns.clear();
        std::vector<uint8_t> recBuf;
        const bool ok = allowMirrorFallback
                            ? readMftRecordWithMirrorFallbackLocked(recordNumber, recBuf)
                            : readMftRecordVerifiedLocked(recordNumber, recBuf);
        if (!ok) return;

        MftRecordHeader hdr{};
        std::memcpy(&hdr, recBuf.data(), sizeof(hdr));
        if ((hdr.flags & MFT_RECORD_IN_USE) == 0) {
            return; // Freed MFT slot must never have stale runs re-collected or double-freed
        }
        size_t off = hdr.firstAttributeOffset;
        while (off + sizeof(AttributeHeader) <= recBuf.size()) {
            AttributeHeader ah{};
            std::memcpy(&ah, recBuf.data() + off, sizeof(ah));
            if (ah.type == ATTR_END_MARKER || ah.length < sizeof(AttributeHeader) || off + ah.length > recBuf.size()) {
                break;
            }
            const bool matchType = (ah.type == ATTR_DATA) ||
                                   (includeIndexAlloc && (ah.type == ATTR_INDEX_ALLOCATION || ah.type == ATTR_BITMAP));
            if (matchType && ah.nonResident != 0 && ah.length >= sizeof(NonResidentAttributeHeader)) {
                NonResidentAttributeHeader nr{};
                std::memcpy(&nr, recBuf.data() + off, sizeof(nr));
                if (nr.runListOffset < ah.length) {
                    std::vector<DataRun> attrRuns;
                    if (RunListEngine::parseRunList(recBuf.data() + off + nr.runListOffset,
                                                    ah.length - nr.runListOffset, attrRuns)) {
                        outRuns.insert(outRuns.end(), attrRuns.begin(), attrRuns.end());
                    }
                }
            }
            off += ah.length;
        }
    }

    void reclaimRecordClustersOnDiskLocked(uint64_t recordNumber, bool includeIndexAlloc) {
        if (recordNumber < MFT_REC_USER_START && recordNumber != MFT_REC_ROOT) return;
        std::vector<DataRun> runs;
        collectRecordNonResidentRunsLocked(recordNumber, includeIndexAlloc, runs);
        if (!runs.empty()) {
            freeClustersLocked(runs);
        }
    }

    void markMftRecordFreeOnDiskLocked(uint64_t recordNumber) {
        if (recordNumber < MFT_REC_USER_START) return;
        std::vector<uint8_t> recBuf;
        if (!readMftRecordVerifiedLocked(recordNumber, recBuf)) {
            recBuf.assign(mftRecordSize_, 0);
            MftRecordHeader hdr{};
            hdr.magic = NTFS_FILE_SIGNATURE;
            hdr.usaOffset = sizeof(MftRecordHeader);
            hdr.usaCount = static_cast<uint16_t>(1u + mftRecordSize_ / NTFS_SECTOR_SIZE);
            hdr.sequenceNumber = 1;
            hdr.firstAttributeOffset = 0x38;
            hdr.flags = 0;
            hdr.bytesInUse = 0x40;
            hdr.bytesAllocated = mftRecordSize_;
            hdr.recordNumber = static_cast<uint32_t>(recordNumber);
            std::memcpy(recBuf.data(), &hdr, sizeof(hdr));
            const uint32_t endM = ATTR_END_MARKER;
            std::memcpy(recBuf.data() + 0x38, &endM, sizeof(endM));
        } else {
            MftRecordHeader hdr{};
            std::memcpy(&hdr, recBuf.data(), sizeof(hdr));
            const uint16_t nextSeq = static_cast<uint16_t>((hdr.sequenceNumber + 1u == 0) ? 1u : (hdr.sequenceNumber + 1u));
            recBuf.assign(mftRecordSize_, 0);
            hdr.magic = NTFS_FILE_SIGNATURE;
            hdr.usaOffset = sizeof(MftRecordHeader);
            hdr.usaCount = static_cast<uint16_t>(1u + mftRecordSize_ / NTFS_SECTOR_SIZE);
            hdr.sequenceNumber = nextSeq;
            hdr.firstAttributeOffset = 0x38;
            hdr.flags = 0;
            hdr.bytesInUse = 0x40;
            hdr.bytesAllocated = mftRecordSize_;
            hdr.recordNumber = static_cast<uint32_t>(recordNumber);
            std::memcpy(recBuf.data(), &hdr, sizeof(hdr));
            const uint32_t endM = ATTR_END_MARKER;
            std::memcpy(recBuf.data() + 0x38, &endM, sizeof(endM));
        }
        writeMftRecordSealedLocked(recordNumber, recBuf);
        setMftRecordBitLocked(recordNumber, false);
        flushMftBitmapToDiskLocked();
    }

    bool allocateMftRecordSlotLocked(uint64_t& outRecNum) {
        outRecNum = 0;
        const uint64_t limit = (mftRecordCount_ > MFT_REC_USER_START) ? mftRecordCount_ : MFT_REC_USER_START;

        for (uint64_t r = MFT_REC_USER_START; r < limit; ++r) {
            if (records_.contains(r)) continue;
            if (isMftRecordBitSetLocked(r)) continue;
            if (!activeDeviceLocked()) {
                setMftRecordBitLocked(r, true);
                outRecNum = r;
                return true;
            }
            std::vector<uint8_t> raw;
            if (!readMftRecordRawLocked(r, raw)) continue;
            MftRecordHeader hdr{};
            std::memcpy(&hdr, raw.data(), sizeof(hdr));
            if (hdr.magic != NTFS_FILE_SIGNATURE || (hdr.flags & MFT_RECORD_IN_USE) == 0) {
                setMftRecordBitLocked(r, true);
                if (!IsSuccess(flushMftBitmapToDiskLocked())) {
                    setMftRecordBitLocked(r, false);
                    return false;
                }
                outRecNum = r;
                return true;
            }
        }

        // Grow $MFT dynamically on disk if all existing slots are occupied
        if (activeDeviceLocked()) {
            const uint64_t growClusters = (std::max)(static_cast<uint64_t>(4u),
                                                     static_cast<uint64_t>((16u * mftRecordSize_ + clusterSize_ - 1u) / clusterSize_));
            std::vector<DataRun> extraRuns;
            if (!allocateClustersLocked(growClusters, extraRuns)) {
                return false;
            }
            for (const auto& run : extraRuns) {
                if (run.lcnOffset >= 0) {
                    if (!IsSuccess(zeroPartitionRangeLocked(static_cast<uint64_t>(run.lcnOffset) * clusterSize_,
                                                            run.clusterCount * clusterSize_))) {
                        freeClustersLocked(extraRuns);
                        return false;
                    }
                }
            }
            const uint64_t oldCount = mftRecordCount_;
            const std::vector<DataRun> savedMftRuns = mftRuns_;
            // Coalesce contiguous tail run if adjacent
            for (const auto& r : extraRuns) {
                if (!mftRuns_.empty() && mftRuns_.back().lcnOffset >= 0 && r.lcnOffset >= 0 &&
                    mftRuns_.back().lcnOffset + static_cast<int64_t>(mftRuns_.back().clusterCount) == r.lcnOffset) {
                    mftRuns_.back().clusterCount += r.clusterCount;
                } else {
                    mftRuns_.push_back(r);
                }
            }
            uint64_t totalMftClus = 0;
            for (const auto& r : mftRuns_) totalMftClus += r.clusterCount;
            mftRecordCount_ = (totalMftClus * clusterSize_) / mftRecordSize_;
            setMftRecordBitLocked(oldCount, true);
            if (!IsSuccess(flushMftBitmapToDiskLocked()) || !IsSuccess(writeMftSelfRecordLocked())) {
                setMftRecordBitLocked(oldCount, false);
                mftRuns_ = savedMftRuns;
                mftRecordCount_ = oldCount;
                freeClustersLocked(extraRuns);
                return false;
            }
            outRecNum = oldCount;
            return true;
        }

        outRecNum = nextRecordNumber_++;
        setMftRecordBitLocked(outRecNum, true);
        return true;
    }

    // ------------------------------------------------------------------------
    // Attribute Writers (8-byte aligned, strict-aliasing safe)
    // ------------------------------------------------------------------------

    static bool appendStandardInfoAttr(std::vector<uint8_t>& recBuf, size_t& pos, uint16_t& nextAttrId, uint32_t dosAttr) {
        constexpr uint16_t valOff = sizeof(ResidentAttributeHeader);
        constexpr uint32_t valLen = sizeof(StandardInformationAttr);
        constexpr uint32_t attrLen = static_cast<uint32_t>(align8(valOff + valLen));
        if (pos + attrLen + 8 > recBuf.size()) return false;

        ResidentAttributeHeader res{};
        res.type = ATTR_STANDARD_INFORMATION;
        res.length = attrLen;
        res.nonResident = 0;
        res.attributeId = nextAttrId++;
        res.valueLength = valLen;
        res.valueOffset = valOff;
        std::memcpy(recBuf.data() + pos, &res, sizeof(res));

        StandardInformationAttr si{};
        si.creationTime = NTFS_DEFAULT_FILETIME;
        si.modificationTime = NTFS_DEFAULT_FILETIME;
        si.mftChangeTime = NTFS_DEFAULT_FILETIME;
        si.lastAccessTime = NTFS_DEFAULT_FILETIME;
        si.dosAttributes = dosAttr;
        std::memcpy(recBuf.data() + pos + valOff, &si, sizeof(si));

        pos += attrLen;
        return true;
    }

    static bool appendFileNameAttr(
        std::vector<uint8_t>& recBuf,
        size_t& pos,
        uint16_t& nextAttrId,
        uint64_t parentMftRec,
        std::wstring_view leafName,
        uint64_t allocSize,
        uint64_t realSize,
        uint32_t fileAttrs,
        uint16_t parentSeq = 1
    ) {
        const size_t nameUnits = (std::min)(leafName.size(), size_t(255));
        const uint32_t valLen = static_cast<uint32_t>(sizeof(FileNameAttrHeader) + nameUnits * 2u);
        constexpr uint16_t valOff = sizeof(ResidentAttributeHeader);
        const uint32_t attrLen = static_cast<uint32_t>(align8(valOff + valLen));
        if (pos + attrLen + 8 > recBuf.size()) return false;

        ResidentAttributeHeader res{};
        res.type = ATTR_FILE_NAME;
        res.length = attrLen;
        res.nonResident = 0;
        res.attributeId = nextAttrId++;
        res.valueLength = valLen;
        res.valueOffset = valOff;
        res.indexedFlag = 1;
        std::memcpy(recBuf.data() + pos, &res, sizeof(res));

        FileNameAttrHeader fn{};
        fn.parentDirectory = makeFileReference(parentMftRec, parentSeq > 0 ? parentSeq : 1u);
        fn.creationTime = NTFS_DEFAULT_FILETIME;
        fn.modificationTime = NTFS_DEFAULT_FILETIME;
        fn.mftChangeTime = NTFS_DEFAULT_FILETIME;
        fn.lastAccessTime = NTFS_DEFAULT_FILETIME;
        fn.allocatedSize = allocSize;
        fn.realSize = realSize;
        fn.fileAttributes = fileAttrs;
        fn.reparseTag = 0;
        fn.nameLength = static_cast<uint8_t>(nameUnits);
        fn.nameNamespace = 3; // Win32 + DOS
        std::memcpy(recBuf.data() + pos + valOff, &fn, sizeof(fn));
        writeUtf16Le(recBuf.data() + pos + valOff + sizeof(fn), leafName, nameUnits);

        pos += attrLen;
        return true;
    }

    static bool appendResidentAttr(
        std::vector<uint8_t>& recBuf,
        size_t& pos,
        uint16_t& nextAttrId,
        uint32_t attrType,
        std::wstring_view attrName,
        const uint8_t* payload,
        size_t payloadLen
    ) {
        const size_t nameUnits = (std::min)(attrName.size(), size_t(255));
        const uint16_t nameOff = (nameUnits > 0) ? static_cast<uint16_t>(sizeof(ResidentAttributeHeader)) : 0;
        const uint16_t valOff = static_cast<uint16_t>(align8(sizeof(ResidentAttributeHeader) + nameUnits * 2u));
        const uint32_t attrLen = static_cast<uint32_t>(align8(valOff + payloadLen));
        if (pos + attrLen + 8 > recBuf.size()) return false;

        ResidentAttributeHeader res{};
        res.type = attrType;
        res.length = attrLen;
        res.nonResident = 0;
        res.nameLength = static_cast<uint8_t>(nameUnits);
        res.nameOffset = nameOff;
        res.attributeId = nextAttrId++;
        res.valueLength = static_cast<uint32_t>(payloadLen);
        res.valueOffset = valOff;
        std::memcpy(recBuf.data() + pos, &res, sizeof(res));

        if (nameUnits > 0) {
            writeUtf16Le(recBuf.data() + pos + nameOff, attrName, nameUnits);
        }
        if (payload && payloadLen > 0) {
            std::memcpy(recBuf.data() + pos + valOff, payload, payloadLen);
        }

        pos += attrLen;
        return true;
    }

    static bool appendNonResidentAttr(
        std::vector<uint8_t>& recBuf,
        size_t& pos,
        uint16_t& nextAttrId,
        uint32_t attrType,
        std::wstring_view attrName,
        const std::vector<DataRun>& runs,
        uint64_t allocatedSize,
        uint64_t dataSize,
        uint64_t initializedSize
    ) {
        std::vector<uint8_t> encodedRuns;
        if (!RunListEngine::encodeRunList(runs, encodedRuns)) return false;

        uint64_t totalClusters = 0;
        for (const auto& r : runs) totalClusters += r.clusterCount;

        const size_t nameUnits = (std::min)(attrName.size(), size_t(255));
        const uint16_t nameOff = (nameUnits > 0) ? static_cast<uint16_t>(sizeof(NonResidentAttributeHeader)) : 0;
        const uint16_t mpOff = static_cast<uint16_t>(align8(sizeof(NonResidentAttributeHeader) + nameUnits * 2u));
        const uint32_t attrLen = static_cast<uint32_t>(align8(mpOff + encodedRuns.size()));
        if (pos + attrLen + 8 > recBuf.size()) return false;

        NonResidentAttributeHeader nr{};
        nr.type = attrType;
        nr.length = attrLen;
        nr.nonResident = 1;
        nr.nameLength = static_cast<uint8_t>(nameUnits);
        nr.nameOffset = nameOff;
        nr.attributeId = nextAttrId++;
        nr.startingVcn = 0;
        nr.endingVcn = (totalClusters > 0) ? (totalClusters - 1u) : 0;
        nr.runListOffset = mpOff;
        nr.allocatedSize = allocatedSize;
        nr.dataSize = dataSize;
        nr.initializedSize = initializedSize;
        std::memcpy(recBuf.data() + pos, &nr, sizeof(nr));

        if (nameUnits > 0) {
            writeUtf16Le(recBuf.data() + pos + nameOff, attrName, nameUnits);
        }
        std::memcpy(recBuf.data() + pos + mpOff, encodedRuns.data(), encodedRuns.size());

        pos += attrLen;
        return true;
    }

    void finalizeMftHeaderLocked(
        std::vector<uint8_t>& recBuf,
        size_t pos,
        uint64_t recordNumber,
        uint16_t flags,
        uint16_t nextAttrId,
        uint16_t seqNum
    ) const {
        const uint32_t endMarker = ATTR_END_MARKER;
        std::memcpy(recBuf.data() + pos, &endMarker, sizeof(endMarker));
        const uint32_t usedSize = static_cast<uint32_t>(pos + 8u);

        MftRecordHeader hdr{};
        hdr.magic = NTFS_FILE_SIGNATURE;
        hdr.usaOffset = sizeof(MftRecordHeader);
        hdr.usaCount = static_cast<uint16_t>(1u + mftRecordSize_ / NTFS_SECTOR_SIZE);
        hdr.lsn = 100u + recordNumber;
        hdr.sequenceNumber = (seqNum > 0) ? seqNum : 1u;
        hdr.hardLinkCount = 1;
        hdr.firstAttributeOffset = 0x38;
        hdr.flags = flags;
        hdr.bytesInUse = usedSize;
        hdr.bytesAllocated = mftRecordSize_;
        hdr.baseFileRecord = 0;
        hdr.nextAttributeId = nextAttrId;
        hdr.alignPad = 0;
        hdr.recordNumber = static_cast<uint32_t>(recordNumber);
        std::memcpy(recBuf.data(), &hdr, sizeof(hdr));
    }

    // ------------------------------------------------------------------------
    // System Metadata MFT Record Writers (#0..#7)
    // ------------------------------------------------------------------------

    Status writeMftSelfRecordLocked() {
        std::vector<uint8_t> recBuf(mftRecordSize_, 0);
        size_t pos = 0x38;
        uint16_t nextId = 0;

        uint64_t totalMftClus = 0;
        for (const auto& r : mftRuns_) totalMftClus += r.clusterCount;
        const uint64_t mftBytes = totalMftClus * clusterSize_;
        const uint16_t rootSeq = readCurrentSequenceNumberLocked(MFT_REC_ROOT);
        const uint16_t mftSeq = readCurrentSequenceNumberLocked(MFT_REC_MFT);

        if (!appendStandardInfoAttr(recBuf, pos, nextId, 0x06)) return Status::CorruptVolume;
        if (!appendFileNameAttr(recBuf, pos, nextId, MFT_REC_ROOT, L"$MFT", mftBytes, mftBytes, 0x06, rootSeq)) {
            return Status::CorruptVolume;
        }
        if (!appendNonResidentAttr(recBuf, pos, nextId, ATTR_DATA, L"", mftRuns_, mftBytes, mftBytes, mftBytes)) {
            return Status::CorruptVolume;
        }

        // Preserve non-resident $MFT::$BITMAP on volumes formatted by mkfs.ntfs / Windows or
        // spill to non-resident clusters automatically when resident $MFT::$BITMAP outgrows Record #0.
        if (mftBitmapNonResident_ && !mftBitmapRuns_.empty()) {
            uint64_t bmClus = 0;
            for (const auto& r : mftBitmapRuns_) bmClus += r.clusterCount;
            const uint64_t allocBytes = bmClus * clusterSize_;
            const uint64_t minDataBytes = align8((std::max)(static_cast<uint64_t>((mftRecordCount_ + 7u) / 8u), static_cast<uint64_t>(8u)));
            const uint64_t realBytes = (std::min)((std::max)(mftBitmapDataSize_, minDataBytes), allocBytes);
            if (!appendNonResidentAttr(recBuf, pos, nextId, ATTR_BITMAP, L"", mftBitmapRuns_, allocBytes, realBytes, realBytes)) {
                return Status::CorruptVolume;
            }
        } else {
            const size_t minBmBytes = align8((std::max)(static_cast<size_t>((mftRecordCount_ + 7u) / 8u), size_t(8)));
            const size_t mftBmBytes = align8((std::max)(minBmBytes, mftBitmap_.size()));
            std::vector<uint8_t> mftBm(mftBmBytes, 0);
            if (!mftBitmap_.empty()) {
                std::memcpy(mftBm.data(), mftBitmap_.data(), (std::min)(mftBm.size(), mftBitmap_.size()));
            }
            for (uint64_t r = 0; r < 16 && (r >> 3u) < mftBm.size(); ++r) {
                mftBm[static_cast<size_t>(r >> 3u)] |= static_cast<uint8_t>(1u << (r & 7u));
            }
            for (const auto& [num, _] : records_) {
                if ((num >> 3u) < mftBm.size()) {
                    mftBm[static_cast<size_t>(num >> 3u)] |= static_cast<uint8_t>(1u << (num & 7u));
                }
            }
            if (!appendResidentAttr(recBuf, pos, nextId, ATTR_BITMAP, L"", mftBm.data(), mftBm.size())) {
                // Spill $MFT::$BITMAP to non-resident clusters cleanly
                const uint64_t needClus = (mftBm.size() + clusterSize_ - 1u) / clusterSize_;
                std::vector<DataRun> bmRuns;
                if (!allocateClustersLocked(needClus, bmRuns)) {
                    return Status::DiskFull;
                }
                Status wSt = writeRunsDataLocked(bmRuns, mftBm.data(), mftBm.size());
                if (!IsSuccess(wSt)) {
                    freeClustersLocked(bmRuns);
                    return wSt;
                }
                const uint64_t allocBytes = needClus * clusterSize_;
                if (!appendNonResidentAttr(recBuf, pos, nextId, ATTR_BITMAP, L"",
                                           bmRuns, allocBytes, mftBm.size(), mftBm.size())) {
                    freeClustersLocked(bmRuns);
                    return Status::CorruptVolume;
                }
                mftBitmap_ = std::move(mftBm);
                mftBitmapRuns_ = std::move(bmRuns);
                mftBitmapNonResident_ = true;
                mftBitmapDataSize_ = mftBitmap_.size();
                mftBitmapAllocSize_ = allocBytes;
            }
        }

        finalizeMftHeaderLocked(recBuf, pos, MFT_REC_MFT, MFT_RECORD_IN_USE, nextId, mftSeq);
        return writeMftRecordSealedLocked(MFT_REC_MFT, recBuf);
    }

    Status writeVolumeMftRecordLocked() {
        std::vector<uint8_t> recBuf(mftRecordSize_, 0);
        size_t pos = 0x38;
        uint16_t nextId = 0;

        if (!appendStandardInfoAttr(recBuf, pos, nextId, 0x06)) return Status::CorruptVolume;
        if (!appendFileNameAttr(recBuf, pos, nextId, MFT_REC_ROOT, L"$Volume", 0, 0, 0x06)) {
            return Status::CorruptVolume;
        }

        const size_t labelUnits = (std::min)(volumeLabel_.size(), size_t(127));
        std::vector<uint8_t> labelBytes(labelUnits * 2u, 0);
        writeUtf16Le(labelBytes.data(), volumeLabel_, labelUnits);
        if (!appendResidentAttr(recBuf, pos, nextId, ATTR_VOLUME_NAME, L"", labelBytes.data(), labelBytes.size())) {
            return Status::CorruptVolume;
        }

        VolumeInformationAttr vi{};
        vi.reserved = 0;
        vi.majorVersion = volumeMajorVersion_;
        vi.minorVersion = volumeMinorVersion_;
        vi.flags = 0;
        if (!appendResidentAttr(recBuf, pos, nextId, ATTR_VOLUME_INFORMATION, L"",
                                reinterpret_cast<const uint8_t*>(&vi), sizeof(vi))) {
            return Status::CorruptVolume;
        }

        finalizeMftHeaderLocked(recBuf, pos, MFT_REC_VOLUME, MFT_RECORD_IN_USE, nextId, 3);
        return writeMftRecordSealedLocked(MFT_REC_VOLUME, recBuf);
    }

    Status writeBitmapMftRecordLocked() {
        std::vector<uint8_t> recBuf(mftRecordSize_, 0);
        size_t pos = 0x38;
        uint16_t nextId = 0;

        uint64_t bmClus = 0;
        for (const auto& r : bitmapRuns_) bmClus += r.clusterCount;
        const uint64_t allocBytes = bmClus * clusterSize_;
        const uint64_t realBytes = bitmapDataSize_ ? bitmapDataSize_ : clusterBitmap_.size();

        if (!appendStandardInfoAttr(recBuf, pos, nextId, 0x06)) return Status::CorruptVolume;
        if (!appendFileNameAttr(recBuf, pos, nextId, MFT_REC_ROOT, L"$Bitmap", allocBytes, realBytes, 0x06)) {
            return Status::CorruptVolume;
        }
        if (!appendNonResidentAttr(recBuf, pos, nextId, ATTR_DATA, L"", bitmapRuns_, allocBytes, realBytes, realBytes)) {
            return Status::CorruptVolume;
        }

        finalizeMftHeaderLocked(recBuf, pos, MFT_REC_BITMAP, MFT_RECORD_IN_USE, nextId, 6);
        return writeMftRecordSealedLocked(MFT_REC_BITMAP, recBuf);
    }

    // ------------------------------------------------------------------------
    // User File & Directory On-Disk Commits
    // ------------------------------------------------------------------------

    static std::wstring stripLeadingColon(std::wstring_view streamName) {
        if (!streamName.empty() && streamName.front() == L':') {
            return std::wstring(streamName.substr(1));
        }
        return std::wstring(streamName);
    }

    Status commitFileRecordOnDiskLocked(uint64_t recordNumber, uint64_t parentMftRec) {
        auto it = records_.find(recordNumber);
        if (it == records_.end()) return Status::NoSuchFile;
        const NtfsFileRecord& rec = it->second;

        // Collect previous non-resident clusters so we can safely reclaim after committing
        std::vector<DataRun> oldRuns;
        collectRecordNonResidentRunsLocked(recordNumber, false, oldRuns);

        const uint16_t seqNum = readCurrentSequenceNumberLocked(recordNumber);
        const std::wstring leaf = getLeafName(rec.fileName);

        // Order streams deterministically: primary "" first, then ADS sorted by name
        struct StreamSpec {
            std::wstring onDiskName;
            const std::vector<uint8_t>* data;
        };
        std::vector<StreamSpec> streams;
        streams.push_back({L"", &rec.primaryData});

        std::map<std::wstring, const std::vector<uint8_t>*> sortedAds;
        for (const auto& [sKey, sData] : rec.alternateStreams) {
            std::wstring diskName = stripLeadingColon(sKey);
            if (!diskName.empty()) {
                sortedAds[std::move(diskName)] = &sData;
            }
        }
        for (const auto& [diskName, dataPtr] : sortedAds) {
            streams.push_back({diskName, dataPtr});
        }

        // First try allocating new clusters while keeping old clusters intact; if tight on space,
        // free old clusters first and retry.
        auto tryBuildAndWrite = [&](bool freedOldAlready) -> Status {
            std::vector<uint8_t> recBuf(mftRecordSize_, 0);
            size_t pos = 0x38;
            uint16_t nextId = 0;

            if (!appendStandardInfoAttr(recBuf, pos, nextId, rec.attributes)) {
                return Status::CorruptVolume;
            }

            // Compute header size of $FILE_NAME to check remaining MFT space for $DATA streams
            const size_t nameUnits = (std::min)(leaf.size(), size_t(255));
            const size_t fnAttrLen = align8(sizeof(ResidentAttributeHeader) + sizeof(FileNameAttrHeader) + nameUnits * 2u);
            const size_t afterFnPos = pos + fnAttrLen;
            if (afterFnPos + 8 > mftRecordSize_) return Status::InvalidParameter;

            // Decide Resident vs Non-Resident per stream and allocate clusters as needed
            struct PreparedStream {
                std::wstring onDiskName;
                const std::vector<uint8_t>* data{nullptr};
                bool nonResident{false};
                std::vector<DataRun> runs;
                uint64_t allocSize{0};
            };
            std::vector<PreparedStream> prepared;
            prepared.reserve(streams.size());
            std::vector<DataRun> newlyAllocated;

            size_t simulatedPos = afterFnPos;
            for (size_t i = 0; i < streams.size(); ++i) {
                const auto& sp = streams[i];
                const size_t remainingStreamsAfter = streams.size() - 1 - i;
                const size_t reserveForOthers = remainingStreamsAfter * 96u + 8u;

                const size_t nmUnits = (std::min)(sp.onDiskName.size(), size_t(255));
                const size_t resValOff = align8(sizeof(ResidentAttributeHeader) + nmUnits * 2u);
                const size_t resLen = align8(resValOff + sp.data->size());

                PreparedStream ps;
                ps.onDiskName = sp.onDiskName;
                ps.data = sp.data;

                if (sp.data->size() == 0 ||
                    (sp.data->size() <= 512u && simulatedPos + resLen + reserveForOthers <= mftRecordSize_)) {
                    ps.nonResident = false;
                    ps.allocSize = sp.data->size();
                    simulatedPos += resLen;
                } else {
                    ps.nonResident = true;
                    const uint64_t numClus = (sp.data->size() + clusterSize_ - 1u) / clusterSize_;
                    ps.allocSize = numClus * clusterSize_;
                    if (!allocateClustersLocked(numClus, ps.runs)) {
                        freeClustersLocked(newlyAllocated);
                        return Status::DiskFull;
                    }
                    newlyAllocated.insert(newlyAllocated.end(), ps.runs.begin(), ps.runs.end());
                    Status wSt = writeRunsDataLocked(ps.runs, sp.data->data(), sp.data->size());
                    if (!IsSuccess(wSt)) {
                        freeClustersLocked(newlyAllocated);
                        return wSt;
                    }
                    std::vector<uint8_t> tmpRuns;
                    RunListEngine::encodeRunList(ps.runs, tmpRuns);
                    const size_t nrLen = align8(align8(sizeof(NonResidentAttributeHeader) + nmUnits * 2u) + tmpRuns.size());
                    simulatedPos += nrLen;
                }
                prepared.push_back(std::move(ps));
            }

            const uint64_t primaryAllocSize = prepared.empty() ? 0 : prepared[0].allocSize;
            const uint16_t parentSeq = readCurrentSequenceNumberLocked(parentMftRec);
            if (!appendFileNameAttr(recBuf, pos, nextId, parentMftRec, leaf,
                                    primaryAllocSize, rec.primaryData.size(), rec.attributes, parentSeq)) {
                freeClustersLocked(newlyAllocated);
                return Status::CorruptVolume;
            }

            for (const auto& ps : prepared) {
                bool ok = false;
                if (!ps.nonResident) {
                    ok = appendResidentAttr(recBuf, pos, nextId, ATTR_DATA, ps.onDiskName,
                                            ps.data->data(), ps.data->size());
                } else {
                    ok = appendNonResidentAttr(recBuf, pos, nextId, ATTR_DATA, ps.onDiskName,
                                               ps.runs, ps.allocSize, ps.data->size(), ps.data->size());
                }
                if (!ok) {
                    freeClustersLocked(newlyAllocated);
                    return Status::DiskFull;
                }
            }

            finalizeMftHeaderLocked(recBuf, pos, recordNumber, rec.flags, nextId, seqNum);
            Status st = writeMftRecordSealedLocked(recordNumber, recBuf);
            if (!IsSuccess(st)) {
                freeClustersLocked(newlyAllocated);
                return st;
            }

            if (!freedOldAlready && !oldRuns.empty()) {
                freeClustersLocked(oldRuns);
            }
            return Status::Success;
        };

        Status st = tryBuildAndWrite(false);
        if (st == Status::DiskFull && !oldRuns.empty()) {
            freeClustersLocked(oldRuns);
            st = tryBuildAndWrite(true);
            if (!IsSuccess(st)) {
                // Restore oldRuns in $Bitmap because the pre-existing on-disk MFT record still references them
                markClustersUsedLocked(oldRuns);
            }
        }
        return st;
    }

    std::vector<uint8_t> buildIndexEntryBytesLocked(uint64_t parentMftRec, const NtfsFileRecord& child) const {
        const std::wstring leaf = getLeafName(child.fileName);
        const size_t nameUnits = (std::min)(leaf.size(), size_t(255));
        const bool isDir = (child.flags & MFT_RECORD_DIRECTORY) != 0;

        const uint16_t fnLen = static_cast<uint16_t>(sizeof(FileNameAttrHeader) + nameUnits * 2u);
        const uint16_t entryLen = static_cast<uint16_t>(align8(sizeof(IndexEntryHeader) + fnLen));
        std::vector<uint8_t> buf(entryLen, 0);

        IndexEntryHeader ie{};
        ie.fileReference = makeFileReference(child.recordNumber, readCurrentSequenceNumberLocked(child.recordNumber));
        ie.entryLength = entryLen;
        ie.keyLength = fnLen;
        ie.flags = 0;
        std::memcpy(buf.data(), &ie, sizeof(ie));

        FileNameAttrHeader fn{};
        fn.parentDirectory = makeFileReference(parentMftRec, readCurrentSequenceNumberLocked(parentMftRec));
        fn.creationTime = NTFS_DEFAULT_FILETIME;
        fn.modificationTime = NTFS_DEFAULT_FILETIME;
        fn.mftChangeTime = NTFS_DEFAULT_FILETIME;
        fn.lastAccessTime = NTFS_DEFAULT_FILETIME;
        fn.allocatedSize = isDir ? 0 : alignClusterSizeLocked(child.fileSize);
        fn.realSize = isDir ? 0 : child.fileSize;
        fn.fileAttributes = isDir ? (NTFS_FILE_ATTR_DIRECTORY_INDEX | (child.attributes & ~0x10u)) : child.attributes;
        fn.reparseTag = 0;
        fn.nameLength = static_cast<uint8_t>(nameUnits);
        fn.nameNamespace = 3;
        std::memcpy(buf.data() + sizeof(ie), &fn, sizeof(fn));
        writeUtf16Le(buf.data() + sizeof(ie) + sizeof(fn), leaf, nameUnits);

        return buf;
    }

    Status commitDirectoryRecordOnDiskLocked(uint64_t dirRecNum) {
        auto it = records_.find(dirRecNum);
        if (it == records_.end()) return Status::NoSuchFile;
        const NtfsFileRecord& dirRec = it->second;
        if (!(dirRec.flags & MFT_RECORD_DIRECTORY)) return Status::NotADirectory;

        std::vector<DataRun> oldIdxRuns;
        collectRecordNonResidentRunsLocked(dirRecNum, true, oldIdxRuns);

        const uint16_t seqNum = readCurrentSequenceNumberLocked(dirRecNum);
        const uint64_t parentMft = (dirRecNum == MFT_REC_ROOT)
                                       ? MFT_REC_ROOT
                                       : findDirectoryRecordNumberLocked(getParentPath(dirRec.fileName));
        const uint16_t parentSeq = (dirRecNum == MFT_REC_ROOT) ? seqNum : readCurrentSequenceNumberLocked(parentMft);
        const std::wstring dirLeaf = (dirRecNum == MFT_REC_ROOT) ? std::wstring(L".") : getLeafName(dirRec.fileName);

        // Gather & sort all child entries (including preserved NTFS system entries in Root #5)
        // case-insensitively by leaf name (NTFS COLLATION_FILENAME)
        struct DirEntryBlob {
            std::wstring leaf;
            std::vector<uint8_t> bytes;
        };
        std::vector<DirEntryBlob> allEntries;
        allEntries.reserve(dirRec.childNames.size() + (dirRecNum == MFT_REC_ROOT ? rootSystemIndexEntries_.size() : 0));
        if (dirRecNum == MFT_REC_ROOT) {
            for (const auto& sysEnt : rootSystemIndexEntries_) {
                allEntries.push_back({sysEnt.leafName, sysEnt.rawEntryBytes});
            }
        }
        for (const auto& childPath : dirRec.childNames) {
            if (const NtfsFileRecord* c = findRecordByPathLocked(childPath)) {
                allEntries.push_back({getLeafName(c->fileName), buildIndexEntryBytesLocked(dirRecNum, *c)});
            }
        }
        std::sort(allEntries.begin(), allEntries.end(), [](const DirEntryBlob& a, const DirEntryBlob& b) {
            return lessIgnoreCase(a.leaf, b.leaf);
        });

        std::vector<std::vector<uint8_t>> encodedEntries;
        encodedEntries.reserve(allEntries.size());
        size_t totalChildEntryBytes = 0;
        for (auto& e : allEntries) {
            totalChildEntryBytes += e.bytes.size();
            encodedEntries.push_back(std::move(e.bytes));
        }

        // Build base directory MFT record ($STANDARD_INFORMATION + $FILE_NAME)
        std::vector<uint8_t> recBuf(mftRecordSize_, 0);
        size_t pos = 0x38;
        uint16_t nextId = 0;

        if (!appendStandardInfoAttr(recBuf, pos, nextId, dirRec.attributes | 0x10u)) {
            return Status::CorruptVolume;
        }
        if (!appendFileNameAttr(recBuf, pos, nextId, parentMft, dirLeaf, 0, 0,
                                NTFS_FILE_ATTR_DIRECTORY_INDEX | (dirRec.attributes & ~0x10u), parentSeq)) {
            return Status::CorruptVolume;
        }

        const int8_t cpi = (clusterSize_ == indexBlockSize_) ? 1 : static_cast<int8_t>(-12);

        // Try fitting all entries directly inside resident $INDEX_ROOT (0x90) named "$I30"
        const size_t residentEntriesBytes = totalChildEntryBytes + sizeof(IndexEntryHeader);
        const size_t irPayloadLen = sizeof(IndexRootAttr) + residentEntriesBytes;
        const size_t irAttrLen = align8(align8(sizeof(ResidentAttributeHeader) + 8u) + irPayloadLen);

        if (pos + irAttrLen + 8u <= mftRecordSize_) {
            std::vector<uint8_t> irPayload(irPayloadLen, 0);
            IndexRootAttr ir{};
            ir.indexedAttrType = ATTR_FILE_NAME;
            ir.collationRule = 1;
            ir.indexBlockSize = indexBlockSize_;
            ir.clustersPerIndexBlock = cpi;
            ir.indexHeader.entriesOffset = sizeof(IndexHeader);
            ir.indexHeader.totalEntriesSize = static_cast<uint32_t>(sizeof(IndexHeader) + residentEntriesBytes);
            ir.indexHeader.allocatedSize = ir.indexHeader.totalEntriesSize;
            ir.indexHeader.flags = 0;
            std::memcpy(irPayload.data(), &ir, sizeof(ir));

            size_t ePos = sizeof(IndexRootAttr);
            for (const auto& e : encodedEntries) {
                std::memcpy(irPayload.data() + ePos, e.data(), e.size());
                ePos += e.size();
            }
            IndexEntryHeader endEnt{};
            endEnt.entryLength = sizeof(IndexEntryHeader);
            endEnt.flags = NTFS_INDEX_ENTRY_END;
            std::memcpy(irPayload.data() + ePos, &endEnt, sizeof(endEnt));

            if (!appendResidentAttr(recBuf, pos, nextId, ATTR_INDEX_ROOT, L"$I30",
                                    irPayload.data(), irPayload.size())) {
                return Status::CorruptVolume;
            }

            finalizeMftHeaderLocked(recBuf, pos, dirRecNum, MFT_RECORD_IN_USE | MFT_RECORD_DIRECTORY, nextId, seqNum);
            Status st = writeMftRecordSealedLocked(dirRecNum, recBuf);
            if (!IsSuccess(st)) return st;

            if (!oldIdxRuns.empty()) {
                freeClustersLocked(oldIdxRuns);
            }
            return Status::Success;
        }

        // Large Directory: spill entries into a balanced multi-level B-tree of 4096-byte USA-sealed
        // "INDX" blocks in $INDEX_ALLOCATION (0xA0) with zero orphaned blocks at any file count.
        const uint32_t blkSize = indexBlockSize_;
        const uint16_t usaOffset = sizeof(IndxBlockHeader); // 40
        const uint16_t usaCount = static_cast<uint16_t>(1u + blkSize / NTFS_SECTOR_SIZE);
        const size_t firstEntryAbs = align8(usaOffset + static_cast<size_t>(usaCount) * sizeof(uint16_t));
        const uint32_t entriesOffFromIh = static_cast<uint32_t>(firstEntryAbs - offsetof(IndxBlockHeader, indexHeader));
        const uint64_t vcnPerBlock = (blkSize >= clusterSize_) ? (blkSize / clusterSize_) : (blkSize / NTFS_SECTOR_SIZE);

        // Leave generous MFT headroom for $INDEX_ALLOCATION runlist + $BITMAP "$I30" + END marker
        const size_t maxRootSepBudget = (mftRecordSize_ > pos + 388u) ? (mftRecordSize_ - pos - 388u) : 0u;

        std::vector<std::vector<uint8_t>> indxBlocks;

        auto sealIndxBlock = [&](std::vector<uint8_t>& blk,
                                 size_t curAbs,
                                 uint64_t blockVcn,
                                 bool isInternal,
                                 uint64_t endSubVcn) -> bool {
            IndexEntryHeader endEnt{};
            if (isInternal) {
                endEnt.entryLength = static_cast<uint16_t>(sizeof(IndexEntryHeader) + sizeof(uint64_t));
                endEnt.flags = NTFS_INDEX_ENTRY_NODE | NTFS_INDEX_ENTRY_END;
                std::memcpy(blk.data() + curAbs, &endEnt, sizeof(endEnt));
                std::memcpy(blk.data() + curAbs + sizeof(endEnt), &endSubVcn, sizeof(endSubVcn));
                curAbs += sizeof(IndexEntryHeader) + sizeof(uint64_t);
            } else {
                endEnt.entryLength = sizeof(IndexEntryHeader);
                endEnt.flags = NTFS_INDEX_ENTRY_END;
                std::memcpy(blk.data() + curAbs, &endEnt, sizeof(endEnt));
                curAbs += sizeof(IndexEntryHeader);
            }

            IndxBlockHeader ibh{};
            ibh.magic = NTFS_INDX_SIGNATURE;
            ibh.usaOffset = usaOffset;
            ibh.usaCount = usaCount;
            ibh.lsn = 200u + dirRecNum;
            ibh.indexBlockVcn = blockVcn;
            ibh.indexHeader.entriesOffset = entriesOffFromIh;
            ibh.indexHeader.totalEntriesSize = static_cast<uint32_t>(curAbs - offsetof(IndxBlockHeader, indexHeader));
            ibh.indexHeader.allocatedSize = static_cast<uint32_t>(blkSize - offsetof(IndxBlockHeader, indexHeader));
            ibh.indexHeader.flags = isInternal ? 0x01u : 0x00u;
            std::memcpy(blk.data(), &ibh, sizeof(ibh));

            return UsaEngine::generateBlockFixups(blk.data(), blkSize, usaOffset, nextUsnLocked(), NTFS_SECTOR_SIZE);
        };

        struct BTreeSep {
            std::vector<uint8_t> baseEntryBytes; // Without trailing 8-byte subnode VCN
            uint64_t leftChildVcn{0};
        };

        auto encodeNodeEntry = [](const BTreeSep& sep) -> std::vector<uint8_t> {
            const size_t nodeLen = sep.baseEntryBytes.size() + sizeof(uint64_t);
            std::vector<uint8_t> out(nodeLen, 0);
            std::memcpy(out.data(), sep.baseEntryBytes.data(), sep.baseEntryBytes.size());
            IndexEntryHeader hdr{};
            std::memcpy(&hdr, out.data(), sizeof(hdr));
            hdr.entryLength = static_cast<uint16_t>(nodeLen);
            hdr.flags |= NTFS_INDEX_ENTRY_NODE;
            std::memcpy(out.data(), &hdr, sizeof(hdr));
            std::memcpy(out.data() + sep.baseEntryBytes.size(), &sep.leftChildVcn, sizeof(sep.leftChildVcn));
            return out;
        };

        // Level 0: pack all sorted leaf entries into leaf INDX blocks (flags == 0)
        std::vector<BTreeSep> levelSeps;
        uint64_t rightmostVcn = 0;
        {
            size_t idx = 0;
            while (idx < encodedEntries.size() || indxBlocks.empty()) {
                std::vector<uint8_t> blk(blkSize, 0);
                size_t curAbs = firstEntryAbs;
                const size_t blockStartIdx = idx;
                size_t prevAbs = firstEntryAbs;

                while (idx < encodedEntries.size()) {
                    const auto& ent = encodedEntries[idx];
                    if (curAbs + ent.size() + sizeof(IndexEntryHeader) > blkSize) {
                        if (curAbs == firstEntryAbs) {
                            ++idx;
                        }
                        break;
                    }
                    prevAbs = curAbs;
                    std::memcpy(blk.data() + curAbs, ent.data(), ent.size());
                    curAbs += ent.size();
                    ++idx;
                }

                // Hold back 1 entry if exactly 1 entry remains so the final leaf block is non-empty
                if (idx < encodedEntries.size() && idx + 1 == encodedEntries.size() && idx > blockStartIdx + 1) {
                    --idx;
                    std::memset(blk.data() + prevAbs, 0, curAbs - prevAbs);
                    curAbs = prevAbs;
                }

                const uint64_t thisVcn = static_cast<uint64_t>(indxBlocks.size()) * vcnPerBlock;
                if (!sealIndxBlock(blk, curAbs, thisVcn, false, 0)) {
                    return Status::CorruptVolume;
                }
                indxBlocks.push_back(std::move(blk));
                rightmostVcn = thisVcn;

                if (idx < encodedEntries.size()) {
                    levelSeps.push_back({encodedEntries[idx], thisVcn});
                    ++idx;
                }
            }
        }

        auto calcSepBytes = [](const std::vector<BTreeSep>& seps) noexcept -> size_t {
            size_t total = 0;
            for (const auto& s : seps) total += s.baseEntryBytes.size() + sizeof(uint64_t);
            return total;
        };

        // Build internal B-tree INDX levels (height 2+) whenever separators exceed $INDEX_ROOT budget
        while (!levelSeps.empty() && calcSepBytes(levelSeps) > maxRootSepBudget) {
            constexpr size_t kEndNodeSize = sizeof(IndexEntryHeader) + sizeof(uint64_t);
            std::vector<BTreeSep> nextLevelSeps;
            uint64_t nextRightmostVcn = 0;

            size_t sIdx = 0;
            while (sIdx < levelSeps.size()) {
                std::vector<uint8_t> blk(blkSize, 0);
                size_t curAbs = firstEntryAbs;
                const size_t blkStart = sIdx;
                size_t prevAbs = firstEntryAbs;

                while (sIdx < levelSeps.size()) {
                    const size_t need = levelSeps[sIdx].baseEntryBytes.size() + sizeof(uint64_t);
                    if (curAbs + need + kEndNodeSize > blkSize) {
                        break;
                    }
                    prevAbs = curAbs;
                    const std::vector<uint8_t> nodeEnt = encodeNodeEntry(levelSeps[sIdx]);
                    std::memcpy(blk.data() + curAbs, nodeEnt.data(), nodeEnt.size());
                    curAbs += nodeEnt.size();
                    ++sIdx;
                }

                // If exactly 1 separator remains, borrow the previous separator so final internal node is non-empty
                if (sIdx < levelSeps.size() && sIdx + 1 == levelSeps.size() && sIdx > blkStart + 1) {
                    --sIdx;
                    std::memset(blk.data() + prevAbs, 0, curAbs - prevAbs);
                    curAbs = prevAbs;
                }

                const uint64_t thisVcn = static_cast<uint64_t>(indxBlocks.size()) * vcnPerBlock;
                if (sIdx < levelSeps.size()) {
                    // Promote levelSeps[sIdx] to parent level; its leftChildVcn becomes this internal node's END child
                    const uint64_t endChildVcn = levelSeps[sIdx].leftChildVcn;
                    if (!sealIndxBlock(blk, curAbs, thisVcn, true, endChildVcn)) {
                        return Status::CorruptVolume;
                    }
                    indxBlocks.push_back(std::move(blk));
                    nextLevelSeps.push_back({levelSeps[sIdx].baseEntryBytes, thisVcn});
                    ++sIdx;
                    nextRightmostVcn = thisVcn;
                } else {
                    if (!sealIndxBlock(blk, curAbs, thisVcn, true, rightmostVcn)) {
                        return Status::CorruptVolume;
                    }
                    indxBlocks.push_back(std::move(blk));
                    nextRightmostVcn = thisVcn;
                }
            }

            levelSeps = std::move(nextLevelSeps);
            rightmostVcn = nextRightmostVcn;
        }

        std::vector<std::vector<uint8_t>> rootSeparators;
        rootSeparators.reserve(levelSeps.size());
        size_t rootSepBytesUsed = 0;
        for (const auto& s : levelSeps) {
            std::vector<uint8_t> encoded = encodeNodeEntry(s);
            rootSepBytesUsed += encoded.size();
            rootSeparators.push_back(std::move(encoded));
        }

        // Flatten all INDX blocks & allocate clusters for $INDEX_ALLOCATION
        std::vector<uint8_t> allIndxBytes;
        allIndxBytes.reserve(indxBlocks.size() * blkSize);
        for (const auto& b : indxBlocks) {
            allIndxBytes.insert(allIndxBytes.end(), b.begin(), b.end());
        }
        const uint64_t iaClusters = (allIndxBytes.size() + clusterSize_ - 1u) / clusterSize_;
        std::vector<DataRun> iaRuns;
        bool freedOld = false;
        if (!allocateClustersLocked(iaClusters, iaRuns)) {
            if (!oldIdxRuns.empty()) {
                freeClustersLocked(oldIdxRuns);
                freedOld = true;
            }
            if (!allocateClustersLocked(iaClusters, iaRuns)) {
                if (freedOld) markClustersUsedLocked(oldIdxRuns);
                return Status::DiskFull;
            }
        }

        auto abortDirWrite = [&](Status errSt) -> Status {
            freeClustersLocked(iaRuns);
            if (freedOld) markClustersUsedLocked(oldIdxRuns);
            return errSt;
        };

        Status wSt = writeRunsDataLocked(iaRuns, allIndxBytes.data(), allIndxBytes.size());
        if (!IsSuccess(wSt)) {
            return abortDirWrite(wSt);
        }

        // Write resident $INDEX_ROOT (B-tree separators + trailing END|NODE pointing to rightmostVcn)
        {
            constexpr size_t subEndSize = sizeof(IndexEntryHeader) + sizeof(uint64_t); // 24 bytes
            const size_t entriesBytes = rootSepBytesUsed + subEndSize;
            std::vector<uint8_t> irPayload(sizeof(IndexRootAttr) + entriesBytes, 0);
            IndexRootAttr ir{};
            ir.indexedAttrType = ATTR_FILE_NAME;
            ir.collationRule = 1;
            ir.indexBlockSize = indexBlockSize_;
            ir.clustersPerIndexBlock = cpi;
            ir.indexHeader.entriesOffset = sizeof(IndexHeader);
            ir.indexHeader.totalEntriesSize = static_cast<uint32_t>(sizeof(IndexHeader) + entriesBytes);
            ir.indexHeader.allocatedSize = ir.indexHeader.totalEntriesSize;
            ir.indexHeader.flags = 0x01; // Large index (has $INDEX_ALLOCATION)
            std::memcpy(irPayload.data(), &ir, sizeof(ir));

            size_t ePos = sizeof(IndexRootAttr);
            for (const auto& sep : rootSeparators) {
                std::memcpy(irPayload.data() + ePos, sep.data(), sep.size());
                ePos += sep.size();
            }

            IndexEntryHeader endEnt{};
            endEnt.entryLength = static_cast<uint16_t>(subEndSize);
            endEnt.flags = NTFS_INDEX_ENTRY_NODE | NTFS_INDEX_ENTRY_END;
            std::memcpy(irPayload.data() + ePos, &endEnt, sizeof(endEnt));
            std::memcpy(irPayload.data() + ePos + sizeof(IndexEntryHeader), &rightmostVcn, sizeof(rightmostVcn));

            if (!appendResidentAttr(recBuf, pos, nextId, ATTR_INDEX_ROOT, L"$I30",
                                    irPayload.data(), irPayload.size())) {
                return abortDirWrite(Status::CorruptVolume);
            }
        }

        // Write non-resident $INDEX_ALLOCATION (0xA0) named "$I30"
        if (!appendNonResidentAttr(recBuf, pos, nextId, ATTR_INDEX_ALLOCATION, L"$I30",
                                   iaRuns, iaClusters * clusterSize_, allIndxBytes.size(), allIndxBytes.size())) {
            return abortDirWrite(Status::DiskFull);
        }

        // Write resident $BITMAP (0xB0) named "$I30"
        {
            const size_t bmLen = align8((std::max)((indxBlocks.size() + 7u) / 8u, size_t(8)));
            std::vector<uint8_t> idxBm(bmLen, 0);
            for (size_t b = 0; b < indxBlocks.size(); ++b) {
                idxBm[b >> 3u] |= static_cast<uint8_t>(1u << (b & 7u));
            }
            if (!appendResidentAttr(recBuf, pos, nextId, ATTR_BITMAP, L"$I30", idxBm.data(), idxBm.size())) {
                return abortDirWrite(Status::DiskFull);
            }
        }

        finalizeMftHeaderLocked(recBuf, pos, dirRecNum, MFT_RECORD_IN_USE | MFT_RECORD_DIRECTORY, nextId, seqNum);
        Status st = writeMftRecordSealedLocked(dirRecNum, recBuf);
        if (!IsSuccess(st)) {
            return abortDirWrite(st);
        }

        if (!freedOld && !oldIdxRuns.empty()) {
            freeClustersLocked(oldIdxRuns);
        }
        return Status::Success;
    }

    // ------------------------------------------------------------------------
    // Format Implementation (Real NTFS 3.1 On-Disk Volume Synthesis)
    // ------------------------------------------------------------------------

    Status formatLocked(IBlockDevice& dev, uint32_t clusterSize, std::wstring_view volumeLabel) {
        const uint64_t secSize = dev.getBlockSize();
        if (secSize != 512) {
            return Status::InvalidParameter;
        }
        if (clusterSize < secSize || (clusterSize % secSize) != 0) {
            return Status::InvalidParameter;
        }
        const uint64_t secPerClus64 = clusterSize / secSize;
        if (secPerClus64 == 0 || secPerClus64 > 128 || (secPerClus64 & (secPerClus64 - 1)) != 0) {
            return Status::InvalidParameter;
        }

        const uint64_t totalSectors = dev.getTotalBlocks();
        if (totalSectors < 2048) {
            return Status::DiskFull;
        }

        const uint8_t secPerClus = static_cast<uint8_t>(secPerClus64);
        const uint64_t totalClusters = totalSectors / secPerClus;
        if (totalClusters < 32) {
            return Status::DiskFull;
        }

        // Compute NTFS 3.1 metadata cluster layout
        const uint64_t bootClus = (clusterSize >= 4096) ? ((8192u + clusterSize - 1u) / clusterSize) : 1u;
        const uint64_t mftLcn = 4;
        uint64_t targetMftRecs = (totalClusters >= 512) ? 256u : 64u;
        uint64_t mftClus = (targetMftRecs * MFT_RECORD_SIZE + clusterSize - 1u) / clusterSize;
        if (mftClus > totalClusters / 4u) {
            mftClus = (std::max)(static_cast<uint64_t>(4u), totalClusters / 8u);
        }
        const uint64_t initMftRecs = (mftClus * clusterSize) / MFT_RECORD_SIZE;
        if (initMftRecs < 24) return Status::DiskFull;

        const uint64_t bmBytes = (totalClusters + 7u) / 8u;
        const uint64_t bmClus = (bmBytes + clusterSize - 1u) / clusterSize;
        const uint64_t bmLcn = mftLcn + mftClus;

        const uint64_t logClus = 1;
        const uint64_t logLcn = bmLcn + bmClus;

        const uint64_t mirrClus = (4u * MFT_RECORD_SIZE + clusterSize - 1u) / clusterSize;
        const uint64_t afterLogLcn = logLcn + logClus;
        uint64_t mirrLcn = (128u >= afterLogLcn && 128u + mirrClus < totalClusters - 1u) ? 128u : afterLogLcn;
        if (mirrLcn + mirrClus >= totalClusters - 1u) {
            return Status::DiskFull;
        }

        // Bind state
        rawDevice_ = &dev;
        partitionLba_ = 0;
        sectorSize_ = static_cast<uint32_t>(secSize);
        sectorsPerCluster_ = secPerClus;
        clusterSize_ = clusterSize;
        totalSectors_ = totalSectors;
        totalClusters_ = totalClusters;
        mftStartLcn_ = mftLcn;
        mftMirrStartLcn_ = mirrLcn;
        mftRecordSize_ = MFT_RECORD_SIZE;
        indexBlockSize_ = 4096;
        volumeSerialNumber_ = 0x544954414E4E5446ULL; // "TITANNTF"
        volumeLabel_ = volumeLabel;
        volumeMajorVersion_ = 3;
        volumeMinorVersion_ = 1;
        bootClusters_ = bootClus;
        logStartLcn_ = logLcn;
        logClusters_ = logClus;
        mftMirrClusters_ = mirrClus;
        mftRecordCount_ = initMftRecs;
        mftRuns_ = {{static_cast<int64_t>(mftLcn), mftClus}};
        mftBitmapRuns_.clear();
        mftBitmapNonResident_ = false;
        mftBitmapDataSize_ = align8((std::max)(static_cast<size_t>((initMftRecs + 7u) / 8u), size_t(8)));
        mftBitmapAllocSize_ = mftBitmapDataSize_;
        mftBitmap_.assign(static_cast<size_t>(mftBitmapDataSize_), 0);
        if (mftBitmap_.size() >= 2) {
            mftBitmap_[0] = 0xFFu;
            mftBitmap_[1] = 0xFFu;
        }
        protectedSystemRuns_.clear();
        rootSystemIndexEntries_.clear();
        bitmapRuns_ = {{static_cast<int64_t>(bmLcn), bmClus}};
        bitmapDataSize_ = bmBytes;
        nextRecordNumber_ = MFT_REC_USER_START;
        corruptedRecordSet_.clear();
        records_.clear();

        // Initialize cluster $Bitmap marking all reserved/metadata clusters + backup boot cluster
        clusterBitmap_.assign(static_cast<size_t>(bmBytes), 0);
        for (uint64_t c = 0; c < mftLcn + mftClus; ++c) setBitmapBitLocked(c, true);
        for (uint64_t c = bmLcn; c < bmLcn + bmClus; ++c) setBitmapBitLocked(c, true);
        for (uint64_t c = logLcn; c < logLcn + logClus; ++c) setBitmapBitLocked(c, true);
        for (uint64_t c = mirrLcn; c < mirrLcn + mirrClus; ++c) setBitmapBitLocked(c, true);
        setBitmapBitLocked(totalClusters - 1u, true); // Protect backup boot sector cluster
        for (uint64_t c = totalClusters; c < bmBytes * 8u; ++c) setBitmapBitLocked(c, true);

        // Zero metadata areas to wipe any stale structures
        Status st = zeroPartitionRangeLocked(0, bootClus * clusterSize);
        if (!IsSuccess(st)) return st;
        st = zeroPartitionRangeLocked(mftLcn * clusterSize, mftClus * clusterSize);
        if (!IsSuccess(st)) return st;
        st = zeroPartitionRangeLocked(bmLcn * clusterSize, bmClus * clusterSize);
        if (!IsSuccess(st)) return st;
        st = zeroPartitionRangeLocked(logLcn * clusterSize, logClus * clusterSize);
        if (!IsSuccess(st)) return st;
        st = zeroPartitionRangeLocked(mirrLcn * clusterSize, mirrClus * clusterSize);
        if (!IsSuccess(st)) return st;

        // 1. Write NTFS 3.1 Boot Sector (LBA 0) + Backup Boot Sector (last sector)
        NtfsBootRecord boot{};
        boot.bytesPerSector = static_cast<uint16_t>(secSize);
        boot.sectorsPerCluster = secPerClus;
        boot.totalSectors64 = totalSectors;
        boot.volumeSerialNumber = volumeSerialNumber_;
        boot.mftStartLcn = mftLcn;
        boot.mftMirrStartLcn = mirrLcn;
        boot.clustersPerMftRecord = -10; // 1024 bytes
        boot.clustersPerIndexBlock = (clusterSize == 4096) ? 1 : static_cast<int8_t>(-12); // 4096 bytes
        boot.signature = 0xAA55;

        std::vector<uint8_t> sec0(static_cast<size_t>(secSize), 0);
        std::memcpy(sec0.data(), &boot, sizeof(boot));
        st = dev.writeBlock(0, sec0);
        if (!IsSuccess(st)) return st;
        st = dev.writeBlock(totalSectors - 1u, sec0); // Backup Boot Sector
        if (!IsSuccess(st)) return st;

        // 2. Write $Bitmap cluster data on disk
        st = flushBitmapToDiskLocked();
        if (!IsSuccess(st)) return st;

        // 3. Seed in-memory Root Directory record (#5)
        NtfsFileRecord root;
        root.fileName = L"\\";
        root.recordNumber = MFT_REC_ROOT;
        root.flags = MFT_RECORD_IN_USE | MFT_RECORD_DIRECTORY;
        root.attributes = 0x10;
        records_[MFT_REC_ROOT] = std::move(root);

        // 4. Write all 8 spec-compliant NTFS 3.1 System MFT Records (#0..#7) + sync #0..#3 into $MFTMirr
        // MFT #0: $MFT
        st = writeMftSelfRecordLocked();
        if (!IsSuccess(st)) return st;

        // MFT #1: $MFTMirr
        {
            std::vector<uint8_t> recBuf(mftRecordSize_, 0);
            size_t pos = 0x38;
            uint16_t nextId = 0;
            const uint64_t mirrSize = 4u * mftRecordSize_;
            const uint64_t mirrAlloc = mirrClus * clusterSize;
            appendStandardInfoAttr(recBuf, pos, nextId, 0x06);
            appendFileNameAttr(recBuf, pos, nextId, MFT_REC_ROOT, L"$MFTMirr", mirrAlloc, mirrSize, 0x06);
            appendNonResidentAttr(recBuf, pos, nextId, ATTR_DATA, L"",
                                  {{static_cast<int64_t>(mirrLcn), mirrClus}}, mirrAlloc, mirrSize, mirrSize);
            finalizeMftHeaderLocked(recBuf, pos, MFT_REC_MFTMIRR, MFT_RECORD_IN_USE, nextId, 1);
            st = writeMftRecordSealedLocked(MFT_REC_MFTMIRR, recBuf);
            if (!IsSuccess(st)) return st;
        }

        // MFT #2: $LogFile
        {
            std::vector<uint8_t> recBuf(mftRecordSize_, 0);
            size_t pos = 0x38;
            uint16_t nextId = 0;
            const uint64_t logSize = logClus * clusterSize;
            appendStandardInfoAttr(recBuf, pos, nextId, 0x06);
            appendFileNameAttr(recBuf, pos, nextId, MFT_REC_ROOT, L"$LogFile", logSize, logSize, 0x06);
            appendNonResidentAttr(recBuf, pos, nextId, ATTR_DATA, L"",
                                  {{static_cast<int64_t>(logLcn), logClus}}, logSize, logSize, logSize);
            finalizeMftHeaderLocked(recBuf, pos, MFT_REC_LOGFILE, MFT_RECORD_IN_USE, nextId, 2);
            st = writeMftRecordSealedLocked(MFT_REC_LOGFILE, recBuf);
            if (!IsSuccess(st)) return st;
        }

        // MFT #3: $Volume
        st = writeVolumeMftRecordLocked();
        if (!IsSuccess(st)) return st;

        // MFT #4: $AttrDef
        {
            std::vector<uint8_t> recBuf(mftRecordSize_, 0);
            size_t pos = 0x38;
            uint16_t nextId = 0;
            appendStandardInfoAttr(recBuf, pos, nextId, 0x06);
            appendFileNameAttr(recBuf, pos, nextId, MFT_REC_ROOT, L"$AttrDef", 0, 0, 0x06);
            appendResidentAttr(recBuf, pos, nextId, ATTR_DATA, L"", nullptr, 0);
            finalizeMftHeaderLocked(recBuf, pos, MFT_REC_ATTRDEF, MFT_RECORD_IN_USE, nextId, 4);
            st = writeMftRecordSealedLocked(MFT_REC_ATTRDEF, recBuf);
            if (!IsSuccess(st)) return st;
        }

        // MFT #5: "." Root Directory ($INDEX_ROOT "$I30")
        st = commitDirectoryRecordOnDiskLocked(MFT_REC_ROOT);
        if (!IsSuccess(st)) return st;

        // MFT #6: $Bitmap
        st = writeBitmapMftRecordLocked();
        if (!IsSuccess(st)) return st;

        // MFT #7: $Boot
        {
            std::vector<uint8_t> recBuf(mftRecordSize_, 0);
            size_t pos = 0x38;
            uint16_t nextId = 0;
            const uint64_t bootBytes = bootClus * clusterSize;
            appendStandardInfoAttr(recBuf, pos, nextId, 0x06);
            appendFileNameAttr(recBuf, pos, nextId, MFT_REC_ROOT, L"$Boot", bootBytes, bootBytes, 0x06);
            appendNonResidentAttr(recBuf, pos, nextId, ATTR_DATA, L"",
                                  {{0, bootClus}}, bootBytes, bootBytes, bootBytes);
            finalizeMftHeaderLocked(recBuf, pos, MFT_REC_BOOT, MFT_RECORD_IN_USE, nextId, 7);
            st = writeMftRecordSealedLocked(MFT_REC_BOOT, recBuf);
            if (!IsSuccess(st)) return st;
        }

        dev.flush();
        mounted_ = true;
        return Status::Success;
    }

    // ------------------------------------------------------------------------
    // On-Disk Hydration during mount(): Walk $I30 Trees & Active $MFT Records
    // ------------------------------------------------------------------------

    struct DiscoveredNode {
        uint64_t parentMft{MFT_REC_ROOT};
        std::wstring leafName;
        bool isDirectory{false};
    };

    struct PreservedIndexEntry {
        uint64_t fileReference{0};
        uint8_t nameNamespace{3};
        std::wstring leafName;
        std::vector<uint8_t> rawEntryBytes;
    };

    void scanIndexEntriesBufferLocked(
        uint64_t dirMftRec,
        const uint8_t* ihBase,
        uint32_t entriesOffset,
        uint32_t totalEntriesSize,
        size_t maxLimit,
        std::unordered_map<uint64_t, DiscoveredNode>& discovered,
        std::queue<uint64_t>& dirQueue,
        std::unordered_set<uint64_t>& visitedDirs
    ) {
        if (entriesOffset > maxLimit) return;
        const size_t end = (std::min)(static_cast<size_t>(totalEntriesSize), maxLimit);
        size_t pos = entriesOffset;

        while (pos + sizeof(IndexEntryHeader) <= end) {
            IndexEntryHeader ie{};
            std::memcpy(&ie, ihBase + pos, sizeof(ie));
            if (ie.entryLength < sizeof(IndexEntryHeader) || pos + ie.entryLength > end) break;
            if ((ie.flags & NTFS_INDEX_ENTRY_END) != 0) break;

            if (ie.keyLength >= sizeof(FileNameAttrHeader) &&
                pos + sizeof(IndexEntryHeader) + sizeof(FileNameAttrHeader) <= end) {
                FileNameAttrHeader fn{};
                std::memcpy(&fn, ihBase + pos + sizeof(IndexEntryHeader), sizeof(fn));
                const size_t nameBytes = static_cast<size_t>(fn.nameLength) * 2u;
                if (sizeof(FileNameAttrHeader) + nameBytes <= ie.keyLength &&
                    pos + sizeof(IndexEntryHeader) + sizeof(FileNameAttrHeader) + nameBytes <= end) {
                    const uint64_t childRec = ie.fileReference & 0x0000FFFFFFFFFFFFULL;
                    std::wstring name = readUtf16Le(
                        ihBase + pos + sizeof(IndexEntryHeader) + sizeof(FileNameAttrHeader),
                        fn.nameLength
                    );

                    // Preserve native NTFS system directory entries in Root #5 ($MFT..$Extend)
                    // so rewriting Root #5 on mkfs.ntfs / Windows volumes never drops metadata entries!
                    if (dirMftRec == MFT_REC_ROOT && !name.empty() && name != L"." &&
                        (childRec < MFT_REC_USER_START || name[0] == L'$')) {
                        const uint16_t cleanLen = static_cast<uint16_t>(align8(sizeof(IndexEntryHeader) + ie.keyLength));
                        if (cleanLen <= ie.entryLength) {
                            bool dup = false;
                            for (const auto& existing : rootSystemIndexEntries_) {
                                if (existing.fileReference == ie.fileReference &&
                                    existing.nameNamespace == fn.nameNamespace &&
                                    existing.leafName == name) {
                                    dup = true;
                                    break;
                                }
                            }
                            if (!dup) {
                                std::vector<uint8_t> cleanEntry(cleanLen, 0);
                                std::memcpy(cleanEntry.data(), ihBase + pos, sizeof(IndexEntryHeader) + ie.keyLength);
                                IndexEntryHeader cleanIe{};
                                std::memcpy(&cleanIe, cleanEntry.data(), sizeof(cleanIe));
                                cleanIe.entryLength = cleanLen;
                                cleanIe.flags &= static_cast<uint16_t>(~NTFS_INDEX_ENTRY_NODE);
                                std::memcpy(cleanEntry.data(), &cleanIe, sizeof(cleanIe));
                                rootSystemIndexEntries_.push_back({ie.fileReference, fn.nameNamespace, name, std::move(cleanEntry)});
                            }
                        }
                    }

                    if (childRec >= MFT_REC_USER_START && fn.nameNamespace != 2) {
                        if (!name.empty() && name != L"." && name[0] != L'$') {
                            bool isDir = (fn.fileAttributes & NTFS_FILE_ATTR_DIRECTORY_INDEX) != 0;
                            // Confirm from target MFT record header
                            std::vector<uint8_t> childBuf;
                            if (readMftRecordVerifiedLocked(childRec, childBuf)) {
                                MftRecordHeader ch{};
                                std::memcpy(&ch, childBuf.data(), sizeof(ch));
                                if ((ch.flags & MFT_RECORD_IN_USE) == 0) {
                                    pos += ie.entryLength;
                                    continue;
                                }
                                isDir = (ch.flags & MFT_RECORD_DIRECTORY) != 0;
                            }
                            if (!discovered.contains(childRec)) {
                                discovered[childRec] = DiscoveredNode{dirMftRec, std::move(name), isDir};
                            }
                            if (isDir && visitedDirs.insert(childRec).second) {
                                dirQueue.push(childRec);
                            }
                        }
                    }
                }
            }
            pos += ie.entryLength;
        }
    }

    bool extractBestFileNameLocked(const std::vector<uint8_t>& mftBuf, uint64_t& outParent, std::wstring& outName) const {
        MftRecordHeader hdr{};
        std::memcpy(&hdr, mftBuf.data(), sizeof(hdr));
        size_t off = hdr.firstAttributeOffset;
        bool foundAny = false;
        uint8_t bestNs = 2;

        while (off + sizeof(AttributeHeader) <= mftBuf.size()) {
            AttributeHeader ah{};
            std::memcpy(&ah, mftBuf.data() + off, sizeof(ah));
            if (ah.type == ATTR_END_MARKER || ah.length < sizeof(AttributeHeader) || off + ah.length > mftBuf.size()) {
                break;
            }
            if (ah.type == ATTR_FILE_NAME && ah.nonResident == 0 && ah.length >= sizeof(ResidentAttributeHeader)) {
                ResidentAttributeHeader res{};
                std::memcpy(&res, mftBuf.data() + off, sizeof(res));
                if (res.valueOffset + sizeof(FileNameAttrHeader) <= ah.length) {
                    FileNameAttrHeader fn{};
                    std::memcpy(&fn, mftBuf.data() + off + res.valueOffset, sizeof(fn));
                    const size_t nameBytes = static_cast<size_t>(fn.nameLength) * 2u;
                    if (res.valueOffset + sizeof(FileNameAttrHeader) + nameBytes <= ah.length) {
                        if (!foundAny || bestNs == 2 || fn.nameNamespace == 1 || fn.nameNamespace == 3) {
                            outParent = fn.parentDirectory & 0x0000FFFFFFFFFFFFULL;
                            outName = readUtf16Le(mftBuf.data() + off + res.valueOffset + sizeof(fn), fn.nameLength);
                            bestNs = fn.nameNamespace;
                            foundAny = true;
                        }
                    }
                }
            }
            off += ah.length;
        }
        return foundAny;
    }

    void hydrateFromDiskLocked() {
        records_.clear();

        // Always create Root Directory (#5)
        NtfsFileRecord root;
        root.fileName = L"\\";
        root.recordNumber = MFT_REC_ROOT;
        root.flags = MFT_RECORD_IN_USE | MFT_RECORD_DIRECTORY;
        root.attributes = 0x10;
        records_[MFT_REC_ROOT] = std::move(root);

        std::unordered_map<uint64_t, DiscoveredNode> discovered;
        std::queue<uint64_t> dirQueue;
        std::unordered_set<uint64_t> visitedDirs;
        visitedDirs.insert(MFT_REC_ROOT);
        dirQueue.push(MFT_REC_ROOT);

        // Phase A: Walk $I30 ($INDEX_ROOT + $INDEX_ALLOCATION INDX blocks) starting from Root (#5)
        while (!dirQueue.empty()) {
            const uint64_t dirRecNum = dirQueue.front();
            dirQueue.pop();

            std::vector<uint8_t> dirBuf;
            if (!readMftRecordVerifiedLocked(dirRecNum, dirBuf)) continue;

            MftRecordHeader dhdr{};
            std::memcpy(&dhdr, dirBuf.data(), sizeof(dhdr));
            if ((dhdr.flags & MFT_RECORD_DIRECTORY) == 0) continue;

            size_t off = dhdr.firstAttributeOffset;
            while (off + sizeof(AttributeHeader) <= dirBuf.size()) {
                AttributeHeader ah{};
                std::memcpy(&ah, dirBuf.data() + off, sizeof(ah));
                if (ah.type == ATTR_END_MARKER || ah.length < sizeof(AttributeHeader) || off + ah.length > dirBuf.size()) {
                    break;
                }

                if (ah.type == ATTR_INDEX_ROOT && ah.nonResident == 0 && ah.length >= sizeof(ResidentAttributeHeader)) {
                    ResidentAttributeHeader res{};
                    std::memcpy(&res, dirBuf.data() + off, sizeof(res));
                    if (res.valueOffset + sizeof(IndexRootAttr) <= ah.length &&
                        res.valueLength >= sizeof(IndexRootAttr) &&
                        res.valueOffset + res.valueLength <= ah.length) {
                        IndexRootAttr ir{};
                        std::memcpy(&ir, dirBuf.data() + off + res.valueOffset, sizeof(ir));
                        if (ir.indexedAttrType == ATTR_FILE_NAME) {
                            const uint8_t* ihBase = dirBuf.data() + off + res.valueOffset + offsetof(IndexRootAttr, indexHeader);
                            const size_t ihMax = res.valueLength - offsetof(IndexRootAttr, indexHeader);
                            scanIndexEntriesBufferLocked(dirRecNum, ihBase,
                                                         ir.indexHeader.entriesOffset,
                                                         ir.indexHeader.totalEntriesSize,
                                                         ihMax, discovered, dirQueue, visitedDirs);
                        }
                    }
                } else if (ah.type == ATTR_INDEX_ALLOCATION && ah.nonResident != 0 &&
                           ah.length >= sizeof(NonResidentAttributeHeader)) {
                    NonResidentAttributeHeader nr{};
                    std::memcpy(&nr, dirBuf.data() + off, sizeof(nr));
                    std::vector<DataRun> runs;
                    if (nr.runListOffset < ah.length &&
                        RunListEngine::parseRunList(dirBuf.data() + off + nr.runListOffset,
                                                    ah.length - nr.runListOffset, runs)) {
                        const uint32_t blkSz = indexBlockSize_;
                        std::vector<uint8_t> iaData;
                        const uint64_t iaSize = (nr.dataSize > 0) ? nr.dataSize : nr.allocatedSize;
                        if (readNonResidentRunsLocked(runs, iaSize, iaData)) {
                            for (size_t bOff = 0; bOff + blkSz <= iaData.size(); bOff += blkSz) {
                                std::vector<uint8_t> blk(iaData.begin() + static_cast<ptrdiff_t>(bOff),
                                                         iaData.begin() + static_cast<ptrdiff_t>(bOff + blkSz));
                                if (!UsaEngine::verifyBlockFixups(blk.data(), blkSz, NTFS_INDX_SIGNATURE,
                                                                  sizeof(IndxBlockHeader), NTFS_SECTOR_SIZE)) {
                                    continue;
                                }
                                IndxBlockHeader ibh{};
                                std::memcpy(&ibh, blk.data(), sizeof(ibh));
                                const uint8_t* ihBase = blk.data() + offsetof(IndxBlockHeader, indexHeader);
                                const size_t ihMax = blkSz - offsetof(IndxBlockHeader, indexHeader);
                                scanIndexEntriesBufferLocked(dirRecNum, ihBase,
                                                             ibh.indexHeader.entriesOffset,
                                                             ibh.indexHeader.totalEntriesSize,
                                                             ihMax, discovered, dirQueue, visitedDirs);
                            }
                        }
                    }
                }
                off += ah.length;
            }
        }

        // Phase B: Scan all active MFT records >= 16 as a safety net for any record not in $I30
        const uint64_t maxScan = (std::min)(mftRecordCount_, static_cast<uint64_t>(65536u));
        for (uint64_t r = MFT_REC_USER_START; r < maxScan; ++r) {
            if (discovered.contains(r)) continue;
            std::vector<uint8_t> recBuf;
            if (!readMftRecordVerifiedLocked(r, recBuf)) continue;
            MftRecordHeader hdr{};
            std::memcpy(&hdr, recBuf.data(), sizeof(hdr));
            if ((hdr.flags & MFT_RECORD_IN_USE) == 0 || hdr.baseFileRecord != 0) continue;

            uint64_t parentMft = MFT_REC_ROOT;
            std::wstring leaf;
            if (extractBestFileNameLocked(recBuf, parentMft, leaf) && !leaf.empty() && leaf[0] != L'$') {
                discovered[r] = DiscoveredNode{parentMft, std::move(leaf), (hdr.flags & MFT_RECORD_DIRECTORY) != 0};
            }
        }

        // Phase C: Resolve full paths via parent MFT linkage
        std::unordered_map<uint64_t, std::wstring> resolvedPaths;
        resolvedPaths[MFT_REC_ROOT] = L"\\";

        auto resolvePath = [&](auto&& self, uint64_t recNum, int depth) -> std::wstring {
            if (auto it = resolvedPaths.find(recNum); it != resolvedPaths.end()) {
                return it->second;
            }
            if (depth > 64) return L"";
            auto dIt = discovered.find(recNum);
            if (dIt == discovered.end()) return L"";

            std::wstring parentPath = self(self, dIt->second.parentMft, depth + 1);
            if (parentPath.empty()) return L"";

            std::wstring full = (parentPath == L"\\")
                                    ? (L"\\" + dIt->second.leafName)
                                    : (parentPath + L"\\" + dIt->second.leafName);
            resolvedPaths[recNum] = full;
            return full;
        };

        for (const auto& [recNum, _] : discovered) {
            resolvePath(resolvePath, recNum, 0);
        }

        // Phase D: Hydrate every discovered MFT record's attributes, primary $DATA, and named ADS $DATA
        uint64_t highestRec = MFT_REC_USER_START;
        for (const auto& [recNum, node] : discovered) {
            auto pIt = resolvedPaths.find(recNum);
            if (pIt == resolvedPaths.end() || pIt->second.empty()) continue;

            std::vector<uint8_t> recBuf;
            if (!readMftRecordVerifiedLocked(recNum, recBuf)) continue;

            MftRecordHeader hdr{};
            std::memcpy(&hdr, recBuf.data(), sizeof(hdr));
            if ((hdr.flags & MFT_RECORD_IN_USE) == 0) continue;

            NtfsFileRecord rec;
            rec.fileName = pIt->second;
            rec.recordNumber = recNum;
            rec.flags = hdr.flags;
            rec.attributes = (hdr.flags & MFT_RECORD_DIRECTORY) ? 0x10u : 0x20u;

            size_t off = hdr.firstAttributeOffset;
            while (off + sizeof(AttributeHeader) <= recBuf.size()) {
                AttributeHeader ah{};
                std::memcpy(&ah, recBuf.data() + off, sizeof(ah));
                if (ah.type == ATTR_END_MARKER || ah.length < sizeof(AttributeHeader) || off + ah.length > recBuf.size()) {
                    break;
                }

                if (ah.type == ATTR_STANDARD_INFORMATION && ah.nonResident == 0 &&
                    ah.length >= sizeof(ResidentAttributeHeader)) {
                    ResidentAttributeHeader res{};
                    std::memcpy(&res, recBuf.data() + off, sizeof(res));
                    if (res.valueLength >= 36u && static_cast<uint32_t>(res.valueOffset) + 36u <= ah.length) {
                        uint32_t dosAttr = 0;
                        std::memcpy(&dosAttr, recBuf.data() + off + res.valueOffset + 32, sizeof(dosAttr));
                        rec.attributes = dosAttr;
                    }
                } else if (ah.type == ATTR_DATA) {
                    std::wstring streamKey;
                    if (ah.nameLength > 0) {
                        const size_t nameBytes = static_cast<size_t>(ah.nameLength) * 2u;
                        if (ah.nameOffset + nameBytes <= ah.length) {
                            std::wstring rawName = readUtf16Le(recBuf.data() + off + ah.nameOffset, ah.nameLength);
                            if (!rawName.empty()) {
                                streamKey = (rawName.front() == L':') ? rawName : (L":" + rawName);
                            }
                        }
                    }

                    std::vector<uint8_t> payload;
                    bool dataOk = false;
                    if (ah.nonResident == 0 && ah.length >= sizeof(ResidentAttributeHeader)) {
                        ResidentAttributeHeader res{};
                        std::memcpy(&res, recBuf.data() + off, sizeof(res));
                        if (res.valueOffset <= ah.length && res.valueLength <= ah.length - res.valueOffset) {
                            payload.assign(recBuf.data() + off + res.valueOffset,
                                           recBuf.data() + off + res.valueOffset + res.valueLength);
                            dataOk = true;
                        }
                    } else if (ah.nonResident != 0 && ah.length >= sizeof(NonResidentAttributeHeader)) {
                        NonResidentAttributeHeader nr{};
                        std::memcpy(&nr, recBuf.data() + off, sizeof(nr));
                        std::vector<DataRun> runs;
                        if (nr.runListOffset < ah.length &&
                            RunListEngine::parseRunList(recBuf.data() + off + nr.runListOffset,
                                                        ah.length - nr.runListOffset, runs)) {
                            dataOk = readNonResidentRunsLocked(runs, nr.dataSize, payload);
                        }
                    }

                    if (dataOk) {
                        if (streamKey.empty()) {
                            rec.fileSize = payload.size();
                            rec.primaryData = std::move(payload);
                        } else {
                            rec.alternateStreams[std::move(streamKey)] = std::move(payload);
                        }
                    }
                }
                off += ah.length;
            }

            if (recNum >= highestRec) highestRec = recNum + 1;
            records_[recNum] = std::move(rec);
        }

        // Wire parent->childNames lists cleanly
        for (const auto& [recNum, node] : discovered) {
            auto rIt = records_.find(recNum);
            if (rIt == records_.end()) continue;
            auto pIt = records_.find(node.parentMft);
            if (pIt != records_.end() && (pIt->second.flags & MFT_RECORD_DIRECTORY)) {
                auto& cn = pIt->second.childNames;
                if (std::find(cn.begin(), cn.end(), rIt->second.fileName) == cn.end()) {
                    cn.push_back(rIt->second.fileName);
                }
            }
        }

        nextRecordNumber_ = highestRec;
    }

    mutable std::mutex mutex_;
    bool mounted_{false};
    std::shared_ptr<IBlockDevice> device_;
    IBlockDevice* rawDevice_{nullptr};

    uint64_t partitionLba_{0};
    uint32_t sectorSize_{NTFS_SECTOR_SIZE};
    uint8_t  sectorsPerCluster_{8};
    uint32_t clusterSize_{DEFAULT_CLUSTER_SIZE};
    uint64_t totalSectors_{0};
    uint64_t totalClusters_{0};
    uint64_t mftStartLcn_{4};
    uint64_t mftMirrStartLcn_{128};
    uint32_t mftRecordSize_{MFT_RECORD_SIZE};
    uint32_t indexBlockSize_{4096};
    uint64_t bootClusters_{2};
    uint64_t logStartLcn_{0};
    uint64_t logClusters_{0};
    uint64_t mftMirrClusters_{1};
    uint64_t mftRecordCount_{0};
    uint64_t volumeSerialNumber_{0x544954414E4E5446ULL};
    std::wstring volumeLabel_{L"Local Disk"};
    uint8_t  volumeMajorVersion_{3};
    uint8_t  volumeMinorVersion_{1};
    uint16_t usnCounter_{1};

    std::vector<DataRun> mftRuns_;
    std::vector<DataRun> mftBitmapRuns_;
    std::vector<uint8_t> mftBitmap_;
    bool mftBitmapNonResident_{false};
    uint64_t mftBitmapDataSize_{0};
    uint64_t mftBitmapAllocSize_{0};
    std::vector<DataRun> protectedSystemRuns_;
    std::vector<PreservedIndexEntry> rootSystemIndexEntries_;
    std::vector<DataRun> bitmapRuns_;
    std::vector<uint8_t> clusterBitmap_;
    uint64_t bitmapDataSize_{0};

    uint64_t nextRecordNumber_{MFT_REC_USER_START};
    std::unordered_set<uint64_t> corruptedRecordSet_;
    std::unordered_map<uint64_t, NtfsFileRecord> records_;
};

} // namespace titanntfs
