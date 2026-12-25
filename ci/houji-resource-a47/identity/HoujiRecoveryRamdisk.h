// SPDX-License-Identifier: BSD-2-Clause-Patent
// Houji's recovery envelope contains a BaseTools LZMA stream for the pinned 23G90 APFS ramdisk.
#ifndef DARWIN_BOOT_HOUJI_RECOVERY_RAMDISK_H
#define DARWIN_BOOT_HOUJI_RECOVERY_RAMDISK_H

#define HOUJI_RECOVERY_MAGIC "HOUJILZ1"
#define HOUJI_RECOVERY_MAGIC_SIZE 8
#define HOUJI_KERNEL_MAGIC "HOUJIKZ1"
#define HOUJI_RECOVERY_LZMA_HEADER_SIZE 13
#define HOUJI_RECOVERY_HFS_BYTES 226492416U
#define HOUJI_SYSTEM_HFS_BYTES 201326592U
#define HOUJI_DATA_HFS_BYTES 25165824U
#define HOUJI_RECOVERY_HFS_CRC32 0x40dc4233U
#define HOUJI_RECOVERY_KERNEL_BYTES 88293376U
#define HOUJI_RECOVERY_KERNEL_CRC32 0xde14651cU
#define HOUJI_RECOVERY_KERNEL_BASE 0xfffffff007004000ULL
#define HOUJI_RECOVERY_KERNEL_STAGING_OFFSET SIZE_128MB

RETURN_STATUS EFIAPI LzmaUefiDecompressGetInfo (
  IN CONST VOID *Source, IN UINT32 SourceSize,
  OUT UINT32 *DestinationSize, OUT UINT32 *ScratchSize
  );
RETURN_STATUS EFIAPI LzmaUefiDecompress (
  IN CONST VOID *Source, IN UINTN SourceSize, IN OUT VOID *Destination, IN OUT VOID *Scratch
  );

STATIC BOOLEAN
HasHoujiEnvelope (CONST VOID *Input, UINTN Bytes, CONST CHAR8 *Magic)
{
  return Input != NULL && Bytes >= HOUJI_RECOVERY_MAGIC_SIZE &&
         CompareMem (Input, Magic, HOUJI_RECOVERY_MAGIC_SIZE) == 0;
}

STATIC EFI_STATUS
HoujiLzmaLayout (CONST VOID *Input, UINTN Bytes, UINT32 ExpectedBytes, UINT32 *ScratchBytes)
{
  UINT32 DecodedBytes;
  CONST UINT8 *Stream = (CONST UINT8 *)Input + HOUJI_RECOVERY_MAGIC_SIZE;
  if (Bytes < HOUJI_RECOVERY_MAGIC_SIZE + HOUJI_RECOVERY_LZMA_HEADER_SIZE || Bytes > SIZE_256MB ||
      RETURN_ERROR (LzmaUefiDecompressGetInfo (Stream, (UINT32)(Bytes - HOUJI_RECOVERY_MAGIC_SIZE),
                                            &DecodedBytes, ScratchBytes)) ||
      DecodedBytes != ExpectedBytes || *ScratchBytes == 0) {
    return EFI_COMPROMISED_DATA;
  }
  return EFI_SUCCESS;
}

STATIC EFI_STATUS
DecodeHoujiLzma (CONST VOID *Input, UINTN Bytes, VOID *Destination, UINT32 ScratchBytes,
                UINT32 ExpectedBytes, UINT32 ExpectedCrc)
{
  UINT32 Crc;
  EFI_STATUS Status;
  RETURN_STATUS DecodeStatus;
  VOID *Scratch = AllocatePool (ScratchBytes);
  if (Scratch == NULL) {
    return EFI_OUT_OF_RESOURCES;
  }

  DecodeStatus = LzmaUefiDecompress ((CONST UINT8 *)Input + HOUJI_RECOVERY_MAGIC_SIZE,
                                   Bytes - HOUJI_RECOVERY_MAGIC_SIZE, Destination, Scratch);
  FreePool (Scratch);
  if (RETURN_ERROR (DecodeStatus)) {
    return EFI_COMPROMISED_DATA;
  }
  Status = gBS->CalculateCrc32 (Destination, ExpectedBytes, &Crc);
  if (EFI_ERROR (Status)) {
    return Status;
  }
  return Crc == ExpectedCrc ? EFI_SUCCESS : EFI_COMPROMISED_DATA;
}

STATIC EFI_STATUS
ExpandHoujiRecoveryRamdisk (CONST VOID *Input, UINTN Bytes, VOID *Destination, UINT32 ScratchBytes)
{
  EFI_STATUS Status;

  Status = DecodeHoujiLzma (Input, Bytes, Destination, ScratchBytes,
                            HOUJI_RECOVERY_HFS_BYTES, HOUJI_RECOVERY_HFS_CRC32);
  if (EFI_ERROR (Status)) {
    return Status;
  }
  CONST UINT8 *SystemHeader = (CONST UINT8 *)Destination + 1024;
  CONST UINT8 *DataHeader = SystemHeader + HOUJI_SYSTEM_HFS_BYTES;
  if (CompareMem (SystemHeader, "H+\0\x04", 4) != 0 ||
      SwapBytes32 (ReadUnaligned32 ((CONST UINT32 *)(SystemHeader + 40))) != 4096U ||
      SwapBytes32 (ReadUnaligned32 ((CONST UINT32 *)(SystemHeader + 44))) != 49152U ||
      CompareMem (DataHeader, "H+\0\x04", 4) != 0 ||
      SwapBytes32 (ReadUnaligned32 ((CONST UINT32 *)(DataHeader + 40))) != 4096U ||
      SwapBytes32 (ReadUnaligned32 ((CONST UINT32 *)(DataHeader + 44))) != 6144U) {
    return EFI_COMPROMISED_DATA;
  }
  return EFI_SUCCESS;
}

STATIC inline EFI_STATUS
ExpandHoujiKernel (CONST VOID *Input, UINTN Bytes, VOID *Destination)
{
  EFI_STATUS Status;
  UINT32 ScratchBytes;

  Status = HoujiLzmaLayout (Input, Bytes, HOUJI_RECOVERY_KERNEL_BYTES, &ScratchBytes);
  if (EFI_ERROR (Status)) {
    return Status;
  }
  return DecodeHoujiLzma (Input, Bytes, Destination, ScratchBytes,
                          HOUJI_RECOVERY_KERNEL_BYTES, HOUJI_RECOVERY_KERNEL_CRC32);
}
#endif
