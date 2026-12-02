// SPDX-License-Identifier: BSD-2-Clause-Patent
// Read-only RAM block device. The recovery payload no longer travels inside
// the EFI Image (whose 256 MiB reserved window cannot also hold a 191 MiB
// restore ramdisk), so locate it anywhere in RAM by its verified FAT/CRC
// identity instead of a fixed window.
#include <Uefi.h>
#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/DebugLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Protocol/BlockIo.h>
#include <Protocol/DevicePath.h>
#include "PayloadIdentity.h"

typedef struct {
  UINT8 Magic[8];
  UINT32 Bytes;
  UINT32 Crc32;
} HOUJI_RAM_IDENTITY;
STATIC CONST volatile HOUJI_RAM_IDENTITY mPayloadIdentity = {
  {'H','J','R','A','M','I','D','1'}, HOUJI_PAYLOAD_BYTES, HOUJI_PAYLOAD_CRC32
};
STATIC_ASSERT (sizeof (HOUJI_RAM_IDENTITY) == 16, "RAM payload identity layout");

STATIC UINT8 *mRamBase;
STATIC EFI_BLOCK_IO_MEDIA mMedia;

#pragma pack(1)
typedef struct {
  VENDOR_DEVICE_PATH Vendor;
  EFI_DEVICE_PATH_PROTOCOL End;
} RAM_DEVICE_PATH;
#pragma pack()

STATIC RAM_DEVICE_PATH mPath = {
  {{HARDWARE_DEVICE_PATH, HW_VENDOR_DP, {sizeof (VENDOR_DEVICE_PATH), 0}},
   {0x28930256, 0xC7FA, 0x5628, {0x9C,0x1A,0x82,0xDC,0x45,0xDB,0x70,0x05}}},
  {END_DEVICE_PATH_TYPE, END_ENTIRE_DEVICE_PATH_SUBTYPE, {sizeof (EFI_DEVICE_PATH_PROTOCOL), 0}}
};

STATIC EFI_STATUS EFIAPI
RamReset (IN EFI_BLOCK_IO_PROTOCOL *This, IN BOOLEAN ExtendedVerification)
{
  return EFI_SUCCESS;
}

STATIC EFI_STATUS EFIAPI
RamRead (IN EFI_BLOCK_IO_PROTOCOL *This, IN UINT32 MediaId, IN EFI_LBA Lba,
         IN UINTN BufferSize, OUT VOID *Buffer)
{
  if (Buffer == NULL) { return EFI_INVALID_PARAMETER; }
  if (MediaId != mMedia.MediaId) { return EFI_MEDIA_CHANGED; }
  if ((BufferSize % 512) != 0) { return EFI_BAD_BUFFER_SIZE; }
  if ((Lba > mMedia.LastBlock) || (BufferSize / 512 > mMedia.LastBlock + 1 - Lba)) {
    return EFI_INVALID_PARAMETER;
  }
  CopyMem (Buffer, mRamBase + Lba * 512, BufferSize);
  return EFI_SUCCESS;
}

STATIC EFI_STATUS EFIAPI
RamWrite (IN EFI_BLOCK_IO_PROTOCOL *This, IN UINT32 MediaId, IN EFI_LBA Lba,
          IN UINTN BufferSize, IN VOID *Buffer)
{
  return EFI_WRITE_PROTECTED;
}

STATIC EFI_STATUS EFIAPI
RamFlush (IN EFI_BLOCK_IO_PROTOCOL *This)
{
  return EFI_SUCCESS;
}

STATIC EFI_BLOCK_IO_PROTOCOL mBlock = {
  EFI_BLOCK_IO_PROTOCOL_REVISION, &mMedia, RamReset, RamRead, RamWrite, RamFlush
};

// Fast header filter before the full-payload CRC. The ramdisk starts on a
// 4 KiB boundary; ABL loads it outside the reserved Kernel window.
STATIC BOOLEAN
HoujiPayloadHeader (CONST UINT8 *Sector, UINT32 PayloadBytes)
{
  UINT32 Crc;

  if (Sector[510] != 0x55 || Sector[511] != 0xAA) { return FALSE; }
  if (ReadUnaligned16 ((CONST UINT16 *)(Sector + 11)) != 512) { return FALSE; }
  if (CompareMem (Sector + 82, "FAT32   ", 8) != 0) { return FALSE; }
  if (CompareMem (Sector + 71, "HOUJIESP   ", 11) != 0) { return FALSE; }
  if ((UINT64)ReadUnaligned32 ((CONST UINT32 *)(Sector + 32)) * 512 != PayloadBytes) {
    return FALSE;
  }
  if (EFI_ERROR (gBS->CalculateCrc32 ((VOID *)Sector, PayloadBytes, &Crc)) ||
      Crc != mPayloadIdentity.Crc32) { return FALSE; }
  return TRUE;
}

EFI_STATUS EFIAPI
HoujiRamDiskEntry (IN EFI_HANDLE ImageHandle, IN EFI_SYSTEM_TABLE *SystemTable)
{
  EFI_STATUS Status;
  EFI_HANDLE Handle = NULL;
  UINT32 PayloadBytes = mPayloadIdentity.Bytes;
  EFI_MEMORY_DESCRIPTOR *Map = NULL;
  UINTN MapSize = 0, MapKey, DescriptorSize;
  UINT32 DescriptorVersion;
  UINTN Attempt, Offset;

  if (PayloadBytes < 0x2000000 || PayloadBytes > 0xF000000 || (PayloadBytes & 511) != 0) {
    DEBUG ((DEBUG_ERROR, "HOUJI RAM: unqualified payload size\n"));
    return EFI_UNSUPPORTED;
  }
  for (Attempt = 0; Attempt < 4; Attempt++) {
    if (Map != NULL) { gBS->FreePool (Map); Map = NULL; }
    MapSize = 0;
    Status = gBS->GetMemoryMap (&MapSize, Map, &MapKey, &DescriptorSize, &DescriptorVersion);
    if (Status != EFI_BUFFER_TOO_SMALL) { return Status; }
    MapSize += 8 * DescriptorSize;
    Status = gBS->AllocatePool (EfiBootServicesData, MapSize, (VOID **)&Map);
    if (EFI_ERROR (Status) || Map == NULL) { return EFI_OUT_OF_RESOURCES; }
    Status = gBS->GetMemoryMap (&MapSize, Map, &MapKey, &DescriptorSize, &DescriptorVersion);
    if (!EFI_ERROR (Status)) { break; }
    if (Status != EFI_BUFFER_TOO_SMALL) { return Status; }
  }
  if (EFI_ERROR (Status)) { gBS->FreePool (Map); return Status; }

  for (Offset = 0; Offset + DescriptorSize <= MapSize; Offset += DescriptorSize) {
    EFI_MEMORY_DESCRIPTOR *Descriptor = (EFI_MEMORY_DESCRIPTOR *)((UINT8 *)Map + Offset);
    UINT64 Start, End, At;
    if (Descriptor->Type != EfiConventionalMemory &&
        Descriptor->Type != EfiLoaderCode && Descriptor->Type != EfiLoaderData &&
        Descriptor->Type != EfiBootServicesCode && Descriptor->Type != EfiBootServicesData) {
      continue;
    }
    Start = Descriptor->PhysicalStart;
    End = Start + EFI_PAGES_TO_SIZE (Descriptor->NumberOfPages);
    if (End < Start + PayloadBytes) { continue; }
    for (At = Start; At + PayloadBytes <= End; At += SIZE_4KB) {
      if (HoujiPayloadHeader ((CONST UINT8 *)(UINTN)At, PayloadBytes)) {
        mRamBase = (UINT8 *)(UINTN)At;
        mMedia.MediaId = 1;
        mMedia.MediaPresent = TRUE;
        mMedia.ReadOnly = TRUE;
        mMedia.BlockSize = 512;
        mMedia.IoAlign = 1;
        mMedia.LastBlock = PayloadBytes / 512 - 1;
        Status = gBS->InstallMultipleProtocolInterfaces (
          &Handle, &gEfiDevicePathProtocolGuid, &mPath, &gEfiBlockIoProtocolGuid, &mBlock, NULL);
        gBS->FreePool (Map);
        DEBUG ((DEBUG_WARN, "HOUJI RAM: payload at %lx, %u bytes, %r\n", At, PayloadBytes, Status));
        return Status;
      }
    }
  }
  gBS->FreePool (Map);
  DEBUG ((DEBUG_ERROR, "HOUJI RAM: payload not found in RAM\n"));
  gBS->Stall (15000000);
  return EFI_NOT_FOUND;
}


