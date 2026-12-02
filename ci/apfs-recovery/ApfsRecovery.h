/* SPDX-License-Identifier: BSD-2-Clause-Patent
 * Independent APFS recovery boot profile.
 *
 * The restore ramdisk travels LZMA-compressed inside the FAT payload and is
 * expanded into one contiguous EfiLoaderData allocation. The identity checked
 * here is the APFS container the build extracted from Apple's RestoreRamDisk
 * member; a mismatch stops before DarwinBoot is invoked.
 */
#ifndef HOUJI_APFS_RECOVERY_H
#define HOUJI_APFS_RECOVERY_H

#include <Guid/FileInfo.h>
#include <Protocol/SimpleFileSystem.h>

#include "ApfsRestorePayload.h"

// MdeModulePkg LzmaCustomDecompressLib exports this from its guided-section
// library; the package ships no public header for direct use.
EFI_STATUS EFIAPI LzmaDecompress (
  IN CONST VOID  *Source,
  IN UINTN       SourceSize,
  OUT VOID       *Destination,
  IN OUT UINTN   *DestinationSize
  );

STATIC EFI_STATUS
ReadApfsPayloadFile (
  IN  EFI_FILE_PROTOCOL  *Root,
  IN  CONST CHAR16       *Path,
  OUT VOID               **Buffer,
  OUT UINTN              *Bytes
  )
{
  EFI_FILE_PROTOCOL *File = NULL;
  EFI_FILE_INFO     *Info = NULL;
  EFI_STATUS        Status;
  UINTN             InfoSize = 0;
  EFI_PHYSICAL_ADDRESS Address = 0;
  UINTN             Got;

  *Buffer = NULL;
  *Bytes = 0;
  Status = Root->Open (Root, &File, (CHAR16 *)Path, EFI_FILE_MODE_READ, 0);
  if (EFI_ERROR (Status) || File == NULL) {
    Print (L"HOUJI APFS: open %s=%r\n", Path, Status);
    return Status;
  }
  Status = File->GetInfo (File, &gEfiFileInfoGuid, &InfoSize, NULL);
  if (Status != EFI_BUFFER_TOO_SMALL) {
    File->Close (File);
    return EFI_LOAD_ERROR;
  }
  Info = AllocatePool (InfoSize);
  if (Info == NULL) {
    File->Close (File);
    return EFI_OUT_OF_RESOURCES;
  }
  Status = File->GetInfo (File, &gEfiFileInfoGuid, &InfoSize, Info);
  if (EFI_ERROR (Status) || Info->FileSize == 0 || Info->FileSize > (UINTN)0x40000000ULL) {
    FreePool (Info);
    File->Close (File);
    return EFI_LOAD_ERROR;
  }
  *Bytes = (UINTN)Info->FileSize;
  FreePool (Info);
  Status = gBS->AllocatePages (
                  AllocateAnyPages,
                  EfiLoaderData,
                  EFI_SIZE_TO_PAGES (*Bytes),
                  &Address);
  if (EFI_ERROR (Status) || Address == 0) {
    File->Close (File);
    return EFI_OUT_OF_RESOURCES;
  }
  Got = *Bytes;
  Status = File->Read (File, &Got, (VOID *)(UINTN)Address);
  File->Close (File);
  if (EFI_ERROR (Status) || Got != *Bytes) {
    Print (L"HOUJI APFS: read %s=%r got=%u want=%u\n", Path, Status, (UINT32)Got, (UINT32)*Bytes);
    gBS->FreePages (Address, EFI_SIZE_TO_PAGES (*Bytes));
    return EFI_LOAD_ERROR;
  }
  *Buffer = (VOID *)(UINTN)Address;
  return EFI_SUCCESS;
}

STATIC EFI_STATUS
LoadApfsRestoreRamdisk (
  IN  EFI_HANDLE  Volume,
  OUT VOID        **Payload,
  OUT UINTN       *PayloadBytes
  )
{
  EFI_SIMPLE_FILE_SYSTEM_PROTOCOL *Fs = NULL;
  EFI_FILE_PROTOCOL               *Root = NULL;
  EFI_STATUS                      Status;
  VOID                            *Packed = NULL;
  UINTN                           PackedBytes = 0;
  EFI_PHYSICAL_ADDRESS            Expanded = 0;
  UINTN                           ExpandedBytes = (UINTN)HOUJI_APFS_RESTORE_BYTES;
  UINT32                          Crc = 0;

  *Payload = NULL;
  *PayloadBytes = 0;
  Status = gBS->HandleProtocol (Volume, &gEfiSimpleFileSystemProtocolGuid, (VOID **)&Fs);
  if (EFI_ERROR (Status) || Fs == NULL) { return EFI_NOT_FOUND; }
  Status = Fs->OpenVolume (Fs, &Root);
  if (EFI_ERROR (Status) || Root == NULL) { return EFI_NOT_FOUND; }

  Print (L"HOUJI APFS: stage=payload-load\n");
  Status = ReadApfsPayloadFile (Root, L"\\Payloads\\restore.apfs.lzma", &Packed, &PackedBytes);
  Root->Close (Root);
  Print (L"HOUJI APFS: payload load=%r packed=%u\n", Status, (UINT32)PackedBytes);
  if (EFI_ERROR (Status)) { return Status; }

  Status = gBS->AllocatePages (
                  AllocateAnyPages,
                  EfiLoaderData,
                  EFI_SIZE_TO_PAGES (ExpandedBytes),
                  &Expanded);
  if (EFI_ERROR (Status) || Expanded == 0) {
    gBS->FreePages ((EFI_PHYSICAL_ADDRESS)(UINTN)Packed, EFI_SIZE_TO_PAGES (PackedBytes));
    Print (L"HOUJI APFS: expand pages=%r\n", Status);
    return EFI_OUT_OF_RESOURCES;
  }
  Print (L"HOUJI APFS: stage=payload-expand packed=%u target=%u\n",
    (UINT32)PackedBytes, (UINT32)ExpandedBytes);
  UINTN Actual = ExpandedBytes;
  Status = LzmaDecompress (Packed, PackedBytes, (VOID *)(UINTN)Expanded, &Actual);
  gBS->FreePages ((EFI_PHYSICAL_ADDRESS)(UINTN)Packed, EFI_SIZE_TO_PAGES (PackedBytes));
  Print (L"HOUJI APFS: payload expand=%r bytes=%u\n", Status, (UINT32)Actual);
  if (EFI_ERROR (Status) || Actual != ExpandedBytes) {
    gBS->FreePages (Expanded, EFI_SIZE_TO_PAGES (ExpandedBytes));
    return EFI_COMPROMISED_DATA;
  }

  Status = gBS->CalculateCrc32 ((VOID *)(UINTN)Expanded, ExpandedBytes, &Crc);
  Print (L"HOUJI APFS: payload crc32=%08x expected=%08x (%r)\n",
    Crc, (UINT32)HOUJI_APFS_RESTORE_CRC32, Status);
  if (EFI_ERROR (Status) || Crc != (UINT32)HOUJI_APFS_RESTORE_CRC32 ||
      CompareMem ((CONST UINT8 *)(UINTN)Expanded + 32, "NXSB", 4) != 0 ||
      *(CONST UINT32 *)(UINTN)(Expanded + 36) != 4096) {
    Print (L"HOUJI APFS: payload rejected; DarwinBoot not invoked\n");
    gBS->FreePages (Expanded, EFI_SIZE_TO_PAGES (ExpandedBytes));
    return EFI_COMPROMISED_DATA;
  }
  *Payload = (VOID *)(UINTN)Expanded;
  *PayloadBytes = ExpandedBytes;
  return EFI_SUCCESS;
}

STATIC EFI_STATUS
BootApfsRecovery (
  IN EFI_HANDLE  ImageHandle
  )
{
  EFI_LOADED_IMAGE_PROTOCOL *Self = NULL;
  UNIXNU_LOADER_PROTOCOL    *Loader = NULL;
  EFI_STATUS                Status;
  VOID                      *Payload = NULL;
  UINTN                     PayloadBytes = 0;
  UNIXNU_LOADER_BOOT_REQUEST Request;
  STATIC CONST CHAR16       BootArgs[] =
    L"-v serial=0 debug=0x14e keepsyms=1 cpus=8 wfi=1 houji_smp=1 rd=md0 "
    L"houji_native_root=0 houji_return_recovery=0 houji_ufs_log=1";

  Status = gBS->HandleProtocol (ImageHandle, &gEfiLoadedImageProtocolGuid, (VOID **)&Self);
  if (EFI_ERROR (Status) || Self == NULL || Self->DeviceHandle == NULL) {
    Print (L"HOUJI APFS: loaded image=%r\n", Status);
    return EFI_NOT_FOUND;
  }
  Status = LoadApfsRestoreRamdisk (Self->DeviceHandle, &Payload, &PayloadBytes);
  Print (L"HOUJI APFS: stage=payload-verify %r\n", Status);
  if (EFI_ERROR (Status)) { return Status; }

  Print (L"HOUJI APFS: stage=DarwinBoot-locate\n");
  Status = gBS->LocateProtocol (&gUniXNULoaderProtocolGuid, NULL, (VOID **)&Loader);
  if (EFI_ERROR (Status) || Loader == NULL) {
    EFI_DEVICE_PATH_PROTOCOL *Path = FileDevicePath (Self->DeviceHandle, L"\\Drivers\\DarwinBoot.efi");
    if (Path == NULL) {
      gBS->FreePages ((EFI_PHYSICAL_ADDRESS)(UINTN)Payload,
                      EFI_SIZE_TO_PAGES (PayloadBytes));
      return EFI_OUT_OF_RESOURCES;
    }
    EFI_HANDLE Driver = NULL;
    Status = gBS->LoadImage (FALSE, ImageHandle, Path, NULL, 0, &Driver);
    FreePool (Path);
    Print (L"HOUJI APFS: DarwinBoot LoadImage=%r\n", Status);
    if (!EFI_ERROR (Status)) {
      Status = gBS->StartImage (Driver, NULL, NULL);
      Print (L"HOUJI APFS: DarwinBoot StartImage=%r\n", Status);
    }
    if (!EFI_ERROR (Status)) {
      Status = gBS->LocateProtocol (&gUniXNULoaderProtocolGuid, NULL, (VOID **)&Loader);
      Print (L"HOUJI APFS: DarwinBoot protocol=%r\n", Status);
    }
  }
  if (EFI_ERROR (Status) || Loader == NULL ||
      Loader->Revision != UNIXNU_LOADER_REVISION || Loader->Boot == NULL) {
    Print (L"HOUJI APFS: DarwinBoot loader unusable=%r\n", Status);
    gBS->FreePages ((EFI_PHYSICAL_ADDRESS)(UINTN)Payload,
                    EFI_SIZE_TO_PAGES (PayloadBytes));
    return EFI_UNSUPPORTED;
  }

  ZeroMem (&Request, sizeof (Request));
  Request.Volume = Self->DeviceHandle;
  Request.KernelPath = L"\\Payloads\\kernel.macho";
  Request.BootArgs = (CHAR16 *)BootArgs;
  Request.Ramdisk = Payload;
  Request.RamdiskSize = PayloadBytes;
  Print (L"HOUJI APFS: stage=DarwinBoot-invoke ramdisk=%u args=rd-md0\n", (UINT32)PayloadBytes);
  Status = Loader->Boot (Loader, &Request);
  Print (L"HOUJI APFS: DarwinBoot returned=%r; XNU entry not reached\n", Status);
  gBS->FreePages ((EFI_PHYSICAL_ADDRESS)(UINTN)Payload, EFI_SIZE_TO_PAGES (PayloadBytes));
  return Status;
}

#endif
