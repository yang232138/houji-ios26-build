// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
namespace houji_u2 {
// READ ATTRIBUTE bCurrentPowerMode (not PA_PWRMode or a SCSI power condition).
constexpr uint32_t deviceActive = 0x11;
static bool activePower(uint32_t value) { return value == deviceActive; }

struct PowerSample {
    bool attempted, returned, accepted, tur;
    uint8_t request[4], response[24];
    uint32_t rc, ocs, protocol, hcs, interrupt, ahit, turRc, scsi, tries;
    uint32_t value() const { return big32(response + 20); }
    bool active() const { return accepted && activePower(value()); }
};
} // namespace houji_u2
