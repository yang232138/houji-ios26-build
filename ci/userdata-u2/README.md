# houji U2 • offline checks and read-only discovery

This source profile targets the qualified houji transport. It admits capacity and GPT
metadata on LUN 0. No block device is registered by the probe. The discovery policy
is specific to the stock geometry recorded by this board profile.

## Reproduction

Use a private directory containing the frozen input files in frozen.json, except
for HoujiU1.h which comes from the U1 sibling. Run the C++ gate and transport
simulation on Linux with GCC, Python 3 and OpenSSL development headers.

    python3 -B check.py "$inputs" --replay synthetic.txt
    python3 -B receipts.py synthetic.txt 9320

The fixture uses a synthetic disk and nonce. Its stock identity check is a stub.
The kernel calls the pinned stock partition validator. Test replay is never
hardware evidence.

## Receipt collection

Use the existing board CDC port and assert DTR. Capture bytes from bulk IN.
No cache image, service RPC, user-mode helper, ACK or bulk OUT is required.
The receiver expects one run identifier from the packager and a full discovery
sequence. Run this on local files only.

    python3 -B receipts.py capture.bin "$run_id_decimal"

A complete report requires independent slot and bank numbers, six successful
operations, matching backup metadata, and an identical primary-header reread.
If discovery stops, keep the raw capture. A single good terminal record is
insufficient to reconstruct the earlier stages. A kernel build and host
test by themselves supply no device results.

