# Vendored libmini

`mini.h`, `mini.c` and `start.S` are unmodified copies from the hackios XNU
reference repository (`https://github.com/oosexgang/hackios-xnu-kernel.git`),
commit `af2c28996adea7dabcc63fe323a8170e1e8b9dd3`, directory `lib/libmini/`.

They are distributed under the MIT license in `LICENSE` (copied from
`LICENSES/preferred/MIT` of that repository).  The files are used only to build
the U3.4 static arm64e launcher and its host-side objects.  No Apple SDK,
Apple binary, key or device image is included here.
