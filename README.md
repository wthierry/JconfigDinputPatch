# JConfig DirectInput patch

This folder is a snapshot of the working Star Wars: Battle Pod JConfig and
DirectInput patch from the PodVision project.

## Contents

- `Launcher/JConfigSW.exe` - JConfig configuration program
- `Launcher/JVSEmuSW.dll` - unpacked and patched JVS emulator
- `Launcher/monitor_input.bin` - current working controller mappings
- `Launcher/monitor_misc.bin` - current JConfig miscellaneous settings
- `Launcher/hasp_windows_x64_100610.dll` - HASP library used by JVSEmuSW
- `Binaries/Win64/dinput8.dll` - DirectInput proxy with HOTAS fixes and logging
- `Binaries/Win64/dinput8.pre-hasp-logging.bak` - working proxy from before the
  HASP logger was added
- `Source/dinput-trace/` - source and export definition for `dinput8.dll`

The active proxy writes `dinput8-trace.log` and `hasp-trace.log` beside
`dinput8.dll` while the game runs.

The paths mirror their locations inside a Battle Pod installation. Preserve
existing game files before copying this snapshot into another installation.
