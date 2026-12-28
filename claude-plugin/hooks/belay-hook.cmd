@echo off
rem belay's hook in Codex on Windows, which runs it with PowerShell and as a
rem rule has no sh on PATH: Git for Windows puts only git there. This finds
rem Git's own sh and hands it belay-hook, which does the rest. It exits 0
rem whatever happens, as belay-hook does (platform-windows.md, WN-H1).
setlocal
set "g="
set "s="
for %%p in (git.exe) do set "g=%%~dp$PATH:p"
if defined g for %%f in ("%g%..\bin\sh.exe" "%g%..\..\bin\sh.exe") do if not defined s if exist %%f set "s=%%~f"
if not defined s for %%p in (sh.exe) do set "s=%%~$PATH:p"
if not defined s for %%f in ("%ProgramFiles%\Git\bin\sh.exe" "%LOCALAPPDATA%\Programs\Git\bin\sh.exe" "%USERPROFILE%\scoop\apps\git\current\bin\sh.exe") do if not defined s if exist %%f set "s=%%~f"
if defined s "%s%" "%~dp0/belay-hook" %1 %2
if not defined s if "%~1"=="start" echo {"systemMessage":"belay: \ud83d\udd34 not recording: belay's hooks need Git for Windows, and it is not found"}
if not defined s if "%~1"=="stop" echo {"systemMessage":"belay: \ud83d\udd34 not recording: belay's hooks need Git for Windows, and it is not found"}
exit /b 0
