@echo off
setlocal

set "SCRIPT_DIR=%~dp0"
set "SH_SCRIPT=%SCRIPT_DIR%update-xdp-tools.sh"
set "BASH_EXE="

rem 1. Prefer Git Bash located next to git.exe (avoids System32\bash.exe WSL wrapper).
for /f "delims=" %%G in ('where git 2^>nul') do (
    if not defined BASH_EXE (
        for %%D in ("%%~dpG..") do (
            if exist "%%~fD\bin\bash.exe" set "BASH_EXE=%%~fD\bin\bash.exe"
            if not defined BASH_EXE if exist "%%~fD\usr\bin\bash.exe" set "BASH_EXE=%%~fD\usr\bin\bash.exe"
        )
    )
)

rem 2. Fallback to standard Git for Windows install locations.
if not defined BASH_EXE if exist "%ProgramFiles%\Git\bin\bash.exe" set "BASH_EXE=%ProgramFiles%\Git\bin\bash.exe"
if not defined BASH_EXE if exist "%ProgramFiles(x86)%\Git\bin\bash.exe" set "BASH_EXE=%ProgramFiles(x86)%\Git\bin\bash.exe"
if not defined BASH_EXE if exist "%LocalAppData%\Programs\Git\bin\bash.exe" set "BASH_EXE=%LocalAppData%\Programs\Git\bin\bash.exe"

if not defined BASH_EXE (
    echo [ERROR] Git Bash ^(bash.exe^) not found. Install Git for Windows or run scripts/update-xdp-tools.sh in WSL/Git Bash. 1>&2
    exit /b 1
)

"%BASH_EXE%" "%SH_SCRIPT%" %*
exit /b %ERRORLEVEL%
