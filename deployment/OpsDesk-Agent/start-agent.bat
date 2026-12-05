@echo off
setlocal EnableExtensions EnableDelayedExpansion

cd /d "%~dp0"

echo [OpsDesk-Agent] Checking Java runtime...
where java >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Java 21+ is not installed or not on PATH. Install OpenJDK 21 LTS and try again.
    exit /b 1
)

for /f "tokens=3" %%v in ('java -version 2^>^&1 ^| findstr /i "version"') do (
    set "JVER=%%~v"
)
for /f "tokens=1 delims=." %%m in ("!JVER!") do set "JMAJOR=%%m"
if "!JMAJOR!"=="" (
    echo [ERROR] Unable to determine Java version. Java 21 or newer is required.
    exit /b 1
)
if !JMAJOR! LSS 21 (
    echo [ERROR] Java !JVER! detected. Java 21 or newer is required.
    exit /b 1
)

if not exist "lib\opsdesk-agent.jar" (
    echo [ERROR] Missing lib\opsdesk-agent.jar. Package is incomplete.
    exit /b 1
)

if not exist "config\agent.properties" (
    echo [ERROR] Missing config\agent.properties.
    exit /b 1
)

set "TS_PATH=%OPSDESK_TRUSTSTORE_PATH%"
if "%TS_PATH%"=="" (
    for /f "tokens=1,* delims==" %%a in ('findstr /b /i "truststorePath=" "config\agent.properties"') do set "TS_PATH=%%b"
)
if "%TS_PATH%"=="" (
    echo [ERROR] No TrustStore path configured. Set truststorePath in config\agent.properties or OPSDESK_TRUSTSTORE_PATH.
    exit /b 1
)
set "TS_WIN=%TS_PATH:/=\%"
if not exist "%TS_WIN%" (
    echo [ERROR] TrustStore file not found: %TS_PATH%
    echo [ERROR] Place the server public TrustStore at %TS_PATH% ^(see certs\README.md^). Do NOT copy opsdesk.p12.
    exit /b 1
)

if "%OPSDESK_TRUSTSTORE_PASS%"=="" (
    for /f "usebackq delims=" %%p in (`powershell -NoProfile -Command "$s = Read-Host 'Enter TrustStore password' -AsSecureString; $b = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($s); try { [Runtime.InteropServices.Marshal]::PtrToStringAuto($b) } finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($b) }"`) do set "OPSDESK_TRUSTSTORE_PASS=%%p"
)

if "%OPSDESK_TRUSTSTORE_PASS%"=="" (
    echo [ERROR] TrustStore password is required.
    exit /b 1
)

echo [OpsDesk-Agent] Starting RemoteAgent (HTTPS/WSS)...
java -Dopsdesk.agent.config=config\agent.properties -cp "lib\opsdesk-agent.jar" RemoteAgentMain %*
set "EXIT_CODE=%ERRORLEVEL%"
set "OPSDESK_TRUSTSTORE_PASS="
exit /b %EXIT_CODE%
