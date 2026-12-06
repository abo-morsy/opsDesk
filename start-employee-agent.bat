@echo off
setlocal EnableExtensions EnableDelayedExpansion

cd /d "%~dp0"

if not exist "config\agent.properties" (
    if exist "OpsDesk-Employee-Bundle\config\agent.properties" (
        cd /d "%~dp0OpsDesk-Employee-Bundle"
    ) else (
        echo [ERROR] Missing config\agent.properties.
        echo [INFO] Run start-it-server.bat on the IT PC first to generate OpsDesk-Employee-Bundle,
        echo        then copy OpsDesk-Employee-Bundle ^(or extract OpsDesk-Employee-Bundle.zip^) to the Employee PC.
        pause
        exit /b 1
    )
)

echo ======================================================================
echo            OpsDesk Employee Remote Agent (HTTPS + WSS)
echo ======================================================================
echo.

for /f "tokens=1,* delims==" %%a in ('findstr /b /i "serverHost=" "config\agent.properties"') do set "SRV_HOST=%%b"
echo [*] Target IT Server: https://%SRV_HOST%:8080 ^(WSS: 8443^)
echo [*] TrustStore:       certs\opsdesk-truststore.p12
echo.

if not exist "certs\opsdesk-truststore.p12" (
    echo [ERROR] Missing certs\opsdesk-truststore.p12.
    echo [INFO] Regenerate the bundle on the IT PC using start-it-server.bat.
    pause
    exit /b 1
)

if "%~1"=="--enroll" (
    call start-agent.bat %*
    set "EC=%ERRORLEVEL%"
    if not "!EC!"=="0" pause
    exit /b !EC!
)

if not exist "data\agent.cred" (
    echo [INFO] First-time setup: this PC is not enrolled yet.
    echo [INFO] 1. Open https://%SRV_HOST%:8080 in your browser on this PC.
    echo [INFO] 2. Log in with your Employee account ^(e.g. user_1 / 123^).
    echo [INFO] 3. Open "Remote Support" and click "+ Generate Enrollment Token".
    echo.
    set /p "ENROLL_TOKEN=Paste Enrollment Token here: "
    if "!ENROLL_TOKEN!"=="" (
        echo [ERROR] Enrollment Token is required for first-time setup.
        pause
        exit /b 1
    )
    call start-agent.bat --enroll "!ENROLL_TOKEN!"
    set "EC=%ERRORLEVEL%"
    if not "!EC!"=="0" pause
    exit /b !EC!
)

echo [*] Existing enrollment found ^(data\agent.cred^). Connecting...
call start-agent.bat %*
set "EC=%ERRORLEVEL%"
if not "!EC!"=="0" pause
exit /b !EC!
