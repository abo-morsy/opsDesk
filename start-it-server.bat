@echo off
setlocal EnableExtensions EnableDelayedExpansion

cd /d "%~dp0"

set "BUNDLE_ONLY=0"
if /i "%~1"=="--bundle-only" set "BUNDLE_ONLY=1"

echo ======================================================================
echo     OpsDesk IT Server + Employee Bundle Builder (HTTPS + WSS)
echo ======================================================================
echo.

where java >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Java 21+ is not installed or not on PATH.
    pause
    exit /b 1
)

where keytool >nul 2>&1
if errorlevel 1 (
    echo [ERROR] keytool is not available on PATH. Install JDK 21+ and try again.
    pause
    exit /b 1
)

echo [*] Detecting active LAN IPv4 address...
set "DETECTED_IP="
for /f "usebackq delims=" %%i in (`powershell -NoProfile -Command "[System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() | Where-Object { $_.OperationalStatus -eq 'Up' -and $_.NetworkInterfaceType -ne 'Loopback' -and $_.Description -notmatch 'Virtual|VMware|Hyper-V|WSL|vEthernet|Loopback' } | ForEach-Object { $p = $_.GetIPProperties(); if ($p.GatewayAddresses | Where-Object { $_.Address.AddressFamily -eq 'InterNetwork' -and $_.Address.ToString() -ne '0.0.0.0' }) { $p.UnicastAddresses | Where-Object { $_.Address.AddressFamily -eq 'InterNetwork' } | ForEach-Object { $_.Address.IPAddressToString } } } | Select-Object -First 1"`) do set "DETECTED_IP=%%i"

if "%DETECTED_IP%"=="" set "DETECTED_IP=127.0.0.1"
echo [*] Detected LAN IP: %DETECTED_IP%

if "%OPSDESK_LAN_IP%"=="" (
    if "%BUNDLE_ONLY%"=="1" (
        set "LAN_IP=%DETECTED_IP%"
    ) else (
        set "INPUT_IP="
        set /p "INPUT_IP=Enter Server LAN IP [Press Enter for %DETECTED_IP%]: "
        if "!INPUT_IP!"=="" (
            set "LAN_IP=%DETECTED_IP%"
        ) else (
            set "LAN_IP=!INPUT_IP!"
        )
    )
) else (
    set "LAN_IP=%OPSDESK_LAN_IP%"
)

echo [*] Using Server IP: %LAN_IP%
echo.

if "%OPSDESK_KEYSTORE_PASS%"=="" (
    for /f "usebackq delims=" %%p in (`powershell -NoProfile -Command "$s = Read-Host 'Enter TLS Keystore/TrustStore password' -AsSecureString; $b = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($s); try { [Runtime.InteropServices.Marshal]::PtrToStringAuto($b) } finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($b) }"`) do set "OPSDESK_KEYSTORE_PASS=%%p"
)

if "%OPSDESK_KEYSTORE_PASS%"=="" (
    echo [ERROR] Password is required.
    pause
    exit /b 1
)

set "NEED_CERT_GEN=0"
if not exist "opsdesk.p12" set "NEED_CERT_GEN=1"
if not exist "opsdesk-truststore.p12" set "NEED_CERT_GEN=1"

if "!NEED_CERT_GEN!"=="0" (
    keytool -list -v -keystore "opsdesk.p12" -storepass "%OPSDESK_KEYSTORE_PASS%" > "%TEMP%\opsdesk_cert_check.txt" 2>&1
    if errorlevel 1 (
        echo [ERROR] Invalid password for existing opsdesk.p12 ^(or delete opsdesk.p12 to regenerate^).
        del /f /q "%TEMP%\opsdesk_cert_check.txt" >nul 2>&1
        pause
        exit /b 1
    )
    findstr /c:"IPAddress: %LAN_IP%" "%TEMP%\opsdesk_cert_check.txt" >nul 2>&1
    if errorlevel 1 (
        echo [*] Existing certificate does not match IP %LAN_IP%. Regenerating TLS certificates...
        set "NEED_CERT_GEN=1"
    ) else (
        echo [*] Existing TLS certificates match IP %LAN_IP%.
    )
    del /f /q "%TEMP%\opsdesk_cert_check.txt" >nul 2>&1
)

if "!NEED_CERT_GEN!"=="1" (
    echo [*] Generating opsdesk.p12 and public opsdesk-truststore.p12 for %LAN_IP%...
    del /f /q "opsdesk.p12" "opsdesk-server.cer" "opsdesk-truststore.p12" >nul 2>&1
    keytool -genkeypair -alias opsdesk -keyalg RSA -keysize 2048 -storetype PKCS12 -keystore "opsdesk.p12" -storepass "%OPSDESK_KEYSTORE_PASS%" -keypass "%OPSDESK_KEYSTORE_PASS%" -dname "CN=OpsDesk-Server, OU=IT, O=OpsDesk, C=EG" -ext "SAN=dns:localhost,ip:127.0.0.1,ip:%LAN_IP%" -validity 365
    if errorlevel 1 (
        echo [ERROR] Failed to generate opsdesk.p12.
        pause
        exit /b 1
    )
    keytool -exportcert -alias opsdesk -keystore "opsdesk.p12" -storepass "%OPSDESK_KEYSTORE_PASS%" -rfc -file "opsdesk-server.cer"
    if errorlevel 1 (
        echo [ERROR] Failed to export public certificate.
        pause
        exit /b 1
    )
    keytool -importcert -noprompt -alias opsdesk-server -file "opsdesk-server.cer" -keystore "opsdesk-truststore.p12" -storetype PKCS12 -storepass "%OPSDESK_KEYSTORE_PASS%"
    if errorlevel 1 (
        del /f /q "opsdesk-server.cer" >nul 2>&1
        echo [ERROR] Failed to create opsdesk-truststore.p12.
        pause
        exit /b 1
    )
    del /f /q "opsdesk-server.cer" >nul 2>&1
)

set "SERVER_BUILD=%TEMP%\opsdesk_server_build"
if exist "!SERVER_BUILD!" rmdir /s /q "!SERVER_BUILD!"
mkdir "!SERVER_BUILD!"

echo [*] Compiling Java sources into temp build directory...
javac --release 21 -cp ".;h2.jar;remote-agent" -d "!SERVER_BUILD!" *.java remote-agent\*.java
if errorlevel 1 (
    echo [ERROR] Compilation failed.
    pause
    exit /b 1
)

echo [*] Creating Employee Bundle in OpsDesk-Employee-Bundle\ ^(serverHost=%LAN_IP%^)...
if exist "OpsDesk-Employee-Bundle" rmdir /s /q "OpsDesk-Employee-Bundle"
xcopy "deployment\OpsDesk-Agent" "OpsDesk-Employee-Bundle\" /E /I /Q /Y >nul
if exist "OpsDesk-Employee-Bundle\data" rmdir /s /q "OpsDesk-Employee-Bundle\data"

set "AGENT_BUILD=%TEMP%\opsdesk_agent_build"
if exist "!AGENT_BUILD!" rmdir /s /q "!AGENT_BUILD!"
mkdir "!AGENT_BUILD!"
javac --release 21 -d "!AGENT_BUILD!" remote-agent\*.java
if errorlevel 1 (
    echo [ERROR] Agent compilation failed.
    rmdir /s /q "!AGENT_BUILD!" >nul 2>&1
    pause
    exit /b 1
)
jar --create --file "OpsDesk-Employee-Bundle\lib\opsdesk-agent.jar" --main-class=RemoteAgentMain -C "!AGENT_BUILD!" .
rmdir /s /q "!AGENT_BUILD!" >nul 2>&1

copy /Y "opsdesk-truststore.p12" "OpsDesk-Employee-Bundle\certs\opsdesk-truststore.p12" >nul
copy /Y "start-employee-agent.bat" "OpsDesk-Employee-Bundle\start-employee-agent.bat" >nul

(
    echo # OpsDesk Remote Agent Configuration
    echo # Do NOT set truststorePass in this file. Use OPSDESK_TRUSTSTORE_PASS environment variable or interactive prompt.
    echo serverHost=%LAN_IP%
    echo httpsPort=8080
    echo wsPort=8443
    echo truststorePath=certs/opsdesk-truststore.p12
    echo dataDir=data
    echo maxRetries=5
    echo baseBackoffMs=1000
    echo devInsecure=false
) > "OpsDesk-Employee-Bundle\config\agent.properties"

if exist "OpsDesk-Employee-Bundle.zip" del /f /q "OpsDesk-Employee-Bundle.zip"
powershell -NoProfile -Command "Compress-Archive -Path 'OpsDesk-Employee-Bundle\*' -DestinationPath 'OpsDesk-Employee-Bundle.zip' -Force"

echo [OK] Employee bundle ready:
echo      Folder: %cd%\OpsDesk-Employee-Bundle
echo      Zip:    %cd%\OpsDesk-Employee-Bundle.zip
echo.

if "%BUNDLE_ONLY%"=="1" (
    set "OPSDESK_KEYSTORE_PASS="
    exit /b 0
)

echo [*] Freeing ports 8080 and 8443 if occupied...
for /f "tokens=5" %%a in ('netstat -aon ^| findstr ":8080 :8443" ^| findstr "LISTENING"') do (
    taskkill /f /pid %%a >nul 2>&1
)

net session >nul 2>&1
if %errorlevel%==0 (
    echo [*] Ensuring Windows Firewall rules for TCP 8080 and 8443...
    netsh advfirewall firewall show rule name="OpsDesk HTTPS 8080" >nul 2>&1 || netsh advfirewall firewall add rule name="OpsDesk HTTPS 8080" dir=in action=allow protocol=TCP localport=8080 >nul
    netsh advfirewall firewall show rule name="OpsDesk WSS 8443" >nul 2>&1 || netsh advfirewall firewall add rule name="OpsDesk WSS 8443" dir=in action=allow protocol=TCP localport=8443 >nul
) else (
    echo [INFO] Not running as Administrator. If Windows Firewall blocks the employee PC,
    echo        allow TCP ports 8080 and 8443 ^(or run start-it-server.bat once as Administrator^).
)

set "OPSDESK_KEYSTORE_PATH=opsdesk.p12"

echo.
echo ======================================================================
echo   OpsDesk IT Server LIVE ^(HTTPS + WSS^)
echo   IT Portal:       https://localhost:8080
echo   Employee Portal: https://%LAN_IP%:8080
echo   H2 Console:      http://localhost:8082 ^(localhost-only^)
echo ======================================================================
echo.

java -cp "!SERVER_BUILD!;h2.jar" EnterpriseWebServer
set "EXIT_CODE=%ERRORLEVEL%"
set "OPSDESK_KEYSTORE_PASS="
pause
exit /b %EXIT_CODE%
