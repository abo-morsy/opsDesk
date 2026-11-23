@echo off
title Enterprise IT Command Center - H2 Database Edition
color 0b
echo ======================================================================
echo       OpsDesk IT Portal - H2 Relational Database Edition
echo ======================================================================
echo.

cd /d "%~dp0"

echo [*] Checking and freeing port 8080 if occupied...
for /f "tokens=5" %%a in ('netstat -aon ^| findstr ":8080" ^| findstr "LISTENING"') do taskkill /f /pid %%a >nul 2>&1

echo [*] Compiling Java source files with H2 Database driver...
javac -cp ".;h2.jar" *.java

echo [*] Starting Enterprise Web Server on Port 8080...
echo [*] H2 Database Console available at: http://localhost:8082
echo [*] Opening Browser at: http://localhost:8080
echo ======================================================================

start "" http://localhost:8080
java -cp ".;h2.jar" EnterpriseWebServer
pause
