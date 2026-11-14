@echo off
echo START
cd /d "%~dp0"
echo CWD=%cd%
where uv >nul 2>nul
echo where_rc=%errorlevel%
if %errorlevel%==1 echo UV_MISSING
echo DONE
