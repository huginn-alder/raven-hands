@echo off
rem Usage: start-raven-hands.cmd [name]   (uses config.<name>.json; default example)
rem Opens a visible window running raven-hands. Close the window to stop it.
rem No auto-restart: if it crashes, the window stays open so you can read why.
set RAVEN=%1
if "%RAVEN%"=="" set RAVEN=example
title raven-hands (%RAVEN%) - close this window to stop
py "%~dp0raven_hands.py" --config "%~dp0config.%RAVEN%.json"
echo.
echo raven-hands stopped.
pause
