@echo off
rem Launcher: run from an ELEVATED terminal (Administrator). Examples:
rem   .\run.cmd --selftest
rem   .\run.cmd --out alerts.jsonl --signals-out signals.jsonl -v
cd /d "%~dp0"
".venv\Scripts\python.exe" -m argspoof %*
