@echo off
C:\in\Sysmon64.exe -accepteula -i C:\in\sysmon.xml
mkdir C:\run
copy C:\in\sample.exe C:\run\sample.exe
C:\in\python\python.exe C:\in\blackice_agent.py once C:\run\sample.exe C:\out\events.xml --seconds 120
