@echo off
chcp 65001 >nul
echo === WLAN interfaces ===
netsh wlan show interfaces
echo.
echo === WLAN capabilities ===
netsh wlan show wirelesscapabilities
echo.
echo === Network adapters ===
powershell -NoProfile -ExecutionPolicy Bypass -Command "Get-NetAdapter | Select-Object Name,InterfaceDescription,Status,MacAddress | Format-List"
echo.
echo === PnP network devices (including disconnected) ===
powershell -NoProfile -ExecutionPolicy Bypass -Command "Get-PnpDevice -Class Net -PresentOnly:$false | Select-Object Status,Class,FriendlyName,InstanceId | Format-List"
echo.
echo === Npcap / TShark ===
where tshark 2>nul
echo.
echo === TShark capture interfaces ===
tshark -D 2>nul
if exist "%SystemRoot%\System32\Npcap\wpcap.dll" (echo Npcap wpcap.dll: found) else (echo Npcap wpcap.dll: not found)
if exist "%SystemRoot%\System32\drivers\npcap.sys" (echo Npcap driver: found) else (echo Npcap driver: not found)
echo.
echo === Complete ===
pause
