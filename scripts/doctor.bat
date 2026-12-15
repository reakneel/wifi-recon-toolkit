@echo off
chcp 65001 >nul
setlocal

echo === Windows WLAN managed interfaces ===
netsh wlan show interfaces
echo.
echo === WLAN driver capabilities ===
netsh wlan show wirelesscapabilities
echo.

echo === NDIS adapters (including hidden) ===
powershell -NoLogo -NoProfile -ExecutionPolicy Bypass -Command "[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false; Get-NetAdapter -IncludeHidden | Format-List Name,InterfaceDescription,Status,MacAddress,ifIndex,InterfaceGuid,HardwareInterface,Virtual,NdisPhysicalMedium,PnPDeviceID"
echo.

echo === CIM physical / disabled adapter inventory ===
powershell -NoLogo -NoProfile -ExecutionPolicy Bypass -Command "[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false; Get-CimInstance Win32_NetworkAdapter | Format-List NetConnectionID,Name,NetConnectionStatus,MACAddress,GUID,PNPDeviceID,PhysicalAdapter,NetEnabled,AdapterTypeID,AdapterType"
echo.

echo === Signed network drivers ===
powershell -NoLogo -NoProfile -ExecutionPolicy Bypass -Command "[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false; Get-CimInstance Win32_PnPSignedDriver | Where-Object { $_.DeviceClass -eq 'NET' } | Format-List DeviceName,DeviceID,DriverProviderName,DriverVersion,DriverDate,InfName"
echo.
echo === PnP network devices (including non-present) ===
powershell -NoLogo -NoProfile -ExecutionPolicy Bypass -Command "[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false; Get-PnpDevice -Class Net -PresentOnly:$false | Format-List Status,FriendlyName,InstanceId"
echo.

echo === Npcap / TShark ===
where tshark 2>nul
if exist "%SystemRoot%\System32\Npcap\wpcap.dll" (echo Npcap wpcap.dll: found) else (echo Npcap wpcap.dll: not found)
if exist "%SystemRoot%\System32\drivers\npcap.sys" (echo Npcap driver: found) else (echo Npcap driver: not found)
if exist "%SystemRoot%\System32\Npcap\WlanHelper.exe" (echo WlanHelper: found) else (echo WlanHelper: not found)
echo.

echo === TShark capture interfaces (NPF GUIDs) ===
tshark -D 2>nul
echo.

echo === Current user ===
whoami
net session >nul 2>nul
if errorlevel 1 (echo Administrator: no) else (echo Administrator: yes)
echo.
echo === Complete ===
pause
