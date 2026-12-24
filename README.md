# MTB Expiros In-EXE Cleaner

Công cụ hỗ trợ cắt payload MTB Expiros trong các file `.exe`, `.dll`, `.scr`, `.ocx`, `.cpl` và kèm theo hướng dẫn sửa chữa hệ điều hành Windows cho máy bị nhiễm.

## Lưu ý
- Đây là 1 sản phẩm của AI - có thể sai sót và có nhiều thiếu sót.
- Không thể cứu 100% các file exe - có file exe sau khi cứu sẽ không chạy được bình thường nữa. Vì payload của virus này đã ăn vào các vị trí nội dung file exe, mà cách thức hoạt động của file này là cắt hoàn toàn payload MTB Expiros trong file.
- Sau khi chạy xong bắt buộc tải về lại các file exe bị hỏng cũng như cài lại các phần mềm bị hỏng.

## Các bước sử dụng

### Bước 0: Chuẩn bị

Sử dụng USB Boot (nên sử dụng USB Boot đa năng như NHV Boot) hoặc tạo phân vùng Boot ngay trên máy không cần USB để boot (ở đây sẽ hướng dẫn sử dụng qua AVL WinPE Master) tránh khi cắt MTB nó lây lại vào các file .exe. 

Đối với AVL WinPE Master, cách cài như sau:

- Lên website [này](https://web.avlwinpe.workers.dev/#downloads) để tải xuống file Iso và AVLToolkit, để cùng trong 1 thư mục

TUYỆT ĐỐI KHÔNG CHẠY TOOL CẮT MTB TRÊN WIN ĐANG BỊ NHIỄM VIRUS NÀY. 

### Bước 1: Chạy công cụ để cắt MTB

Tải công cụ này ở [đây](https://github.com/tranthanhbinh2603/mtb-expiros-in-exe-cleaner/releases/latest/download/MTB-Expiros-In-Exe-Cleaner.exe)

- Chạy quét cơ bản để xuất ra danh sách file có thể xoá virus theo bộ nhận diện hiện tại và những file nghi nhiễm nhưng không thể cắt hiện tại: 

```
MTB-Expiros-In-Exe-Cleaner.exe --report-only
```

- Nếu có file nghi nhiễm mà tool không thể cắt được, muốn gửi mẫu lên cho mình, bạn có thể xuất dữ liệu bằng dòng lệnh này ra 1 folder nào, nén vào và gửi lên các dịch vụ như [limewire](https://limewire.com/) sau đó mở Issues trên repo này:

```
MTB-Expiros-In-Exe-Cleaner.exe --extract-unknown-only --quarantine E:\MTB_Samples
```

- Nếu bạn muốn backup hoặc có mẫu thì dùng câu lệnh này:

```
MTB-Expiros-In-Exe-Cleaner.exe --extract_all --quarantine E:\MTB_PE
```

- Sau đó chạy câu lệnh này để cắt MTB Expiros:

  + Nếu bạn không muốn backup file:
  
  ```
  MTB-Expiros-In-Exe-Cleaner.exe
  ```
  
  + Nếu bạn muốn backup file:
  
  ```
  MTB-Expiros-In-Exe-Cleaner.exe --quarantine E:\MTB_Backup
  ```

### Bước 2: Quét Virus

Sử dụng công cụ sau: [Kaspersky](https://devbuilds.s.kaspersky-labs.com/devbuilds/KVRT/latest/full/KVRT.exe

Lưu ý: Nhấn Change Settings, tick full (chứ không phải tick 1 phần) phần System Drive và All volumes. 
Nếu không chạy được, tạm thời thực hiện reboot vào Windows chính.
Nếu như trong khi quét mà xuất hiện file bị detect "HEUR:Virus.Win32.Generic" hoặc "HEUR:Virus.Win64.Generic" thì bạn vui lòng skip những file đó và copy những file đó, rồi mở Issues gửi file đó lên bằng cách gửi lên các dịch vụ như [limewire](https://limewire.com/)


### Bước 3: Fix sfc hệ điều hành

Giả sử hệ điều hành ở ổ C:\

```
sfc /scannow /offbootdir=C:\ /offwindir=C:\Windows
```

Sau đó, restart WinPE về Win chính.  

### Bước 4: Cài đặt phần mềm Kaspersky Free để thực hiện quét full toàn bộ máy tính

Thực hiện cài đặt Kaspersky Free như theo hướng dẫn [này](https://docs.google.com/document/d/1Yu7sIhF6wgKP8KB_OKygFF_tRM6CS-mZ4fKwuFCArag/edit?tab=t.0)

Sau đó ngay lập tức cập nhật cơ sở dữ liệu và quét toàn bộ máy (tuyệt đối không quét nhanh).

Nếu có yêu cầu khử mã độc mà sau khi khởi động:
- Đọc báo cáo mà thấy dòng không khử được hoặc không xử lý được;
- Thông báo yêu cầu khử mã độc xuất hiện lại

Thì bắt buộc gửi mẫu về cho mình bằng cách vào lại WinPE và chạy lại câu lệnh lấy file nghi nhiễm mà hệ thống không khử được để cải thiện dự án vì dự án đang còn phát triển. 

Nếu trong quá trình cài báo lỗi **Dịch vụ Microsoft Windows Installer được cài đặt không chính xác hoặc bị hư hỏng** thì chạy lại toàn bộ câu lệnh sau trong CMD quyền admin:

```
sc create msiserver binPath= "%SystemRoot%\System32\msiexec.exe /V" type= own start= demand error= normal obj= LocalSystem depend= rpcss DisplayName= "@%SystemRoot%\system32\msimsg.dll,-27"
sc description msiserver "@%SystemRoot%\system32\msimsg.dll,-32"
sc sidtype msiserver unrestricted
sc privs msiserver
SeTcbPrivilege/SeCreatePagefilePrivilege/SeLockMemoryPrivilege/SeIncreaseBasePriorityPrivilege/SeCreatePermanentPrivilege/SeAuditPrivilege/SeSecurityPrivilege/SeChangeNotifyPrivilege/SeProfileSingleProc
essPrivilege/SeImpersonatePrivilege/SeCreateGlobalPrivilege/SeAssignPrimaryTokenPrivilege/SeRestorePrivilege/SeIncreaseQuotaPrivilege/SeShutdownPrivilege/SeTakeOwnershipPrivilege/SeLoadDriverPrivilege/S
eBackupPrivilege/SeCreateSymbolicLinkPrivilege
sc failure msiserver reset= 900 actions= restart/120000/restart/300000//
%SystemRoot%\System32\msiexec.exe /regserver
%SystemRoot%\SysWOW64\msiexec.exe /regserver
net start msiserver
sc query msiserver
```

Nếu ra STATE là STOPPED hoặc RUNNING (không phải lỗi 1060) thì dịch vụ đã có lại. Thử cài thêm một file .msi bất kỳ để chắc chắn.

Nếu còn thất bại nữa, bạn sẽ cần phải tải lại dịch vụ msiserver từ iso sạch sẽ. Lúc này, boot lại vào WinPE: 

- Đầu tiên chạy câu lệnh sau để in ra số phiên bản Windows, phiên bản Windows và ngôn ngữ của bản cài cần lấy:

  ```
  chcp 65001 >nul & reg load HKLM\OFF C:\Windows\System32\config\SOFTWARE >nul & (for /f "tokens=3" %e in ('reg query "HKLM\OFF\Microsoft\Windows NT\CurrentVersion" /v EditionID') do @for /f "tokens=3" %v in ('reg query "HKLM\OFF\Microsoft\Windows NT\CurrentVersion" /v DisplayVersion') do @for /f "tokens=3" %b in ('reg query "HKLM\OFF\Microsoft\Windows NT\CurrentVersion" /v CurrentBuild') do @for /f "tokens=3" %u in ('reg query "HKLM\OFF\Microsoft\Windows NT\CurrentVersion" /v UBR') do @((if %b GEQ 22000 (echo Tên phiên bản Windows hiện tại: Windows 11 %e %v) else (echo Tên phiên bản Windows hiện tại: Windows 10 %e %v)) & <nul set /p "=Số phiên bản Windows hiện tại: %b." & set /a %u & echo.)) & reg unload HKLM\OFF >nul & for /f "tokens=2 delims=:" %l in ('dism /Image:C:\ /Get-Intl ^| findstr /C:"Default system UI language"') do @echo Ngôn ngữ:%l
  ```

- Chuẩn bị 1 máy khác để tải ISO cùng phiên bản. Tiếp theo phải tải đúng phiên bản đó. Bạn tìm kiếm ngay tại [đây](https://files.rg-adguard.net/search) bằng số phiên bản và tên ngôn ngữ bạn đã cài từ phiên bản đó. File tải về sẽ là 1 file .cmd. Nhưng chưa vội mở file đó vì cài sẽ khá lâu.

- Tiếp theo tải file .cab hỗ trợ file cmd cài ở [đây](https://files.rg-adguard.net/tools) và sử dụng các công cụ hỗ trợ tải xuống đa luồng vì nếu tải thường sẽ rất chậm. Sau đó giải nén ra cùng thư mục với file cmd vừa tải:

  ```
  expand tools.cab -F:* .\
  del tools.cab
  tai.cmd
  ```

- Sau đó mới chạy file CMD. Lúc này bạn chờ 10s để qua bước cảnh báo và chọn Save Only Requested File (phím F) và chờ. Lúc đầu sẽ tải rất chậm, về sau sẽ tải về nhanh hơn. Kết quả là file .iso nằm cùng cấp với file CMD. 

- Sau đó bung file ISO ra, mở thư mục sources, lấy file install.wim trong đó và đưa về máy bị nhiễm đang ở trong WinPE.

- Tiếp theo chạy câu lệnh này, thay đường dẫn file Wim thành đường dẫn file trước đó: `dism /Get-WimInfo /WimFile:E:\install.wim`

- Lấy chỉ số của phiên bản trùng với phiên bản đã cài đang có trong máy. Ví dụ bên dưới sẽ chọn Index là 3. Kiểm tra lại xem trùng phiên bản và ngôn ngữ hay chưa: `dism /Get-WimInfo /WimFile:install.wim /Index:3`

- Sau đó thực hiện mount phiên bản đã chọn (đổi vị trí, nếu cần): 
  ```
  mkdir E:\Mount
  dism /Mount-Image /ImageFile:E:\install.wim /Index:3 /MountDir:E:\Mount /ReadOnly
  ```

- Chép đè file từ bản đã mount vào ổ bị nhiễm: 

  ```
  for %d in (System32 SysWOW64) do takeown /f C:\Windows\%d\msiexec.exe /a & icacls C:\Windows\%d\msiexec.exe /grant *S-1-5-32-544:F & copy /y E:\Mount\Windows\%d\msiexec.exe C:\Windows\%d\msiexec.exe
  dism /Unmount-Image /MountDir:E:\Mount /Discard
  ```

- Khởi động lại vào Win và nhanh tay (nhắc lại là nhanh tay) làm lại cái khối lệnh khôi phục dịch vụ Windows Installer ở trên. 

### Bước 5: Khôi phục dịch vụ Windows Update

```
sc query wuauserv >nul 2>&1 || (sc create wuauserv type= share start= demand error= normal binPath= "%SystemRoot%\system32\svchost.exe -k netsvcs -p" depend= rpcss obj= LocalSystem DisplayName= "Windows Update" && sc description wuauserv "Enables the detection, download, and installation of updates for Windows and other programs." && sc sidtype wuauserv unrestricted && sc privs wuauserv SeAuditPrivilege/SeCreateGlobalPrivilege/SeCreatePageFilePrivilege/SeTcbPrivilege/SeAssignPrimaryTokenPrivilege/SeImpersonatePrivilege/SeIncreaseQuotaPrivilege/SeShutdownPrivilege/SeDebugPrivilege/SeBackupPrivilege/SeRestorePrivilege/SeSecurityPrivilege/SeTakeOwnershipPrivilege/SeLoadDriverPrivilege/SeManageVolumePrivilege/SeSystemEnvironmentPrivilege/SeCreateSymbolicLinkPrivilege/SeIncreaseBasePriorityPrivilege && reg add "HKLM\SYSTEM\CurrentControlSet\Services\wuauserv\Parameters" /v ServiceDll /t REG_EXPAND_SZ /d "%SystemRoot%\system32\wuaueng.dll" /f && reg add "HKLM\SYSTEM\CurrentControlSet\Services\wuauserv\Parameters" /v ServiceDllUnloadOnStop /t REG_DWORD /d 1 /f && reg add "HKLM\SYSTEM\CurrentControlSet\Services\wuauserv\Parameters" /v ServiceMain /t REG_SZ /d WUServiceMain /f)
reg query "HKLM\SYSTEM\CurrentControlSet\Services\wuauserv\Parameters" /v ServiceDll >nul 2>&1 || reg add "HKLM\SYSTEM\CurrentControlSet\Services\wuauserv\Parameters" /v ServiceDll /t REG_EXPAND_SZ /d "%SystemRoot%\system32\wuaueng.dll" /f
sc query bits >nul 2>&1 || (sc create bits type= share start= demand error= normal binPath= "%SystemRoot%\System32\svchost.exe -k netsvcs -p" depend= RpcSs obj= LocalSystem DisplayName= "Background Intelligent Transfer Service" && sc description bits "Transfers files in the background using idle network bandwidth." && sc sidtype bits unrestricted && sc privs bits SeCreateGlobalPrivilege/SeImpersonatePrivilege/SeTcbPrivilege/SeAssignPrimaryTokenPrivilege/SeIncreaseQuotaPrivilege/SeDebugPrivilege && reg add "HKLM\SYSTEM\CurrentControlSet\Services\bits\Parameters" /v ServiceDll /t REG_EXPAND_SZ /d "%SystemRoot%\System32\qmgr.dll" /f && reg add "HKLM\SYSTEM\CurrentControlSet\Services\bits\Parameters" /v ServiceDllUnloadOnStop /t REG_DWORD /d 1 /f)
reg query "HKLM\SYSTEM\CurrentControlSet\Services\bits\Parameters" /v ServiceDll >nul 2>&1 || reg add "HKLM\SYSTEM\CurrentControlSet\Services\bits\Parameters" /v ServiceDll /t REG_EXPAND_SZ /d "%SystemRoot%\System32\qmgr.dll" /f
sc query UsoSvc >nul 2>&1 || (sc create UsoSvc type= share start= delayed-auto error= normal binPath= "%SystemRoot%\system32\svchost.exe -k netsvcs -p" depend= rpcss obj= LocalSystem DisplayName= "Update Orchestrator Service" && sc description UsoSvc "Update Orchestrator Service for Windows Update." && sc sidtype UsoSvc unrestricted && sc privs UsoSvc SeAuditPrivilege/SeCreateGlobalPrivilege/SeCreatePageFilePrivilege/SeTcbPrivilege/SeAssignPrimaryTokenPrivilege/SeImpersonatePrivilege/SeIncreaseQuotaPrivilege/SeShutdownPrivilege/SeDebugPrivilege/SeBackupPrivilege/SeRestorePrivilege/SeSecurityPrivilege/SeTakeOwnershipPrivilege/SeLoadDriverPrivilege/SeManageVolumePrivilege/SeSystemEnvironmentPrivilege/SeCreateSymbolicLinkPrivilege/SeIncreaseBasePriorityPrivilege && reg add "HKLM\SYSTEM\CurrentControlSet\Services\UsoSvc\Parameters" /v ServiceDll /t REG_EXPAND_SZ /d "%SystemRoot%\system32\usosvc.dll" /f && reg add "HKLM\SYSTEM\CurrentControlSet\Services\UsoSvc\Parameters" /v ServiceDllUnloadOnStop /t REG_DWORD /d 1 /f && reg add "HKLM\SYSTEM\CurrentControlSet\Services\UsoSvc\Parameters" /v ServiceMain /t REG_SZ /d ServiceMain /f)
reg query "HKLM\SYSTEM\CurrentControlSet\Services\UsoSvc\Parameters" /v ServiceDll >nul 2>&1 || reg add "HKLM\SYSTEM\CurrentControlSet\Services\UsoSvc\Parameters" /v ServiceDll /t REG_EXPAND_SZ /d "%SystemRoot%\system32\usosvc.dll" /f
sc query WaaSMedicSvc >nul 2>&1 || (sc create WaaSMedicSvc type= share start= demand error= normal binPath= "%SystemRoot%\system32\svchost.exe -k wusvcs -p" depend= rpcss obj= LocalSystem DisplayName= "WaaSMedicSvc" && sc description WaaSMedicSvc "Windows Update Medic Service." && sc sidtype WaaSMedicSvc unrestricted && sc privs WaaSMedicSvc SeTcbPrivilege/SeChangeNotifyPrivilege/SeImpersonatePrivilege/SeTakeOwnershipPrivilege/SeSecurityPrivilege/SeBackupPrivilege/SeRestorePrivilege/SeManageVolumePrivilege/SeAssignPrimaryTokenPrivilege && reg add "HKLM\SYSTEM\CurrentControlSet\Services\WaaSMedicSvc\Parameters" /v ServiceDll /t REG_EXPAND_SZ /d "%SystemRoot%\System32\WaaSMedicSvc.dll" /f && reg add "HKLM\SYSTEM\CurrentControlSet\Services\WaaSMedicSvc\Parameters" /v ServiceDllUnloadOnStop /t REG_DWORD /d 1 /f && reg add "HKLM\SYSTEM\CurrentControlSet\Services\WaaSMedicSvc\Parameters" /v ServiceMain /t REG_SZ /d ServiceMain /f)
reg query "HKLM\SYSTEM\CurrentControlSet\Services\WaaSMedicSvc\Parameters" /v ServiceDll >nul 2>&1 || reg add "HKLM\SYSTEM\CurrentControlSet\Services\WaaSMedicSvc\Parameters" /v ServiceDll /t REG_EXPAND_SZ /d "%SystemRoot%\System32\WaaSMedicSvc.dll" /f
sc query TrustedInstaller >nul 2>&1 || (sc create TrustedInstaller type= own start= demand error= normal binPath= "%SystemRoot%\servicing\TrustedInstaller.exe" group= ProfSvc_Group obj= LocalSystem DisplayName= "Windows Modules Installer" && sc description TrustedInstaller "Windows Modules Installer." && sc sidtype TrustedInstaller unrestricted)
```


### Bước 6: Khôi phục toàn bộ file hệ thống

Chạy khối lệnh sau trong CMD quyền Admin:

```
DISM /Online /Cleanup-Image /RestoreHealth
sfc /scannow
sfc /scannow
```

Sau đó quét lại toàn bộ máy (không quét nhanh) với Kaspersky để chắc chắn.

### Bước 7: Khôi phục dịch vụ (nếu có dịch vụ nào có vấn đề thì sửa dịch vụ đó)

#### Khôi phục dịch vụ Activation

Dán vào CMD quyền Admin:

```
sc query sppsvc >nul 2>&1 || (sc create sppsvc type= own start= auto error= normal binPath= "%SystemRoot%\system32\sppsvc.exe" depend= RpcSs obj= "NT AUTHORITY\NetworkService" DisplayName= "Software Protection" && sc description sppsvc "Enables the download, installation, and enforcement of digital licenses for Windows and Windows applications." && sc sidtype sppsvc unrestricted && sc privs sppsvc SeAuditPrivilege/SeChangeNotifyPrivilege/SeCreateGlobalPrivilege/SeImpersonatePrivilege)
reg query "HKLM\SYSTEM\CurrentControlSet\Services\sppsvc\TriggerInfo\0" /v GUID >nul 2>&1 || reg add "HKLM\SYSTEM\CurrentControlSet\Services\sppsvc\TriggerInfo\0" /v Type /t REG_DWORD /d 20 /f
reg query "HKLM\SYSTEM\CurrentControlSet\Services\sppsvc\TriggerInfo\0" /v GUID >nul 2>&1 || reg add "HKLM\SYSTEM\CurrentControlSet\Services\sppsvc\TriggerInfo\0" /v Action /t REG_DWORD /d 1 /f
reg query "HKLM\SYSTEM\CurrentControlSet\Services\sppsvc\TriggerInfo\0" /v GUID >nul 2>&1 || reg add "HKLM\SYSTEM\CurrentControlSet\Services\sppsvc\TriggerInfo\0" /v GUID /t REG_BINARY /d da8a52f55fbe144f8aefa95de7281161 /f
reg add "HKLM\SYSTEM\CurrentControlSet\Services\sppsvc" /v DelayedAutoStart /t REG_DWORD /d 0 /f
reg add "HKLM\SYSTEM\CurrentControlSet\Services\sppsvc" /v LaunchProtected /t REG_DWORD /d 1 /f
reg add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SoftwareProtectionPlatform" /v InactivityShutdownDelay /t REG_DWORD /d 604800 /f /reg:64
reg add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SoftwareProtectionPlatform" /v InactivityShutdownDelay /t REG_DWORD /d 604800 /f /reg:32
shutdown /r /t 20
```

### Khôi phục dịch vụ Windows Search
