# Driver-NCS V3.1 ExecutionControl — source cho Visual Studio 2026

## Mở project và build

1. Giải nén vào thư mục ngắn, không chứa ký tự đặc biệt, ví dụ `C:\DriverNCS\V31`.
2. Cần Visual Studio **2026** với **Desktop development with C++**, MSVC **v145** (x64), thành phần **Windows Driver Kit** trong Visual Studio Installer.
3. Cài **Windows SDK 28000** và **Windows Driver Kit 28000** cùng build. Ví dụ gói SDK/WDK 10.0.28000.2526; thư mục header có dạng `C:\Program Files (x86)\Windows Kits\10\Include\10.0.28000.0\um\Windows.h`.
4. Mở `DlpUsbProtection.sln`, chọn `Release | x64` rồi **Build > Rebuild Solution**. Không chạy `InstallDriver.bat` trước khi build ra `.sys` và ký số thử nghiệm thành công.
5. Nếu còn `C1083 windows.h`, vào **DlpGui / DlpCli > Properties > VC++ Directories > Include Directories** kiểm tra `$(WindowsSDK_IncludePath)` và `$(VC_IncludePath)` có giá trị thực. Cũng cần kiểm tra có *đúng SDK 28000* và không ghi đè các đường dẫn MSBuild bằng `.props` ở máy.
6. Với driver, cần WDK/VSIX tương thích với VS2026. Không dùng WDK 26100 + nhiệm vụ build VS2026 18.x.

Tham khảo chính thức: https://learn.microsoft.com/en-us/windows-hardware/drivers/download-the-wdk

## Phạm vi sửa trong bản này

- `Driver/DlpMinifilter.vcxproj`: bỏ cưỡng ép `VisualStudioVersion=17.0`, chuyển SDK 28000, giữ toolset kernel và `/INTEGRITYCHECK` để đăng ký callback tạo tiến trình.
- `UserMode/GUI/DlpGui.vcxproj`, `UserMode/CLI/DlpCli.vcxproj`: dùng MSVC v145, SDK 28000 và các macro đường dẫn include SDK/C++ mặc định.
- `UserMode/CLI/main.cpp`: không còn dùng bản `wcsncpy_s` không kiểm tra độ dài; từ chối tên volume vượt kích thước giao thức.
- `Common/DlpCommon.h`, `Driver/Core/Communication.c`, `UserMode/GUI/main.cpp`: thêm `DlpCmdQueryGlobalPolicy=8`. Khi reconnect GUI hỏi trạng thái Read-Only của Kernel, không tự bật Feature 1. Không đổi kích thước layout của gói tin cũ. Bộ đếm Feature 2 được hiển thị và có thể làm mới bằng "Quét lại USB".
- `UserMode/GUI/main.cpp`: không tái sử dụng `OVERLAPPED` trước khi yêu cầu nhận thông báo cũ hoàn tất; thông báo ghi log là best-effort.
- `Driver/Features/ExecutionControl/ExecutionControl.c`: dùng `RtlPrefixUnicodeString` để so sánh tiền tố Unicode an toàn trong Kernel; bổ sung chú thích giải thích bằng tiếng Việt.
- `Driver/Features/DataLeak/FileFilter.c`: **giữ nguyên từng byte** so với file trong ZIP bạn gửi, vì Feature 1 đang là bản chuẩn để đối chiếu.

## Giới hạn kỹ thuật cần ghi nhận

- Đây là **source-only**. Môi trường tạo gói không có Windows/WDK, vì vậy chưa thể xác nhận một build thành công, chứng chỉ ký số hoặc runtime của driver. Kiểm tra tĩnh không thay thế build và test trên VM.
- Feature 2 chặn tạo process có image trên USB khi volume đã phân loại là USB. Khi volume còn `Unknown`, chế độ mặc định là permissive (fail-open); Strict Mode cần kiểm thử rất cẩn thận vì có thể chặn nhầm tiến trình nội bộ.
- Script, DLL load, `.msi` và việc chép file lên ổ nội bộ rồi thực thi vẫn nằm ngoài phạm vi callback tạo process này.
- `Communication.c` trong **ZIP người dùng gửi đã có 32 slot** và rundown protection, không phải phiên bản một `ClientPort` trong báo cáo cũ. Cần kiểm tra bằng Driver Verifier/VM để xác nhận xử lý teardown đúng khi nhiều client đồng thời.
- Driver đang cấu hình `FLTFL_REGISTRATION_DO_NOT_SUPPORT_SERVICE_STOP` và kiểm tra kết quả unregister process callback. Kịch bản mandatory unload vẫn phải được kiểm thử riêng. Không cài trực tiếp lên máy Windows chính.
- Nội dung chú thích tiếng Việt chỉ giải thích tác dụng của code/luồng dữ liệu, không chứa hướng dẫn vượt cơ chế bảo vệ Windows.

## Kiểm tra tự động sẵn có

`tests/verify_static.py` chỉ kiểm tra cú pháp XML và trạng thái source, không sử dụng `.bat`/`.exe` và không cần chạy để mở solution.
