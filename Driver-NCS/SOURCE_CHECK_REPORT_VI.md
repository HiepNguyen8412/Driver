# Kiểm tra nguồn V3.1 VS2026

- Nguồn: `Driver(1).zip` do người dùng cung cấp.
- Chỉ bao gồm code của solution và tài liệu/script nguồn; không kèm `.sys`/`.exe`/`.cat` từ các bản build cũ, thư mục `.git`, `.vs`, `x64`.
- `Driver/Features/DataLeak/FileFilter.c`: **GIỮ NGUYÊN** SHA-256: `4e8d8a43b5c0f68a0263a1ea05f20a71592ac1f2dd81a87ab8aac2b678a9b896`.
- Số file source/tài liệu trong ZIP: 25.
- Kiểm tra tĩnh: XML hợp lệ, đối chiếu Feature 1, giao thức GUI-Kernel đã bổ sung query 8.
- **Chưa được build thực tế trên VS2026/WDK và chưa kiểm thử trong VM.**

## Các file thay đổi

- `README_V3.1_VS2026_VI.md` — mới
- `Driver/DlpMinifilter.vcxproj` — đã sửa
- `tests/verify_static.py` — mới
- `Common/DlpCommon.h` — đã sửa
- `Driver/Core/DlpDriver.c` — đã sửa
- `Driver/Core/Communication.c` — đã sửa
- `Driver/Features/ExecutionControl/ExecutionControl.c` — đã sửa
- `UserMode/GUI/DlpGui.vcxproj` — đã sửa
- `UserMode/GUI/main.cpp` — đã sửa
- `UserMode/CLI/DlpCli.vcxproj` — đã sửa
- `UserMode/CLI/main.cpp` — đã sửa

## Phần cần theo dõi khi kiểm thử

- Trường hợp process từ USB chạy lúc phân loại volume còn Unknown (mặc định fail-open).
- Port đa client và teardown/unload với Driver Verifier.
- Script/DLL không nằm trong phạm vi chặn thực thi process image.
