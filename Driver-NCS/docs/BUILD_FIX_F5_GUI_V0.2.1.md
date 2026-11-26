# Bản sửa GUI v0.2.1 — 3 lỗi C2665 (GDI+ DrawString)

## Nguyên nhân

Ba lời gọi `Graphics::DrawString` của card Feature 5 dùng một `RectF` để
quy định vùng vẽ nhưng lại truyền `SolidBrush*` vào vị trí `StringFormat*`.
Chữ ký phù hợp là:

```cpp
g.DrawString(text, -1, &font, rect, NULL, &brush);
```

Tham số `NULL` thứ năm chọn định dạng chuỗi mặc định; tham số thứ sáu là
`Brush*`. Cú pháp tham khảo Microsoft GDI+: 
https://learn.microsoft.com/en-us/windows/win32/gdiplus/-gdiplus-formatting-text-use

## Ba dòng đã sửa trong `UserMode/GUI/main.cpp`

```cpp
g.DrawString(L"FEATURE 5 — USB ALLOWLIST (CHỈ THIẾT BỊ ĐƯỢC PHÊ DUYỆT)",
             -1, &cardTitleFont, f5TitleRect, NULL, &modeTitle);

g.DrawString(f5Count, -1, &subFont, f5CountRect, NULL, &modeDesc);

g.DrawString(
    g_App.F5Supported
        ? L"1. Quét ID (Audit)  →  2. Phê duyệt USB bên dưới  →  "
          L"3. Bật F5 để chặn USB chưa duyệt.\n"
          L"Thử nghiệm VM; chưa lưu danh sách sau reboot."
        : L"Driver hiện tại không hỗ trợ giao thức F5. Phải build và "
          L"nạp Kernel mới, sau đó kết nối lại.",
    -1, &subFont, f5HelpRect, NULL, &modeDesc);
```

## Xác nhận

- `tests/verify_static.py`: kiểm tra ba vị trí phải có `NULL` trước Brush.
- `git diff --check` trên các file vừa sửa: không có lỗi whitespace.
- **Chưa chạy build MSVC/WDK tại đây**; cần rebuild `DlpGui` x64 trên
  Visual Studio 2026 để xác nhận hết lỗi biên dịch thực tế.
- Không đổi logic, ABI hoặc callback kernel F1/F2/F5 trong bản vá này.
