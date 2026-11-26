# F5 v0.4 · Bản vá tự phát hiện USB / tránh chờ PnP ID vô hạn

## Root cause ở v0.3

1. GUI xử lý `WM_DEVICECHANGE` để *liệt kê ổ* nhưng không chủ động mở
   volume kích hoạt phân loại. Chỉ nút **Quét ID (Audit)** thực hiện việc đó.
2. Kernel chỉ tạo F5 classification job khi mode là Audit/Enforce. Khi
   Disabled, `IdentityState=0` có thể tồn tại mãi.
3. Worker vẫn phát thêm Storage IOCTL có timeout lên tới 3 giây dù fast
   path đã nhận diện đó là USB. UI gộp trạng thái 0/1/3 thành “Chờ PnP ID”.

## Cơ chế v0.4

```mermaid
flowchart TD
    A["Cắm USB hoặc mở GUI"] --> B["WM_DEVICECHANGE / Quét ổ"]
    B --> C["Probe root trên thread pool"]
    C --> D["Kernel PreCreate đặt job bất đồng bộ"]
    D --> E{"Đã có kết quả USB fast path?"}
    E -->|Có| F["Lấy PnP ID ngay trong worker"]
    E -->|Chưa| G["Query BusType trên worker"]
    G --> F
    F --> H["GUI kiểm tra kết quả có thời hạn"]
    H --> I["ID hợp lệ / lỗi / timeout"]
```

- Không gọi Storage IOCTL đồng bộ trên luồng GUI hoặc tại `InstanceSetup`.
- `DlpF5IsEnabled()` vẫn quyết định **thực thi bảo vệ**, không quyết định
  **có được phân loại hay không**.
- Giới hạn: tối đa 4 active classification jobs / 16 jobs waiting phía
  Kernel (cơ chế có sẵn); tối đa 3 probe/drive-letter, cách nhau ít nhất
  2,5 giây và một cửa sổ UI 16 giây cho mỗi đợt phía GUI.
- Nếu Kernel trả `IdentityState=3`, GUI hiện `Không có PnP ID`; nếu
  vẫn chưa hoàn tất khi hết cửa sổ, GUI hiện `ID quá thời gian`.
- **Không nâng quyền bằng tên volume** và không tự bật/hạ Mode.

## Cách build / deploy đúng bản vá

1. Giải nén source **v0.4 vào thư mục mới trong VM Windows**, không trộn
   với thư mục V3.3/v0.3 đang chạy; giữ snapshot VM.
2. Mở `DlpUsbProtection.sln` bằng Visual Studio + WDK và cấu hình phù hợp
   project (x64 Debug). Rebuild **cả** `DlpMinifilter`, `DlpGui`, `DlpCli`.
3. Ký `x64\Debug\DlpMinifilter\DlpMinifilter.sys` với chứng chỉ test hợp
   lệ cho VM (và đặt chứng chỉ ở `x64\Debug\DlpMinifilter.cer`). Nếu môi
   trường build tự tạo `.cer` ở chỗ khác, kiểm tra nguồn gốc/chữ ký trước
   khi đưa về vị trí này; không mượn chứng chỉ cũ không tương ứng.
4. Chạy `tools\Verify-F5Vm.ps1 -Phase Preflight` trong PowerShell Admin.
   Không sửa qua lỗi `binary cũ/thiếu` bằng cách copy output Release cũ.
5. Chạy `InstallDriver.bat` theo xác nhận `VM`; bảo đảm driver mới unload/load
   thành công, `DlpCli.exe f5 status` trả ACK; chạy `RunF5Gui-VM.bat`.
6. Giữ F5 `Disabled`, cắm USB có ổ đĩa và xem card tự xuất hiện / tình
   trạng PnP được cập nhật. Thử lặp lại sau rút và cắm lại.

## Ranh giới được kiểm chứng

| Mức | Kết quả |
|---|---|
| Đối chiếu tĩnh code + ABI / project | PASS qua `python tests/verify_static.py` |
| Biên dịch bằng Visual Studio/WDK trên Windows | **Chưa chạy** trong môi trường bàn giao |
| Kernel load/attach / PnP identity runtime trên VM | **Chưa chạy** |
| Enforce/F1/F2 regression, BitLocker/VHD, paging | **Chưa chạy** |

Driver vẫn là **filesystem minifilter**, không phải USB bus/PnP filter. Vì
vậy “tự phát hiện” ở v0.4 là sau khi Windows xuất hiện **volume có ký tự ổ**,
không phải phát hiện hoặc ngăn mọi thiết bị USB điện tử vừa cắm (ví dụ
thiết bị USB không có filesystem/drive-letter). Muốn quản lý mọi USB khi
device-arrival phải thêm cơ chế PnP device-interface notification/Service
với lifecycle và bảo vệ kernel riêng; không thay trực tiếp bằng poll GUI.
