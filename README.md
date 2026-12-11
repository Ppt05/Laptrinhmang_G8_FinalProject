# croc + chọn thuật toán mã hóa (Nhóm 8, Lập trình mạng)

Đồ án cuối kỳ môn **Lập trình mạng**, nhóm G8.

Nhóm lấy mã nguồn mở [croc](https://github.com/schollz/croc), một công cụ gửi file giữa hai máy tính có mã hóa đầu-cuối, rồi thêm tính năng **cho người gửi tự chọn thuật toán mã hóa** bằng tham số `--cipher`. croc gốc chỉ dùng cố định AES-256-GCM.

Đây là bản fork từ `github.com/schollz/croc/v11` ở commit `26fd69c`. Commit đó là bản gốc để so sánh "trước / sau"; các commit sau là phần nhóm làm.

## Tính năng nhóm thêm vào

| `--cipher` | Thuật toán | Dùng để làm gì |
|---|---|---|
| `aes-256-gcm` *(mặc định)* | AES-256-GCM | Giống croc gốc, gửi/nhận được với croc chưa sửa |
| `aes-128-gcm` | AES-128-GCM | So sánh khóa 128 bit và 256 bit |
| `chacha20` | XChaCha20-Poly1305 | Nhanh trên máy không có tăng tốc AES (điện thoại, máy yếu) |
| `aes-256-ctr-hmac` | AES-CTR + HMAC-SHA256 | Nhóm tự ghép kiểu "mã hóa rồi xác thực" (encrypt-then-MAC) |
| `rsa` | RSA-OAEP + AES-256-GCM | Mã hóa lai như TLS/PGP: chỉ người có khóa bí mật RSA mới mở được file |
| `xor-demo` | XOR lặp khóa | **Cố tình không an toàn**, để chứng minh tự chế mã hóa dễ bị phá |
| `none` | Không mã hóa nội dung file | Để so sánh tốc độ và demo bằng Wireshark |

Ngoài ra:
- `croc rsa-keygen <tên>`: tạo cặp khóa RSA (`<tên>.pem` giữ bí mật, `<tên>.pub.pem` đưa cho người gửi).
- `--require-encryption`: người nhận tự động từ chối nếu người gửi chọn `none` hoặc `xor-demo`.
- Khi người gửi chọn `none`/`xor-demo`, người nhận luôn thấy **cảnh báo** và phải bấm đồng ý, kể cả khi có `--yes`.
- Lựa chọn thuật toán được gửi trong gói tin đã mã hóa bằng khóa PAKE, nên relay ở giữa **không đọc được và không sửa được** để ép hai bên về `none`.
- Nếu bên kia dùng croc gốc mà người gửi chọn thuật toán khác mặc định, chương trình báo lỗi rõ ràng thay vì gửi dữ liệu mà bên kia không đọc được.

## Build

Cần **Go 1.27.4 trở lên**. Windows: `winget install GoLang.Go`; macOS: `brew install go`; Linux: tải ở <https://go.dev/dl>.

```bash
git clone https://github.com/Ppt05/Laptrinhmang_G8_FinalProject.git
cd Laptrinhmang_G8_FinalProject
go build -o croc-dev .          # Windows: go build -o croc-dev.exe .
```

Lần build đầu sẽ tải thư viện, mất vài phút.

## Cách dùng

Flag **toàn cục** (`--relay`, `--pass`, `--no-compress`, `--yes`, `--rsa-key`, `--require-encryption`) đặt **trước** chữ `send`. Flag của `send` (`--cipher`, `--rsa-pub`, `--code`) đặt **sau** `send`.

```bash
# Gửi với thuật toán tự chọn
./croc-dev send --cipher chacha20 file.zip

# RSA
./croc-dev rsa-keygen ban-b                                      # người nhận tạo khóa
./croc-dev send --cipher rsa --rsa-pub ban-b.pub.pem file.zip    # người gửi
./croc-dev --rsa-key ban-b.pem <code-phrase>                     # người nhận

# Không mã hóa (dùng cho demo Wireshark)
./croc-dev --no-compress send --cipher none secret.txt
./croc-dev --require-encryption <code-phrase>                    # người nhận từ chối
```

Trên Linux/macOS, khi nhận hãy dùng `CROC_SECRET=<code-phrase> ./croc-dev` thay vì gõ code trên dòng lệnh.

### Chạy thử trên 1 máy (3 cửa sổ terminal, không cần internet)

```bash
./croc-dev --pass abc relay --host 127.0.0.1                                                                     # cửa sổ 1: relay
./croc-dev --relay 127.0.0.1:9009 --pass abc send --code 1234-thu-nghiem-ok --transport relay --no-local --cipher chacha20 file.zip   # cửa sổ 2: gửi
./croc-dev --relay 127.0.0.1:9009 --pass abc --out nhan 1234-thu-nghiem-ok                                       # cửa sổ 3: nhận
```

## Test

```bash
go test ./src/crypt/ -v -run 'Cipher|RSA|Tamper|Wrong|XOR|AES256'     # 8 unit test
go test ./src/crypt/ -run XXX -bench 'DataCiphers|RSAWrap'             # đo tốc độ
```

Kết quả hiện tại: 8/8 unit test qua; 16 kịch bản gửi/nhận trên 1 máy Windows đều đúng (cả 7 thuật toán, gửi thư mục, RSA sai khóa, `--require-encryption`, gửi qua lại với croc gốc). Chi tiết trong [docs/BAO-CAO-PHAN-B.md](docs/BAO-CAO-PHAN-B.md).

## Code nằm ở đâu

| File | Nội dung |
|---|---|
| [`src/crypt/selectable.go`](src/crypt/selectable.go) | 7 thuật toán, tạo khóa riêng cho từng thuật toán (HKDF), RSA |
| [`src/crypt/selectable_test.go`](src/crypt/selectable_test.go) | Unit test và benchmark |
| [`src/croc/cipher_select.go`](src/croc/cipher_select.go) | Thương lượng thuật toán giữa người gửi và người nhận |
| `src/croc/croc.go`, `src/croc/file_manifest.go`, `src/croc/tailcat_negotiation.go` | Nối tính năng vào luồng gửi/nhận của croc |
| `src/cli/cli.go` | Các flag mới và lệnh `rsa-keygen` |

Xem toàn bộ thay đổi so với croc gốc: `git diff 26fd69c HEAD -- src`.

## Phân công

| Thành viên | Phụ trách |
|---|---|
| A – Crypto | Giải thích các thuật toán, HKDF, encrypt-then-MAC; chạy test và benchmark |
| B – Giao thức | Build, thương lượng thuật toán qua `SenderInfo`, test end-to-end |
| C – CLI & RSA | Flag, `rsa-keygen`, cảnh báo; kịch bản demo RSA |
| D – Demo & báo cáo | Wireshark, đo hiệu năng, slide, video demo |

## Tài liệu

- [Hướng dẫn chi tiết cho nhóm](docs/Huong-dan-ma-hoa-tuy-chon-croc.md): thiết kế, việc còn lại, câu hỏi thầy có thể hỏi.
- [Báo cáo build và test (phần B)](docs/BAO-CAO-PHAN-B.md).
- [README gốc của croc](docs/README-croc-goc.md).

## Giấy phép

croc là phần mềm mã nguồn mở của tác giả schollz (Zack), giấy phép MIT (xem [LICENSE](LICENSE)). Phần thêm của nhóm dùng cùng giấy phép.
