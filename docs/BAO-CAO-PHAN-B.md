# Báo cáo phần B: build và test croc có chọn thuật toán mã hóa

Ngày test: 11/12/2026. Máy: Windows 11, Go 1.27.4, test trên 1 máy (relay chạy ở 127.0.0.1:9109, người gửi và người nhận là 2 tiến trình riêng).

## 1. Mã nguồn

- Fork từ `github.com/schollz/croc/v11`, commit `26fd69c` (nhánh `main` của repo này trỏ đúng commit đó).
- Toàn bộ thay đổi nằm trên nhánh **`selectable-cipher`**.
- File `.patch` gốc không có trong thư mục, nên code được viết lại theo đúng mô tả của file hướng dẫn (mục 4).

| File | Nội dung |
|---|---|
| `src/crypt/selectable.go` (mới) | 7 cipher, đều cài `cipher.AEAD`; khóa riêng từng cipher bằng HKDF-SHA256; RSA-OAEP-SHA256 để bọc khóa phiên |
| `src/crypt/selectable_test.go` (mới) | 8 test + 2 benchmark như bảng mục 6 của hướng dẫn |
| `src/croc/cipher_select.go` (mới) | `ValidateCipherOptions`, `installSenderDataCipher`, `installReceiverDataCipher` |
| `src/croc/croc.go` | Trường mới trong `Options`, `SenderInfo`, `Client`; gọi 2 hàm trên; cảnh báo + bắt buộc hỏi khi `none`/`xor-demo` (kể cả có `--yes`) |
| `src/croc/file_manifest.go` | Thêm `Cipher`, `WrappedKey` vào header manifest chia gói (lỗi "mất cipher im lặng") |
| `src/croc/tailcat_negotiation.go` | Thêm feature `selectable-cipher-v1` (ý mở rộng #5): gửi cipher khác mặc định cho croc gốc thì báo lỗi rõ ràng thay vì lỗi giải mã |
| `src/cli/cli.go` | `--cipher` (env `CROC_CIPHER`), `--rsa-pub`, `--rsa-key`, `--require-encryption`, lệnh `croc rsa-keygen` |

## 2. Build

```
go build -o croc-dev.exe .     -> OK
go vet ./src/crypt/ ./src/croc/ ./src/cli/   -> OK
```

## 3. Unit test gói crypt: 8/8 PASS

TestNormalizeCipher, TestRoundTripAllCiphers, TestTamperDetected, TestWrongKeyFails, TestCiphersUseDifferentKeys, TestAES256GCMMatchesUpstream, TestXORDemoLeaksKey, TestRSAKeyTransport.

## 4. `go test ./...` (không làm hỏng test cũ)

Có một số test cũ thất bại trên Windows (ví dụ danh sách từ bị đổi xuống dòng `\r\n` do git `autocrlf`, test symlink, test installer). Chạy cùng các test đó trên **croc gốc chưa sửa** cũng thất bại y hệt, nên đó là lỗi có sẵn của môi trường Windows, không phải do nhóm. Khi test, phát hiện và đã sửa 1 lỗi do code mới gây ra (người nhận cố gửi thông báo lỗi khi chưa có kết nối, trong unit test cũ).

## 5. Test end-to-end (2 tiến trình trên 1 máy)

| # | Kịch bản | Kết quả |
|---|---|---|
| 1 | `aes-256-gcm` (mặc định), file 5 MB | ✅ sha256 trùng |
| 2 | `aes-128-gcm` | ✅ |
| 3 | `chacha20` | ✅ |
| 4 | `aes-256-ctr-hmac` | ✅ |
| 5 | `rsa` (`rsa-keygen`, `--rsa-pub` / `--rsa-key`) | ✅ |
| 6 | `xor-demo` | ✅ người nhận thấy WARNING và bị hỏi Y/n dù có `--yes` |
| 7 | `none` | ✅ như trên |
| 8 | Thư mục 180 file + thư mục con, `--cipher chacha20` (đi qua đường manifest chia gói) | ✅ |
| 9 | Thư mục 180 file, `--cipher rsa` | ✅ |
| 10 | `rsa` mà người nhận không có `--rsa-key` | ✅ từ chối, báo "receive again with --rsa-key" |
| 11 | `rsa` mà người nhận dùng sai khóa bí mật | ✅ từ chối, báo "wrong private key?" |
| 12 | `--require-encryption` + người gửi `none` | ✅ tự động từ chối |
| 13 | Bản sửa (mặc định) gửi -> croc gốc nhận | ✅ tương thích ngược |
| 14 | croc gốc gửi -> bản sửa nhận (file và thư mục) | ✅ |
| 15 | Bản sửa `--cipher chacha20` gửi -> croc gốc nhận | ✅ báo lỗi rõ: "the recipient's croc does not support --cipher chacha20" |
| 16 | `--cipher des` / `--cipher rsa` thiếu `--rsa-pub` | ✅ báo lỗi ngay khi chạy lệnh |

Chưa test: ngắt mạng giữa chừng để kiểm tra reconnect, và test thật trên 2 máy khác nhau.

## 6. Lưu ý khi dùng (sửa lại so với hướng dẫn)

- `--no-compress` là flag **toàn cục**, phải đặt **trước** chữ `send`:
  `croc-dev --no-compress send --cipher none secret.txt` (viết `send --cipher none --no-compress` sẽ báo lỗi "flag provided but not defined").
- Lệnh test mẫu trên 1 máy:

```
croc-dev --pass abc relay --host 127.0.0.1                                   (cửa sổ 1)
croc-dev --relay 127.0.0.1:9009 --pass abc send --code 1234-thu-nghiem-ok --transport relay --no-local --cipher chacha20 file.zip   (cửa sổ 2)
croc-dev --relay 127.0.0.1:9009 --pass abc 1234-thu-nghiem-ok              (cửa sổ 3)
```
