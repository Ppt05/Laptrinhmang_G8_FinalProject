# Đề tài: Cho người dùng chọn thuật toán mã hóa trong croc (AES, ChaCha20, RSA, … và chế độ không mã hóa)

> Tài liệu cho nhóm 4 người. **Phiên bản 3 (11/12/2026)**: code đã nằm trên nhánh `main` của repo nhóm, đã build và test end-to-end trên 1 máy Windows.
> Repo: <https://github.com/Ppt05/Laptrinhmang_G8_FinalProject> (fork của `github.com/schollz/croc/v11`, gốc ở commit `26fd69c`).
> Báo cáo test chi tiết: [`BAO-CAO-PHAN-B.md`](BAO-CAO-PHAN-B.md).

---

## 0. Tình trạng hiện tại

| Hạng mục | Trạng thái |
|---|---|
| Gói `crypt`: 7 chế độ mã hóa + RSA | ✅ Xong, 8/8 unit test pass, có benchmark |
| Thương lượng cipher giữa 2 bên (`SenderInfo`, cả đường manifest chia gói) | ✅ Xong, đã test end-to-end |
| Flag CLI, lệnh `croc rsa-keygen`, cảnh báo, `--require-encryption` | ✅ Xong, đã test |
| Báo lỗi rõ khi bên kia là croc gốc mà chọn cipher khác mặc định (feature `selectable-cipher-v1`) | ✅ Xong (ý mở rộng #5 cũ) |
| **Build toàn bộ croc** | ✅ Build được trên Windows với Go 1.27.4 |
| **Test end-to-end trên 1 máy (2 tiến trình)** | ✅ 16 kịch bản đều đúng (mục 6.3) |
| Test trên **2 máy thật** | ⏳ Nhóm làm |
| Test **ngắt mạng giữa chừng** (reconnect) | ⏳ Nhóm làm |
| Demo Wireshark, đo hiệu năng end-to-end, slide | ⏳ Nhóm làm (mục 7) |

Lịch sử Git:
- Commit `26fd69c`: croc gốc (để so sánh "trước / sau").
- Commit kế tiếp (`feat: selectable data cipher ...`): toàn bộ thay đổi của nhóm. Xem bằng `git show --stat HEAD~1` hoặc trên GitHub.
- Không còn dùng file `.patch` nữa: code đã có sẵn trong repo, chỉ cần clone về là build được.

---

## 1. Ý tưởng

Thêm `--cipher` để người gửi chọn cách mã hóa **dữ liệu file**:

| `--cipher` | Thuật toán | Mục đích / ý nghĩa khi trình bày |
|---|---|---|
| `aes-256-gcm` *(mặc định)* | AES-256-GCM | Giống croc gốc, tương thích 100% với bản chưa sửa |
| `aes-128-gcm` | AES-128-GCM | So sánh độ dài khóa 128 vs 256 bit |
| `chacha20` | XChaCha20-Poly1305 | Nhanh trên máy **không có** tăng tốc AES phần cứng (điện thoại, máy yếu) |
| `aes-256-ctr-hmac` | AES-CTR + HMAC-SHA256 | Cách "cổ điển" encrypt-then-MAC, **nhóm tự lắp ghép** thay vì dùng AEAD có sẵn |
| `rsa` | RSA-OAEP (trao khóa) + AES-256-GCM (dữ liệu) | Mã hóa lai như TLS/PGP; chỉ người có **khóa bí mật RSA** mới đọc được |
| `xor-demo` | XOR lặp khóa | **Cố tình không an toàn**, để chứng minh "tự chế mã hóa" dễ bị phá |
| `none` | Không mã hóa | LAN tin cậy, file đã mã hóa sẵn, cần tốc độ; và để demo Wireshark. **Chỉ tắt mã hóa nội dung file**, xem mục 12 |

Bí danh được chấp nhận: `aes`, `aes-gcm`, `aes128`, `xchacha20`, `aes-ctr-hmac`, `rsa-oaep`, `xor`, `plain`, `off`… Tên lạ (ví dụ `des`) bị báo lỗi ngay.

## 2. Vì sao đề tài có ý nghĩa (dùng khi thuyết trình)

- **Crypto agility:** thầy nhắc chuyện AI có thể phá các hệ mật mã dựa trên phân tích thừa số. Phần mềm tốt phải **thay được thuật toán mà không viết lại hệ thống**. croc gốc cố định AES-GCM; nhóm làm cho nó "cắm-rút" được.
- **RSA chính là thuật toán dựa trên phân tích thừa số** mà thầy nhắc. Thiết kế của nhóm **trộn khóa RSA với khóa PAKE** → nếu RSA bị phá, dữ liệu vẫn được PAKE + AES bảo vệ; nếu code phrase bị lộ, kẻ tấn công vẫn cần khóa bí mật RSA. Đây là **phòng thủ nhiều lớp (defense in depth)**.
- **Hiệu năng:** có số liệu đo thật cho từng thuật toán (mục 7.2).
- **Kịch bản "gián điệp" của thầy:** hai người trao đổi khóa công khai RSA từ trước; khi gặp ở quán cà phê, chỉ đúng người có khóa bí mật mới mở được file, kể cả khi người khác nghe lén được code phrase.

## 3. croc mã hóa thế nào (cần hiểu trước)

```
Người gửi                    Relay (hoặc LAN)                 Người nhận
   |  1. PAKE (code phrase) ---> khóa chung c.Key (32 byte) <--- |
   |  2. SenderInfo (tên file, NoCompress, Cipher, WrappedKey)   |
   |     -> mã hóa bằng c.Key (AES-GCM), relay không đọc/sửa được |
   |  3. Từng chunk: [nén] -> c.dataAEAD.Seal -> TCP ---------> Open -> [giải nén]
```

`c.dataAEAD` có kiểu `cipher.AEAD` (interface chuẩn của Go). **Mọi cipher của nhóm đều cài đặt interface này**, kể cả `none` và `xor-demo`, nên vòng lặp gửi/nhận chunk (`sendData`, `receiveData`) **không phải sửa một dòng nào**. Đây đúng là điều thầy nói: "thay đổi cách mã hóa độc lập với phần còn lại của code".

## 4. Những gì đã sửa trong code

### 4.1 File mới

**`src/crypt/selectable.go`**: trái tim của đề tài.
- `NormalizeCipher`, `AvailableCiphers`, `IsInsecureCipher`.
- `NewDataCipher(name, pakeKey, sessionKey)` → trả về `cipher.AEAD` theo tên.
- Mỗi cipher có **khóa riêng** dẫn xuất bằng HKDF-SHA256 (`info = "croc data cipher <tên>"`), trừ `aes-256-gcm` dùng thẳng `c.Key` để giữ tương thích với croc gốc.
- `nullAEAD` (none), `xorDemoAEAD`, `ctrHMAC` (AES-CTR + HMAC, so sánh tag bằng `subtle.ConstantTimeCompare` để chống tấn công thời gian).
- RSA: `GenerateRSAKeyFiles`, `LoadRSAPublicKey/PrivateKey` (PEM, PKCS#8 và PKCS#1), `NewSessionKey`, `WrapKeyRSA/UnwrapKeyRSA` (RSA-OAEP-SHA256 có label).

**`src/croc/cipher_select.go`**: thương lượng giữa 2 bên.
- `ValidateCipherOptions`: kiểm tra sớm ở CLI (tên cipher hợp lệ, có `--rsa-pub` khi dùng `rsa`, file khóa đọc được).
- `installSenderDataCipher`: tạo cipher; với `rsa` thì sinh khóa phiên ngẫu nhiên 32 byte, bọc bằng khóa công khai của người nhận. Nếu bên nhận không quảng bá feature `selectable-cipher-v1` (tức là croc gốc) mà người gửi chọn cipher khác mặc định thì dừng với lỗi dễ hiểu.
- `installReceiverDataCipher`: đọc `SenderInfo.Cipher`, mở khóa phiên bằng khóa bí mật (nếu `rsa`), từ chối nếu có `--require-encryption` mà người gửi chọn `none`/`xor-demo`. Người gửi bản croc gốc (không có trường `Cipher`) → tự hiểu là `aes-256-gcm`.

**`src/crypt/selectable_test.go`**: 8 test + 2 benchmark (mục 6.2).

### 4.2 File sửa

| File | Thay đổi |
|---|---|
| `src/croc/croc.go` | Thêm `Cipher`, `RSAPublicKeyFile`, `RSAPrivateKeyFile`, `RequireEncryption` vào `Options`; `Cipher`, `WrappedKey` vào `SenderInfo`; `dataCipher`, `peerSelectableCipher` vào `Client`; gọi `installSenderDataCipher` trong `updateIfSenderChannelSecured` (trước khi gửi `SenderInfo`); gọi `installReceiverDataCipher` trong `processSenderInfo` (lỗi thì báo lại cho người gửi); **bắt buộc hỏi xác nhận + in cảnh báo** khi không mã hóa (kể cả có `--yes`) |
| `src/croc/file_manifest.go` | croc gửi `SenderInfo` theo kiểu **chia nhiều gói** (`fileInfoManifestHeader`) và dựng lại từng trường. Phải thêm `Cipher`/`WrappedKey` vào đây, **nếu không thì cipher bị mất im lặng** → người nhận dùng AES, người gửi dùng cipher khác → lỗi giải mã. Thực tế giữa 2 bản croc mới, đường chia gói này được dùng cho **mọi** lần gửi, nên đây là chỗ sửa bắt buộc. |
| `src/croc/tailcat_negotiation.go` | Thêm `selectable-cipher-v1` vào danh sách feature gửi trong PAKE |
| `src/cli/cli.go` | `--cipher` (env `CROC_CIPHER`), `--rsa-pub` (lệnh `send`); `--rsa-key`, `--require-encryption` (toàn cục, dùng khi nhận); lệnh mới `croc rsa-keygen`; cảnh báo khi gửi không mã hóa; `--cipher` không dùng chung được với `--store` |

### 4.3 An toàn trước tấn công hạ cấp (downgrade)

Lựa chọn cipher nằm trong `SenderInfo`, được mã hóa và xác thực bằng khóa PAKE. Relay ở giữa **không đọc được và không sửa được** để ép hai bên về `none`. Relay có thể xóa feature `selectable-cipher-v1` (gửi rõ trong PAKE), nhưng việc đó chỉ làm người gửi **dừng lại báo lỗi**, không làm hạ cấp mã hóa. Ngoài ra người nhận luôn thấy cảnh báo và phải đồng ý, hoặc tự động từ chối với `--require-encryption`.

### 4.4 Thiết kế RSA (phần thầy dễ hỏi nhất)

**Vì sao không dùng RSA mã hóa thẳng file?** RSA-OAEP 2048 bit chỉ mã hóa được tối đa ~190 byte mỗi lần, và rất chậm (đo trên máy nhóm: bọc + mở 1 khóa 32 byte mất ~2,8 ms). Mã hóa thẳng file 1 GB sẽ cần hàng triệu phép RSA. Vì vậy dùng **mã hóa lai** như TLS/PGP:

```
Người nhận (1 lần, trước đó):  croc rsa-keygen ban-b   -> ban-b.pem (bí mật), ban-b.pub.pem (công khai)
                               gửi ban-b.pub.pem cho người gửi (USB, Zalo, email… không cần bí mật)

Người gửi:   khóa phiên K = 32 byte ngẫu nhiên
             WrappedKey = RSA-OAEP(pub_B, K)         -> gửi trong SenderInfo
Người nhận:  K = RSA-OAEP-Decrypt(priv_B, WrappedKey)
Cả hai:      khóa dữ liệu = HKDF(secret = K, salt = c.Key của PAKE) -> AES-256-GCM
```

Vì khóa dữ liệu phụ thuộc **cả K (RSA) lẫn c.Key (PAKE)**, kẻ tấn công phải phá **cả hai**.

## 5. Cách lấy code, build và dùng

### 5.1 Lấy code và build (làm 1 lần)

Cần **Go 1.27.4 trở lên** (theo `go.mod`). Windows: `winget install GoLang.Go`; macOS: `brew install go`; Linux: tải ở go.dev/dl.

```bash
git clone https://github.com/Ppt05/Laptrinhmang_G8_FinalProject.git
cd Laptrinhmang_G8_FinalProject
go build -o croc-dev .          # Windows: go build -o croc-dev.exe .
./croc-dev --help               # thấy --rsa-key, --require-encryption
./croc-dev send --help          # thấy --cipher, --rsa-pub
```

Lần build đầu sẽ tải thư viện, mất vài phút.

### 5.2 Các lệnh dùng

**Chú ý thứ tự flag:** flag **toàn cục** (`--relay`, `--pass`, `--no-compress`, `--yes`, `--rsa-key`, `--require-encryption`, `--debug`) phải đứng **trước** chữ `send`. Flag riêng của `send` (`--cipher`, `--rsa-pub`, `--code`, `--transport`) đứng **sau** `send`. Viết sai chỗ sẽ báo `flag provided but not defined`.

```bash
# Mặc định (như croc gốc)
./croc-dev send file.zip

# Chọn thuật toán khác
./croc-dev send --cipher chacha20 file.zip
./croc-dev send --cipher aes-256-ctr-hmac file.zip
CROC_CIPHER=aes-128-gcm ./croc-dev send file.zip

# RSA
./croc-dev rsa-keygen ban-b                                      # người nhận; có --bits 2048/3072/4096 (mặc định 3072)
./croc-dev send --cipher rsa --rsa-pub ban-b.pub.pem file.zip    # người gửi
./croc-dev --rsa-key ban-b.pem <code-phrase>                     # người nhận

# Không mã hóa (người gửi thấy cảnh báo, người nhận bị hỏi xác nhận kể cả có --yes)
./croc-dev --no-compress send --cipher none secret.txt
./croc-dev --require-encryption <code-phrase>                    # người nhận từ chối tự động
```

Trên Linux/macOS, croc mới không nhận code phrase trên dòng lệnh khi nhận; dùng `CROC_SECRET=<code-phrase> ./croc-dev` hoặc chạy `./croc-dev` rồi dán code. Trên Windows gõ thẳng code được.

Cảnh báo phía người nhận khi người gửi chọn `none`/`xor-demo`:

```
WARNING: the sender chose cipher "none": file contents are NOT protected on the network.
Accept 'secret.txt' (24 B)? (Y/n)
```

### 5.3 Chạy thử trên 1 máy (3 cửa sổ terminal)

Không cần internet, dùng relay riêng trên máy mình:

```bash
# Cửa sổ 1: relay
./croc-dev --pass abc relay --host 127.0.0.1

# Cửa sổ 2: người gửi
./croc-dev --relay 127.0.0.1:9009 --pass abc send --code 1234-thu-nghiem-ok --transport relay --no-local --cipher chacha20 file.zip

# Cửa sổ 3: người nhận (thư mục khác để khỏi ghi đè file gốc)
./croc-dev --relay 127.0.0.1:9009 --pass abc --out nhan 1234-thu-nghiem-ok
```

Kiểm tra file giống hệt: Windows `certutil -hashfile file.zip SHA256`, Linux/macOS `sha256sum file.zip`.

Mẹo khi test trên Windows: không đặt tên thư mục là `con`, `aux`, `nul`, `prn` (tên dành riêng của Windows, croc sẽ từ chối).

### 5.4 Chạy trên 2 máy cùng mạng LAN

Máy A chạy relay (`--host 0.0.0.0`), mở tường lửa cổng 9009–9013; máy B dùng `--relay <IP máy A>:9009`. Hoặc bỏ `--relay` để dùng relay công cộng của croc (cần internet).

## 6. Kết quả test đã có

### 6.1 Build

`go build` và `go vet ./src/crypt/ ./src/croc/ ./src/cli/` đều OK (Windows 11, Go 1.27.4).

### 6.2 Unit test (`go test ./src/crypt/ -v -run 'Cipher|RSA|Tamper|Wrong|XOR|AES256'`): 8/8 PASS

| Test | Kiểm tra |
|---|---|
| `TestNormalizeCipher` | Tên và bí danh hợp lệ; tên lạ (`des`) báo lỗi |
| `TestRoundTripAllCiphers` | Cả 7 cipher mã hóa → giải mã ra đúng dữ liệu; cipher thật không để lộ chuỗi gốc; `none` thì gửi nguyên văn |
| `TestTamperDetected` | Sửa 1 bit ciphertext → AES/ChaCha/CTR-HMAC/RSA đều phát hiện |
| `TestWrongKeyFails` | Sai khóa PAKE → không giải mã được |
| `TestCiphersUseDifferentKeys` | AES-256 và AES-128 không dùng chung khóa |
| `TestAES256GCMMatchesUpstream` | Mặc định tương thích croc gốc |
| `TestXORDemoLeaksKey` | **Chứng minh** `xor-demo` lộ 8 byte đầu của khóa, vì 8 byte đầu mỗi chunk là offset (đoán được) |
| `TestRSAKeyTransport` | Sinh khóa, bọc/mở khóa phiên, khóa RSA sai thì thất bại, không ghi đè file khóa có sẵn |

`go test ./...`: một số test cũ của croc thất bại trên Windows (danh sách từ bị đổi xuống dòng `\r\n` do git, symlink, installer…). Chạy y hệt trên croc gốc chưa sửa cũng thất bại đúng các test đó, nên **không phải do nhóm sửa**. Trên Linux/macOS nên chạy lại để có kết quả sạch.

### 6.3 End-to-end (1 máy, relay 127.0.0.1)

| # | Kịch bản | Kết quả |
|---|---|---|
| 1–7 | Cả 7 cipher, file 5 MB | ✅ sha256 trùng; `none`/`xor-demo` có cảnh báo + hỏi Y/n |
| 8–9 | Thư mục 180 file + thư mục con, `chacha20` và `rsa` | ✅ |
| 10 | `rsa`, người nhận thiếu `--rsa-key` | ✅ từ chối, báo "receive again with --rsa-key" |
| 11 | `rsa`, người nhận sai khóa bí mật | ✅ từ chối, báo "wrong private key?" |
| 12 | `--require-encryption` + người gửi `none` | ✅ tự động từ chối, người gửi cũng thấy lý do |
| 13 | Bản sửa (mặc định) gửi → croc gốc nhận | ✅ |
| 14 | croc gốc gửi → bản sửa nhận (file và thư mục) | ✅ |
| 15 | Bản sửa `--cipher chacha20` → croc gốc nhận | ✅ báo "the recipient's croc does not support --cipher chacha20" |
| 16 | `--cipher des`; `--cipher rsa` thiếu `--rsa-pub` | ✅ báo lỗi ngay khi chạy lệnh |

### 6.4 Việc test còn lại cho nhóm

- [ ] Lặp lại mục 6.3 trên **2 máy thật** (LAN và qua relay công cộng).
- [ ] **Ngắt mạng giữa chừng** (rút dây / tắt Wi-Fi vài giây) với `--cipher chacha20` và `rsa` → croc tự kết nối lại và vẫn đúng cipher (croc gửi lại `SenderInfo` khi kết nối lại; code đã xử lý nhưng chưa test thật).
- [ ] Thử `--confirm` (so 2 từ xác minh) cùng với `--cipher rsa`.
- [ ] Chạy `go test ./...` trên Linux hoặc macOS.

## 7. Demo và đo đạc (thầy chấm phần này)

### 7.1 Demo Wireshark

1. `secret.txt` chứa `MAT_KHAU_GIAN_DIEP_2026`.
2. Bắt gói bằng Wireshark trên cổng 9009–9013 (relay). Nếu chạy cả 2 bên trên 1 máy Windows, chọn card **Npcap Loopback Adapter** và lọc `tcp.port >= 9009 && tcp.port <= 9013`.
3. `./croc-dev --no-compress send --cipher none secret.txt` → *Follow TCP Stream* → **thấy chuỗi bí mật**. (Phải có `--no-compress`, nếu không dữ liệu bị nén khó nhìn.)
4. `--cipher xor-demo` (cũng `--no-compress`) → không đọc trực tiếp được, nhưng giải thích (và chạy `TestXORDemoLeaksKey`) cho thấy khóa bị lộ → "tự chế mã hóa thì nguy hiểm".
5. `aes-256-gcm`, `chacha20`, `rsa` → chỉ thấy dữ liệu ngẫu nhiên.
6. Demo `--require-encryption` từ chối và demo RSA với **sai khóa bí mật** → không mở được.

### 7.2 Hiệu năng

Micro-benchmark (`go test ./src/crypt/ -run XXX -bench 'DataCiphers|RSAWrap'`, chunk 32 KB, mã hóa + giải mã). Đo ngày 11/12/2026 trên laptop của nhóm, **Intel Core i5-13500H (có AES-NI)**, Windows 11:

| Cipher | Tốc độ |
|---|---|
| none | ~12 400 MB/s (chỉ copy bộ nhớ) |
| aes-128-gcm | ~1 400 MB/s |
| rsa (dữ liệu dùng AES-256-GCM) | ~1 330 MB/s |
| aes-256-gcm | ~1 240 MB/s |
| aes-256-ctr-hmac | ~350 MB/s |
| chacha20 | ~340 MB/s |
| xor-demo | ~120 MB/s (viết ngây thơ, từng byte) |
| RSA-2048 bọc + mở 1 khóa 32 byte | ~2,8 ms/lần (chỉ chạy 1 lần mỗi phiên) |

Số liệu dao động theo nguồn điện (cắm sạc hay pin) và máy đang bận; nên chạy 3 lần lấy trung bình.

Nhận xét để trình bày:
- Trên CPU có AES-NI, AES-GCM nhanh nhất; **chạy lại trên điện thoại / Raspberry Pi / máy cũ** để xem ChaCha20 có vượt AES không, đó là luận điểm chính cho `chacha20`.
- `rsa` nhanh ngang AES vì RSA chỉ dùng 1 lần cho khóa phiên.
- `xor-demo` vừa không an toàn **vừa chậm**: tự chế không có lợi gì.
- Mã hóa nhanh hơn mạng rất nhiều (1 200 MB/s ≫ ~100 MB/s của LAN gigabit) → khi truyền thật, chênh lệch giữa các cipher thường **nhỏ**; hãy đo thật để xác nhận.

Bảng đo end-to-end cho nhóm điền (mỗi ô đo 3–5 lần lấy trung bình, `--no-compress`, trên 2 máy thật):

| Cipher | 100 MB (s) | 1 GB (s) | MB/s | % CPU người gửi |
|---|---|---|---|---|
| none | | | | |
| aes-256-gcm | | | | |
| aes-128-gcm | | | | |
| chacha20 | | | | |
| aes-256-ctr-hmac | | | | |
| rsa | | | | |

Tạo file test: Windows `fsutil file createnew test100mb.bin 104857600` (file toàn số 0, nên phải dùng `--no-compress`); Linux/macOS `head -c 100M /dev/urandom > test100mb.bin`.

## 8. Ý tưởng mở rộng (nếu còn thời gian)

1. **`--cipher auto`**: dùng `golang.org/x/sys/cpu` (`cpu.X86.HasAES`, `cpu.ARM64.HasAES`) → có AES-NI thì AES-GCM, không thì ChaCha20.
2. **`integrity-only`**: không mã hóa nhưng có HMAC từng chunk → nhanh, vẫn chống bị sửa.
3. **Người nhận đề xuất danh sách cipher chấp nhận được** (`--accept-ciphers aes-256-gcm,chacha20`).
4. **Hiển thị cipher trên thanh tiến trình** và lưu lựa chọn với `--remember`.
5. ~~Feature `selectable-cipher-v1`~~ → **đã làm**.

## 9. Phân công (4 người)

| Thành viên | Phụ trách | Đầu ra | Trạng thái |
|---|---|---|---|
| **A – Crypto** | Đọc hiểu `selectable.go`, giải thích được từng cipher, HKDF, encrypt-then-MAC; chạy test + benchmark; làm mở rộng #1 | Trả lời câu hỏi crypto của thầy | ⏳ |
| **B – Giao thức** | Build cho chạy; hiểu `cipher_select.go`, `SenderInfo`, đường manifest chia gói, reconnect; test end-to-end | croc-dev chạy được | ✅ build + test 1 máy xong; còn test 2 máy và reconnect (mục 6.4) |
| **C – CLI & RSA** | Flag, `rsa-keygen`, cảnh báo; kịch bản RSA đầy đủ (sinh khóa, trao khóa công khai, sai khóa); README/`--help` | Demo RSA | ⏳ (code đã có, cần dựng kịch bản demo) |
| **D – Demo & báo cáo** | Wireshark, đo bảng 7.2 trên ≥2 loại máy, slide, sơ đồ luồng, video demo dự phòng | Slide + video | ⏳ |

## 10. Mốc thời gian

Theo lời thầy (buổi 27/11): 2 tuần làm ở nhà → buổi demo có góp ý → 1 tuần sau thuyết trình chính thức. Tức là **demo khoảng giữa tháng 12, thuyết trình khoảng một tuần sau**; nhóm xác nhận ngày chính xác với thầy.

| Giai đoạn | Việc |
|---|---|
| ✅ Đã xong (11/12) | Build, unit test, test end-to-end trên 1 máy |
| Ngay bây giờ | Cả nhóm clone repo, tự build và chạy mục 5.3 trên máy mình |
| Vài ngày tới | Test 2 máy + reconnect (mục 6.4); Wireshark; đo bảng 7.2 |
| Trước demo 2–3 ngày | Chạy thử toàn bộ kịch bản demo, quay video dự phòng |
| Sau buổi demo | Sửa theo góp ý, làm 1 ý mở rộng, hoàn thiện slide |

## 11. Câu hỏi thầy có thể hỏi

- *Relay có ép được về `none` không?* → Không: lựa chọn nằm trong `SenderInfo` đã mã hóa và xác thực bằng khóa PAKE; người nhận còn được cảnh báo/có `--require-encryption`.
- *`none` thì còn gì được bảo vệ?* → Trao đổi khóa PAKE, tên file, metadata vẫn mã hóa. Mất: bí mật nội dung và kiểm tra toàn vẹn từng chunk (hash cả file ở cuối vẫn phát hiện file hỏng).
- *Sao không dùng RSA mã hóa cả file?* → Giới hạn ~190 byte/lần và chậm (~2,8 ms/lần trên máy nhóm) → dùng mã hóa lai (mục 4.4).
- *RSA bị phá bởi phân tích thừa số thì sao?* → Khóa dữ liệu trộn khóa RSA với khóa PAKE; mất RSA vẫn còn PAKE + AES.
- *AES/ChaCha có bị ảnh hưởng bởi phân tích thừa số không?* → Không, đó là mã hóa đối xứng, không dựa trên bài toán đó.
- *Tại sao mỗi cipher một khóa riêng (HKDF)?* → Nguyên tắc không dùng chung một khóa cho nhiều thuật toán; tránh tương tác ngoài ý muốn giữa các thuật toán.
- *Nonce có lặp không?* → Mỗi chunk sinh nonce ngẫu nhiên (`EncryptAEADTo`). AES-GCM nonce 12 byte; XChaCha20 nonce 24 byte; AES-CTR-HMAC IV 16 byte → khi số chunk cực lớn, XChaCha an toàn hơn về mặt trùng nonce.
- *Sao `aes-256-ctr-hmac` chậm hơn GCM?* → Hai lượt xử lý (mã hóa + HMAC) thay vì một mode tích hợp có tăng tốc phần cứng; đây cũng là lý do thế giới chuyển sang AEAD.
- *Tại sao `xor-demo` không an toàn?* → Khóa lặp lại; 8 byte đầu mỗi chunk là offset file đoán được → lộ 8/32 byte khóa ngay lập tức (có test chứng minh).
- *Bên kia dùng croc gốc thì sao?* → Mặc định vẫn chạy bình thường. Chọn cipher khác thì người gửi dừng ngay với thông báo rõ ràng (nhờ feature `selectable-cipher-v1`), không gửi dữ liệu mà bên kia không đọc được.

## 12. Đề xuất (brainstorm): thương lượng cipher ngay trong PAKE + `none` không mã hóa gì cả

> Mục này là **ý tưởng để nhóm thảo luận**, chưa có code. Code hiện tại vẫn làm theo mục 4.

### 12.1 Vấn đề

Với code hiện tại, `--cipher none` **chưa phải "không mã hóa gì"**:

| Thành phần | Hiện tại với `none` |
|---|---|
| Các gói PAKE (trao đổi khóa) | Gửi rõ; bình thường, vì PAKE được thiết kế để nhìn thấy cũng không suy ra được khóa |
| Tin nhắn điều khiển: `SenderInfo`, tên file, kích thước, lựa chọn cipher | **Vẫn mã hóa** AES-GCM bằng khóa PAKE (`message.Encode` → `crypt.Encrypt(b, key)`) |
| Nội dung file | Không mã hóa |

Lý do giữ mã hóa tin nhắn điều khiển: lựa chọn cipher đang nằm trong `SenderInfo`. Nếu `SenderInfo` gửi rõ, relay có thể sửa `"aes-256-gcm"` thành `"none"` (tấn công hạ cấp).

**Lưu ý: croc không dùng HTTPS.** Kết nối tới relay là TCP thuần (cổng 9009+), không TLS, không chứng chỉ. Việc xác thực "đúng người" dựa vào **code phrase** qua PAKE, thay cho chứng chỉ trong HTTPS.

### 12.2 Ý tưởng: gửi loại mã hóa *trước*, ngay trong PAKE, học theo cách croc gửi `--curve`

croc đã làm đúng việc này với đường cong elliptic:

1. Người nhận gửi tên curve **dạng rõ** trong gói PAKE đầu tiên (`Bytes2: []byte(c.Options.Curve)`, tìm `pakeFeatures()` trong `croc.go`).
2. Cả hai bên đưa curve vào **transcript** của PAKE (`pakekey.Context.Curve` → `frame(...)` trong `src/pakekey/pakekey.go`). Khóa phiên và mã xác nhận (`ConfirmationA/B`) đều được tính từ transcript.
3. Relay sửa curve → transcript hai bên khác nhau → **xác nhận PAKE thất bại** → hủy kết nối.

→ Gửi rõ nhưng **không sửa được mà không bị phát hiện**. TLS/HTTPS cũng bảo vệ handshake theo cùng nguyên tắc (thông điệp `Finished`).

### 12.3 Áp dụng cho cipher

```
Người nhận                         Relay                          Người gửi
  | PAKE(Bytes, curve) ------------------------------------------> |
  | <------------------ PAKE(Bytes, salt, Message = "none") ------ |   <- cipher gửi rõ
  | transcript = (..., curve, cipher, ...)    transcript = (..., curve, cipher, ...)
  | PAKEConfirm(tag A) <------------------------------------------> PAKEConfirm(tag B)
  |   nếu relay sửa cipher -> tag sai -> hủy
  | từ đây: cipher = none  =>  MỌI tin nhắn + dữ liệu gửi rõ
```

Các bước sửa (dự kiến):

| # | Việc | Ở đâu |
|---|---|---|
| 1 | Người gửi ghi cipher vào gói PAKE trả lời (trường `Message` hoặc một trường mới) | `croc.go`, chỗ người gửi trả lời PAKE (tìm `TypePAKE` có `Features: c.pakeFeatures()` thứ hai) |
| 2 | Thêm `Cipher string` vào `pakekey.Context` và vào `frame(...)` của transcript | `src/pakekey/pakekey.go` |
| 3 | **Chỉ thêm vào transcript khi khác mặc định** → mặc định vẫn tương thích croc gốc | `pakekey.go` |
| 4 | Thêm hàm `c.controlKey()`: trả `nil` khi `none`, ngược lại trả `c.Key`; thay ~50 chỗ đang dùng `c.Key` để gửi/nhận tin nhắn | 10 file trong `src/croc/` (`croc.go`, `tailcat_negotiation.go`, `staged_transport.go`, `sas.go`, `file_manifest.go`, …) |
| 5 | Cẩn thận các chỗ dùng `c.Key != nil` với nghĩa "đã xác thực xong"; không được đổi thành `nil` | `croc.go` (vd. kiểm tra PAKE trùng), `encryptLocalProbePayload` |
| 6 | Người nhận **không cần flag gì thêm**: biết cipher ngay trong handshake | — |
| 7 | Có thể chuyển **mọi** lựa chọn cipher sang handshake, bỏ `Cipher` khỏi `SenderInfo`. Riêng `rsa` vẫn cần gửi `WrappedKey` trong `SenderInfo` sau khi kết nối an toàn | `cipher_select.go` |

### 12.4 Ba mức để demo Wireshark (nếu làm đề xuất này)

| Chế độ | Tên file / danh sách file | Nội dung file |
|---|---|---|
| `aes-256-gcm` (hoặc cipher khác) | Ẩn | Ẩn |
| `none` theo code hiện tại *(có thể đổi tên thành `data-none`)* | Ẩn | **Thấy** |
| `none` mới, không mã hóa gì | **Thấy** | **Thấy** |

### 12.5 Ưu / nhược điểm để nhóm quyết định

| | Giữ như hiện tại | Làm theo đề xuất |
|---|---|---|
| `none` đúng nghĩa "không mã hóa gì" | ✗ | ✓ |
| Chống relay hạ cấp cipher | ✓ (nhờ `SenderInfo` mã hóa) | ✓ (nhờ transcript PAKE) |
| Người nhận phải thêm flag | Không | Không |
| Tương thích croc gốc ở chế độ mặc định | ✓ (đã test) | ✓ (nếu làm bước 3) |
| Khối lượng code | Đã xong và đã test | Thêm ~50 chỗ sửa ở 10 file + `pakekey` |
| Rủi ro | Thấp | Trung bình: đụng vào handshake, phải test kỹ reconnect, SAS (`--confirm`), tailcat |
| Giá trị khi thuyết trình | Tốt | **Cao hơn**: hiểu và mở rộng được giao thức trao đổi khóa, giống cách TLS bảo vệ handshake |

**Lưu ý bảo mật khi `none` mới bật:** sau handshake, relay đọc được và **sửa được** mọi thứ (tên file, danh sách file, nội dung), không chỉ nhìn thấy. Code phrase chỉ bảo đảm lúc bắt đầu đã kết nối đúng người. Cảnh báo phía người nhận cần nói rõ điều này.

**Câu hỏi cho nhóm:**
- Có làm đề xuất này không, hay giữ phiên bản hiện tại cho chắc và trình bày đề xuất như "hướng phát triển"?
- Nếu làm: giữ cả hai chế độ (`data-none` và `none`) để demo 3 mức, hay chỉ giữ `none` mới?
- Có chuyển hẳn tất cả cipher sang chọn trong handshake (bước 7) không?

## 13. Mẹo dùng AI (thầy khuyến khích)

Đưa cho AI **đúng hàm cần sửa** (ví dụ `processSenderInfo` hoặc `cipher_select.go`) kèm thông báo lỗi build, thay vì cả file `croc.go` hơn 4 200 dòng. Khi thêm trường mới vào giao thức, luôn hỏi: "trường này còn đi qua đường nào khác không?". Chính câu hỏi đó đã phát hiện ra lỗi ở `file_manifest.go`.
