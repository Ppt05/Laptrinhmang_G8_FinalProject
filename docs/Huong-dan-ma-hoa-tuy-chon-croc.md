# Đề tài: Cho người dùng chọn thuật toán mã hóa trong croc (AES, ChaCha20, RSA, … và chế độ không mã hóa)

> Tài liệu định hướng cho nhóm 4 người — **phiên bản 2 (04/12/2026)**: đã có code khởi đầu.
> Code viết trên croc mới nhất (`github.com/schollz/croc/v11`, commit `26fd69c`). Nếu nhóm dùng bản fork cũ hơn, số dòng sẽ khác → tìm theo tên hàm bằng `grep -n`.

---

## 0. Tình trạng hiện tại

| Hạng mục | Trạng thái |
|---|---|
| Gói `crypt`: 7 chế độ mã hóa + RSA | ✅ Xong, **unit test pass**, có benchmark |
| Thương lượng cipher giữa 2 bên (`SenderInfo`) | ✅ Xong, logic đã test riêng |
| Flag CLI, lệnh `croc rsa-keygen`, cảnh báo, `--require-encryption` | ✅ Đã viết |
| **Build toàn bộ croc + test end-to-end trên 2 máy** | ⏳ **Nhóm phải làm** (môi trường soạn code không tải được dependency của croc, nên chưa build trọn vẹn) |
| Demo Wireshark, đo hiệu năng thật, slide | ⏳ Nhóm làm (mục 7) |

File kèm theo:
- `croc-selectable-cipher.patch` — toàn bộ thay đổi (6 file, ~790 dòng).
- `selectable.go`, `selectable_test.go`, `cipher_select.go` — các file mới (để copy tay nếu patch không áp được).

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
| `none` | Không mã hóa | LAN tin cậy, file đã mã hóa sẵn, cần tốc độ; và để demo Wireshark. **Code hiện tại chỉ tắt mã hóa nội dung file**; đề xuất làm `none` thành không mã hóa *gì cả* ở mục 12 |

Bí danh được chấp nhận: `aes`, `aes-gcm`, `aes128`, `xchacha20`, `aes-ctr-hmac`, `rsa-oaep`, `xor`, `plain`, `off`…

## 2. Vì sao đề tài có ý nghĩa (dùng khi thuyết trình)

- **Crypto agility:** thầy nhắc chuyện AI có thể phá các hệ mật mã dựa trên phân tích thừa số. Phần mềm tốt phải **thay được thuật toán mà không viết lại hệ thống**. croc gốc cố định AES-GCM; nhóm làm cho nó "cắm-rút" được.
- **RSA chính là thuật toán dựa trên phân tích thừa số** mà thầy nhắc. Thiết kế của nhóm **trộn khóa RSA với khóa PAKE** → nếu RSA bị phá, dữ liệu vẫn được PAKE + AES bảo vệ; nếu mã code phrase bị lộ, kẻ tấn công vẫn cần khóa bí mật RSA. Đây là **phòng thủ nhiều lớp (defense in depth)**.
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

**`src/crypt/selectable.go`** — trái tim của đề tài:
- `NewDataCipher(name, pakeKey, sessionKey)` → trả về `cipher.AEAD` theo tên.
- Mỗi cipher có **khóa riêng** dẫn xuất bằng HKDF-SHA256 (`info = "croc data cipher <tên>"`), trừ `aes-256-gcm` dùng thẳng `c.Key` để giữ tương thích với croc gốc.
- `nullAEAD` (none), `xorDemoAEAD`, `ctrHMAC` (AES-CTR + HMAC, so sánh tag bằng `subtle.ConstantTimeCompare` để chống tấn công thời gian).
- RSA: `GenerateRSAKeyFiles`, `LoadRSAPublicKey/PrivateKey` (PEM, PKCS#8 và PKCS#1), `WrapKeyRSA/UnwrapKeyRSA` (RSA-OAEP-SHA256 có label).

**`src/croc/cipher_select.go`** — thương lượng giữa 2 bên:
- `ValidateCipherOptions` — kiểm tra sớm ở CLI (tên cipher hợp lệ, có `--rsa-pub` khi dùng `rsa`).
- `installSenderDataCipher` — tạo cipher; với `rsa`: sinh khóa phiên ngẫu nhiên 32 byte, bọc bằng khóa công khai của người nhận.
- `installReceiverDataCipher` — đọc `SenderInfo.Cipher`, mở khóa phiên bằng khóa bí mật (nếu `rsa`), từ chối nếu có `--require-encryption` mà người gửi chọn `none`/`xor-demo`. Người gửi bản croc cũ (không có trường `Cipher`) → tự hiểu là `aes-256-gcm`.

**`src/crypt/selectable_test.go`** — 8 test + 2 benchmark (mục 6).

### 4.2 File sửa

| File | Thay đổi |
|---|---|
| `src/croc/croc.go` | Thêm `Cipher`, `RSAPublicKeyFile`, `RSAPrivateKeyFile`, `RequireEncryption` vào `Options`; `Cipher`, `WrappedKey` vào `SenderInfo`; `dataCipher` vào `Client`; gọi `installSenderDataCipher` trong `updateIfSenderChannelSecured` (trước khi gửi `SenderInfo`); gọi `installReceiverDataCipher` trong `processSenderInfo`; **bắt buộc hỏi xác nhận + in cảnh báo** khi không mã hóa (kể cả có `--yes`) |
| `src/croc/file_manifest.go` | Khi danh sách file lớn, croc gửi `SenderInfo` theo kiểu **chia nhiều gói** (`fileInfoManifestHeader`) và dựng lại từng trường. Phải thêm `Cipher`/`WrappedKey` vào đây, **nếu không thì cipher bị mất im lặng** khi gửi thư mục nhiều file → người nhận dùng AES, người gửi dùng cipher khác → lỗi giải mã. (Bài học "tiếp quản mã nguồn": luôn tìm *mọi* chỗ dữ liệu đi qua.) |
| `src/cli/cli.go` | Flag `--cipher`, `--rsa-pub` (lệnh `send`); `--rsa-key`, `--require-encryption` (toàn cục, dùng khi nhận); lệnh mới `croc rsa-keygen`; cảnh báo khi gửi không mã hóa |

### 4.3 An toàn trước tấn công hạ cấp (downgrade)

Lựa chọn cipher nằm trong `SenderInfo`, được mã hóa và xác thực bằng khóa PAKE. Relay ở giữa **không đọc được và không sửa được** để ép hai bên về `none`. Ngoài ra người nhận luôn thấy cảnh báo và phải đồng ý, hoặc tự động từ chối với `--require-encryption`.

### 4.4 Thiết kế RSA (phần thầy dễ hỏi nhất)

**Vì sao không dùng RSA mã hóa thẳng file?** RSA-OAEP 2048 bit chỉ mã hóa được tối đa ~190 byte mỗi lần, và rất chậm. Benchmark thực tế (mục 7.2): một lần bọc + mở khóa 32 byte mất ~0,85 ms → mã hóa thẳng file 1 GB sẽ cần hàng triệu phép RSA (hàng giờ). Vì vậy dùng **mã hóa lai** như TLS/PGP:

```
Người nhận (1 lần, trước đó):  croc rsa-keygen ban-b   -> ban-b.pem (bí mật), ban-b.pub.pem (công khai)
                               gửi ban-b.pub.pem cho người gửi (USB, Zalo, email… không cần bí mật)

Người gửi:   khóa phiên K = 32 byte ngẫu nhiên
             WrappedKey = RSA-OAEP(pub_B, K)         -> gửi trong SenderInfo
Người nhận:  K = RSA-OAEP-Decrypt(priv_B, WrappedKey)
Cả hai:      khóa dữ liệu = HKDF(secret = K, salt = c.Key của PAKE) -> AES-256-GCM
```

Vì khóa dữ liệu phụ thuộc **cả K (RSA) lẫn c.Key (PAKE)**, kẻ tấn công phải phá **cả hai**.

## 5. Cách dùng

```bash
# Build
go build -o croc-dev .

# Mặc định (như croc gốc)
./croc-dev send file.zip

# Chọn thuật toán khác
./croc-dev send --cipher chacha20 file.zip
./croc-dev send --cipher aes-256-ctr-hmac file.zip
CROC_CIPHER=aes-128-gcm ./croc-dev send file.zip

# RSA
./croc-dev rsa-keygen ban-b                          # người nhận chạy, có --bits 2048/3072/4096
./croc-dev send --cipher rsa --rsa-pub ban-b.pub.pem file.zip   # người gửi
./croc-dev --rsa-key ban-b.pem <code-phrase>         # người nhận

# Không mã hóa (người gửi thấy cảnh báo, người nhận bị hỏi xác nhận)
./croc-dev send --cipher none --no-compress secret.txt
./croc-dev --require-encryption <code-phrase>        # người nhận từ chối tự động
```

Cảnh báo phía người nhận khi người gửi chọn `none`/`xor-demo`:

```
WARNING: the sender chose cipher "none": file contents are NOT protected on the network.
Accept 'secret.txt' (24 B)? (Y/n)
```

## 6. Việc đầu tiên nhóm phải làm: build và kiểm tra

```bash
git clone https://github.com/schollz/croc.git && cd croc
git checkout 26fd69c                       # đúng commit đã viết patch
git checkout -b selectable-cipher
git apply --check croc-selectable-cipher.patch && git apply croc-selectable-cipher.patch
go build -o croc-dev .                     # cần Go 1.27.4 trở lên (theo go.mod)
go vet ./src/crypt/ ./src/croc/ ./src/cli/
go test ./src/crypt/ -v -run 'Cipher|RSA|Tamper|Wrong|XOR|AES256'
go test ./...                              # đảm bảo không làm hỏng test cũ
```

- Nếu nhóm đang dùng **bản fork khác**: copy 3 file mới vào đúng thư mục, rồi sửa tay theo bảng 4.2 (mở file `.patch` ra xem, mỗi chỗ chỉ vài dòng).
- **Chú ý:** phần `crypt` đã chạy test thật; phần nối vào `croc.go`/`cli.go` mới chỉ được kiểm tra logic riêng (chưa build trong toàn bộ croc). Nếu `go build` báo lỗi thì thường là lỗi nhỏ (tên biến, import) — sửa và báo lại cả nhóm.

Test đã có trong `selectable_test.go`:

| Test | Kiểm tra |
|---|---|
| `TestNormalizeCipher` | Tên và bí danh hợp lệ; tên lạ (`des`) báo lỗi |
| `TestRoundTripAllCiphers` | Cả 7 cipher mã hóa → giải mã ra đúng dữ liệu; cipher thật không để lộ chuỗi gốc; `none` thì gửi nguyên văn |
| `TestTamperDetected` | Sửa 1 bit ciphertext → AES/ChaCha/CTR-HMAC/RSA đều phát hiện |
| `TestWrongKeyFails` | Sai khóa PAKE → không giải mã được |
| `TestCiphersUseDifferentKeys` | AES-256 và AES-128 không dùng chung khóa |
| `TestAES256GCMMatchesUpstream` | Mặc định tương thích croc gốc |
| `TestXORDemoLeaksKey` | **Chứng minh** `xor-demo` lộ 8 byte đầu của khóa, vì 8 byte đầu mỗi chunk là offset (đoán được) |
| `TestRSAKeyTransport` | Sinh khóa, bọc/mở khóa phiên, khóa RSA sai thì thất bại |

Việc test còn lại cho nhóm (end-to-end, 2 terminal hoặc 2 máy):
- [ ] Gửi/nhận thành công với cả 7 cipher; `sha256sum` file nhận trùng file gốc.
- [ ] Gửi **thư mục nhiều file** (để đi qua đường manifest chia gói) với `--cipher chacha20`.
- [ ] `--cipher rsa` mà người nhận thiếu `--rsa-key` / dùng sai khóa → báo lỗi rõ ràng.
- [ ] `--require-encryption` + người gửi `none` → bị từ chối.
- [ ] Người gửi bản đã sửa (mặc định) ↔ người nhận croc gốc → vẫn chạy (tương thích ngược).
- [ ] Ngắt mạng giữa chừng → reconnect vẫn đúng cipher (croc gửi lại `SenderInfo` khi kết nối lại).

## 7. Demo và đo đạc (thầy chấm phần này)

### 7.1 Demo Wireshark

1. `secret.txt` chứa `MAT_KHAU_GIAN_DIEP_2026`.
2. Bắt gói bằng Wireshark trên cổng 9009–9013 (relay) hoặc cổng LAN.
3. `--cipher none --no-compress` → *Follow TCP Stream* → **thấy chuỗi bí mật**. (Phải có `--no-compress`, nếu không dữ liệu bị nén khó nhìn.)
4. `--cipher xor-demo --no-compress` → không đọc trực tiếp được, nhưng giải thích (và chạy `TestXORDemoLeaksKey`) cho thấy khóa bị lộ → "tự chế mã hóa thì nguy hiểm".
5. `aes-256-gcm`, `chacha20`, `rsa` → chỉ thấy dữ liệu ngẫu nhiên.
6. Demo `--require-encryption` từ chối và demo RSA với **sai khóa bí mật** → không mở được.

### 7.2 Hiệu năng

Kết quả micro-benchmark (`go test ./src/crypt/ -bench DataCiphers`, chunk 32 KB, mã hóa + giải mã, CPU Xeon 2.3 GHz **có** AES-NI) đo khi soạn code:

| Cipher | Tốc độ |
|---|---|
| none | ~46 700 MB/s (chỉ copy bộ nhớ) |
| aes-128-gcm | ~2 900 MB/s |
| aes-256-gcm | ~2 800 MB/s |
| rsa (dữ liệu dùng AES-256-GCM) | ~2 900 MB/s |
| chacha20 | ~940 MB/s |
| aes-256-ctr-hmac | ~680 MB/s |
| xor-demo | ~180 MB/s (viết ngây thơ, từng byte) |
| RSA bọc + mở 1 khóa 32 byte | ~0,85 ms/lần (chỉ chạy 1 lần mỗi phiên) |

Nhận xét để trình bày:
- Trên CPU có AES-NI, AES-GCM nhanh nhất; **chạy lại trên điện thoại / Raspberry Pi / máy cũ** để xem ChaCha20 có vượt AES không — đó là luận điểm chính cho `chacha20`.
- `rsa` nhanh ngang AES vì RSA chỉ dùng 1 lần cho khóa phiên.
- `xor-demo` vừa không an toàn **vừa chậm** — tự chế không có lợi gì.
- Mã hóa nhanh hơn mạng rất nhiều (2 800 MB/s ≫ 100 MB/s của LAN gigabit) → khi truyền thật, chênh lệch giữa các cipher thường **nhỏ**; hãy đo thật để xác nhận.

Bảng đo end-to-end cho nhóm điền (mỗi ô đo 3–5 lần lấy trung bình, `--no-compress`):

| Cipher | 100 MB (s) | 1 GB (s) | MB/s | % CPU người gửi |
|---|---|---|---|---|
| none | | | | |
| aes-256-gcm | | | | |
| aes-128-gcm | | | | |
| chacha20 | | | | |
| aes-256-ctr-hmac | | | | |
| rsa | | | | |

## 8. Ý tưởng mở rộng (nếu còn thời gian)

1. **`--cipher auto`**: dùng `golang.org/x/sys/cpu` (`cpu.X86.HasAES`, `cpu.ARM64.HasAES`) → có AES-NI thì AES-GCM, không thì ChaCha20.
2. **`integrity-only`**: không mã hóa nhưng có HMAC từng chunk → nhanh, vẫn chống bị sửa.
3. **Người nhận đề xuất danh sách cipher chấp nhận được** (`--accept-ciphers aes-256-gcm,chacha20`).
4. **Hiển thị cipher trên thanh tiến trình** và lưu lựa chọn với `--remember`.
5. Thêm feature `"selectable-cipher-v1"` vào `Features` (như `perFileCompressionFeature`) để báo lỗi dễ hiểu khi bên kia là croc gốc mà bên gửi chọn cipher khác mặc định.

## 9. Phân công (4 người)

| Thành viên | Phụ trách | Đầu ra |
|---|---|---|
| **A – Crypto** | Đọc hiểu `selectable.go`, giải thích được từng cipher, HKDF, encrypt-then-MAC; chạy test + benchmark; làm mở rộng #1 | Trả lời câu hỏi crypto của thầy |
| **B – Giao thức** | Áp patch, **build cho chạy**; hiểu `cipher_select.go`, `SenderInfo`, đường manifest chia gói, reconnect; test end-to-end mục 6 | croc-dev chạy được trên 2 máy |
| **C – CLI & RSA** | Flag, `rsa-keygen`, cảnh báo; kịch bản RSA đầy đủ (sinh khóa, trao khóa công khai, sai khóa); README/`--help` | Demo RSA |
| **D – Demo & báo cáo** | Wireshark, đo bảng 7.2 trên ≥2 loại máy, slide, sơ đồ luồng, video demo dự phòng | Slide + video |

Việc đầu tiên: **B build được trong hôm nay/ngày mai**, cả nhóm mới test song song được.

## 10. Mốc thời gian

Theo lời thầy (buổi 27/11): 2 tuần làm ở nhà → buổi demo có góp ý → 1 tuần sau thuyết trình chính thức. Tức là **demo khoảng giữa tháng 12, thuyết trình khoảng một tuần sau** — nhóm xác nhận ngày chính xác với thầy.

| Giai đoạn | Việc |
|---|---|
| Ngay bây giờ | Áp patch, build, chạy `go test ./src/crypt/` |
| Vài ngày tới | Test end-to-end mục 6; sửa lỗi build nếu có |
| Trước demo 2–3 ngày | Wireshark + đo hiệu năng; chạy thử toàn bộ kịch bản demo |
| Sau buổi demo | Sửa theo góp ý, làm 1 ý mở rộng, hoàn thiện slide |

## 11. Câu hỏi thầy có thể hỏi

- *Relay có ép được về `none` không?* → Không: lựa chọn nằm trong `SenderInfo` đã mã hóa và xác thực bằng khóa PAKE; người nhận còn được cảnh báo/có `--require-encryption`.
- *`none` thì còn gì được bảo vệ?* → Trao đổi khóa PAKE, tên file, metadata vẫn mã hóa. Mất: bí mật nội dung và kiểm tra toàn vẹn từng chunk (hash cả file ở cuối vẫn phát hiện file hỏng).
- *Sao không dùng RSA mã hóa cả file?* → Giới hạn ~190 byte/lần và chậm (~0,85 ms/lần) → dùng mã hóa lai (mục 4.4).
- *RSA bị phá bởi phân tích thừa số thì sao?* → Khóa dữ liệu trộn khóa RSA với khóa PAKE; mất RSA vẫn còn PAKE + AES.
- *AES/ChaCha có bị ảnh hưởng bởi phân tích thừa số không?* → Không, đó là mã hóa đối xứng, không dựa trên bài toán đó.
- *Tại sao mỗi cipher một khóa riêng (HKDF)?* → Nguyên tắc không dùng chung một khóa cho nhiều thuật toán; tránh tương tác ngoài ý muốn giữa các thuật toán.
- *Nonce có lặp không?* → Mỗi chunk sinh nonce ngẫu nhiên (`EncryptAEADTo`). AES-GCM nonce 12 byte; XChaCha20 nonce 24 byte → khi số chunk cực lớn, XChaCha an toàn hơn về mặt trùng nonce.
- *Sao `aes-256-ctr-hmac` chậm hơn GCM?* → Hai lượt xử lý (mã hóa + HMAC) thay vì một mode tích hợp có tăng tốc phần cứng; đây cũng là lý do thế giới chuyển sang AEAD.
- *Tại sao `xor-demo` không an toàn?* → Khóa lặp lại; 8 byte đầu mỗi chunk là offset file đoán được → lộ 8/32 byte khóa ngay lập tức (có test chứng minh).

## 12. Đề xuất (brainstorm): thương lượng cipher ngay trong PAKE + `none` không mã hóa gì cả

> Mục này là **ý tưởng để nhóm thảo luận**, chưa có code. Code hiện tại vẫn làm theo mục 4.

### 12.1 Vấn đề

Với code hiện tại, `--cipher none` **chưa phải "không mã hóa gì"**:

| Thành phần | Hiện tại với `none` |
|---|---|
| Các gói PAKE (trao đổi khóa) | Gửi rõ — bình thường, vì PAKE được thiết kế để nhìn thấy cũng không suy ra được khóa |
| Tin nhắn điều khiển: `SenderInfo`, tên file, kích thước, lựa chọn cipher | **Vẫn mã hóa** AES-GCM bằng khóa PAKE (`message.Encode` → `crypt.Encrypt(b, key)`) |
| Nội dung file | Không mã hóa |

Lý do giữ mã hóa tin nhắn điều khiển: lựa chọn cipher đang nằm trong `SenderInfo`. Nếu `SenderInfo` gửi rõ, relay có thể sửa `"aes-256-gcm"` thành `"none"` (tấn công hạ cấp).

**Lưu ý: croc không dùng HTTPS.** Kết nối tới relay là TCP thuần (cổng 9009+), không TLS, không chứng chỉ, không chữ ký. Việc xác thực "đúng người" dựa vào **code phrase** qua PAKE, thay cho chứng chỉ trong HTTPS.

### 12.2 Ý tưởng: gửi loại mã hóa *trước*, ngay trong PAKE — học theo cách croc gửi `--curve`

croc đã làm đúng việc này với đường cong elliptic:

1. Người nhận gửi tên curve **dạng rõ** trong gói PAKE đầu tiên (`Bytes2: []byte(c.Options.Curve)`, hàm khởi tạo ở ~dòng 2411 `croc.go`).
2. Cả hai bên đưa curve vào **transcript** của PAKE (`pakekey.Context.Curve` → `frame(...)` trong `src/pakekey/pakekey.go` ~dòng 99). Khóa phiên và mã xác nhận (`ConfirmationA/B`) đều được tính từ transcript.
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
| 1 | Người gửi ghi cipher vào gói PAKE trả lời (trường `Message` hoặc một trường mới) | `croc.go`, chỗ người gửi trả lời PAKE (~dòng 2990–3005) |
| 2 | Thêm `Cipher string` vào `pakekey.Context` và vào `frame(...)` của transcript | `src/pakekey/pakekey.go` |
| 3 | **Chỉ thêm vào transcript khi khác mặc định** → mặc định vẫn tương thích croc gốc | `pakekey.go` |
| 4 | Thêm hàm `c.controlKey()`: trả `nil` khi `none`, ngược lại trả `c.Key`; thay ~50 chỗ đang dùng `c.Key` để gửi/nhận tin nhắn | 10 file trong `src/croc/` (`croc.go`, `tailcat_negotiation.go`, `staged_transport.go`, `sas.go`, `file_manifest.go`, …) |
| 5 | Cẩn thận các chỗ dùng `c.Key != nil` với nghĩa "đã xác thực xong" — không được đổi thành `nil` | `croc.go` (vd. kiểm tra PAKE trùng), `encryptLocalProbePayload` |
| 6 | Người nhận **không cần flag gì thêm**: biết cipher ngay trong handshake | — |
| 7 | Có thể chuyển **mọi** lựa chọn cipher sang handshake, bỏ `Cipher` khỏi `SenderInfo`. Riêng `rsa` vẫn cần gửi `WrappedKey` (khóa phiên đã bọc) trong `SenderInfo` sau khi kết nối an toàn | `cipher_select.go` |

### 12.4 Ba mức để demo Wireshark (nếu làm đề xuất này)

| Chế độ | Tên file / danh sách file | Nội dung file |
|---|---|---|
| `aes-256-gcm` (hoặc cipher khác) | Ẩn | Ẩn |
| `none` theo code hiện tại *(có thể đổi tên thành `data-none`)* | Ẩn | **Thấy** |
| `none` mới — không mã hóa gì | **Thấy** | **Thấy** |

### 12.5 Ưu / nhược điểm để nhóm quyết định

| | Giữ như hiện tại | Làm theo đề xuất |
|---|---|---|
| `none` đúng nghĩa "không mã hóa gì" | ✗ | ✓ |
| Chống relay hạ cấp cipher | ✓ (nhờ `SenderInfo` mã hóa) | ✓ (nhờ transcript PAKE) |
| Người nhận phải thêm flag | Không | Không |
| Tương thích croc gốc ở chế độ mặc định | ✓ | ✓ (nếu làm bước 3) |
| Khối lượng code | Đã xong | Thêm ~50 chỗ sửa ở 10 file + `pakekey` |
| Rủi ro | Thấp | Trung bình — đụng vào handshake, phải test kỹ reconnect, SAS (`--confirm`), tailcat |
| Giá trị khi thuyết trình | Tốt | **Cao hơn**: hiểu và mở rộng được giao thức trao đổi khóa, giống cách TLS bảo vệ handshake |

**Lưu ý bảo mật khi `none` mới bật:** sau handshake, relay đọc được và **sửa được** mọi thứ (tên file, danh sách file, nội dung), không chỉ nhìn thấy. Code phrase chỉ bảo đảm lúc bắt đầu đã kết nối đúng người. Cảnh báo phía người nhận cần nói rõ điều này.

**Câu hỏi cho nhóm:**
- Có làm đề xuất này không, hay giữ phiên bản hiện tại cho chắc và trình bày đề xuất như "hướng phát triển"?
- Nếu làm: giữ cả hai chế độ (`data-none` và `none`) để demo 3 mức, hay chỉ giữ `none` mới?
- Có chuyển hẳn tất cả cipher sang chọn trong handshake (bước 7) không?

## 13. Mẹo dùng AI (thầy khuyến khích)

Đưa cho AI **đúng hàm cần sửa** (ví dụ `processSenderInfo` hoặc `cipher_select.go`) kèm thông báo lỗi build, thay vì cả file `croc.go` hơn 4 200 dòng. Khi thêm trường mới vào giao thức, luôn hỏi: "trường này còn đi qua đường nào khác không?" — chính câu hỏi đó đã phát hiện ra lỗi ở `file_manifest.go`.
