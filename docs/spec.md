# Coloa DLP: spec phiên bản 1

Trạng thái: đã làm xong bản 1.

Coloa DLP là agent chống lộ dữ liệu cho Linux. Agent quét nội dung file, gắn nhãn mức độ nhạy cảm, rồi dùng eBPF LSM để chặn chương trình không được phép đọc file nhạy cảm.

## 1. Phạm vi

**Có trong bản 1:**

- Quét và phân loại file text, `docx`, `xlsx`, `pptx`.
- Lưu nhãn ngay trên file bằng xattr.
- Chặn hoặc ghi log khi một chương trình mở file nhạy cảm để đọc.
- Theo dõi file mới và file vừa sửa để quét lại.
- Log sự kiện và công cụ dòng lệnh.

**Chưa có trong bản 1:** USB, network, clipboard, PDF, OCR, giao diện đồ hoạ, máy chủ quản lý tập trung. Mục 11 ghi thứ tự làm tiếp.

## 2. Mô hình đe doạ

| Đối tượng | Bản 1 có chống không |
|---|---|
| Người dùng thường vô ý mở file nhạy cảm bằng chương trình không được phép | Có |
| Người dùng thường cố ý copy file bằng `cp`, `curl`, `python`… | Có |
| Malware chạy bằng quyền người dùng thường | Có, trong giới hạn ở mục 10 |
| Người có quyền root | Không. Root tắt được agent |
| Người cầm ổ đĩa sang máy khác | Không. Cần mã hoá ổ đĩa |
| Chụp màn hình, chụp ảnh bằng điện thoại | Không |

## 3. Mức nhãn

| Mức | Ý nghĩa | Hành động mặc định |
|---|---|---|
| `public` | Đã quét, không có gì nhạy cảm | `allow` |
| `internal` | Chỉ dùng trong nội bộ | `allow` |
| `confidential` | Có dữ liệu cá nhân hoặc tài chính | `audit` |
| `secret` | Có khoá, token hoặc dữ liệu cá nhân số lượng lớn | `block` |

- `allow`: cho đọc, không ghi log.
- `audit`: cho đọc, có ghi log.
- `block`: chỉ chương trình trong `allowed_programs` được đọc. Chương trình khác nhận lỗi `EPERM`, và có ghi log.

File chưa có nhãn thì được đọc bình thường.

## 4. Nhãn trên file

Nhãn nằm trong xattr `security.bpf.coloa`.

- Namespace `security.*` chỉ cho process có `CAP_SYS_ADMIN` ghi. Người dùng thường không sửa hay xoá được nhãn, nên không cần chữ ký.
- Chương trình eBPF đọc thẳng nhãn từ file bằng kfunc `bpf_get_file_xattr`. Không cần giữ một bảng inode trong BPF map và đồng bộ với đĩa.

Giá trị dài 24 byte, số nguyên theo little-endian:

| Byte | Nội dung |
|---|---|
| 0 | Phiên bản định dạng, hiện là 1 |
| 1 | Mức: 0 `public`, 1 `internal`, 2 `confidential`, 3 `secret` |
| 2 | Nguồn: 0 tự động, 1 gắn tay |
| 3 | Để dành, luôn là 0 |
| 4–7 | Mã của bộ luật đã dùng để quét |
| 8–15 | `mtime` của file lúc quét, tính bằng nano giây |
| 16–23 | Kích thước file lúc quét |

Giá trị không đúng bảng này là nhãn sai định dạng, kể cả khi chỉ byte 3 khác 0.

**Quy tắc cập nhật nhãn:**

- Quét tự động chỉ được nâng mức, không được hạ mức.
- Nhãn gắn tay không bị quét tự động thay đổi.
- Chỉ root được hạ mức, bằng `coloa label`.
- File được quét lại khi `mtime`, kích thước hoặc mã bộ luật khác với giá trị trong nhãn. File đã là `secret` thì không cần quét lại, vì không còn mức nào cao hơn.
- Mã bộ luật bằng 0 trong nhãn tự động nghĩa là lần quét tới được thay hẳn nhãn này, kể cả hạ mức. `coloa label --auto` dùng cách này, nên file vẫn giữ mức cũ trong lúc chờ quét.

**Hệ thống file hỗ trợ:** ext4, xfs, btrfs. Thư mục nằm trên hệ thống file khác, hoặc nằm trong một subvolume của btrfs, thì daemon báo lỗi rõ ràng và bỏ qua. Nếu không còn thư mục nào quét được thì daemon không khởi động.

## 5. Kiến trúc

```
        sửa/tạo file                        mở file để đọc
             |                                    |
         fanotify                          LSM hook file_open
             |                                    |
             v                                    v
   coload (root) ---- fd ----> coloa-worker   eBPF đọc nhãn từ xattr,
      |     ^                  (không quyền,   tra policy, cho hoặc chặn
      |     |                   bị sandbox)       |
      |     +--- mức nhãn --------+               |
      |                                           |
      +--> ghi nhãn vào xattr                     |
      +<----------- ring buffer: sự kiện ---------+
      +--> /var/log/coloa/events.jsonl
```

| Thành phần | Vai trò |
|---|---|
| `bpf/` | Chương trình eBPF viết bằng C, dùng CO-RE |
| `crates/coloa-common` | Mức nhãn, định dạng xattr, đọc cấu hình |
| `crates/coloa-scan` | Thư viện trích text và nhận diện, kèm binary `coloa-worker` |
| `crates/coload` | Daemon: nạp eBPF, theo dõi file, gọi worker, ghi nhãn, ghi log |
| `crates/coloa` | Công cụ dòng lệnh |
| `packaging/` | Cấu hình mặc định, systemd unit, khai báo user `coloa` |
| `tests/vm/` | Test end-to-end trong máy ảo |

**Ba quyết định thiết kế chính:**

1. **Worker tách riêng và không có quyền.** File cần quét là dữ liệu không tin cậy, nên không phân tích trong process root. Daemon mở file rồi chỉ chuyển fd cho worker. Worker chạy bằng user `coloa`, bị giới hạn bằng seccomp và tối đa 1 GiB bộ nhớ. Worker không mở được file khác, không chạy được chương trình khác và không dùng được network.
2. **Dùng `libbpf-rs` để nạp eBPF.** Thư viện này dựa trên libbpf, vốn hỗ trợ CO-RE và kfunc.
3. **Không có socket điều khiển.** CLI đọc trạng thái từ `/run/coloa/status.json`, ghi nhãn trực tiếp bằng quyền root, và nạp lại cấu hình bằng `systemctl reload coload`. Ít bề mặt tấn công hơn.

## 6. Chặn trong kernel

| Hook | Việc cần làm |
|---|---|
| `file_open` (sleepable) | Nếu file thường được mở để đọc, đọc nhãn rồi áp dụng policy |
| `ptrace_access_check` | Không cho process không phải root gắn vào chương trình trong `allowed_programs` |
| `mmap_file` | Chương trình trong `allowed_programs` chỉ được nạp mã từ file thuộc root, người khác không ghi được, và không nằm trên mount `nosuid`. Quy tắc này chặn `LD_PRELOAD` |

`file_open` có thể ngủ giữa chừng, nên vùng nhớ để đọc nhãn phải riêng cho từng task (task storage). Dùng biến toàn cục hay per-CPU thì hai task có thể ghi đè nhãn của nhau.

Kernel gọi `ptrace_access_check` khi đang giữ spinlock `task_lock`. Hook này không được gọi hàm nào lấy lại khoá đó, ví dụ `bpf_get_task_exe_file`, vì sẽ làm treo cả máy.

**Nhận diện chương trình được phép:**

- So theo inode của file thực thi, không so theo tên process. Daemon giữ file đó mở và đánh dấu inode trong BPF map loại `INODE_STORAGE`. Không dùng cặp device và inode number, vì trên btrfs số device mà chương trình nhìn thấy khác với số trong kernel.
- File thực thi và mọi thư mục cha phải thuộc root, và người khác không ghi được. Không đạt thì daemon từ chối mục đó và ghi lỗi.
- Daemon cảnh báo nếu danh sách có shell hoặc trình thông dịch như `bash`, `python3`, `perl`.
- Daemon tìm lại các chương trình này 2 giây một lần, vì khi nâng cấp thì file được thay bằng file mới.
- Process đang bị ptrace thì không được coi là chương trình được phép.

**Policy áp dụng cho mọi uid, kể cả root.** Chỉ process `coload` được miễn. Worker không cần, vì nó nhận file đã mở sẵn.

**Khi có lỗi:**

| Tình huống | Kết quả |
|---|---|
| File không có nhãn, hoặc hệ thống file không hỗ trợ xattr | Cho đọc |
| Nhãn sai định dạng hoặc phiên bản lạ | Coi là `secret`, có ghi log |
| Lỗi khác khi đọc xattr | Từ chối trong chế độ `enforce`, có ghi log |
| Daemon bị crash | eBPF được pin ở `/sys/fs/bpf/coloa`, nên vẫn chặn theo policy cuối cùng. Daemon mới gắn chương trình mới trước rồi mới gỡ chương trình cũ, nên không có khoảng hở |
| `systemctl stop coload` | Gỡ eBPF, ngừng chặn |
| Ring buffer đầy | Vẫn chặn. Số sự kiện bị mất được đếm và hiện ở `coloa status` |

## 7. Quét nội dung

**Bộ nhận diện có sẵn:**

| Loại | Cách kiểm tra | Mức |
|---|---|---|
| Private key dạng PEM | Có đủ dòng mở đầu, dòng kết thúc và ít nhất một dòng base64 dài từ 40 ký tự ở giữa | `secret` |
| Token: AWS access key, GitHub token | Đúng tiền tố, độ dài và bộ ký tự | `secret` |
| Số thẻ thanh toán | Đúng đầu số và độ dài của Visa, Mastercard, American Express, JCB, Discover, UnionPay hoặc Napas, và qua được Luhn | `confidential`; từ 20 số khác nhau trở lên là `secret` |
| Số CCCD | 12 chữ số, 3 số đầu trong khoảng 001–096, số thứ tư từ 0 đến 3, và có từ khoá ngữ cảnh trong 80 ký tự xung quanh. Khi một số đã có từ khoá thì mọi số hợp lệ khác trong file cũng được tính, vì trong danh sách từ khoá chỉ có ở tiêu đề | `confidential`; từ 20 số khác nhau trở lên là `secret` |

Quản trị viên thêm được luật riêng bằng regex trong file cấu hình. Mức của file là mức cao nhất trong các luật khớp. File không khớp luật nào được gắn `public`.

**Giới hạn cho mỗi file:**

- Kích thước tối đa 64 MiB.
- Tổng dữ liệu sau giải nén tối đa 256 MiB.
- Thời gian quét tối đa 10 giây.

File vượt giới hạn hoặc bị hỏng thì không được gắn nhãn, và có sự kiện `scan_skipped` kèm lý do. File thuộc loại không hỗ trợ, như ảnh, PDF hay chương trình, thì không có nhãn và không có sự kiện.

**Khi nào quét:**

- Lúc daemon khởi động: quét các file chưa có nhãn hoặc nhãn đã cũ.
- Khi file được ghi xong hoặc được chuyển vào thư mục theo dõi, qua fanotify.
- Khi bộ luật thay đổi.

Daemon không theo symlink. Daemon từ chối theo dõi `/`, `/usr`, `/etc`, `/boot`, `/bin`, `/sbin`, `/lib`, `/lib64`, `/proc`, `/sys`, `/dev` và `/run`, để không làm hỏng hệ thống.

## 8. Cấu hình

File `/etc/coloa/coloa.toml`, thuộc root:

```toml
mode = "audit"                  # "audit": chỉ ghi log; "enforce": chặn thật

[scan]
paths = ["/home"]
exclude = ["**/.git/**", "**/node_modules/**", "**/target/**"]

[policy]
public       = "allow"
internal     = "allow"
confidential = "audit"
secret       = "block"

allowed_programs = [
  "/usr/lib/libreoffice/program/soffice.bin",
]

[[rule]]
name = "employee-id"
regex = 'NV\d{6}'
min_count = 5
level = "internal"
```

- `mode` mặc định là `audit`. Quản trị viên xem log trước, rồi mới chuyển sang `enforce`.
- `exclude` là các mẫu glob so với đường dẫn đầy đủ. `*` không khớp dấu `/`, còn `**` thì khớp. Loại một thư mục là loại mọi thứ bên trong.
- Trong chế độ `audit`, sự kiện đáng lẽ bị chặn được ghi với `"action": "would_block"`.
- Khi nạp lại cấu hình bị lỗi, daemon giữ cấu hình cũ và ghi lỗi.
- Có khoá lạ trong file cấu hình thì daemon báo lỗi, để phát hiện gõ sai.

## 9. Dòng lệnh và log

| Lệnh | Quyền | Việc làm |
|---|---|---|
| `coloa check` | Người dùng thường | Kiểm tra kernel có đủ BTF, BPF LSM, hook và kfunc cần dùng |
| `coloa scan <path>` | Người dùng thường | Quét thử file hoặc thư mục và in kết quả, không gắn nhãn, không theo `exclude` |
| `coloa show <file>` | Người dùng thường | In nhãn của file |
| `coloa label <file> <level>` | root | Gắn nhãn tay |
| `coloa label <file> --auto` | root | Bỏ nhãn cũ, để daemon quét lại từ đầu |
| `coloa status` | Người dùng thường | Chế độ, số file đã quét, số lần chặn, số sự kiện bị mất |
| `coloa events [--since 1h]` | root | Xem log |

Log ở `/var/log/coloa/events.jsonl`, chỉ root đọc được, mỗi dòng một sự kiện:

```json
{"time":"2026-01-15T09:30:00Z","event":"open","action":"block","level":"secret","path":"/home/user/key.pem","uid":1000,"pid":4321,"exe":"/usr/bin/cp"}
```

| Sự kiện | Khi nào |
|---|---|
| `open` | Một chương trình mở file có mức `audit` hoặc `block`. `action` là `audit`, `block` hoặc `would_block` |
| `ptrace` | Một process định gắn vào chương trình được phép |
| `load_code` | Chương trình được phép định nạp mã không thuộc root |
| `label` | Một lần quét đổi mức của file |
| `scan_skipped` | Không quét được file |
| `bad_label` | Nhãn trên file sai định dạng |

Mỗi file log tối đa 10 MiB. Daemon giữ 4 file cũ, từ `events.jsonl.1` đến `events.jsonl.4`.

Log và kết quả của `coloa scan` chỉ ghi tên luật và số lần khớp. **Không bao giờ ghi nội dung nhạy cảm đã tìm thấy.**

## 10. Giới hạn đã biết của bản 1

- File mới chưa có nhãn cho đến khi quét xong. Trong khoảng đó, mọi chương trình đều đọc được file.
- File đã mở trước khi có nhãn thì vẫn đọc tiếp được qua fd cũ.
- Chương trình được phép có thể lưu nội dung ra file khác, hoặc gửi fd cho process khác. File mới được quét lại, nhưng nội dung đã biến đổi thì có thể không nhận ra.
- Macro hoặc plugin dạng script chạy bên trong chương trình được phép sẽ có quyền của chương trình đó.
- Quy tắc nạp mã chỉ kiểm tra file được nạp để chạy. Người dùng vẫn đổi được cách chương trình được phép hoạt động qua biến môi trường và file cấu hình của nó.
- Trên bản phân phối gộp nhiều lệnh vào một file thực thi, như Ubuntu 26.04 gộp `cat` và `cp` vào `coreutils`, cho phép một lệnh là cho phép tất cả.
- File nén có mật khẩu hoặc file mã hoá thì không quét được.
- Người dùng có thể đặt lại `mtime` sau khi sửa file. Trường hợp này chỉ lọt nếu file bị sửa lúc daemon không chạy.
- Người dùng có thể mở file nhạy cảm liên tục để làm đầy ring buffer, khiến một số sự kiện bị mất. Việc chặn không bị ảnh hưởng, và số sự kiện bị mất vẫn được đếm.
- Khi daemon bị crash, chương trình được phép có thể tạm bị chặn cho đến khi daemon chạy lại.
- Bảng số trong mã nguồn đôi khi trông giống số thẻ, nên có thể bị nhận nhầm là `confidential`.
- Container và overlayfs chưa được kiểm tra.

## 11. Thứ tự thực hiện

Bản 1 đã xong cả sáu bước:

| Bước | Việc làm | Điều kiện hoàn thành |
|---|---|---|
| 1 | Bản thử nhỏ: eBPF đọc `security.bpf.coloa` trong `file_open` và trả `EPERM` | Trong VM, `cat` file có nhãn bị chặn, file không có nhãn đọc được, người dùng thường không sửa được nhãn |
| 2 | Khung workspace, `coloa-common`, `coloa check` | Build sạch, không có warning. Unit test cho định dạng nhãn và cấu hình đều qua |
| 3 | `coloa-scan`, `coloa-worker`, `coloa scan` | Unit test cho từng bộ nhận diện, gồm cả mẫu dễ nhận nhầm. File hỏng và zip bomb không làm worker vượt giới hạn |
| 4 | `coload`: theo dõi file, quét, gắn nhãn | Tạo, sửa hoặc chuyển file vào thư mục theo dõi thì nhãn đúng được gắn |
| 5 | Chặn theo policy, ghi log, chế độ `audit` và `enforce` | Bộ test ở mục 12 qua hết |
| 6 | systemd unit, cài đặt, README | Cài được trên VM Ubuntu sạch, và vẫn hoạt động sau khi khởi động lại |

**Sau bản 1:**

- Bản 2: USB và network.
- Bản 3: PDF, clipboard, subvolume của btrfs, nhãn đi theo dữ liệu khi chương trình lưu ra file mới.

## 12. Test end-to-end

Test chặn chạy trong VM QEMU, không chạy trên máy đang làm việc, vì một lỗi trong hook có thể khoá cả hệ thống.

- `tests/vm/run.sh [ext4|xfs|btrfs]`: chạy các thao tác dưới đây và phần gắn nhãn, worker, cấu hình.
- `tests/vm/install.sh`: cài lên Ubuntu 26.04 sạch, thử service, khởi động lại máy ảo rồi thử lại.

| # | Thao tác, chế độ `enforce` | Kết quả mong đợi |
|---|---|---|
| 1 | `cat`, `cp`, `python3` đọc file `secret` | `EPERM`, có log |
| 2 | Chương trình trong `allowed_programs` đọc file `secret` | Đọc được |
| 3 | Copy chương trình được phép vào `/home` rồi chạy | Bị chặn |
| 4 | Chạy chương trình được phép với `LD_PRELOAD` trỏ tới thư viện của người dùng | Thư viện không được nạp |
| 5 | Chạy chương trình được phép dưới `strace`, hoặc gắn `strace` vào nó | Không đọc được file `secret`; không gắn được |
| 6 | Người dùng thường chạy `setfattr` để sửa hoặc xoá nhãn | Bị từ chối |
| 7 | Đổi tên hoặc tạo hard link tới file `secret` | Vẫn bị chặn qua tên mới |
| 8 | `kill -9` daemon rồi đọc file `secret` | Vẫn bị chặn |
| 9 | Chuyển sang `audit` rồi đọc file `secret` | Đọc được, log ghi `would_block` |
| 10 | Nạp cấu hình sai cú pháp | Policy cũ vẫn chạy, có log lỗi |

**Hiệu năng.** Đo trong VM bằng cách mở và đóng một file 100.000 lần, lấy lần nhanh nhất trong 7 lần. Không có agent: khoảng 2,36 µs mỗi lần. Có agent: khoảng 2,75 µs, tức thêm khoảng 0,4 µs. Một lần build crate `coloa-common` mở file khoảng 7.000 lần, nên phần thêm vào ước tính là 3 ms. Chưa đo trực tiếp thời gian build khi có agent.

## 13. Yêu cầu hệ thống

- Kernel có BTF, `CONFIG_BPF_LSM=y`, và `bpf` nằm trong `/sys/kernel/security/lsm`.
- Kernel có kfunc `bpf_get_file_xattr` đọc được tiền tố `security.bpf.`. `coloa check` kiểm tra trực tiếp trên kernel đang chạy, không dựa vào số phiên bản. Trong kernel gốc, tiền tố này có từ Linux 6.15.
- Để build: Rust 1.93, `clang`, `make`, `pkg-config`, thư viện phát triển của libelf và zlib. Không cần `vmlinux.h`, vì code eBPF tự khai báo các trường của kernel mà nó dùng.

## 14. License

- `bpf/`: `GPL-2.0-only`. Kernel yêu cầu license tương thích GPL cho chương trình BPF LSM.
- Phần Rust: `Apache-2.0`.
