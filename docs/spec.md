# Coloa DLP: spec

Trạng thái: đã xong bản 1 và bản 2.

Coloa DLP là agent chống lộ dữ liệu cho Linux. Agent quét nội dung file, gắn nhãn mức độ nhạy cảm, rồi dùng eBPF LSM để chặn chương trình không được phép đọc file nhạy cảm.

## 1. Phạm vi

**Đã có:**

- Quét và phân loại file text, `docx`, `xlsx`, `pptx`.
- Lưu nhãn ngay trên file bằng xattr.
- Chặn hoặc ghi log khi một chương trình mở file nhạy cảm để đọc.
- Chặn hoặc ghi log khi một chương trình đã đọc file nhạy cảm ghi ra ổ USB.
- Chặn hoặc ghi log khi một chương trình đã đọc file nhạy cảm gửi dữ liệu ra network.
- Theo dõi file mới và file vừa sửa để quét lại.
- Log sự kiện và công cụ dòng lệnh.

**Chưa có:** clipboard, PDF, OCR, giao diện đồ hoạ, máy chủ quản lý tập trung. Mục 11 ghi thứ tự làm tiếp.

## 2. Mô hình đe doạ

| Đối tượng | Có chống không |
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

**Ghi ra ổ USB:**

Kernel không biết dữ liệu đang được ghi đến từ đâu, nên agent theo dõi process thay vì theo dõi dữ liệu.

- Process đọc một file có nhãn từ `internal` trở lên thì bị đánh dấu bằng mức của file đó. Process đọc nhiều file thì giữ mức cao nhất. Dấu chỉ mất khi process thoát.
- Process bị đánh dấu mà ghi file trên ổ USB thì áp dụng policy `[usb]`. Chương trình trong `allowed_programs` cũng bị áp dụng.
- Mỗi process chỉ được ghi log một lần cho mỗi file liên tiếp, không phải một lần cho mỗi lệnh ghi.

| Dấu truyền qua | Cách làm |
|---|---|
| Thread khác trong cùng process | Dấu nằm ở thread đầu tiên của process (`group_leader`) |
| Process con | `task_alloc` chép dấu |
| Chương trình mới do một thread chạy | `bprm_check_security` chép dấu sang thread đó, vì thread này sẽ thành thread đầu tiên |
| Pipe | Người ghi đánh dấu pipe, người đọc nhận dấu khi đọc xong (`fexit/anon_pipe_read`), vì lúc bắt đầu đọc có thể chưa có dữ liệu |
| Pipe, qua `sendfile`, `splice`, `tee` | Móc `splice_file_to_pipe`, `do_splice`, `do_tee`, vì các lệnh này không gọi `file_permission` cho pipe |
| File trên tmpfs, như `/tmp` | Dấu nằm trong inode storage của file |

Việc ghi được kiểm tra ở `file_open`, ở `file_permission` cho từng lần ghi, và ở `mmap_file` cho bộ nhớ chia sẻ. Kiểm tra ngay lúc mở file để `O_TRUNC` không xoá mất nội dung cũ trên USB.

Ổ nào là USB thì daemon xác định qua `/sys`, 2 giây một lần. Ổ mã hoá, RAID và loop được tính là USB nếu có bất kỳ lớp nào bên dưới nằm trên USB. Daemon chỉ báo cho kernel danh sách ổ **không phải** USB, theo `diskseq`, là số mà kernel không bao giờ dùng lại. Ổ chưa được xem xét thì coi là USB, nên cắm ổ mới vào rồi ghi thật nhanh cũng không lọt.

**Gửi ra network:**

Phần này dùng chung dấu trên process với phần USB. Process bị đánh dấu mà gửi dữ liệu thì áp dụng policy `[network]`.

- `socket_connect` kiểm tra lúc kết nối, để chương trình báo lỗi rõ ràng.
- `socket_sendmsg` kiểm tra mọi lần gửi, vì kết nối có thể đã mở trước khi process bị đánh dấu. Hook này cũng chạy khi gửi bằng `write()`, `sendfile()`, `splice()` và khi TCP Fast Open vừa kết nối vừa gửi.
- Với TCP, địa chỉ được kiểm tra là đầu bên kia của kết nối. Với UDP, đó là địa chỉ ghi trong lệnh gửi, nếu có.
- Luôn được gửi tới chính máy này (`127.0.0.0/8` và `::1`), vì phân giải tên miền thường đi qua đó. Cũng được gửi tới các mạng trong `allowed`.
- Socket thuộc loại khác, như vsock hay Bluetooth, thì không biết gửi đi đâu, nên coi như gửi ra ngoài. Unix socket và netlink thì không tính.
- Mỗi socket chỉ ghi log một lần cho mỗi đích liên tiếp.

Ghi file vào ổ mạng cũng là gửi ra network, và cũng theo policy `[network]`:

- Các hệ thống file NFS, SMB, CephFS, AFS và 9P.
- Mọi hệ thống file FUSE không nằm trên ổ đĩa, vì kernel không biết chương trình phía sau gửi dữ liệu đi đâu. `sshfs` là một ví dụ. Ngoại lệ là `portal`, nơi ứng dụng Flatpak truy cập file trên máy.
- `allowed` không áp dụng cho ổ mạng.
- Socket do kernel tự mở cho ổ mạng thì không bị chặn, vì chặn ở đó sẽ làm hỏng ổ mạng của mọi người dùng.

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

[usb]
internal     = "audit"
confidential = "block"
secret       = "block"

[network]
internal     = "allow"
confidential = "audit"
secret       = "block"
allowed      = ["10.0.0.0/8"]

[[rule]]
name = "employee-id"
regex = 'NV\d{6}'
min_count = 5
level = "internal"
```

- `[network]` có hai cách dùng chính. Mặc định là `confidential = "audit"`: dữ liệu cá nhân vẫn gửi ra được và để lại log. Cách chặt hơn là `confidential = "block"`; khi đó trình duyệt hay ứng dụng chat đã mở file như vậy không gửi được gì cho đến khi khởi động lại.
- `allowed` nhận dải mạng hoặc một địa chỉ, IPv4 hoặc IPv6. Không nhận tên miền.
- `[usb]` và `[network]` không có khoá `public`, vì đọc file `public` không làm process bị đánh dấu.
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
| `usb_write` | Process đã đọc file có nhãn định ghi ra ổ USB. `level` là mức cao nhất nó từng đọc, `path` là file trên USB |
| `network` | Process đã đọc file có nhãn định gửi dữ liệu ra network. `to` là địa chỉ và cổng |
| `network_write` | Process đã đọc file có nhãn định ghi vào ổ mạng |
| `label` | Một lần quét đổi mức của file |
| `scan_skipped` | Không quét được file |
| `bad_label` | Nhãn trên file sai định dạng |

Mỗi file log tối đa 10 MiB. Daemon giữ 4 file cũ, từ `events.jsonl.1` đến `events.jsonl.4`.

Log và kết quả của `coloa scan` chỉ ghi tên luật và số lần khớp. **Không bao giờ ghi nội dung nhạy cảm đã tìm thấy.**

## 10. Giới hạn đã biết

**Quét, gắn nhãn và chặn đọc:**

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

**Ghi ra USB:**

- Dấu không truyền qua Unix socket, D-Bus, clipboard, bộ nhớ chia sẻ, `vmsplice`, hay file trên ổ đĩa nằm ngoài `scan.paths`. Ví dụ, copy qua `/var/tmp` thì lọt. Nên thêm các thư mục như vậy vào `scan.paths`.
- File vừa được copy trong `scan.paths` thì chưa có nhãn cho đến khi quét xong, nên trong khoảng đó đọc nó không bị đánh dấu.
- Dấu tồn tại đến khi process thoát. Sau khi trình quản lý file copy một file nhạy cảm, nó không copy được cả file thường ra USB cho đến khi khởi động lại.
- Process đã đọc file trước khi daemon chạy, hoặc trước khi daemon bị crash và chạy lại, thì không có dấu.
- Chỉ kiểm tra ghi file trên ổ USB. Điện thoại cắm qua MTP và việc ghi thẳng vào thiết bị như `/dev/sdb` không được kiểm tra.
- Chỉ kiểm tra nội dung file, không kiểm tra tên file.
- Mọi ổ USB đều bị áp dụng như nhau, kể cả ổ cứng gắn ngoài. Chưa có danh sách ổ được phép.
- Ổ trong máy vừa được gắn có thể bị coi là USB trong tối đa 2 giây.
- Shell mở file đích trước khi chạy lệnh, nên `cat file > /usb/x` bị chặn nhưng vẫn để lại file rỗng.

**Gửi ra network:**

- Các đường không truyền dấu ở phần USB cũng áp dụng ở đây.
- Process bị đánh dấu có thể nhờ chương trình khác trên máy gửi giúp, ví dụ proxy, đường hầm SSH đã mở sẵn, Docker, hoặc máy chủ phân giải tên miền.
- Với cấu hình mặc định, dữ liệu `confidential` vẫn gửi ra được, chỉ để lại log.
- Địa chỉ network của chính máy này, khác `127.0.0.0/8` và `::1`, thì tính là bên ngoài.
- Hệ thống file FUSE chỉ dùng trên máy, như ổ mã hoá, cũng bị tính là ổ mạng.
- Người dùng có thể tự viết hệ thống file FUSE và đặt tên là `portal` để lách.
- NFS, SMB và `sshfs` thật chưa được thử. Test hiện dùng 9P và `ntfs-3g`.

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

- Bản 2 (đã xong): USB và network.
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
| 11 | Copy file `confidential` ra USB bằng `cp`, `cat >`, `dd` | `EPERM`, có log, file cũ trên USB còn nguyên |
| 12 | Copy qua pipe, named pipe, `/tmp`, process con, thread khác, `mmap` | Không có dữ liệu nhạy cảm trên USB |
| 13 | Copy ra ổ ảo đặt trên USB: device mapper và file ảnh gắn qua loop | `EPERM` |
| 14 | Process khác copy file `public` ra USB; copy file `confidential` sang ổ trong máy | Được |
| 15 | Gửi file `secret` ra ngoài qua TCP, UDP, IPv6, `sendfile`, `splice`, TCP Fast Open, kết nối mở sẵn, hoặc trả lời client | `EPERM`, có log, bên nhận không có gì |
| 16 | Gửi file `secret` tới `127.0.0.1`, `::1` hoặc mạng trong `allowed` | Được |
| 17 | Ghi file `secret` vào ổ 9P hoặc FUSE | `EPERM`, có log |
| 18 | `confidential = "audit"`: gửi file `confidential` ra ngoài | Được, có log một lần cho mỗi kết nối |
| 19 | `confidential = "block"`: gửi file `confidential` ra ngoài | `EPERM` |

**Hiệu năng.** Đo trong VM, mỗi thao tác lặp nhiều lần, lấy lần nhanh nhất trong 9 lần:

| Thao tác | Không có agent | Có agent | Có agent, process bị đánh dấu |
|---|---|---|---|
| Mở và đóng file | 1,68 µs | 2,27 µs | 2,31 µs |
| Đọc 1 byte | 0,47 µs | 0,58 µs | 0,57 µs |
| Ghi 1 byte | 0,69 µs | 0,80 µs | 0,88 µs |
| Ghi rồi đọc 1 byte qua pipe | 0,72 µs | 1,03 µs | 1,09 µs |
| Tạo process rồi chờ nó thoát | 145 µs | 149 µs | 164 µs |
| Gửi và nhận một gói UDP trong máy | 3,32 µs | 3,65 µs | 3,74 µs |

Chưa đo trực tiếp ảnh hưởng tới công việc thật như build một dự án.

## 13. Yêu cầu hệ thống

- Kernel có BTF, `CONFIG_BPF_LSM=y`, và `bpf` nằm trong `/sys/kernel/security/lsm`.
- Kernel có kfunc `bpf_get_file_xattr` đọc được tiền tố `security.bpf.`. `coloa check` kiểm tra trực tiếp trên kernel đang chạy, không dựa vào số phiên bản. Trong kernel gốc, tiền tố này có từ Linux 6.15.
- Để build: Rust 1.93, `clang`, `make`, `pkg-config`, thư viện phát triển của libelf và zlib. Không cần `vmlinux.h`, vì code eBPF tự khai báo các trường của kernel mà nó dùng.

## 14. License

- `bpf/`: `GPL-2.0-only`. Kernel yêu cầu license tương thích GPL cho chương trình BPF LSM.
- Phần Rust: `Apache-2.0`.
