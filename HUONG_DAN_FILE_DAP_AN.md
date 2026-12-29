# Hướng dẫn soạn file đáp án & giải thích (`.txt` / `.tex`)

File dùng chung để nạp đáp án và lời giải cho **Đề thi HSA**, **Đề kiểm tra thường**, **Bài tập về nhà (BTVN)** và **Câu hỏi luyện tập Bài học**.

## 1. Quy định chung về file
- Định dạng: văn bản thuần **`.txt`** hoặc **`.tex`**, mã hóa **UTF-8**.
- Chỉ những dòng bắt đầu bằng **`@@`** là lệnh; còn lại là nội dung lời giải.
- Dòng bắt đầu bằng **`//`** nằm **ngoài** vùng `@@GIAITHICH` là ghi chú, hệ thống sẽ bỏ qua.
- Hệ thống chỉ đọc **đáp án** và **giải thích** (không đọc đề bài, hình vẽ hay bố cục đề).

## 2. Các lệnh bắt buộc và tùy chọn

| Lệnh | Ý nghĩa | Bắt buộc |
| --- | --- | --- |
| `@@MON <MÃ>` | Chọn môn cho các câu bên dưới: `TOAN`, `VAN`, `LI`, `HOA`, `SINH`, `SU`, `DIA`, `ANH` | **Có** với đề HSA; không cần với đề thường, BTVN, Bài học |
| `@@CAU <số>` | Bắt đầu câu số `<số>`, phải khớp đúng số câu đã cấu hình trong mục đó | **Có** |
| `@@DAPAN <giá trị>` | Đáp án chuẩn của câu hỏi | **Có** |
| `@@GIAITHICH` | Toàn bộ các dòng phía dưới (đến lệnh `@@` kế tiếp) là lời giải | Không (thiếu sẽ cảnh báo và hiện *“Chưa có giải thích”*) |

## 3. Quy tắc điền `@@DAPAN` (quan trọng!)

### A. Câu trắc nghiệm 4 lựa chọn
- Chỉ nhập **`A`**, **`B`**, **`C`** hoặc **`D`** (chữ hoa hay thường đều được).

### B. Câu điền đáp án trong **Đề HSA** (kiểm tra nghiêm ngặt)
> **! Chỉ nhập số nguyên hoặc phân số tối giản — KHÔNG nhập đơn vị, số thập phân hay phân số chưa tối giản.**

| Hợp lệ | Không hợp lệ (bị chặn lưu / chấm sai) | Cách sửa đúng |
| --- | --- | --- |
| `0` | `-0`, `0/3` | `0` |
| `-1` | `+1`, `4/2` | `1` hoặc `2` |
| `-3/4` | `3/-4`, `-6/8`, `-0.75`, `-0,75` | `-3/4` |
| `6` | `6 N`, `6 (N)` | `6` |
| `1/2` | `2/4`, `0.5` | `1/2` |

### C. Câu trả lời ngắn trong **BTVN / Đề thường / Bài học**
- Giữ nguyên cơ chế cũ: chấp nhận số nguyên, số thập phân (dấu `,` hoặc `.`), phân số, và nhiều đáp án ngăn cách bởi dấu `;` (ví dụ: `0,5; 1/2`).

## 4. Soạn công thức Toán, Lí, Hóa và chèn ảnh

- **Công thức trong dòng**: đặt trong `$...$`, ví dụ: `$y = x^3 - 3x$`.
- **Công thức riêng dòng**: đặt trong `$$...$$`, ví dụ:
  ```latex
  $$2x + 3 = 0 \Leftrightarrow x = -\frac{3}{2}$$
  ```
- **Viết ký hiệu đô la thường** (không phải công thức): gõ `\$`.
- **Hóa học (mhchem)**: dùng `\ce{...}` trong `$...$` hoặc `$$...$$`, ví dụ:
  ```latex
  $$\ce{Fe + 2HCl -> FeCl2 + H2 ^}$$
  $n_{\ce{H2}} = n_{\ce{Fe}} = 0{,}1$ mol
  ```
- **Chèn ảnh minh họa** (tùy chọn): dán URL ảnh trực tiếp theo cú pháp:
  ```markdown
  ![Mô tả hình](https://duong-dan-anh.png)
  ```
  *(Chỉ chấp nhận link bắt đầu bằng `https://` hoặc `http://`.)*

## 5. File mẫu chuẩn (dùng được ngay)

```text
// Mỗi câu: @@CAU, @@DAPAN, @@GIAITHICH
@@MON TOAN

@@CAU 1
@@DAPAN B
@@GIAITHICH
Hàm số $y = x^3 - 3x$ có $y' = 3x^2 - 3 = 0 \Leftrightarrow x = \pm 1$.
Giá trị cực đại là $y(-1) = 2$.

@@CAU 2
@@DAPAN -3/2
@@GIAITHICH
$$2x + 3 = 0 \Leftrightarrow x = -\frac{3}{2}$$

@@MON VAN

@@CAU 1
@@DAPAN A
@@GIAITHICH
Từ viết đúng chính tả là "chẩn đoán"; "chuẩn đoán" là lỗi thường gặp.

@@MON LI

@@CAU 1
@@DAPAN 6
@@GIAITHICH
Định luật II Newton: $F = ma = 2 \cdot 3 = 6$ (N).

@@MON HOA

@@CAU 1
@@DAPAN C
@@GIAITHICH
$$\ce{Fe + 2HCl -> FeCl2 + H2 ^}$$
$n_{\ce{H2}} = n_{\ce{Fe}} = 0{,}1$ mol, nên $V = 0{,}1 \cdot 24{,}79 = 2{,}479$ (L) ở đkc.
```

## 6. Quy trình nạp và xử lý lỗi
1. Mở đúng **Đề thi**, **BTVN**, hoặc **Bài học** → bấm **Nạp đáp án**.
2. Kéo thả file `.txt` / `.tex` (UTF-8) hoặc dán trực tiếp nội dung.
3. Kiểm tra màn hình xem trước:
   - **Lỗi đỏ (chặn lưu)**: thiếu `@@DAPAN`, đáp án sai dạng (`2/4`, `6 N`, `0.5` với HSA), trùng số câu trong 1 môn, số câu không tồn tại, lệnh `@@` lạ, thiếu dấu `$`/`$$`, công thức KaTeX lỗi cú pháp, hoặc URL ảnh không hợp lệ. Hệ thống ghi rõ **số dòng, môn, số câu và cách sửa** và không lưu phần nào.
   - **Cảnh báo vàng (vẫn lưu được)**: thiếu `@@GIAITHICH`, hoặc câu có trong đề nhưng không có trong file (giữ nguyên dữ liệu cũ).
4. Nếu file làm **đổi đáp án** khi đã có học sinh nộp bài, hệ thống sẽ hỏi **Chấm lại các bài đã nộp?**.
5. Bấm **Xác nhận lưu**.

## 7. Mẹo nhanh cho đề HSA
- **Định lượng (`TOAN`)**: 50 câu (35 TN + 15 điền), 75 phút.
- **Định tính (`VAN`)**: 50 câu TN (25 đơn + 5 chùm × 5 câu), 60 phút. **Không có câu điền đáp án.**
- **Tiếng Anh (`ANH`)**: 50 câu TN (35 đơn + 3 chùm × 5 câu), 60 phút. **Không có câu điền đáp án.**
- **Khoa học (`LI`, `HOA`, `SINH`, `SU`, `DIA`)**: học sinh chọn đúng 3 trong 5 môn (2 môn cùng lĩnh vực được 17 câu, môn còn lại 16 câu = 50 câu), 60 phút. Đã bấm bắt đầu thì **không đổi môn**.
- Khi nhập cấu hình **Chùm câu** trong form tạo đề HSA: nhập dạng dải số cách nhau bởi dấu phẩy, ví dụ:
  - `VAN`: `26-30, 31-35, 36-40, 41-45, 46-50`
  - `ANH`: `36-40, 41-45, 46-50`
  - `LI`/`HOA`/`SINH`/`SU`/`DIA`: `12-14`
